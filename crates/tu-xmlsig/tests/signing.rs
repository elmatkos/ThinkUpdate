//! Signing with a custom certificate and pinned-thumbprint verification.
//! The key in tests/data is a throwaway test key (not a secret).

use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::signature::hazmat::PrehashSigner;
use sha2::Sha256;

const CERT: &[u8] = include_bytes!("data/test-signer.der");
const KEY: &[u8] = include_bytes!("data/test-signer.key.der");

fn sign(xml: &str) -> String {
    let key = SigningKey::<Sha256>::new(rsa::PrivateKey::from_pkcs8_der(KEY).unwrap());
    tu_xmlsig::sign_enveloped(xml, CERT, |digest| {
        key.sign_prehash(digest).map(|s| s.to_vec()).map_err(|e| e.to_string())
    })
    .unwrap()
}

fn verify(xml: &str, trusted: &[String]) -> Result<tu_xmlsig::Signer, tu_xmlsig::Error> {
    let doc = roxmltree::Document::parse(xml).unwrap();
    tu_xmlsig::verify_enveloped_pinned(&doc, trusted)
}

const XML: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<Package id=\"custom1\" version=\"1.0\">\r\n  <Title default=\"EN\"><Desc id=\"EN\">Custom &amp; test</Desc></Title>\r\n  <Files/>\r\n</Package>\r\n";

#[test]
fn signed_document_verifies_only_for_trusted_thumbprint() {
    let tp = tu_xmlsig::thumbprint(CERT);
    let signed = sign(XML);
    let doc = roxmltree::Document::parse(&signed).unwrap();
    assert!(tu_xmlsig::has_signature(&doc));

    // Thumbprints are compared ignoring case and spaces (as copied from certmgr).
    let spaced: String = tp.to_ascii_lowercase().chars().enumerate().flat_map(|(i, c)| (i % 2 == 0).then_some(' ').into_iter().chain([c])).collect();
    let signer = verify(&signed, &[spaced]).unwrap();
    assert_eq!(signer.thumbprint, tp);
    assert!(signer.subject.contains("ThinkUpdate Test Signer"), "{}", signer.subject);

    assert!(matches!(verify(&signed, &["00".repeat(20)]), Err(tu_xmlsig::Error::UntrustedSigner(_))));
    // Not a Lenovo signature.
    assert!(tu_xmlsig::verify_enveloped(&doc).is_err());
}

#[test]
fn tampering_and_resigning() {
    let tp = vec![tu_xmlsig::thumbprint(CERT)];
    let signed = sign(XML);
    let tampered = signed.replace("version=\"1.0\">", "version=\"1.1\">");
    assert!(matches!(verify(&tampered, &tp), Err(tu_xmlsig::Error::DigestMismatch)));

    // Re-signing replaces the old signature instead of adding a second one.
    let resigned = sign(&tampered);
    assert_eq!(resigned.matches("<Signature ").count(), 1);
    verify(&resigned, &tp).unwrap();

    let unsigned = roxmltree::Document::parse(XML).unwrap();
    assert!(!tu_xmlsig::has_signature(&unsigned));
    assert!(matches!(tu_xmlsig::verify_enveloped_pinned(&unsigned, &tp), Err(tu_xmlsig::Error::MissingSignature)));
}
