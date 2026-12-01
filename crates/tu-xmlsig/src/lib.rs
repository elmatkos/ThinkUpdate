//! Verification of the enveloped XML signature carried by Lenovo package descriptors.
//!
//! Trust policy (see docs/phase0-findings.md, section 4):
//! - exactly one enveloped `ds:Signature` as a child of the document element,
//!   `Reference URI=""`, inclusive C14N 1.0, RSA-SHA1 or RSA-SHA256;
//! - the embedded leaf certificate must be issued by one of the pinned Lenovo
//!   code-signing intermediate CAs (validity period is ignored: most Lenovo
//!   signing certificates have expired while their descriptors remain current);
//! - leaf subject organization is "Lenovo" and the certificate allows code signing.
//!
//! Custom packages may instead be signed with the user's own certificate
//! ([`sign_enveloped`]) and are verified against pinned SHA-1 thumbprints
//! ([`verify_enveloped_pinned`]).

mod c14n;
mod cert;

pub use c14n::{canonicalize_document, canonicalize_subtree};

use base64::Engine;
use roxmltree::{Document, Node};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::signature::Verifier;
use rsa::PublicKey;
use sha1::Sha1;
use sha2::{Digest, Sha256};

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const DIGEST_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("document has no enveloped signature")]
    MissingSignature,
    #[error("malformed signature: {0}")]
    Malformed(&'static str),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("reference digest does not match the document")]
    DigestMismatch,
    #[error("signature value does not verify")]
    BadSignature,
    #[error("signer certificate rejected: {0}")]
    UntrustedSigner(String),
    #[error("signing failed: {0}")]
    Signing(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    RsaSha1,
    RsaSha256,
}

/// Identity of a signer whose signature verified and passed the trust policy.
#[derive(Debug, Clone)]
pub struct Signer {
    pub subject: String,
    pub issuer: String,
    pub algorithm: Algorithm,
    /// Uppercase hex SHA-1 of the signer certificate (Windows "thumbprint").
    pub thumbprint: String,
}

/// Verifies the enveloped signature of `doc` against the pinned Lenovo trust policy.
pub fn verify_enveloped(doc: &Document) -> Result<Signer, Error> {
    verify_with(doc, |der| cert::check_trusted_leaf(der).map(|l| (l.subject, l.issuer, l.public_key)))
}

/// Verifies the enveloped signature of `doc`; the signer certificate must have
/// one of the `thumbprints` (SHA-1 hex, case and spaces ignored). Validity
/// period and chain are not checked: the thumbprint pins the exact certificate.
pub fn verify_enveloped_pinned(doc: &Document, thumbprints: &[String]) -> Result<Signer, Error> {
    verify_with(doc, |der| {
        let tp = thumbprint(der);
        if !thumbprints.iter().any(|t| normalize_thumbprint(t) == tp) {
            return Err(format!("certificate {tp} is not in trusted_signers"));
        }
        cert::describe(der)
    })
}

/// True when the document element carries an enveloped `ds:Signature`.
pub fn has_signature(doc: &Document) -> bool {
    doc.root_element().children().any(|n| is_ds(n, "Signature"))
}

/// Uppercase hex SHA-1 of a DER certificate.
pub fn thumbprint(cert_der: &[u8]) -> String {
    Sha1::digest(cert_der).iter().map(|b| format!("{b:02X}")).collect()
}

pub fn normalize_thumbprint(t: &str) -> String {
    t.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_ascii_uppercase()
}

/// Leaf certificate check: returns subject, issuer and public key, or why it is rejected.
type LeafInfo = (String, String, PublicKey);

fn verify_with(doc: &Document, check_leaf: impl FnOnce(&[u8]) -> Result<LeafInfo, String>) -> Result<Signer, Error> {
    let root = doc.root_element();
    let mut signatures = root.children().filter(|n| is_ds(*n, "Signature"));
    let signature = signatures.next().ok_or(Error::MissingSignature)?;
    if signatures.next().is_some() {
        return Err(Error::Malformed("more than one Signature element"));
    }

    let signed_info = ds_child(signature, "SignedInfo")?;
    let c14n_method = algorithm_of(ds_child(signed_info, "CanonicalizationMethod")?)?;
    if c14n_method != C14N_10 {
        return Err(Error::UnsupportedAlgorithm(c14n_method.to_string()));
    }
    let algorithm = match algorithm_of(ds_child(signed_info, "SignatureMethod")?)? {
        RSA_SHA1 => Algorithm::RsaSha1,
        RSA_SHA256 => Algorithm::RsaSha256,
        other => return Err(Error::UnsupportedAlgorithm(other.to_string())),
    };

    let mut references = signed_info.children().filter(|n| is_ds(*n, "Reference"));
    let reference = references.next().ok_or(Error::Malformed("missing Reference"))?;
    if references.next().is_some() {
        return Err(Error::Malformed("more than one Reference"));
    }
    if reference.attribute("URI") != Some("") {
        return Err(Error::Malformed("Reference must cover the whole document (URI=\"\")"));
    }
    check_transforms(reference)?;

    // Reference digest over the document without the Signature element.
    let canonical_doc = canonicalize_document(doc, Some(signature.id()));
    let expected_digest = decode_b64(ds_child(reference, "DigestValue")?)?;
    let actual_digest = match algorithm_of(ds_child(reference, "DigestMethod")?)? {
        DIGEST_SHA1 => Sha1::digest(&canonical_doc).to_vec(),
        DIGEST_SHA256 => Sha256::digest(&canonical_doc).to_vec(),
        other => return Err(Error::UnsupportedAlgorithm(other.to_string())),
    };
    if actual_digest != expected_digest {
        return Err(Error::DigestMismatch);
    }

    // Signer certificate and trust policy.
    let key_info = ds_child(signature, "KeyInfo")?;
    let x509_data = ds_child(key_info, "X509Data")?;
    let cert_der = decode_b64(ds_child(x509_data, "X509Certificate")?)?;
    let (subject, issuer, public_key) = check_leaf(&cert_der).map_err(Error::UntrustedSigner)?;

    // Signature over the canonical SignedInfo.
    let canonical_info = canonicalize_subtree(signed_info);
    let sig_bytes = decode_b64(ds_child(signature, "SignatureValue")?)?;
    verify_pkcs1(&public_key, algorithm, &canonical_info, &sig_bytes)?;

    Ok(Signer { subject, issuer, algorithm, thumbprint: thumbprint(&cert_der) })
}

/// Signs `xml` with an enveloped RSA-SHA256 signature (inclusive C14N 1.0,
/// whole document), replacing an existing one. `sign_digest` receives the
/// SHA-256 of the canonical `SignedInfo` and returns the PKCS#1 v1.5 signature
/// made with the private key of `cert_der`.
pub fn sign_enveloped(
    xml: &str,
    cert_der: &[u8],
    sign_digest: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<String, Error> {
    let malformed = |_| Error::Malformed("document is not well-formed XML");
    // Remove an existing signature, then insert the template before the end tag.
    let (head, tail) = {
        let doc = Document::parse(xml).map_err(malformed)?;
        let root = doc.root_element();
        let mut text = xml.to_string();
        if let Some(old) = root.children().find(|n| is_ds(*n, "Signature")) {
            text.replace_range(old.range(), "");
        }
        let end = text.rfind("</").ok_or(Error::Malformed("document element has no end tag"))?;
        (text[..end].to_string(), text[end..].to_string())
    };
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let cert = b64(cert_der);
    let build = |digest: &str, value: &str| {
        format!(
            "{head}<Signature xmlns=\"{DSIG_NS}\"><SignedInfo><CanonicalizationMethod Algorithm=\"{C14N_10}\"/>             <SignatureMethod Algorithm=\"{RSA_SHA256}\"/><Reference URI=\"\"><Transforms>             <Transform Algorithm=\"{ENVELOPED}\"/></Transforms><DigestMethod Algorithm=\"{DIGEST_SHA256}\"/>             <DigestValue>{digest}</DigestValue></Reference></SignedInfo><SignatureValue>{value}</SignatureValue>             <KeyInfo><X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></Signature>{tail}"
        )
    };

    let draft = build("", "");
    let digest = {
        let doc = Document::parse(&draft).map_err(malformed)?;
        let sig = doc.root_element().children().find(|n| is_ds(*n, "Signature")).ok_or(Error::MissingSignature)?;
        b64(&Sha256::digest(canonicalize_document(&doc, Some(sig.id()))))
    };
    let with_digest = build(&digest, "");
    let info_hash = {
        let doc = Document::parse(&with_digest).map_err(malformed)?;
        let sig = doc.root_element().children().find(|n| is_ds(*n, "Signature")).ok_or(Error::MissingSignature)?;
        Sha256::digest(canonicalize_subtree(ds_child(sig, "SignedInfo")?))
    };
    let value = sign_digest(&info_hash).map_err(Error::Signing)?;
    Ok(build(&digest, &b64(&value)))
}

fn verify_pkcs1(key: &PublicKey, alg: Algorithm, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let sig = Signature::try_from(sig).map_err(|_| Error::BadSignature)?;
    let ok = match alg {
        Algorithm::RsaSha1 => VerifyingKey::<Sha1>::new(key.clone()).verify(msg, &sig).is_ok(),
        Algorithm::RsaSha256 => VerifyingKey::<Sha256>::new(key.clone()).verify(msg, &sig).is_ok(),
    };
    if ok { Ok(()) } else { Err(Error::BadSignature) }
}

fn check_transforms(reference: Node) -> Result<(), Error> {
    let Some(transforms) = reference.children().find(|n| is_ds(*n, "Transforms")) else {
        return Err(Error::Malformed("missing Transforms (enveloped-signature required)"));
    };
    let algs: Vec<&str> = transforms
        .children()
        .filter(|n| is_ds(*n, "Transform"))
        .map(algorithm_of)
        .collect::<Result<_, _>>()?;
    match algs.as_slice() {
        [ENVELOPED] | [ENVELOPED, C14N_10] => Ok(()),
        _ => Err(Error::UnsupportedAlgorithm(algs.join(", "))),
    }
}

fn is_ds(node: Node, name: &str) -> bool {
    node.is_element() && node.tag_name().name() == name && node.tag_name().namespace() == Some(DSIG_NS)
}

fn ds_child<'a, 'i>(node: Node<'a, 'i>, name: &'static str) -> Result<Node<'a, 'i>, Error> {
    node.children().find(|n| is_ds(*n, name)).ok_or(Error::Malformed(name))
}

fn algorithm_of<'a>(node: Node<'a, '_>) -> Result<&'a str, Error> {
    node.attribute("Algorithm").ok_or(Error::Malformed("missing Algorithm attribute"))
}

fn decode_b64(node: Node) -> Result<Vec<u8>, Error> {
    let text: String = node.text().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| Error::Malformed("invalid base64"))
}
