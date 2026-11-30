//! Verifies every descriptor in testdata/corpus and checks that tampering is detected.

use std::path::PathBuf;

fn descriptors() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/corpus/descriptors");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("corpus missing at {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
}

fn read_xml(path: &PathBuf) -> String {
    let bytes = std::fs::read(path).unwrap();
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn all_corpus_signatures_verify() {
    let files = descriptors();
    assert!(files.len() > 1000, "corpus too small: {}", files.len());
    let mut failures = Vec::new();
    for path in &files {
        let xml = read_xml(path);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        if let Err(e) = tu_xmlsig::verify_enveloped(&doc) {
            failures.push(format!("{}: {e}", path.file_name().unwrap().to_string_lossy()));
        }
    }
    assert!(failures.is_empty(), "{} of {} failed:\n{}", failures.len(), files.len(), failures.join("\n"));
}

#[test]
fn tampered_descriptor_is_rejected() {
    let path = &descriptors()[0];
    let xml = read_xml(path);
    let tampered = xml.replacen("</Title>", "</Title><Injected/>", 1);
    assert_ne!(xml, tampered);
    let doc = roxmltree::Document::parse(&tampered).unwrap();
    assert!(matches!(tu_xmlsig::verify_enveloped(&doc), Err(tu_xmlsig::Error::DigestMismatch)));
}

#[test]
fn tampered_command_line_is_rejected() {
    let path = descriptors()
        .into_iter()
        .find(|p| read_xml(p).contains("%PACKAGEPATH%"))
        .unwrap();
    let xml = read_xml(&path).replacen("%PACKAGEPATH%", "C:\\evil", 1);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    assert!(tu_xmlsig::verify_enveloped(&doc).is_err());
}

#[test]
fn unsigned_document_is_rejected() {
    let doc = roxmltree::Document::parse("<Package/>").unwrap();
    assert!(matches!(tu_xmlsig::verify_enveloped(&doc), Err(tu_xmlsig::Error::MissingSignature)));
}

#[test]
fn signature_with_foreign_certificate_is_rejected() {
    let cert_of = |xml: &str| -> String {
        let start = xml.find("<X509Certificate>").unwrap() + "<X509Certificate>".len();
        let end = xml[start..].find("</X509Certificate>").unwrap() + start;
        xml[start..end].to_string()
    };
    let files = descriptors();
    let first = read_xml(&files[0]);
    let first_cert = cert_of(&first);
    let other_cert = files
        .iter()
        .map(|p| cert_of(&read_xml(p)))
        .find(|c| *c != first_cert)
        .expect("corpus has more than one signing certificate");
    let swapped = first.replacen(&first_cert, &other_cert, 1);
    let doc = roxmltree::Document::parse(&swapped).unwrap();
    assert!(matches!(tu_xmlsig::verify_enveloped(&doc), Err(tu_xmlsig::Error::BadSignature)));
}
