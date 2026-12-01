//! Parsing of Lenovo update catalogs and package descriptors.
//!
//! Descriptors are only usable after their XML signature is verified:
//! [`parse_package`] always verifies; [`parse_package_unverified`] exists for
//! tooling and tests and must not feed installation.

mod model;
mod parse;

pub use model::*;
pub use tu_xmlsig::{Algorithm as SignatureAlgorithm, Signer};

use sha2::{Digest, Sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("not valid UTF-8 XML text")]
    Encoding,
    #[error("XML parse error: {0}")]
    Xml(#[from] roxmltree::Error),
    #[error("signature verification failed: {0}")]
    Signature(#[from] tu_xmlsig::Error),
    #[error("unexpected document: {0}")]
    Format(String),
}

/// Parses a catalog (`<packages>`).
pub fn parse_catalog(bytes: &[u8]) -> Result<Vec<CatalogEntry>, Error> {
    let doc = roxmltree::Document::parse(decode(bytes)?)?;
    parse::catalog(&doc)
}

/// Verifies the descriptor signature, then parses it.
pub fn parse_package(bytes: &[u8]) -> Result<(Package, Signer), Error> {
    let doc = roxmltree::Document::parse(decode(bytes)?)?;
    let signer = tu_xmlsig::verify_enveloped(&doc)?;
    Ok((parse::package(&doc)?, signer))
}

/// Signature state of a custom package descriptor.
#[derive(Debug, Clone)]
pub enum CustomSignature {
    Unsigned,
    /// Signed by one of the trusted thumbprints.
    Trusted(Signer),
    /// Signed by Lenovo (pinned Lenovo policy).
    Lenovo(Signer),
}

/// Custom package descriptor: when it carries a signature, the signer must be
/// one of the `trusted` thumbprints (or Lenovo) and an invalid signature is an
/// error; an unsigned descriptor is left to the caller's policy.
pub fn parse_package_custom(bytes: &[u8], trusted: &[String]) -> Result<(Package, CustomSignature), Error> {
    let doc = roxmltree::Document::parse(decode(bytes)?)?;
    let signature = if !tu_xmlsig::has_signature(&doc) {
        CustomSignature::Unsigned
    } else {
        match tu_xmlsig::verify_enveloped_pinned(&doc, trusted) {
            Ok(s) => CustomSignature::Trusted(s),
            Err(tu_xmlsig::Error::UntrustedSigner(why)) => CustomSignature::Lenovo(
                tu_xmlsig::verify_enveloped(&doc).map_err(|_| tu_xmlsig::Error::UntrustedSigner(why))?,
            ),
            Err(e) => return Err(e.into()),
        }
    };
    Ok((parse::package(&doc)?, signature))
}

/// Signs a descriptor with the user's certificate (replacing any signature);
/// see [`tu_xmlsig::sign_enveloped`]. A UTF-8 BOM is dropped.
pub fn sign_package(
    bytes: &[u8],
    cert_der: &[u8],
    sign_digest: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, Error> {
    let xml = decode(bytes)?;
    parse::package(&roxmltree::Document::parse(xml)?)?;
    Ok(tu_xmlsig::sign_enveloped(xml, cert_der, sign_digest)?.into_bytes())
}

/// Uppercase hex SHA-1 thumbprint of a DER certificate.
pub fn cert_thumbprint(cert_der: &[u8]) -> String {
    tu_xmlsig::thumbprint(cert_der)
}

/// Parses a descriptor without verifying its signature. Not for installation.
pub fn parse_package_unverified(bytes: &[u8]) -> Result<Package, Error> {
    let doc = roxmltree::Document::parse(decode(bytes)?)?;
    parse::package(&doc)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashCheck {
    Match,
    /// Known to happen for descriptors Lenovo re-signed without updating the
    /// catalog; the XML signature stays authoritative.
    Mismatch,
    NotProvided,
}

/// Compares descriptor bytes with the SHA-256 recorded in its catalog entry.
pub fn check_descriptor_hash(bytes: &[u8], entry: &CatalogEntry) -> HashCheck {
    match &entry.sha256 {
        None => HashCheck::NotProvided,
        Some(expected) => {
            if sha256_hex(bytes) == *expected { HashCheck::Match } else { HashCheck::Mismatch }
        }
    }
}

/// Uppercase hex SHA-256, the format used by catalogs and descriptor `CRC` fields.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02X}")).collect()
}

fn decode(bytes: &[u8]) -> Result<&str, Error> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    std::str::from_utf8(bytes).map_err(|_| Error::Encoding)
}
