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
