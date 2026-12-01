//! Pinned issuer check for descriptor signing certificates.

use der::{Decode, Encode};
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use rsa::PublicKey;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;

/// Intermediate CAs that issued every Lenovo descriptor signing certificate
/// observed in the corpus (2015-2027). Exported from the Windows chain engine.
const PINNED_ISSUERS: &[&[u8]] = &[
    include_bytes!("../certs/DigiCert_Trusted_G4_Code_Signing_RSA4096_SHA384_2021_CA1.der"),
    include_bytes!("../certs/DigiCert_SHA2_Assured_ID_Code_Signing_CA.der"),
    include_bytes!("../certs/Symantec_Class_3_SHA256_Code_Signing_CA_G2.der"),
    include_bytes!("../certs/Symantec_Class_3_SHA256_Code_Signing_CA.der"),
];

const OID_ORGANIZATION: &str = "2.5.4.10";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_RSA_SHA1: &str = "1.2.840.113549.1.1.5";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_RSA_SHA384: &str = "1.2.840.113549.1.1.12";
const OID_RSA_SHA512: &str = "1.2.840.113549.1.1.13";

pub(crate) struct TrustedLeaf {
    pub subject: String,
    pub issuer: String,
    pub public_key: PublicKey,
}

pub(crate) fn check_trusted_leaf(der: &[u8]) -> Result<TrustedLeaf, String> {
    let leaf = Certificate::from_der(der).map_err(|e| format!("cannot parse certificate: {e}"))?;
    let tbs = leaf.tbs_certificate();

    let issuer = PINNED_ISSUERS
        .iter()
        .map(|ca| Certificate::from_der(ca).expect("pinned CA certificate is valid DER"))
        .find(|ca| ca.tbs_certificate().subject() == tbs.issuer())
        .ok_or_else(|| format!("issuer not pinned: {}", tbs.issuer()))?;

    let issuer_key = public_key(&issuer)?;
    let tbs_der = tbs.to_der().map_err(|e| e.to_string())?;
    let sig = leaf.signature().as_bytes().ok_or("certificate signature has unused bits")?;
    let alg = leaf.signature_algorithm().oid.to_string();
    if !verify(&issuer_key, &alg, &tbs_der, sig) {
        return Err("certificate signature does not verify against the pinned issuer".into());
    }

    let is_lenovo = tbs.subject().iter().any(|atv| {
        atv.oid.to_string() == OID_ORGANIZATION
            && attribute_string(&atv.value).is_some_and(|v| v.eq_ignore_ascii_case("Lenovo"))
    });
    if !is_lenovo {
        return Err(format!("subject organization is not Lenovo: {}", tbs.subject()));
    }

    let code_signing = tbs
        .extensions()
        .into_iter()
        .flatten()
        .filter(|ext| ext.extn_id.to_string() == OID_EXT_KEY_USAGE)
        .filter_map(|ext| ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).ok())
        .any(|eku| eku.0.iter().any(|oid| oid.to_string() == OID_CODE_SIGNING));
    if !code_signing {
        return Err("certificate is not valid for code signing".into());
    }

    Ok(TrustedLeaf {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        public_key: public_key(&leaf)?,
    })
}

/// Subject, issuer and RSA public key of any certificate (no trust decision).
pub(crate) fn describe(der: &[u8]) -> Result<(String, String, PublicKey), String> {
    let cert = Certificate::from_der(der).map_err(|e| format!("cannot parse certificate: {e}"))?;
    let tbs = cert.tbs_certificate();
    Ok((tbs.subject().to_string(), tbs.issuer().to_string(), public_key(&cert)?))
}

fn public_key(cert: &Certificate) -> Result<PublicKey, String> {
    let spki = cert.tbs_certificate().subject_public_key_info().to_der().map_err(|e| e.to_string())?;
    PublicKey::from_public_key_der(&spki).map_err(|e| format!("not an RSA key: {e}"))
}

fn verify(key: &PublicKey, alg_oid: &str, msg: &[u8], sig: &[u8]) -> bool {
    let Ok(sig) = Signature::try_from(sig) else { return false };
    let key = key.clone();
    match alg_oid {
        OID_RSA_SHA1 => VerifyingKey::<Sha1>::new(key).verify(msg, &sig).is_ok(),
        OID_RSA_SHA256 => VerifyingKey::<Sha256>::new(key).verify(msg, &sig).is_ok(),
        OID_RSA_SHA384 => VerifyingKey::<Sha384>::new(key).verify(msg, &sig).is_ok(),
        OID_RSA_SHA512 => VerifyingKey::<Sha512>::new(key).verify(msg, &sig).is_ok(),
        _ => false,
    }
}

/// Decodes a DirectoryString attribute value. Old Lenovo certificates use
/// TeletexString, so the single-byte string types are read as ASCII/UTF-8.
fn attribute_string(value: &der::Any) -> Option<String> {
    use der::{Tag, Tagged};
    match value.tag() {
        Tag::PrintableString | Tag::Utf8String | Tag::TeletexString | Tag::Ia5String => {
            std::str::from_utf8(value.value()).ok().map(str::to_string)
        }
        Tag::BmpString => {
            let units: Vec<u16> =
                value.value().as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}
