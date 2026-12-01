//! Signing with a certificate from the Windows certificate store (CNG key,
//! e.g. a smart card or cloud HSM such as Certum SimplySign).

use windows::Win32::Foundation::FALSE;
use windows::Win32::Security::Cryptography::{
    BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, CERT_CONTEXT, CERT_FIND_SHA1_HASH,
    CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG, CRYPT_INTEGER_BLOB, CertCloseStore, CertFindCertificateInStore,
    CertFreeCertificateContext, CertOpenSystemStoreW, CryptAcquireCertificatePrivateKey, HCERTSTORE,
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCryptFreeObject,
    NCryptSignHash, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::core::{BOOL, w};

/// A certificate in `CurrentUser\My` selected by its SHA-1 thumbprint.
pub struct StoreCertificate {
    store: HCERTSTORE,
    context: *const CERT_CONTEXT,
}

impl StoreCertificate {
    /// Opens the certificate with `thumbprint` (hex, spaces and case ignored).
    #[allow(unsafe_code)]
    pub fn open(thumbprint: &str) -> Result<Self, String> {
        let hex: String = thumbprint.chars().filter(|c| !c.is_whitespace()).collect();
        let hash = (0..hex.len())
            .step_by(2)
            .map(|i| hex.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
            .collect::<Option<Vec<u8>>>()
            .filter(|h| h.len() == 20)
            .ok_or_else(|| format!("invalid SHA-1 thumbprint {thumbprint:?}"))?;
        let blob = CRYPT_INTEGER_BLOB { cbData: hash.len() as u32, pbData: hash.as_ptr().cast_mut() };
        // SAFETY: `blob` points to `hash`, alive during the call; the store and the
        // returned context are released in Drop.
        unsafe {
            let store = CertOpenSystemStoreW(None, w!("MY")).map_err(|e| format!("CurrentUser\\My: {e}"))?;
            let context = CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SHA1_HASH,
                Some((&raw const blob).cast()),
                None,
            );
            if context.is_null() {
                let _ = CertCloseStore(Some(store), 0);
                return Err(format!("certificate {hex} not found in CurrentUser\\My"));
            }
            Ok(Self { store, context })
        }
    }

    /// DER encoding of the certificate.
    #[allow(unsafe_code)]
    pub fn der(&self) -> Vec<u8> {
        // SAFETY: the context is valid until Drop; pbCertEncoded has cbCertEncoded bytes.
        unsafe {
            let c = &*self.context;
            std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize).to_vec()
        }
    }

    /// RSA PKCS#1 v1.5 signature of a SHA-256 `digest` with the certificate's
    /// private key. The key provider may show its own UI (PIN, login).
    #[allow(unsafe_code)]
    pub fn sign_sha256(&self, digest: &[u8]) -> Result<Vec<u8>, String> {
        let mut key = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE::default();
        let mut caller_free = BOOL::default();
        // SAFETY: the key handle is freed when we own it; buffers are sized by
        // the first NCryptSignHash call.
        unsafe {
            CryptAcquireCertificatePrivateKey(
                self.context,
                CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG,
                None,
                &mut key,
                None,
                Some(&mut caller_free),
            )
            .map_err(|e| format!("private key not available: {e}"))?;
            let handle = NCRYPT_KEY_HANDLE(key.0);
            let padding = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
            let pad = Some((&raw const padding).cast());
            let flags = NCRYPT_FLAGS(BCRYPT_PAD_PKCS1.0);
            let mut len = 0u32;
            let mut result = NCryptSignHash(handle, pad, digest, None, &mut len, flags);
            let mut sig = vec![0u8; len as usize];
            if result.is_ok() {
                result = NCryptSignHash(handle, pad, digest, Some(&mut sig), &mut len, flags);
            }
            if caller_free != FALSE {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(handle.0));
            }
            result.map_err(|e| format!("signing failed: {e}"))?;
            sig.truncate(len as usize);
            Ok(sig)
        }
    }
}

impl Drop for StoreCertificate {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: both were obtained in `open` and are released once.
        unsafe {
            let _ = CertFreeCertificateContext(Some(self.context));
            let _ = CertCloseStore(Some(self.store), 0);
        }
    }
}
