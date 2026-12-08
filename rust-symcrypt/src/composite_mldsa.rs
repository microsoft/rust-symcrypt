//! Composite ML-DSA signatures combining ML-DSA and ECDSA. The parameter set determines both
//! components and the hash. Pass the original message; SymCrypt performs the composite encoding.
//! SymCrypt 103.13's wire format is tested against `draft-ietf-lamps-pq-composite-sigs-15`.
//!
//! ```
//! use symcrypt::composite_mldsa::{CompositeMlDsaKey, CompositeMlDsaParams};
//!
//! let params = CompositeMlDsaParams::MlDsa65EcdsaP384Sha512;
//! let signer = CompositeMlDsaKey::generate_key_pair(params)?;
//! let verifier = CompositeMlDsaKey::from_public_key(params, &signer.export_public_key()?)?;
//! let signature = signer.sign(b"message", b"protocol")?;
//! verifier.verify(b"message", b"protocol", &signature)?;
//! # Ok::<(), symcrypt::errors::SymCryptError>(())
//! ```
use crate::errors::{check_status, SymCryptError};
use crate::symcrypt_init_ex;
use std::ptr::NonNull;
use symcrypt_sys as sys;
use sys::{
    _SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_PRIVATE_KEY as PRIVATE_KEY,
    _SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_PUBLIC_KEY as PUBLIC_KEY,
};

/// Composite ML-DSA parameter sets supported by SymCrypt. Store the parameter set with the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompositeMlDsaParams {
    MlDsa44EcdsaP256Sha256,
    MlDsa65EcdsaP256Sha512,
    MlDsa65EcdsaP384Sha512,
    MlDsa87EcdsaP384Sha512,
}

impl CompositeMlDsaParams {
    fn native(self) -> sys::SYMCRYPT_COMPOSITE_MLDSA_PARAMS {
        match self {
            Self::MlDsa44EcdsaP256Sha256 => sys::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA44_ECDSA_P256_SHA256,
            Self::MlDsa65EcdsaP256Sha512 => sys::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA65_ECDSA_P256_SHA512,
            Self::MlDsa65EcdsaP384Sha512 => sys::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA65_ECDSA_P384_SHA512,
            Self::MlDsa87EcdsaP384Sha512 => sys::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA87_ECDSA_P384_SHA512,
        }
    }
}

/// An owned composite signing key pair or a public verification key.
///
/// The key can move between threads, but concurrent use of the same key requires a mutex.
/// The native ECDSA component can update per-key state on first use.
///
/// ```compile_fail
/// use symcrypt::composite_mldsa::CompositeMlDsaKey;
/// fn assert_sync<T: Sync>() {}
/// assert_sync::<CompositeMlDsaKey>();
/// ```
#[derive(Debug)]
pub struct CompositeMlDsaKey {
    inner: NonNull<sys::SYMCRYPT_COMPOSITE_MLDSAKEY>,
    params: CompositeMlDsaParams,
}

impl CompositeMlDsaKey {
    fn allocate(params: CompositeMlDsaParams) -> Result<Self, SymCryptError> {
        symcrypt_init_ex();
        // SAFETY: SymCrypt is initialized and `params` is one of its four supported combinations.
        let inner = unsafe { sys::SymCryptCompositeMlDsakeyAllocate(params.native()) };
        Ok(Self {
            inner: NonNull::new(inner).ok_or(SymCryptError::MemoryAllocationFailure)?,
            params,
        })
    }

    /// Generates a random key pair with SymCrypt's default per-component validation.
    pub fn generate_key_pair(params: CompositeMlDsaParams) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh allocation is exclusively owned and freed if generation fails.
        check_status(unsafe { sys::SymCryptCompositeMlDsakeyGenerate(key.inner.as_ptr(), 0) })?;
        Ok(key)
    }

    /// Imports a private key in SymCrypt's composite key encoding, not an ML-DSA seed.
    pub fn from_private_key(
        params: CompositeMlDsaParams,
        bytes: &[u8],
    ) -> Result<Self, SymCryptError> {
        Self::import(params, bytes, PRIVATE_KEY)
    }

    /// Imports a composite public key for verification only.
    pub fn from_public_key(
        params: CompositeMlDsaParams,
        bytes: &[u8],
    ) -> Result<Self, SymCryptError> {
        Self::import(params, bytes, PUBLIC_KEY)
    }

    fn import(
        params: CompositeMlDsaParams,
        bytes: &[u8],
        format: sys::SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT,
    ) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh key is uniquely owned. SymCrypt validates the slice's actual length.
        check_status(unsafe {
            sys::SymCryptCompositeMlDsakeySetValue(
                bytes.as_ptr(),
                bytes.len() as sys::SIZE_T,
                format,
                0,
                key.inner.as_ptr(),
            )
        })?;
        Ok(key)
    }

    /// Exports the composite private key. The caller must wipe the returned secret after use.
    pub fn export_private_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PRIVATE_KEY)
    }

    /// Exports the composite public verification key.
    pub fn export_public_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PUBLIC_KEY)
    }

    fn export(
        &self,
        format: sys::SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT,
    ) -> Result<Vec<u8>, SymCryptError> {
        let mut len: sys::SIZE_T = 0;
        // SAFETY: `len` is writable; the live key and output buffer match the queried format.
        unsafe {
            check_status(sys::SymCryptCompositeMlDsaSizeofKeyFormatFromParams(
                self.params.native(),
                format,
                &mut len,
            ))?;
            let mut bytes = vec![0; len as usize];
            check_status(sys::SymCryptCompositeMlDsakeyGetValue(
                self.inner.as_ptr(),
                bytes.as_mut_ptr(),
                len,
                format,
                0,
            ))?;
            Ok(bytes)
        }
    }

    /// Signs the original message with an optional context of at most 255 bytes. The signature
    /// length varies with the encoded ECDSA component. A public-only key cannot sign.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SymCryptError> {
        let mut max_len: sys::SIZE_T = 0;
        let mut written: sys::SIZE_T = 0;
        // SAFETY: The inputs are live slices, the buffer has the native maximum signature size,
        // and `written` receives the actual number of bytes produced.
        unsafe {
            check_status(sys::SymCryptCompositeMlDsaSizeofSignatureFromParams(
                self.params.native(),
                &mut max_len,
            ))?;
            let mut signature = vec![0; max_len as usize];
            check_status(sys::SymCryptCompositeMlDsaSign(
                self.inner.as_ptr(),
                message.as_ptr(),
                message.len() as sys::SIZE_T,
                context.as_ptr(),
                context.len() as sys::SIZE_T,
                0,
                signature.as_mut_ptr(),
                max_len,
                &mut written,
            ))?;
            signature.truncate(written as usize);
            Ok(signature)
        }
    }

    /// Verifies both signature components over the original message and context.
    /// Only `Ok(())` means valid. Do not use the signature bytes as a unique identifier:
    /// ECDSA accepts both `(r, s)` and `(r, n - s)` for curve order `n`, and SymCrypt permits
    /// trailing bytes after the ECDSA component up to the parameter set's maximum signature length.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), SymCryptError> {
        // SAFETY: The live key and the three slices are only read, with their actual lengths.
        check_status(unsafe {
            sys::SymCryptCompositeMlDsaVerify(
                self.inner.as_ptr(),
                message.as_ptr(),
                message.len() as sys::SIZE_T,
                context.as_ptr(),
                context.len() as sys::SIZE_T,
                signature.as_ptr(),
                signature.len() as sys::SIZE_T,
                0,
            )
        })
    }
}

impl Drop for CompositeMlDsaKey {
    fn drop(&mut self) {
        // SAFETY: Each successful native allocation has exactly one owner.
        unsafe { sys::SymCryptCompositeMlDsakeyFree(self.inner.as_ptr()) };
    }
}

// SAFETY: The allocation is owned, has a stable address, and has no thread affinity.
unsafe impl Send for CompositeMlDsaKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use CompositeMlDsaParams::*;

    #[test]
    fn verifies_both_components_for_every_parameter_set() {
        for (params, pk_len, sk_len, ml_sig_len) in [
            (MlDsa44EcdsaP256Sha256, 1377, 83, 2420),
            (MlDsa65EcdsaP256Sha512, 2017, 83, 3309),
            (MlDsa65EcdsaP384Sha512, 2049, 96, 3309),
            (MlDsa87EcdsaP384Sha512, 2689, 96, 4627),
        ] {
            let key = CompositeMlDsaKey::generate_key_pair(params).unwrap();
            let sk = key.export_private_key().unwrap();
            let pk = key.export_public_key().unwrap();
            assert_eq!((pk.len(), sk.len()), (pk_len, sk_len));
            let signer = CompositeMlDsaKey::from_private_key(params, &sk).unwrap();
            assert_eq!(signer.export_public_key().unwrap(), pk);
            let verifier = CompositeMlDsaKey::from_public_key(params, &pk).unwrap();
            assert!(verifier.export_private_key().is_err());
            assert!(verifier.sign(b"", b"").is_err());

            let ctx = [42; 255];
            let mut sig = signer.sign(b"", &ctx).unwrap();
            // The final DER SEQUENCE uses short-form length for both supported curves. There
            // must be no padding from the maximum-sized native output buffer.
            assert_eq!(sig[ml_sig_len], 0x30);
            assert_eq!(sig.len(), ml_sig_len + 2 + usize::from(sig[ml_sig_len + 1]));
            verifier.verify(b"", &ctx, &sig).unwrap();
            assert!(verifier.verify(b"different", &ctx, &sig).is_err());
            assert!(verifier.verify(b"", b"", &sig).is_err());
            assert!(verifier.verify(b"", &ctx, &sig[..ml_sig_len]).is_err());
            sig[0] ^= 1;
            assert!(verifier.verify(b"", &ctx, &sig).is_err());
            sig[0] ^= 1;
            *sig.last_mut().unwrap() ^= 1;
            assert!(verifier.verify(b"", &ctx, &sig).is_err());
        }
    }

    #[test]
    fn imports_draft_vector_and_rejects_bad_inputs() {
        // First key pair in draft-ietf-lamps-pq-composite-sigs-15.
        let sk = hex::decode(concat!(
            "c73679c3fe307c7aa1ea2fbd47e401434005b2d35a5a2734cf641ea2a9cbdec5",
            "30310201010420b94e7609a7176abafbd4a34fabae42b091e44d9e46e67fca566c2a188a63c65f",
            "a00a06082a8648ce3d030107"
        ))
        .unwrap();
        let key = CompositeMlDsaKey::from_private_key(MlDsa44EcdsaP256Sha256, &sk).unwrap();
        assert_eq!(
            hex::encode(crate::hash::sha256(&key.export_public_key().unwrap())),
            "58329be77d9a91f555e94eef56707970a9a9da1a281bffbaf2453a5827527add"
        );
        // `sig` and `msg` from the same draft vector (unittest/kat_composite_mldsa.dat).
        let mut sig = include_bytes!("../tests/data/mldsa44-ecdsa-p256-sha256.sig").to_vec();
        let msg = b"The quick brown fox jumps over the lazy dog.";
        key.verify(msg, b"", &sig).unwrap();
        assert_eq!(
            key.verify(msg, &[0; 256], &sig),
            Err(SymCryptError::InvalidArgument)
        );
        sig.push(0);
        key.verify(msg, b"", &sig).unwrap();
        sig.resize(2493, 0); // One byte beyond this parameter set's maximum.
        assert_eq!(
            key.verify(msg, b"", &sig),
            Err(SymCryptError::InvalidArgument)
        );
        assert_eq!(
            key.sign(b"", &[0; 256]),
            Err(SymCryptError::InvalidArgument)
        );
        assert!(CompositeMlDsaKey::from_private_key(MlDsa44EcdsaP256Sha256, &sk[1..]).is_err());
        assert!(CompositeMlDsaKey::from_public_key(MlDsa44EcdsaP256Sha256, &[]).is_err());
    }
}
