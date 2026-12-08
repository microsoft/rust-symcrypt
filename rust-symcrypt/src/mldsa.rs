//! Pure ML-DSA message signatures (FIPS 204). Pass the original message, not a prehash.
//!
//! ```
//! use symcrypt::mldsa::{MlDsaKey, MlDsaParams};
//!
//! let params = MlDsaParams::MlDsa65;
//! let signer = MlDsaKey::generate_key_pair(params)?;
//! let verifier = MlDsaKey::from_public_key(params, &signer.export_public_key()?)?;
//! let signature = signer.sign(b"message", b"protocol")?;
//! verifier.verify(b"message", b"protocol", &signature)?;
//! # Ok::<(), symcrypt::errors::SymCryptError>(())
//! ```
use crate::errors::{check_status, SymCryptError};
use crate::symcrypt_init_ex;
use std::ptr::NonNull;
use symcrypt_sys as sys;
use sys::{
    _SYMCRYPT_MLDSAKEY_FORMAT_SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_KEY as PRIVATE_KEY,
    _SYMCRYPT_MLDSAKEY_FORMAT_SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED as PRIVATE_SEED,
    _SYMCRYPT_MLDSAKEY_FORMAT_SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY as PUBLIC_KEY,
};

/// FIPS 204 parameter sets. Store the parameter set alongside exported key bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlDsaParams {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParams {
    fn native(self) -> sys::SYMCRYPT_MLDSA_PARAMS {
        match self {
            Self::MlDsa44 => sys::_SYMCRYPT_MLDSA_PARAMS_SYMCRYPT_MLDSA_PARAMS_MLDSA44,
            Self::MlDsa65 => sys::_SYMCRYPT_MLDSA_PARAMS_SYMCRYPT_MLDSA_PARAMS_MLDSA65,
            Self::MlDsa87 => sys::_SYMCRYPT_MLDSA_PARAMS_SYMCRYPT_MLDSA_PARAMS_MLDSA87,
        }
    }
}

/// An owned ML-DSA key pair or a public verification key.
#[derive(Debug)]
pub struct MlDsaKey {
    inner: NonNull<sys::SYMCRYPT_MLDSAKEY>,
    params: MlDsaParams,
}

impl MlDsaKey {
    fn allocate(params: MlDsaParams) -> Result<Self, SymCryptError> {
        symcrypt_init_ex();
        // SAFETY: SymCrypt is initialized and `params` is a supported parameter set.
        let inner = unsafe { sys::SymCryptMlDsakeyAllocate(params.native()) };
        Ok(Self {
            inner: NonNull::new(inner).ok_or(SymCryptError::MemoryAllocationFailure)?,
            params,
        })
    }

    /// Generates a random signing key pair with SymCrypt's default validation.
    pub fn generate_key_pair(params: MlDsaParams) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh, uniquely owned allocation is freed even if generation fails.
        check_status(unsafe { sys::SymCryptMlDsakeyGenerate(key.inner.as_ptr(), 0) })?;
        Ok(key)
    }

    /// Imports a 32-byte private seed. The seed does not encode the parameter set.
    pub fn from_private_seed(params: MlDsaParams, seed: &[u8]) -> Result<Self, SymCryptError> {
        Self::import(params, seed, PRIVATE_SEED)
    }

    /// Imports an expanded FIPS 204 private key. The original seed cannot be recovered.
    pub fn from_private_key(params: MlDsaParams, bytes: &[u8]) -> Result<Self, SymCryptError> {
        Self::import(params, bytes, PRIVATE_KEY)
    }

    /// Imports a FIPS 204 public key for verification only.
    pub fn from_public_key(params: MlDsaParams, bytes: &[u8]) -> Result<Self, SymCryptError> {
        Self::import(params, bytes, PUBLIC_KEY)
    }

    fn import(
        params: MlDsaParams,
        bytes: &[u8],
        format: sys::SYMCRYPT_MLDSAKEY_FORMAT,
    ) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh key is uniquely owned. SymCrypt validates the slice's actual length.
        check_status(unsafe {
            sys::SymCryptMlDsakeySetValue(
                bytes.as_ptr(),
                bytes.len() as sys::SIZE_T,
                format,
                0,
                key.inner.as_ptr(),
            )
        })?;
        Ok(key)
    }

    /// Exports the private seed, if present. The caller must wipe the returned secret after use.
    pub fn export_private_seed(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PRIVATE_SEED)
    }

    /// Exports an expanded private key. The caller must wipe the returned secret after use.
    pub fn export_private_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PRIVATE_KEY)
    }

    /// Exports the public verification key.
    pub fn export_public_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PUBLIC_KEY)
    }

    fn export(&self, format: sys::SYMCRYPT_MLDSAKEY_FORMAT) -> Result<Vec<u8>, SymCryptError> {
        let mut len: sys::SIZE_T = 0;
        // SAFETY: `len` is writable; the live key and output buffer match the queried format.
        unsafe {
            check_status(sys::SymCryptMlDsaSizeofKeyFormatFromParams(
                self.params.native(),
                format,
                &mut len,
            ))?;
            let mut bytes = vec![0; len as usize];
            check_status(sys::SymCryptMlDsakeyGetValue(
                self.inner.as_ptr(),
                bytes.as_mut_ptr(),
                len,
                format,
                0,
            ))?;
            Ok(bytes)
        }
    }

    /// Signs a message with an optional context (empty or at most 255 bytes).
    /// A public-only key cannot sign.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, SymCryptError> {
        let mut len: sys::SIZE_T = 0;
        // SAFETY: The inputs are live slices and the signature buffer has the native required size.
        unsafe {
            check_status(sys::SymCryptMlDsaSizeofSignatureFromParams(
                self.params.native(),
                &mut len,
            ))?;
            let mut signature = vec![0; len as usize];
            check_status(sys::SymCryptMlDsaSign(
                self.inner.as_ptr(),
                message.as_ptr(),
                message.len() as sys::SIZE_T,
                context.as_ptr(),
                context.len() as sys::SIZE_T,
                0,
                signature.as_mut_ptr(),
                len,
            ))?;
            Ok(signature)
        }
    }

    /// Verifies a signature over the original message and context. Only `Ok(())` means valid.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &[u8],
    ) -> Result<(), SymCryptError> {
        // SAFETY: The live key and the three slices are only read, with their actual lengths.
        check_status(unsafe {
            sys::SymCryptMlDsaVerify(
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

impl Drop for MlDsaKey {
    fn drop(&mut self) {
        // SAFETY: Each successful native allocation has exactly one owner.
        unsafe { sys::SymCryptMlDsakeyFree(self.inner.as_ptr()) };
    }
}

// SAFETY: After construction all operations take a native pointer-to-const key. SymCrypt permits
// concurrent readers; destruction requires exclusive ownership.
unsafe impl Send for MlDsaKey {}
unsafe impl Sync for MlDsaKey {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_formats_and_signatures() {
        for (params, pk_len, sk_len, sig_len) in [
            (MlDsaParams::MlDsa44, 1312, 2560, 2420),
            (MlDsaParams::MlDsa65, 1952, 4032, 3309),
            (MlDsaParams::MlDsa87, 2592, 4896, 4627),
        ] {
            let key = MlDsaKey::generate_key_pair(params).unwrap();
            let seed = key.export_private_seed().unwrap();
            let sk = key.export_private_key().unwrap();
            let pk = key.export_public_key().unwrap();
            assert_eq!((seed.len(), sk.len(), pk.len()), (32, sk_len, pk_len));

            let from_seed = MlDsaKey::from_private_seed(params, &seed).unwrap();
            assert_eq!(from_seed.export_private_key().unwrap(), sk);
            let signer = MlDsaKey::from_private_key(params, &sk).unwrap();
            assert_eq!(signer.export_public_key().unwrap(), pk);
            assert_eq!(
                signer.export_private_seed(),
                Err(SymCryptError::IncompatibleFormat)
            );
            let verifier = MlDsaKey::from_public_key(params, &pk).unwrap();
            assert_eq!(
                verifier.export_private_key(),
                Err(SymCryptError::IncompatibleFormat)
            );
            assert!(verifier.sign(b"", b"").is_err());

            let ctx = [42; 255];
            let mut sig = signer.sign(b"", &ctx).unwrap();
            assert_eq!(sig.len(), sig_len);
            verifier.verify(b"", &ctx, &sig).unwrap();
            assert!(verifier.verify(b"different", &ctx, &sig).is_err());
            assert!(verifier.verify(b"", b"", &sig).is_err());
            assert!(verifier.verify(b"", &ctx, &sig[1..]).is_err());
            sig[0] ^= 1;
            assert!(verifier.verify(b"", &ctx, &sig).is_err());
        }
    }

    #[test]
    fn rejects_invalid_context_and_keys() {
        let params = MlDsaParams::MlDsa44;
        let key = MlDsaKey::from_private_seed(params, &[0; 32]).unwrap();
        let sig = key.sign(b"", b"").unwrap();
        assert_eq!(
            key.sign(b"", &[0; 256]),
            Err(SymCryptError::InvalidArgument)
        );
        assert_eq!(
            key.verify(b"", &[0; 256], &sig),
            Err(SymCryptError::InvalidArgument)
        );
        assert!(MlDsaKey::from_private_seed(params, &[0; 31]).is_err());
        assert!(MlDsaKey::from_public_key(params, &[]).is_err());
        assert!(MlDsaKey::from_private_key(params, &[0; 2560]).is_err());
    }

    #[test]
    fn seed_matches_published_verification_key() {
        // ML-DSA component of the first draft-ietf-lamps-pq-composite-sigs-15 test vector.
        let seed = hex::decode("c73679c3fe307c7aa1ea2fbd47e401434005b2d35a5a2734cf641ea2a9cbdec5")
            .unwrap();
        let key = MlDsaKey::from_private_seed(MlDsaParams::MlDsa44, &seed).unwrap();
        assert_eq!(
            hex::encode(crate::hash::sha256(&key.export_public_key().unwrap())),
            "9d0d11cf78d56dfb3ebfb5ca003ae81134d16c73b31ba38c0760880605832fbb"
        );
    }
}
