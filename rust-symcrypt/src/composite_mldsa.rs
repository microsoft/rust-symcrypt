//! Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs-15) functions.
//! For further documentation please refer to symcrypt.h
//!
//! # Example
//!
//! ```rust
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
use crate::symcrypt_init;
use std::ptr::NonNull;
use symcrypt_sys::{
    self as sc,
    _SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_PRIVATE_KEY as PRIVATE_KEY,
    _SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT_PUBLIC_KEY as PUBLIC_KEY,
};

/// Composite ML-DSA parameter sets.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(
    target_os = "linux",
    expect(clippy::unnecessary_cast, reason = "The Windows bindings use i32.")
)]
pub enum CompositeMlDsaParams {
    MlDsa44EcdsaP256Sha256 = sc::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA44_ECDSA_P256_SHA256 as u32,
    MlDsa65EcdsaP256Sha512 = sc::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA65_ECDSA_P256_SHA512 as u32,
    MlDsa65EcdsaP384Sha512 = sc::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA65_ECDSA_P384_SHA512 as u32,
    MlDsa87EcdsaP384Sha512 = sc::_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_SYMCRYPT_COMPOSITE_MLDSA_PARAMS_MLDSA87_ECDSA_P384_SHA512 as u32,
}

/// An ML-DSA and ECDSA key pair or a public verification key.
#[derive(Debug)]
pub struct CompositeMlDsaKey {
    inner: NonNull<sc::SYMCRYPT_COMPOSITE_MLDSAKEY>,
    params: CompositeMlDsaParams,
}

impl CompositeMlDsaKey {
    fn allocate(params: CompositeMlDsaParams) -> Result<Self, SymCryptError> {
        symcrypt_init();
        // SAFETY: SymCrypt is initialized and `params` is one of its four supported combinations.
        let inner = unsafe {
            sc::SymCryptCompositeMlDsakeyAllocate(params as sc::SYMCRYPT_COMPOSITE_MLDSA_PARAMS)
        };
        Ok(Self {
            inner: NonNull::new(inner).ok_or(SymCryptError::MemoryAllocationFailure)?,
            params,
        })
    }

    /// Generates a composite key pair.
    pub fn generate_key_pair(params: CompositeMlDsaParams) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh allocation is exclusively owned and freed if generation fails.
        check_status(unsafe { sc::SymCryptCompositeMlDsakeyGenerate(key.inner.as_ptr(), 0) })?;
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
        format: sc::SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT,
    ) -> Result<Self, SymCryptError> {
        let key = Self::allocate(params)?;
        // SAFETY: The fresh key is uniquely owned. SymCrypt validates the slice's actual length.
        check_status(unsafe {
            sc::SymCryptCompositeMlDsakeySetValue(
                bytes.as_ptr(),
                bytes.len() as sc::SIZE_T,
                format,
                0,
                key.inner.as_ptr(),
            )
        })?;
        Ok(key)
    }

    /// Exports a private key copy. The caller must wipe this `Vec<u8>` after use.
    pub fn export_private_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PRIVATE_KEY)
    }

    /// Exports the composite public verification key.
    pub fn export_public_key(&self) -> Result<Vec<u8>, SymCryptError> {
        self.export(PUBLIC_KEY)
    }

    fn export(
        &self,
        format: sc::SYMCRYPT_COMPOSITE_MLDSAKEY_FORMAT,
    ) -> Result<Vec<u8>, SymCryptError> {
        let mut len: sc::SIZE_T = 0;
        // SAFETY: `len` is writable; the live key and output buffer match the queried format.
        unsafe {
            check_status(sc::SymCryptCompositeMlDsaSizeofKeyFormatFromParams(
                self.params as sc::SYMCRYPT_COMPOSITE_MLDSA_PARAMS,
                format,
                &mut len,
            ))?;
            let mut bytes = vec![0; len as usize];
            check_status(sc::SymCryptCompositeMlDsakeyGetValue(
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
        let mut max_len: sc::SIZE_T = 0;
        let mut written: sc::SIZE_T = 0;
        // SAFETY: The inputs are live slices, the buffer has the native maximum signature size,
        // and `written` receives the actual number of bytes produced.
        unsafe {
            check_status(sc::SymCryptCompositeMlDsaSizeofSignatureFromParams(
                self.params as sc::SYMCRYPT_COMPOSITE_MLDSA_PARAMS,
                &mut max_len,
            ))?;
            let mut signature = vec![0; max_len as usize];
            check_status(sc::SymCryptCompositeMlDsaSign(
                self.inner.as_ptr(),
                message.as_ptr(),
                message.len() as sc::SIZE_T,
                context.as_ptr(),
                context.len() as sc::SIZE_T,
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
            sc::SymCryptCompositeMlDsaVerify(
                self.inner.as_ptr(),
                message.as_ptr(),
                message.len() as sc::SIZE_T,
                context.as_ptr(),
                context.len() as sc::SIZE_T,
                signature.as_ptr(),
                signature.len() as sc::SIZE_T,
                0,
            )
        })
    }
}

impl Drop for CompositeMlDsaKey {
    fn drop(&mut self) {
        // SAFETY: Each successful native allocation has exactly one owner.
        unsafe { sc::SymCryptCompositeMlDsakeyFree(self.inner.as_ptr()) };
    }
}

// The wrapper owns the native key from construction until drop.
unsafe impl Send for CompositeMlDsaKey {}
unsafe impl Sync for CompositeMlDsaKey {}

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
        let mut sig = hex::decode(DRAFT_SIGNATURE_HEX).unwrap();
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

    // First MLDSA44-ECDSA-P256-SHA256 signature in SymCrypt's kat_composite_mldsa.dat.
    const DRAFT_SIGNATURE_HEX: &str = concat!(
        "2c534dc369f19e41517d27c823a364072029e066699b978029d37ff85d53b56803adea45c95272fd6b1572cb455c88b6",
        "2ee1e5f0734bcce62af1732ba9a346529b6c7352f9dd025677a0fb168de0726a51a6d511e616a574f3209398bfffea8d",
        "383dfd3964f6127c4ef62230c2fd2652ec3575ede4b472553623449b4ef0f24991cc9d6c6a61566d359a0871ee10a477",
        "a7259f721c911eae4751cdb399c91887b7f3ecef43938264d11eec21c29189074f2a300ed8c930d0372fb71d85e69ebb",
        "f888ee4a582c190af72379888919ef4110fcc4666b4ffbf0690ee65f8b754059b3d03b96f4d881464c98f039ffbf5061",
        "b56e2ed2de05ae70c4003d181445b68081939b4de8ae330471db408f33a1210d7168b88badcf0a36f964556b5abd8762",
        "9af35aefc81147b4ffa4b2fad7dc129c429184a28f150674d84c79531c4f81568cd362c30b6f746aa16b0acfe97cbf4b",
        "f5f6adf011463680861409f9894dfc62375375d321df3ea40b71ce9123311bfa6149124fbaef1ff09d4bdbe3c270c69f",
        "134a5ff0e5aea04774b912b3744a0d15736f649b5af5083fa0b0de40789779f2cc49d1e30ab829d13974e7e5c23aa84a",
        "7e78bde394925b770f8ec31e9e0116ad43f00dab37db2d3b4da3e11188ef88c000031772efe2cc70552f9849d552b3e7",
        "31465a6a5cb2db1942b7b8b114f0d268bc9963274fb9f8f00742f12658d9e18cbb992a14565dbf4a084263585214f212",
        "9a41ce9a625ab174e4fbd6a8f9cdeaa34a2929290115d163f7ab511aa0b2f065ea89e89b37df6a53639a078a2e9eeff1",
        "fa4261ab3a1e48ea4b8c01f6bec5d8dfad3fdbaf9d1b04cfae26fd32bbb2441ec8095781739568ded72c2ce1f6fd482a",
        "68a6e469db3254213160f0f42865547860d9c33748b1de750c04c54ea32bd83f62f9acf1739bb8056c0494c1e7089952",
        "60769249e23793db5f5c535d9bb38d88ab66d383631d4bb4fd785bc19fdbb17cf3d5210713ebe7a5a2d898dbcf77b9d9",
        "4bd41437c18c1a0178af4a8383ecebef1d489d6a9de188475b0c62457ebe111b3b7ae772fe6d2973671fe7b94caf1da9",
        "867447910e05c0386a3b034d20c6fb9db00a47dc6eac4f089b3e2e52d4d2ca4499171cc7b0f7b7dceaf19b470c1d6751",
        "490baeb2bb787a28d94379b5d4e8ac9e0b690d61af55cd6d4fd08d23909ec5e197baa7de4b30aabf6019a205e6be44c6",
        "206f2b075370a621118ffedbea01818b2841d81bf13b54035cabdc55660abdad881587a2b8f0c90b491dd10b5ce5f367",
        "1dd56594ac7dd490df3def46f4a240dd643bad9e85375337d90f73bec72c6faf745ce66ad5f1f649b537054103ca8832",
        "7737b46a76cfbbe342366360ed5718c71f83dac2919d11917bc93d927342f6c11851b6a1efba3db9bfcf5bf57137c17f",
        "dce3afdadc8cae2efb13dc782e7d08624d32fb7b5fb0a07a7186493b41afe60980420b2035b9646a0af01658d5c0c707",
        "4484d765b01f31c9ec57e20e0baf97f86cb979e6e4f8ef7f581fcee18b3a4bbc8286f243be70dc11d7e45651b8d9b8f1",
        "794b0c91c98d5c40375178b7de871234031a89747b5b234f2d054400f219061ab9e39361ad13f52b9ac23cc2e073724e",
        "139219a341b59705d4901e4bcb34dfdf79be1258b313f25a2a7ceeca95b0af00b9868603ea39285d5629b9b99453c891",
        "9c9349d833f283ee6ab4e4d2632c2a388d3409c1c42edac6f774231dc4cde7e80d0bb555c8b32f3eb179acf03ac8c200",
        "3893401218cdfa0ec6c407bd531f91c4ae9fa4d5009d2f0ed858dd7f07ad00d094595563080eb75081c9c8f1176a4d8a",
        "7a76996bb235177029c2229f47052244109c09c8deb079fde5fb5cc76ebe99913b9163c892e16a3a4db809240ce25fa5",
        "52e8e17d1e87052da76bb62151f1dfc59fb6e1827a597dd40a19847157a0299f560ed945ca8f63cc3565997303c505b5",
        "8aac6f14c09de9e943f55f2b5b1128127e8bfdeb1862386b26a6fe8f513b6dfab610665f7863920380a1111553cb9d16",
        "09facf819833051fa022328b08988521cb06c14b1c4bd30b13a321077139de826e71ae3571187f05cbd89ba7b57ae767",
        "1447d0b2bb9492713b29e4852dd06e8d86a78b0a48c66e2070662b7e8f1690a6c4a527b937b8a3d1801e7627341a7b17",
        "ba770eb3df21537ad37796da6dc175b48ab98c6ee195678caa10e24843e13cc2008c7479f05ff867843c9a008f844d0f",
        "06ac6f8a8b3636df746369246484e4a3b7d75ba888f7f38d76a3c218b66bbc95d86791adec70ade91d32e3bf71a76d4a",
        "46bd2bd3778b9989becafdf0b78ecdc6ff3a8fe5cc2940ee3c72c1221fc9845b82968b82768f6183679f69968cfb765d",
        "2a5b3f1f16e426c1a456611fe3a5301da75457b3dda22f0b003d9221e8d7bbcfae43a91187a13ae60882ac9890da0bc2",
        "755f15067e5d5f00ad1c17a20149a483b60c990717635d1dc3c49ad3d03ce60479ada86f253811c6c01501dc54b603d2",
        "063efabe0c1971c045718b56bbbbfebfae978af7468690eb57ea73643d2e711afea96ef44e8b22472b07b25c3ef6b753",
        "b1ee8c5d88b0dc99dbb01d33dfc1e898b904090cb5c4c878e6f51720c5cf5bc150065af2d11e7b17023165e2e185c3ae",
        "44c6d045a04dafd69505ad7c3dea74f47257afa46b397de93197f6169cb82a7aba3507f6567f469e1459ede302d8733b",
        "5fc42337226bc320aead6b32f71b0ba36f5a4f403ac19e2e4c172b0086107e36d1b747c16b17eec4e6560487c2084cb7",
        "c0d7992817865a621b1181532ec4af690bdb048608fb737e38942d71b406e5e660d63470b7f8f65db6b4b932e83bc217",
        "6a1d89112b3352e787715f2d53a3ef94311216001d5f21770598982deeca5c66640045f81302630a0d6b62ebe77fbc1a",
        "b3fa11e854f526ba32806b31755ec7570481c1cf36be1f67e0542631966f94aa4f9fd6020b5e6887f83af29e65adee6b",
        "5fbb22c7e35a5219fcb83004ed113b2edd20345f3ab4a414db200aaa8519f6ccd2be9fbae91c1a56d5a0823ca2b1d7d5",
        "93a31f85c6946372b9cd65eb340d563000011d9aa4210fdd41714b96897517d345d3621f697148714617ae8c278376f7",
        "e65acc3275614015982e4472c1e37e3a4eeed0388af04f363cf0696ec4a870b51033f0527e2cf4b9c7943588c2931af4",
        "b59614b8df8c0196b4d52823d8e895afdc06ae20bfbe90f1c1c7e515d9d7370346384da8f6394700f8dc7989c797abf2",
        "6a7254eb760369313aca43e9115d52e3a6ac6f13f29ef27e6bf8dc8a1fc124e10a282c333c5a797aaddff2f41c222c3b",
        "45464a6d6f8e919399b1c0f1f4ff1e253464789095a0acbbbee6f43c435c5d788892a2b0c6c8c9f2f3fa000000000000",
        "000000000000000000000000000000000c1e2b3a3044022060de1e100e0ae32775bc6715895a2904aa959a043c03340d",
        "a1817f844e6505c1022034d567287afb29f16311919fa48a57c3c7558a4ec542104c69ec35afd79bbf58",
    );
}
