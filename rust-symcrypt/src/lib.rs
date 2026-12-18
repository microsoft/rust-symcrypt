#![doc = include_str!("../README.md")]
#[cfg(feature = "symcrypt-103-13")]
use std::sync::OnceLock;

pub mod chacha;
pub mod cipher;
#[cfg(feature = "symcrypt-103-13")]
pub mod composite_mldsa;
pub mod ecc;
pub mod errors;
pub mod gcm;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod mldsa;
pub mod mlkem;
pub mod rsa;
pub mod sp800_108;

// Check the native module version once, before using any crypto API.
#[cfg(feature = "symcrypt-103-13")]
fn symcrypt_init() {
    static INIT: OnceLock<symcrypt_sys::SYMCRYPT_ERROR> = OnceLock::new();
    require_module_version(
        &INIT,
        symcrypt_sys::SYMCRYPT_CODE_VERSION_API,
        symcrypt_sys::SYMCRYPT_CODE_VERSION_MINOR,
    );
}

#[cfg(feature = "symcrypt-103-13")]
fn require_module_version(init: &OnceLock<symcrypt_sys::SYMCRYPT_ERROR>, api: u32, minor: u32) {
    let status = *init.get_or_init(|| {
        // SAFETY: The native version check itself requires no prior initialization.
        unsafe { symcrypt_sys::SymCryptModuleInitEx(api, minor) }
    });
    if status != symcrypt_sys::SYMCRYPT_ERROR_SYMCRYPT_NO_ERROR {
        panic!("Incompatible SymCrypt runtime: install SymCrypt {api}.{minor} or a newer minor release of API {api}, and ensure the loader uses it.");
    }
}

#[cfg(not(feature = "symcrypt-103-13"))]
fn symcrypt_init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // SAFETY: SymCryptModuleInit needs no prior initialization. The wrapper
        // uses only the 103.8 API in this configuration. A mismatch is fatal.
        unsafe { symcrypt_sys::SymCryptModuleInit(103, 8) }
    });
}

/// Takes in a buffer called `buff` and fills it with random bytes. This function
/// is never expected to fail, but failure (due to OS dependencies) will crash the application.
/// There is no recoverable failure mode.
pub fn symcrypt_random(buff: &mut [u8]) {
    symcrypt_init();
    unsafe {
        // SAFETY: FFI call
        symcrypt_sys::SymCryptRandom(buff.as_mut_ptr(), buff.len() as symcrypt_sys::SIZE_T);
    }
}

/// `NumberFormat` is an enum that contains a friendly representation of endianess
///
/// `LSB`: Bytes are ordered from the least significant to the most significant, commonly referred to as "little-endian".
///
/// `MSB`: Bytes are ordered from the most significant to the least significant, commonly referred to as "big-endian".
pub enum NumberFormat {
    LSB,
    MSB,
}

impl NumberFormat {
    /// Converts `NumberFormat` to the corresponding `SYMCRYPT_NUMBER_FORMAT`
    fn to_symcrypt_format(&self) -> symcrypt_sys::SYMCRYPT_NUMBER_FORMAT {
        match self {
            NumberFormat::LSB => {
                symcrypt_sys::_SYMCRYPT_NUMBER_FORMAT_SYMCRYPT_NUMBER_FORMAT_LSB_FIRST
            }
            NumberFormat::MSB => {
                symcrypt_sys::_SYMCRYPT_NUMBER_FORMAT_SYMCRYPT_NUMBER_FORMAT_MSB_FIRST
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[cfg(feature = "symcrypt-103-13")]
    #[test]
    #[should_panic(expected = "Incompatible SymCrypt runtime: install SymCrypt 103.4294967295")]
    fn wrong_version_is_cached_before_panicking() {
        let init = OnceLock::new();
        let check =
            || require_module_version(&init, symcrypt_sys::SYMCRYPT_CODE_VERSION_API, u32::MAX);
        assert!(std::panic::catch_unwind(check).is_err());
        assert_eq!(
            init.get(),
            Some(&symcrypt_sys::SYMCRYPT_ERROR_SYMCRYPT_INVALID_ARGUMENT)
        );
        check();
    }

    #[test]
    fn test_symcrypt_random() {
        let mut buff_1 = [0u8; 10];
        let mut buff_2 = [0u8; 10];

        symcrypt_random(&mut buff_1);
        symcrypt_random(&mut buff_2);

        assert_ne!(buff_1, buff_2);
    }
}
