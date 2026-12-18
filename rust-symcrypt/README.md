# SymCrypt Rust Wrapper
This crate provides friendly and idiomatic Rust wrappers over [SymCrypt](https://github.com/microsoft/SymCrypt), an open-source cryptographic library.

This crate has a dependency on `symcrypt-sys`, which utilizes `bindgen` to create Rust/C FFI bindings.

**`symcrypt` version `0.6.0` is based on `SymCrypt v103.13.0`.** You must use `SymCrypt v103.13.0` or newer.

The first crypto operation checks the loaded library's version. If the library rejects the
required version, initialization panics with an upgrade message.
A library missing required exports can fail in the OS loader before Rust can issue that message.

To view a detailed list of changes please see the [releases page](https://github.com/microsoft/rust-symcrypt/releases/).


### Supported Configurations
| Operating Environment | Architecture |
| --------------------- | ------------ |
| Windows user mode     | AMD64, ARM64 |
| Ubuntu                | AMD64, ARM64 |
| Azure Linux 3         | AMD64, ARM64 |
| macOS                 | ARM64        |

---

## Supported APIs

Hashing:
- Md5 ( stateful/stateless )
- Sha1 ( stateful/stateless )
- Sha256 ( stateful/stateless )
- Sha384 ( stateful/stateless )
- Sha512 ( stateful/stateless )
- Sha3_256 ( stateful/stateless )
- Sha3_384 ( stateful/stateless )
- Sha3_512 ( stateful/stateless )

HMAC:
- HmacMd5 ( stateful/stateless )
- HmacSha1 ( stateful/stateless )
- HmacSha256 ( stateful/stateless )
- HmacSha384 ( stateful/stateless )
- HmacSha512 ( stateful/stateless )

HKDF:
- HmacMd5
- HmacSha1
- HmacSha256
- HmacSha384
- HmacSha512

SP800-108 Counter Mode KDF:
- HmacSha1
- HmacSha256
- HmacSha384
- HmacSha512

Encryption:
- AES-GCM Encrypt/Decrypt
- ChaCha20-Poly1305 Encrypt/Decrypt
- AES-CBC Encrypt/Decrypt
- XTS-AES Encrypt/Decrypt (128, 192, 256-bit keys)

Key Wrap (NIST SP 800-38F):
- AES-KW (RFC 3394) — Wraps plaintext that is a multiple of 8 bytes. Output length is the length of the plaintext + 8 bytes.
- AES-KWP (RFC 5649) — wraps any non-zero-length plaintext

ECC:
- ECDH Secret Agreement ( NistP256, NistP384, NistP521, Curve25519)
- ECDSA Sign / Verify ( NistP256, NistP384, NistP521 )

RSA:
- PKCS1 ( Sign, Verify, Encrypt, Decrypt )
- PSS ( Sign, Verify )
- OAEP ( Encrypt, Decrypt )

ML-KEM:
- ML-KEM-512
- ML-KEM-768
- ML-KEM-1024

Signatures:
- Pure ML-DSA (FIPS 204): ML-DSA-44, ML-DSA-65, and ML-DSA-87.
- Composite ML-DSA: ML-DSA-44 with ECDSA-P256-SHA256, ML-DSA-65 with ECDSA-P256-SHA512 or
  ECDSA-P384-SHA512, and ML-DSA-87 with ECDSA-P384-SHA512.

**Note**: `Md5` and `Sha1`, and `PKCS1 Encrypt/Decrypt` are considered weak crypto, and are only added for interop purposes.
To enable either `Md5` or `Sha1`, or `Pkcs1 Encrypt/Decrypt` pass the `md5` or `sha1` or `pkcs1-encrypt-decrypt` flag into your `Cargo.toml`.

---

## Quick Start Guide

The `symcrypt` crate links dynamically against the `SymCrypt` library. The library must be available during both build and runtime.

### Windows:
Download the latest `symcrypt.dll` and `symcrypt.lib` for your corresponding CPU architecture from the [SymCrypt Releases Page](https://github.com/microsoft/SymCrypt/releases) and place them somewhere accessible on your machine.
Set the required `SYMCRYPT_LIB_PATH` environment variable:
`setx SYMCRYPT_LIB_PATH "<your-path-to-symcrypt-lib-folder>"`

You will need to restart `terminal` / `cmd` after setting the environment variable.

For more information please see `INSTALL.md`.

### Linux:

#### Azure Linux 3:
SymCrypt is pre-installed on Azure Linux 3 machines. Please ensure that you have the most up to date version of SymCrypt by updating via `tdnf`.

#### Other distros:

For Ubuntu, you can install SymCrypt via package manager by connecting to PMC ( Example shown for Ubuntu `24.04` ):

1. `curl -sSL -O https://packages.microsoft.com/config/ubuntu/24.04/packages-microsoft-prod.deb`
2. `sudo dpkg -i packages-microsoft-prod.deb`
3. `sudo apt-get update`
4. `sudo apt-get install symcrypt`

For more info on connecting to PMC please see: [Connecting to PMC](https://learn.microsoft.com/en-us/linux/packages)

If you want to try connecting with another flavour of Linux, or for more info please see `INSTALL.md`

### macOS (Apple Silicon):

Links dynamically against `libsymcrypt.dylib` (requires SymCrypt `v103.13.0+`; non-FIPS, for local dev/testing). Discovers Homebrew prefixes automatically, or set `SYMCRYPT_LIB_PATH`. See [`INSTALL.md`](INSTALL.md#macos-installation).

---

## Usage
There are unit tests attached to each file that show how to use each function. Included is some sample code to do a stateless Sha256 hash.
**Note:** This code snippet also uses the [hex](https://crates.io/crates/hex) crate.

### Instructions:

Add symcrypt to your `Cargo.toml` file:
```cargo
[dependencies]
symcrypt = "0.6.0"
hex = "0.4.3"
```

Include symcrypt in your code:

```rust
use symcrypt::hash::sha256;
use hex;
let data = hex::decode("641ec2cf711e").unwrap();
let expected: &str = "cfdbd6c9acf9842ce04e8e6a0421838f858559cf22d2ea8a38bd07d5e4692233";
let result = sha256(&data);
assert_eq!(hex::encode(result), expected);
```
