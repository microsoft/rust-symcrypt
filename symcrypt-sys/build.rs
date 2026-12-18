fn env_var_for_target(name: &str) -> Option<String> {
    let prefix = std::env::var("TARGET")
        .unwrap()
        .to_uppercase()
        .replace('-', "_");
    let prefixed = format!("{prefix}_{name}");

    fn env_inner(name: &str) -> Option<String> {
        let var = std::env::var_os(name)
            .map(|x| x.to_string_lossy().into_owned())
            .filter(|v| !v.is_empty());
        println!("cargo:rerun-if-env-changed={name}");
        // Debug prints
        match var {
            Some(ref v) => println!("{} = {}", name, v),
            None => println!("{name} unset"),
        }
        var
    }

    env_inner(&prefixed).or_else(|| env_inner(name))
}

#[cfg(target_os = "macos")]
fn link_macos_homebrew() {
    use std::path::PathBuf;

    println!("cargo:rerun-if-env-changed=HOMEBREW_PREFIX");
    let mut prefixes = Vec::new();
    if let Ok(p) = std::env::var("HOMEBREW_PREFIX") {
        if !p.is_empty() {
            prefixes.push(PathBuf::from(p));
        }
    }
    prefixes.push(PathBuf::from(
        if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
            "/opt/homebrew"
        } else {
            "/usr/local"
        },
    ));

    let dirs: Vec<_> = prefixes
        .iter()
        .flat_map(|p| [p.join("opt/symcrypt/lib"), p.join("lib")])
        .collect();

    if let Some(dir) = dirs.iter().find(|d| d.join("libsymcrypt.dylib").exists()) {
        println!("cargo:rustc-link-search=native={}", dir.display());
        println!(
            "cargo:rerun-if-changed={}",
            dir.join("libsymcrypt.dylib").display()
        );
    } else {
        for dir in &dirs {
            println!(
                "cargo:rerun-if-changed={}",
                dir.join("libsymcrypt.dylib").display()
            );
        }
    }
}

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    // Optionally allow callers to override where the linker/loader looks for
    // libsymcrypt by setting SYMCRYPT_LIB_PATH (or the target-specific
    // variant, e.g. X86_64_UNKNOWN_LINUX_GNU_SYMCRYPT_LIB_PATH). This is
    // useful when libsymcrypt is not installed in a default library
    // search path, or when cross-compiling.
    if let Some(lib_path) = env_var_for_target("SYMCRYPT_LIB_PATH") {
        println!("cargo:rustc-link-search=native={}", lib_path);
    } else if target_os == "windows" {
        panic!("SYMCRYPT_LIB_PATH environment variable not set, for more information please see: https://github.com/microsoft/rust-symcrypt/tree/main/rust-symcrypt#quick-start-guide");
    } else if target_os == "macos" {
        #[cfg(target_os = "macos")]
        link_macos_homebrew();
    }

    println!("cargo:rustc-link-lib=dylib=symcrypt");
}
