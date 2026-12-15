//! Windows: embed the app icon, and link the static OpenSSL libcrypto that the
//! core uses to check Riseup credentials (CMake passes its path).
fn main() {
    println!("cargo:rerun-if-env-changed=MUSTELA_CRYPTO_LIBRARY");
    println!("cargo:rerun-if-changed=../packaging/windows/mustela.rc");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") { return; }
    // The CMake build can reach this crate through a symbolic link, so resolve it first.
    #[cfg(windows)]
    {
        let manifest = std::fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into());
        let _ = embed_resource::compile(manifest.join("../packaging/windows/mustela.rc"), embed_resource::NONE).manifest_optional();
    }
    if let Ok(library) = std::env::var("MUSTELA_CRYPTO_LIBRARY") {
        let path = std::path::Path::new(&library);
        if let (Some(dir), Some(stem)) = (path.parent(), path.file_stem()) {
            println!("cargo:rustc-link-search=native={}", dir.display());
            println!("cargo:rustc-link-lib=static={}", stem.to_string_lossy());
            for system in ["crypt32", "ws2_32", "user32", "advapi32"] { println!("cargo:rustc-link-lib={system}"); }
        }
    }
}
