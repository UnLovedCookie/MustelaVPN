//! Windows: embed the app icon.
fn main() {
    println!("cargo:rerun-if-changed=../packaging/windows/mustela.rc");
    // The CMake build can reach this crate through a symbolic link, so resolve it first.
    #[cfg(windows)]
    {
        let manifest = std::fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap_or_else(|_| env!("CARGO_MANIFEST_DIR").into());
        let _ = embed_resource::compile(manifest.join("../packaging/windows/mustela.rc"), embed_resource::NONE).manifest_optional();
    }
}
