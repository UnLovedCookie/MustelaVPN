//! Links OpenVPN 3 Core (`openvpn3.cpp`, built by CMake) into the service.
//!
//! CMake passes `MUSTELA_OPENVPN3_LINK`, a file with one linker argument per
//! line: the static library, its dependencies and the platform's link flags.
//! A plain `cargo build` has no such file and builds the service without the
//! OpenVPN client, which is enough for checks and the other modes.
fn main() {
    println!("cargo::rustc-check-cfg=cfg(openvpn3)");
    println!("cargo:rerun-if-env-changed=MUSTELA_OPENVPN3_LINK");
    let Ok(file) = std::env::var("MUSTELA_OPENVPN3_LINK") else { return; };
    println!("cargo:rerun-if-changed={file}");
    let arguments = std::fs::read_to_string(&file).unwrap_or_else(|error| panic!("{file}: {error}"));
    for argument in arguments.lines().map(str::trim).filter(|line| !line.is_empty()) {
        println!("cargo:rustc-link-arg-bins={argument}");
    }
    println!("cargo:rustc-cfg=openvpn3");
}
