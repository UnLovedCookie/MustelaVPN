# Working on Mustela VPN

Read `docs/ARCHITECTURE.md` first. It shows where each part lives.

## Build and test

- Rust unit tests: `cargo test --lib` (core) and `cargo test -p mustela-ui` (desktop)
- Desktop smoke test: `cargo run -p mustela-ui -- --smoke-test`, which needs no display
- Windows compile check from Linux: `cargo check --lib --tests --target x86_64-pc-windows-gnu`
- Full Linux build: `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j`
- Windows build: see the `windows` job in `.github/workflows/build.yml`. It uses MSVC, vcpkg, and Inno Setup.

## Conventions

- Most logic is Rust in `core/`. The egui interface in `ui/src/app/` only calls `invoke(action, ...)`. `service/` is a thin executable around the core.
- Keep C++ to the OpenVPN 3 Core adapters, `service/openvpn3.cpp` and `android/native/openvpn/client.cpp`. Put anything else, such as parsing, files or process control, in Rust (`core/src/openvpn3_client.rs`).
- OS-specific code goes in `core/src/sys/`, not in shared modules. What Linux and Android do alike goes in `sys/posix.rs`.
- Before adding a helper, look for it: `json.rs` reads and writes JSON, `atomic.rs` replaces files, `user.rs` writes private ones.
- `Cargo.lock` pins every crate, so builds and CI caches stay reproducible. Commit it when it changes, and update crates on purpose with `cargo update`.
- Do not commit binaries, provider profiles or keys.
- Bump the version in `CMakeLists.txt`, `core/Cargo.toml` and `Cargo.lock` together, and the example file names in `README.md`. The desktop reads it from the core. A push to `main` with a new version publishes the release.
