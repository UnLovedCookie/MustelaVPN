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
- Keep C++ to `service/openvpn3.cpp`, the OpenVPN 3 Core adapter. Put anything else, such as parsing, files or process control, in Rust (`core/src/openvpn3_client.rs`).
- OS-specific code goes in `core/src/sys/`, not in shared modules.
- `Cargo.lock` pins every crate, so builds and CI caches stay reproducible. Commit it when it changes, and update crates on purpose with `cargo update`.
- Do not commit binaries, provider profiles or keys.
- Bump the version in `CMakeLists.txt`, `core/Cargo.toml` and `Cargo.lock` together, and the example file names in `README.md`. The desktop reads it from the core. A push to `main` with a new version publishes the release.
- `.claude/skills/security-audit/` is Cloudflare's vendored security-audit skill (https://github.com/cloudflare/security-audit-skill, copied from commit ff8913c, not symlinked). Ask "security audit this codebase" to run it. It is a third-party tool: do not edit it, update by re-copying.
