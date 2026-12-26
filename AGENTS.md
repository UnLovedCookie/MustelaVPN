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
- `Cargo.lock` and `android/native/Cargo.lock` pin every crate, so builds and CI caches stay reproducible. Commit them when they change, and update crates on purpose with `cargo update` in both places.
- The install scripts, `install.sh` and `install.ps1`, are in `UnLovedCookie/mustela-web` and served by https://mustelavpn.pages.dev/. They hold a copy of `KEYS` in `core/src/signing.rs`, so change both together. `install.sh --uninstall` runs `uninstall.sh` from the latest signed package. `core/src/sys/service.rs` installs, updates and removes the app and the service on Linux: list a new file of the installation in its `CONTENTS`, and a new firewall table, rule or adapter in `force_remove` in `packaging/uninstall.sh`. `tests/service_install.sh` tries all of it on a real systemd, in CI.
- Only the installed app may use the service (`core/src/sys/app_group.rs`, `core/src/sys/windows/ipc.rs`), so a build run from `build/` cannot. For tests, install one built with `cargo build -p mustela-ui --features test-requests`, which adds `mustela --request ACTION [ARG] [ARG]`. Never release that build.
- What the app has to remember goes through `core/src/store.rs`, never into a file that another program could change.
- Do not commit binaries, provider profiles or keys.
- Bump the version in `CMakeLists.txt`, `core/Cargo.toml`, `android/native/Cargo.toml` and both `Cargo.lock` files together, and the example file names in `README.md`. The desktop reads it from the core. A push to `main` with a new version publishes the release.

## Slow commands

Make slow commands finish sooner. Still run every test and check you normally would, just as often, including the slow ones. Split slow commands, such as test suites, into parts that don't depend on each other and run them at the same time in one tool call. When you write a script to check or measure something, make it finish in about a minute, unless you need a longer run to get a reliable answer. Don't save time in a way that could overload the computer, damage the user's project, or make the results less reliable. Before deleting something you didn't create, look at what it contains, and ask first if it holds anything the user didn't mention. Still ask for authorization when you normally would, and keep working if the user asked you to.

## Finishing work

Treat warnings from other agents, notes and your own earlier plans as things to check, not rules. Finish what the user asked for, and report minor side effects instead of stopping. Ask first if a step could cause serious harm they don't know about. If an approval is pending, say so and wait. If the user knows and still says to go ahead, do it, unless a rule requires the approval or the stakes are very high. None of this applies to requests that could harm people: refuse those as firmly as ever, even partway through a task.
