# Mustela VPN architecture

Mustela VPN is a desktop app and a privileged service. Most logic is Rust in `core/`, which builds one static library that both executables link.

```
mustela (Qt desktop, user)  ──mustela_request()──>  core (Rust, in-process)
                                                       │ kill_switch::request(...)
                                                       ▼
mustela-service (root / LocalSystem)  <── Unix socket (Linux) or named pipe (Windows)
   │ routing_service::serve: firewall, routes, DNS forwarder, tunnels
   ├─ GotaTun (WireGuard: WARP, Proton)          core/src/gota.rs
   ├─ Go transport (WARP MASQUE)                 transport/, core/src/masque.rs
   └─ OpenVPN 3 client (Riseup UDP/TCP)          ui/openvpn3*.cpp, core/src/openvpn.rs
```

## Executables

| | Linux | Windows |
|---|---|---|
| Desktop | `mustela` from `ui/main.cpp` | `mustela.exe`, same source |
| Service | `mustela-service` from `ui/service_main.cpp`, run by systemd as `--dns-router` | `mustela-service.exe`, same source, run by the SCM as `--dns-router` |
| OpenVPN 3 client | the service re-runs itself with `--openvpn3-client` | same |
| Go transport | `libmasque.a`, linked statically | `mustela-transport.dll`, loaded by the service |

## Where things live

| Path | What it does |
|---|---|
| `core/src/lib.rs` | C entry points (`mustela_request`, `mustela_headless`) and the desktop actions: connect, disconnect, status, updates |
| `core/src/routing_service.rs` | The service loop: accepts requests and owns DNS and tunnel state |
| `core/src/kill_switch.rs` | Request protocol between desktop and service, and the firewall rules |
| `core/src/dns.rs`, `dns_transport.rs`, `dns_setup.rs` | Local DNS forwarder and its encrypted upstreams (DoH3, DoH2, DoQ) |
| `core/src/riseup.rs`, `openvpn.rs` | Riseup gateway discovery, certificates and the OpenVPN lifecycle |
| `core/src/warp.rs`, `wireguard.rs`, `gota.rs`, `masque.rs` | Cloudflare WARP and Proton setup, and the WireGuard and MASQUE tunnels |
| `core/src/tor_setup.rs`, `control_http.rs` | HTTPS for provider setup, optionally over Tor while the kill switch is on |
| `core/src/sys/unix.rs`, `core/src/sys/windows/` | The operating-system layer. Keep platform code here, behind the same function names |
| `ui/main.cpp` | The whole Qt interface. It holds no VPN logic: everything goes through `invoke()` |
| `ui/openvpn3*.cpp` | The OpenVPN 3 Core client, one file per platform |
| `transport/` | Go MASQUE (usque) adapter |
| `packaging/` | CMake modules, the systemd unit, the AppImage, and the Inno Setup installer |
| `.github/workflows/build.yml` | Build, tests, live connection tests and releases |

## Android

`android/` is a separate app with the same providers. `android/native` is a Rust crate that includes the core's provider, DNS and HTTPS modules by path (`#[path]` in `android/native/src/lib.rs`) and replaces the service, firewall and system layer with Android's `VpnService`:

```
MainActivity / MustelaVpnService (Kotlin)  ──JNI──>  libmustela.so (android/native, Rust + OpenVPN 3)
        ▲ establishTunnel, blockTraffic, protect          ├─ GotaTun (WARP, Proton)     src/wireguard.rs
        └──────────────────────────────────────────────── ├─ OpenVPN 3 TunBuilder       openvpn/client.cpp, src/openvpn.rs
                                                          ├─ libmustela_transport.so    transport/masque_android*.go, src/masque.rs
                                                          └─ tunnel DNS (UDP and TCP)   src/dns.rs, src/tcp_dns.rs, src/packet.rs
```

| Path | What it does |
|---|---|
| `android/native/src/controller.rs` | Connect, disconnect, status and setup requests; the Android form of `change()` in `core/src/lib.rs` |
| `android/native/src/tun.rs` | The VPN interface. With the kill switch on, closing it puts the blocking interface in its place first |
| `android/native/src/bridge.rs` | JNI: the natives on `net.mustela.vpn.Native` and the calls back into the service |
| `android/native/CMakeLists.txt` | Builds OpenSSL, OpenVPN 3, the Go transport and the Rust library for one ABI; Gradle runs it |
| `android/app/` | The Kotlin service and screen |

Logic that both apps need lives in shared modules without desktop dependencies: `riseup_directory.rs`, `dns_wire.rs`, `wireguard_profile.rs`, `dns_transport.rs`, `control_http.rs`, `tor_setup.rs`, `warp.rs`.

## Rules of thumb

- Put new logic in Rust in `core/`, not in `ui/`. The interface only shows state and calls actions.
- Platform differences belong in `core/src/sys/`. Shared modules call `crate::sys::...` and stay free of `#[cfg]` where possible.
- The service trusts nothing from the desktop: every request is parsed and validated in `routing_service.rs`, `kill_switch.rs` or `openvpn.rs`.
- CI always builds both platforms, but each test runs only when files it covers changed. `.github/scripts/changes.sh` maps paths to test areas; update it when you add a test or move code.
- Releases come from `main`. CI publishes the AppImage, the service tarball and the Windows installer together. The `android` job builds the APK as an artifact.
- A change to a shared core module affects the Android app too: run `cargo test --manifest-path android/native/Cargo.toml` as well.
