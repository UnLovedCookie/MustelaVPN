# Mustela VPN architecture

Mustela VPN is a desktop app and a privileged service. Most logic is Rust in `core/`, which builds one static library that both executables link.

```
mustela (egui desktop, user)  ──mustela_request()──>  core (Rust, in-process)
                                                       │ kill_switch::request(...)
                                                       ▼
mustela-service (root / LocalSystem)  <── Unix socket (Linux) or named pipe (Windows)
   │ routing_service::serve: firewall, routes, DNS forwarder, tunnels
   ├─ GotaTun (WireGuard: WARP, Proton)          core/src/gota.rs
   ├─ Go transport (WARP MASQUE)                 transport/, core/src/masque.rs
   └─ OpenVPN 3 client (Riseup, VPN Gate)        ui/openvpn3*.cpp, core/src/openvpn.rs
```

## Executables

| | Linux | Windows |
|---|---|---|
| Desktop | `mustela` from `ui/src` (egui, built by Cargo) | `mustela.exe`, same source |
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
| `core/src/vpngate.rs` | VPN Gate server list. The service downloads it and builds each OpenVPN profile from checked fields only |
| `core/src/layer.rs` | Layered VPN: a WireGuard entry layer (WARP or Proton) on its own adapter that carries only the OpenVPN exit's connection |
| `core/src/warp.rs`, `wireguard.rs`, `gota.rs`, `masque.rs` | Cloudflare WARP and Proton setup, and the WireGuard and MASQUE tunnels |
| `core/src/tor_setup.rs`, `control_http.rs` | HTTPS for provider setup, optionally over Tor while the kill switch is on. WARP registration uses Tor whenever the Tor setting is on |
| `core/src/sys/unix.rs`, `core/src/sys/windows/` | The operating-system layer. Keep platform code here, behind the same function names |
| `ui/src/` | The egui desktop app. `app.rs` is the window and holds no VPN logic: everything goes through `invoke()`. `widgets.rs` and `theme.rs` draw the controls, `tray.rs` the tray icon, `platform.rs` login items and updates, `smoke.rs` the headless `--smoke-test` |
| `ui/openvpn3*.cpp` | The OpenVPN 3 Core client, one file per platform |
| `transport/` | Go MASQUE (usque) adapter |
| `packaging/` | CMake modules, the systemd unit, the AppImage, and the Inno Setup installer |
| `.github/workflows/build.yml` | Build, tests, live connection tests and releases |

## Rules of thumb

- Put new logic in Rust in `core/`, not in `ui/`. The interface only shows state and calls actions.
- Platform differences belong in `core/src/sys/`. Shared modules call `crate::sys::...` and stay free of `#[cfg]` where possible.
- The service trusts nothing from the desktop: every request is parsed and validated in `routing_service.rs`, `kill_switch.rs` or `openvpn.rs`.
- CI always builds both platforms, but each test runs only when files it covers changed. `.github/scripts/changes.sh` maps paths to test areas; update it when you add a test or move code.
- Releases come from `main`. CI publishes the AppImage, the service tarball and the Windows installer together.

## Updates

- The desktop checks the latest release (`check_updates`) and, with Auto update on, offers to install it once per release.
- On Windows the Inno Setup installer replaces both executables and asks for administrator approval.
- On Linux the AppImage is replaced in place. The service then updates itself: the desktop sends `service-update vX.Y.Z`, the service downloads `MustelaService-vX.Y.Z-x86_64.tar.gz` from the release, checks GitHub's SHA-256 digest, and starts `/usr/local/mustela/install-service` as a transient systemd unit (`mustela-service-update`). Only newer releases are accepted, and only assets that the release workflow uploaded (`github-actions[bot]`). If any of that fails, the desktop says why and falls back to the Polkit installer.
- CI tests that path on the runner's systemd: it installs the service, then runs `mustela-service --apply-service-update <package>` inside the unit's sandbox and waits for the service to come back replaced.

## Layered VPN

A layered connection runs an OpenVPN exit (Riseup or VPN Gate) inside a WireGuard entry layer (WARP or Proton). The desktop names the entry with a prefix on the connection settings, such as `warp>auto/udp/default` for `connect riseup`.

1. The desktop resolves the exit's servers, then asks the service for `wireguard-layer <provider> <addresses>`.
2. The service starts GotaTun on a second adapter (`mustela1`, or `MustelaVPN-Entry` on Windows) that routes only those addresses and the Cloudflare egress probe: policy rules on Linux, host routes on Windows. It verifies the layer with the egress probe.
3. The OpenVPN exit then connects as usual on `mustela0` and takes the default route. Its connection to the server leaves through the entry layer, with `mssfix 1200` to fit the entry's MTU.
4. With the kill switch on, the firewall admits both adapters and only the entry layer's server directly (`arm <tunnel> layer ...`).

Stopping OpenVPN stops its entry layer too, and DNS follows the exit's session.
