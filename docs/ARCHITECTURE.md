# Mustela VPN architecture

Mustela VPN is a desktop app and a privileged service, both Rust. Nearly all logic is in the `core/` crate, which both executables use. The only C++ is the small OpenVPN 3 Core adapter in `service/openvpn3.cpp`.

```
mustela (egui desktop, user)  ──mustela_core::invoke()──>  core (Rust, in-process)
                                                       │ control::request(...)
                                                       ▼
mustela-service (root / LocalSystem)  <── Unix socket (Linux) or named pipe (Windows)
   │ routing_service::serve: firewall, routes, DNS forwarder, tunnels
   ├─ GotaTun (WireGuard: WARP, Proton, Windscribe) core/src/gota.rs
   │    └─ over TLS for Proton Stealth           core/src/stealth.rs
   ├─ CONNECT-IP over QUIC (WARP MASQUE)        core/src/connect_ip.rs, masque.rs
   └─ OpenVPN 3 client (Riseup, VPN Gate)        core/src/openvpn.rs, openvpn3_client.rs, service/openvpn3.cpp
```

## Executables

| | Linux | Windows |
|---|---|---|
| Desktop | `mustela` from `ui/` (egui) | `mustela.exe`, same source |
| Service | `mustela-service` from `service/`, run by systemd as `--dns-router` | `mustela-service.exe`, same source, run by the SCM as `--dns-router` |
| OpenVPN 3 client | the service re-runs itself with `--openvpn3-client` | same |

Cargo builds both executables in one run. CMake (`packaging/cmake/`) only adds OpenVPN 3 Core: it builds the core first (`core/build.rs` writes the AWS-LC include flags), fetches the source, applies the per-platform overlays and the AWS-LC patch (OpenVPN 3 shares the core's AWS-LC, no OpenSSL), builds `service/openvpn3.cpp` into a static library, and hands the link line to `service/build.rs`. A plain `cargo build` works too and gives a service without the OpenVPN 3 client.

## Where things live

| Path | What it does |
|---|---|
| `core/src/lib.rs` | `invoke` (the desktop's one entry point), `run_service` (the service's modes) and the desktop actions: connect, disconnect, status, updates |
| `core/src/routing_service.rs` | The service loop: accepts requests and owns DNS and tunnel state |
| `core/src/control.rs` | The request channel between desktop and service: sending requests, the service's listener, and which module handles each request |
| `core/src/kill_switch.rs` | The firewall rules (nftables, or WFP on Windows) and the kill switch states |
| `core/src/dns.rs`, `dns_transport.rs`, `dns_setup.rs` | Local DNS forwarder and its encrypted upstreams (DoH3, DoH2, DoQ) |
| `core/src/riseup.rs`, `riseup_pem.rs`, `openvpn.rs` | Riseup gateway discovery, credential checks (pure Rust, no OpenSSL) and the OpenVPN lifecycle |
| `core/src/vpngate.rs` | VPN Gate server list. The service downloads it and builds each OpenVPN profile from checked fields only |
| `core/src/layer.rs` | Layered VPN ("Route through"): a Warp MASQUE or Proton Stealth entry layer on its own adapter that carries only the exit VPN's connection |
| `core/src/fastest.rs` | Automatic region: times TCP handshakes to a shortlist of servers and picks the fastest, or the nearest by time zone when it can't measure |
| `core/src/auto.rs` | The Automatic provider: compares every provider's protocols on its fastest server and picks the provider, region and protocol |
| `core/src/udp_probe.rs` | Times UDP protocols with a packet the server answers without credentials: QUIC Version Negotiation (MASQUE), OpenVPN hard reset (OpenVPN UDP) |
| `core/src/handshake_probe.rs` | The service times a real WireGuard handshake in process (a GotaTun device on a channel, no adapter) on every Automatic comparison, racing WARP's ports; nothing is cached |
| `core/src/protocol_history.rs` | Per-network download speed and recent failures of each provider's protocols, which weigh Automatic's comparison |
| `core/src/warp.rs`, `wireguard.rs`, `gota.rs`, `masque.rs` | Cloudflare WARP setup, WireGuard profiles, and the WireGuard and MASQUE tunnels |
| `core/src/proton/`, `stealth.rs` | Proton: the API and profiles (`mod.rs`), the cached guest session (`guest.rs`), server choice (`servers.rs`), the local agent sign-in and certificate refresh (`agent.rs`), and Stealth (WireGuard over TLS, TunSafe framing) as GotaTun's outer transport |
| `core/src/windscribe.rs` | Windscribe: the hashed (anonymous) account and its captcha, data use, the free server list and port map, and WireGuard profiles (key registration with `WgConfigs/init`, addresses derived from the key as Windscribe's apps do). Requests follow Windscribe's desktop client (fields, order, headers, platform and version) and use `control_http::request_like_curl`, whose TLS handshake (`chrome_tls`, curl profile) copies the curl-on-OpenSSL one Windscribe's apps send, with the certificate checked. The desktop side is `ui/src/app/windscribe.rs` |
| `core/src/tor_setup.rs`, `control_http.rs` | HTTPS for everything the app fetches itself (provider setup, server and region lists, updates). With the Tor setting on, all of it uses Tor, kill switch or not, except hosts that refuse Tor (`refuses_tor`): GitHub update checks and downloads, and Windscribe's API |
| `core/src/sys/unix.rs`, `core/src/sys/windows/` | The operating-system layer. Keep platform code here, behind the same function names |
| `ui/src/` | The egui desktop app. `app/` is the window and holds no VPN logic: everything goes through `invoke()`. `app/mod.rs` has the state, `view.rs` what the settings select, `choices.rs` changing them, `connection.rs` connecting and its fallbacks, `updates.rs` app updates, `window.rs` the window, tray and timers, and `pages.rs` the drawing. `widgets.rs` and `theme.rs` draw the controls, `tray.rs` the tray icon, `wake.rs` wakes the app from background threads, `platform.rs` login items and updates, `smoke.rs` the headless `--smoke-test` |
| `core/src/openvpn3_client.rs`, `service/openvpn3.cpp` | The `--openvpn3-client` process. Rust reads the profile, handles stopping (standard input closed, or SIGTERM on Linux) and writes the ready file; the C++ file, shared by both platforms, only drives OpenVPN 3 Core and reports the tunnel |
| `core/src/connect_ip.rs` | WARP MASQUE: HTTP/3 CONNECT-IP (RFC 9484) on quinn, with the client certificate, key pinning and datagram framing |
| `core/src/mtu.rs` | Linux: lets a full WARP tunnel (WireGuard or MASQUE) use packets above 1280 bytes once a full-size echo crosses it. The device starts large while the routes hold traffic at 1280, so nothing waits on the probe |
| `packaging/` | CMake modules (`OpenVPN3*.cmake` for the C++ library, `Rust.cmake` for Cargo), the systemd unit, the AppImage, the Inno Setup installer, and `engines.rs`, which resolves the upstream engine versions for `install.sh` |
| `.github/workflows/build.yml` | Build, tests and releases |

## Android

`android/` is a separate app with the same providers. `android/native` is a Rust crate that includes the core's provider, DNS and HTTPS modules by path (`#[path]` in `android/native/src/lib.rs`) and replaces the service, firewall and system layer with Android's `VpnService`:

```
MainActivity / MustelaVpnService (Kotlin)  ──JNI──>  libmustela.so (android/native, Rust + OpenVPN 3)
        ▲ establishTunnel, blockTraffic, protect          ├─ GotaTun (WARP, Proton)     src/wireguard.rs
        └──────────────────────────────────────────────── ├─ OpenVPN 3 TunBuilder       openvpn/client.cpp, src/openvpn.rs
                                                          ├─ MASQUE (CONNECT-IP)        core connect_ip*.rs, src/masque.rs
                                                          └─ tunnel DNS (UDP and TCP)   core dns.rs, src/tunnel_dns.rs, src/tcp_dns.rs, src/packet.rs
```

| Path | What it does |
|---|---|
| `android/native/src/controller.rs` | Connect, disconnect, status and setup requests; the Android form of `change()` in `core/src/lib.rs` |
| `android/native/src/tun.rs` | The VPN interface. With the kill switch on, closing it puts the blocking interface in its place first |
| `android/native/src/bridge.rs` | JNI: the natives on `net.mustela.vpn.Native` and the calls back into the service |
| `android/native/CMakeLists.txt` | Builds OpenSSL, OpenVPN 3 and the Rust library for one ABI; Gradle runs it |
| `android/app/` | The Kotlin service and screen |

### What the two apps share

Both apps build the same files from `core/src/`: a fix there reaches the desktop and Android in one change. Android's own code is only what a phone does differently: the `VpnService` interface instead of a service and firewall, `protect()` instead of routing marks, and DNS answered inside the tunnel instead of a local forwarder.

| Shared module (`core/src/`) | What both apps get from it | Android's own part |
|---|---|---|
| `riseup_directory.rs`, `riseup_pem.rs`, `riseup_state.rs` | Riseup gateway list, credential checks, the cached directory with stale-while-revalidate, location, DNS verdicts, endpoint ranking and the remembered gateway | `src/riseup.rs`: which data directory, and the profile header |
| `openvpn_profile.rs` | The OpenVPN profile's credential block and `remote` lines | `src/openvpn.rs`: OpenVPN 3's TunBuilder on `VpnService` |
| `fastest.rs` | Server timing (TCP handshakes) and the nearest-by-time-zone fallback | `sys::probe_socket` protects each probe from the tunnel |
| `wireguard_profile.rs` | Profile validation, parsing (`parse`, `dns`), the Cloudflare trace reader and egress check | `src/wireguard.rs`: GotaTun on the VPN interface, MTU capped at 1500 |
| `connect_ip.rs`, `connect_ip_h2.rs`, `masque_open.rs` | WARP MASQUE: CONNECT-IP over HTTP/3 or HTTP/2, and opening it (QUIC first, TCP after a head start) | `src/masque.rs`: the `exempt` hook is `protect()` |
| `dns.rs`, `dns_transport.rs` | The encrypted DNS `Forwarder` (DoH3, DoH2, DoQ), server choice, health and refusal retries | `src/tunnel_dns.rs`, `tcp_dns.rs`, `packet.rs`: answering the tunnel's own resolver address |
| `windscribe.rs`, `proton/`, `vpngate.rs` | Windscribe's hashed account, captcha and WireGuard profiles; Proton's guest sign-in, server choice and local-agent sign-in; VPN Gate's list, checks, server choice and failure memory | `src/controller.rs` connects them; `src/vpngate_connect.rs` connects a listed VPN Gate server through OpenVPN 3 |
| `connect_options.rs`, `service_api.rs`, `md5.rs` | The connect request's form and DNS-failure advice; what the service answers about providers (account, region lists, timings), which the desktop serves over its socket and Android calls in its own process (`src/control.rs`); Windscribe's request hash | none |
| `providers.rs` | The provider and DNS cards (names, tags, privacy links; request `providers`) and the route summary text (`route_summary`); both UIs draw from it, so a provider's tags are written once | none |
| `auto.rs`, `protocol_history.rs` | Automatic: compares every provider's protocols and keeps what each network taught (`protocol_bench.rs` holds the desktop-only curl speed tests). Android runs it in `controller.rs` (`start_auto`), with the network id from the app (`network` request) | none |
| `fallback.rs` | `next(&Failure)`: what to try after a failed connect (Riseup TCP, Proton Stealth or another server, Windscribe another server, WARP MASQUE); the desktop and `android/native/src/controller.rs` both ask it | none |
| `warp.rs`, `control_http.rs`, `tor_setup.rs`, `json.rs`, `user.rs`, `attempt.rs` | WARP registration, the app's own HTTPS (with Tor), JSON, settings files, connect attempts | none |

Shared modules reach the system only through `crate::sys::...` and `crate::diagnostic`: each crate supplies its own `sys` (`core/src/sys/` on the desktop, `android/native/src/sys.rs` on Android) with the same function names. When a shared module needs a new system call, add it to both, with a no-op where a platform has nothing to do. Small shims (`android/native/src/routing_service.rs`, `gota.rs`, `control.rs`, and the `chrome_tls`, `layer` and `stealth` stubs in `lib.rs`) stand in for desktop modules that shared code names.

### Adding a provider feature for both apps

1. Write the provider's logic in `core/` as a function that returns data (a profile, a list, a JSON reply), and give a service-side request a handler in `core/src/service_api.rs` when the desktop reaches it through the service. Keep process, firewall and tunnel steps out of it: those go in `lib.rs` (desktop) and `android/native/src/controller.rs` (Android).
2. Include the module in `android/native/src/lib.rs`. If it names a desktop-only module, add a small shim there rather than a `#[cfg]` in the shared file.
3. Add the connect arm in `controller.rs` and the same action names the desktop UI sends, then the Kotlin screen. The Android job builds, tests and runs the APK on an emulator for every pull request, so a change in `core/` that breaks Android fails there.

## Rules of thumb

- Put new logic in Rust in `core/`, not in `ui/`. The interface only shows state and calls actions.
- Platform differences belong in `core/src/sys/`. Shared modules call `crate::sys::...` and stay free of `#[cfg]` where possible.
- The service trusts nothing from the desktop: every request is parsed and validated in `control.rs`, `kill_switch.rs` or the module it is handed to.
- CI always builds both platforms, but each test runs only when files it covers changed. `.github/scripts/changes.sh` maps paths to test areas; update it when you add a test or move code.
- Releases come from `main`. CI publishes the AppImage, the service tarball, the Windows installer and the arm64 APK together.
- A change to a shared core module affects the Android app too: run `cargo test --manifest-path android/native/Cargo.toml` as well.
- Before copying logic into `android/native`, check whether it can move into a shared module instead. Keep only what differs on a phone in `android/native/src/`.

## Updates

- The desktop checks the latest release (`check_updates`) and, with Auto update on, offers to install it once per release.
- On Windows the Inno Setup installer replaces both executables and asks for administrator approval.
- On Linux the AppImage is replaced in place. The service then updates itself: the desktop sends `service-update vX.Y.Z`, the service downloads `MustelaService-vX.Y.Z-x86_64.tar.gz` from the release, checks GitHub's SHA-256 digest, and starts `/usr/local/mustela/install-service` as a transient systemd unit (`mustela-service-update`). Only newer releases are accepted, and only assets that the release workflow uploaded (`github-actions[bot]`). If any of that fails, the desktop says why and falls back to the Polkit installer.
- CI tests that path on the runner's systemd: it installs the service, then runs `mustela-service --apply-service-update <package>` inside the unit's sandbox and waits for the service to come back replaced.

## Automatic provider

Automatic is the first provider and the default. Its page has only VPN region (countries any provider serves) and VPN protocol. On every connect the desktop asks `auto_pick <region> <protocol>`: the core times each provider's best server at once (`fastest::best`) and makes one offer per protocol, each timed the way it travels: TCP protocols by the TCP handshake, MASQUE by a QUIC Version Negotiation from Cloudflare, OpenVPN UDP by an OpenVPN hard reset to the server's UDP port (`udp_probe`). WireGuard cannot be probed without a key, so it takes the server's TCP round trip and counts as measured only when some UDP probe answered. VPN Gate is not part of Automatic: its volunteer servers take seconds to connect and often fail. Offers are compared by round trip × the provider's own hint (Proton load) × a provider weight (Riseup 1.25 for OpenVPN) × a protocol overhead (1.15 for TCP-based Stealth and OpenVPN TCP) × what this network taught (`protocol_history`: how far the protocol's measured speed falls short of the best measured here, ×3 for a day after it failed here; a protocol never measured here counts 0.97 so it gets a turn). The desktop connects to the winner directly with exactly that protocol, then asks `protocol_speed <provider> <protocol>`, which downloads 10 MB through the tunnel when this network has no speed for it from the last week. "Benchmark now" on Automatic's page (`ui/src/app/benchmark.rs`) connects with each of Automatic's six pairs in turn and asks `protocol_benchmark <provider> <protocol>`: the median of five TCP handshakes to speed.cloudflare.com through the tunnel, a download and an upload of up to 8 s each (a slow transfer still counts from 200 KB). The numbers replace what `protocol_history` knew for this network, and its factor then weighs download 0.6, upload 0.2 and round trip 0.2 (among those known), capped at 3. A protocol that fails is sent back as `skip=provider:protocol` (a failed setup skips the whole provider) and the rest are compared again, up to four tries per connect. The protocol choice "stealth" (Stealth / MASQUE) covers Proton Stealth and WARP MASQUE. WARP is timed at its anycast entries and left out when a country is chosen. Windscribe is compared only with a signed-in account that has free data left (weight 1.1, so the providers without a data cap win ties), and its speed is never measured with a download, which would spend that data, so Benchmark now leaves it out. When its data runs out while connected, the desktop disconnects and compares again without it. Proton is compared only once a guest session is warm; `auto_regions` starts one in the background.

## Layered VPN

Every provider's page has the same rows: VPN region (where the provider has regions), VPN protocol (Automatic by default) and Route through (Direct by default; VPN Gate defaults to Warp MASQUE). Automatic may fall back to another transport (Riseup UDP to TCP, WARP WireGuard to MASQUE, Proton WireGuard to Stealth), but only on a Direct connection: a routed one keeps to UDP, since TCP inside the entry layer adds nothing but TCP-over-TCP.

Route through runs the exit VPN inside an entry layer. **Warp MASQUE** carries Riseup, VPN Gate or Proton. **Proton Stealth** carries Riseup, VPN Gate or WARP over MASQUE; it runs on the WireGuard engine, which carries one tunnel at a time, so neither WARP WireGuard nor Proton can run inside it (Proton picks Stealth as its protocol instead). The desktop names the entry with a prefix on the connection settings, such as `masque>auto/udp/default` for `connect riseup`, `masque>endpoint/wireguard/default` for `connect proton`, or `stealth>endpoint/masque/default` for `connect warp`.

1. The desktop resolves the exit's servers, then asks the service for `masque-layer <addresses>` (or opens a Proton guest Stealth layer for them).
2. The service starts the MASQUE transport on a second adapter (`mustela1`, or `MustelaVPN-Entry` on Windows) that routes only those addresses and the Cloudflare egress probe: policy rules at priority 11026 (table 42426) on Linux, host routes on Windows. It verifies the layer with the WARP egress probe. The transport's QUIC socket carries the service's routing mark, 42427.
3. The exit then connects as usual on `mustela0` and takes the default route. Its connection to the server leaves through the entry layer. OpenVPN adds `mssfix 1200` to fit the entry's MTU. A WireGuard exit's own rules (priority 11027) come after the layer's, so its packets to its server take the layer too.
4. With the kill switch on, the firewall admits both adapters and only the entry layer's server directly (`arm <tunnel> layer ...`).

Stopping the exit stops its entry layer too, and DNS follows the exit's session. The service starts a Proton Stealth entry with `wireguard-layer proton <addresses>`.
