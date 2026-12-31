# Mustela VPN architecture

Mustela VPN is a desktop app and a privileged service, both Rust. Nearly all logic is in the `core/` crate, which both executables use. The only C++ is the small OpenVPN 3 Core adapter in `service/openvpn3.cpp`, and its Android counterpart `android/native/openvpn/client.cpp`.

```
mustela (egui desktop, user)  ──mustela_core::invoke()──>  core (Rust, in-process)
                                                       │ control::request(...)
                                                       ▼
mustela-service (root / LocalSystem)  <── Unix socket (Linux) or named pipe (Windows)
   │ routing_service::serve: firewall, routes, DNS forwarder, tunnels
   ├─ GotaTun (WireGuard: WARP, Proton, Windscribe) core/src/gota.rs
   │    └─ over TLS for Proton Stealth           core/src/proton/stealth.rs
   ├─ CONNECT-IP over QUIC (WARP MASQUE)        core/src/connect_ip/, masque.rs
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
| `core/src/lib.rs` | The module map, shared constants and small checks, and `run_service` (the service's modes) |
| `core/src/desktop.rs` | `invoke`, the desktop's one entry point, and its actions: connect, disconnect, status, updates |
| `core/src/runner.rs` | Runs system programs from fixed paths, with a timeout and an output limit |
| `core/src/routing_service.rs` | The service loop: accepts requests and owns DNS and tunnel state |
| `core/src/control.rs` | The request channel between desktop and service: sending requests, the service's listener, and which module handles each request |
| `core/src/kill_switch.rs` | The firewall rules (nftables, or WFP on Windows) and the kill switch states |
| `core/src/dns/`, `dns_setup.rs` | Local DNS forwarder and its encrypted upstreams (DoH3, DoH2, DoQ) |
| `core/src/riseup.rs`, `riseup_servers/pem.rs`, `openvpn.rs` | Riseup gateway discovery, credential checks (pure Rust, no OpenSSL) and the OpenVPN lifecycle |
| `core/src/vpngate.rs` | VPN Gate server list. The service downloads it and builds each OpenVPN profile from checked fields only. A connect asks up to 48 servers at once with OpenVPN's opening packet (through the entry layer when there is one) and tries only those that answer, as many are dead or full |
| `core/src/layer.rs` | Layered VPN ("Route through"): a Warp MASQUE or Proton Stealth entry layer on its own adapter that carries only the exit VPN's connection |
| `core/src/tailnet.rs`, `tailnet_link.rs`, `core/tailscale/` | Tailscale through the VPN (see "Tailscale") |
| `core/src/auto/fastest.rs` | Automatic region: times TCP handshakes to a shortlist of servers and picks the fastest, or the nearest by time zone when it can't measure |
| `core/src/auto/` | The Automatic provider: compares every provider's protocols on its fastest server and picks the provider, region and protocol |
| `core/src/auto/udp_probe.rs` | Times UDP protocols with a packet the server answers without credentials: QUIC Version Negotiation (MASQUE), OpenVPN hard reset (OpenVPN UDP) |
| `core/src/auto/handshake_probe.rs`, `auto/masque_speed.rs`, `auto/tunnel_speed.rs`, `auto/openvpn_speed.rs` | Automatic's in-process tests, run by the service on every comparison with nothing cached: a real WireGuard handshake (WARP, and Proton over UDP and inside TLS) or MASQUE tunnel open, or an OpenVPN 3 connection (Riseup), each followed by a short download (0.3 to 0.8 s, until TCP stops speeding up) through that tunnel with a userspace TCP/IP stack (smoltcp + rustls) behind a GotaTun device, the MASQUE tunnel or OpenVPN 3, with no adapter. TCP and TLS are set up in parallel; only the downloads take turns, so they do not share the line. A file is asked for before its turn, with a small TCP window that holds it at the server until then (`auto/held_window.rs`), so it flows at once. Proton's tunnels first sign in to the server's local agent, as a connect does: a server drops the traffic of a key that is new to it. Both share one key, and a server answers only the tunnel that shook hands last, so Stealth is tried right after WireGuard on the same server, without a second sign-in when WireGuard's download worked: its TLS connection opens beside WireGuard's test, which gets the line before others that wait. (On two servers at once, Proton then ignored some of the connects that followed.) Each tunnel connects to both speed servers (Cloudflare, CacheFly) at once and asks the second as soon as the first refuses or stalls for 0.5 s. OpenVPN 3 gets a tun that only passes packets to and from the stack (`service/openvpn3_speed.hpp`, which the desktop service and Android both compile; `packaging/cmake/OpenVPN3SpeedTun.cmake` adds the hook for it), so Riseup is tested beside the others on every platform, with the kill switch on too. Riseup's TCP is tested only when UDP showed no speed. Windscribe's tunnel is tested from `windscribe.rs`, which holds its account |
| `core/src/warp.rs`, `wireguard.rs`, `gota.rs`, `masque.rs` | Cloudflare WARP setup, WireGuard profiles, and the WireGuard and MASQUE tunnels. WARP keys change daily; the next one is registered in the background after a disconnect (`warp::register_ahead`), so a connect does not wait for Tor |
| `core/src/fair_queue.rs`, `proton/paced.rs` | The upload backlog of the tunnels that run over TCP (MASQUE over HTTP/2, Proton Stealth), for desktop and Android. Flows take turns, so a game's or a call's packets pass an upload. Stealth's waits in front of WireGuard, where flows can still be told apart |
| `core/src/wireguard_watch.rs` | WireGuard's handshakes, at connect and after, for desktop and Android. When the server stops answering (25 s, or 3 s for the first packet after a quiet spell) or Android reports another network, it handshakes again from a new socket on each of the provider's ports, as a network may block the one in use. A server can also answer WireGuard and drop all traffic, as Proton does to a key it holds back: when no data from the internet comes out of the tunnel for 10 s though traffic goes in (an accepted TCP connection does not count, as the server may accept it itself), or when DNS gets no answers, it opens test TLS connections through the tunnel and logs who answered, and if those fail too it handshakes again (with a new Proton sign-in, whose refusal is logged) and asks once more. After three failed rounds, or when still nothing crosses, the app connects anew, to another server; the desktop service first checks that the internet works outside the tunnel, and until then keeps trying with all traffic held in the tunnel |
| `core/src/proton/` | Proton: the API and profiles (`mod.rs`), the cached guest session (`guest.rs`), server choice (`servers.rs`), the local agent sign-in and certificate refresh (`agent.rs`), and Stealth (WireGuard over TLS, TunSafe framing) as GotaTun's outer transport |
| `core/src/design.rs`, `core/src/map.rs` | What both apps are drawn with: the color palettes (dark or light, connected or not), the dotted world map and where each region sits on it |
| `core/src/windscribe.rs` | Windscribe: the hashed (anonymous) account and its captcha, data use, the free server list and port map, and WireGuard profiles (key registration with `WgConfigs/init`, addresses derived from the key as Windscribe's apps do). Requests follow Windscribe's desktop client (fields, order, headers, platform and version) and use `control_http::request_like_curl`, whose TLS handshake (`chrome_tls`, curl profile) copies the curl-on-OpenSSL one Windscribe's apps send, with the certificate checked. The desktop side is `ui/src/app/windscribe.rs` |
| `core/src/control_http/tor.rs`, `control_http/bridges.rs`, `control_http/mod.rs`, `control_http/chrome_tls.rs` | HTTPS for everything the app fetches itself (provider setup, server and region lists, updates). With the Tor setting on, all of it uses Tor, kill switch or not, except Windscribe's API, which refuses it (`refuses_tor`). If Tor has not connected after 10 s, a WebTunnel bridge is tried beside it (`tor::connect`), and the way that worked goes first next time; bridges come from Tor's bridge service through a CDN (`bridges.rs`). Direct requests look hosts up over HTTPS first, then with system DNS. The requests of one registration share a connection, and so a Tor circuit (`session`); another identity never does. Providers are asked the way their own apps ask: Proton, WARP and Riseup with Android's TLS handshake, Windscribe with curl's, and never with Mustela's name |
| `core/src/sys/unix.rs`, `core/src/sys/windows/` | The operating-system layer. Keep platform code here, behind the same function names |
| `ui/src/` | The egui desktop app. `app/` is the window and holds no VPN logic: everything goes through `invoke()`. `app/mod.rs` has the state, `view.rs` what the settings select, `choices.rs` changing them, `connection.rs` connecting and its fallbacks, `updates.rs` app updates, `window.rs` the window, tray and timers, `title_bar.rs` its own title bar (no system one), `pager.rs` the tabs and sliding between them, `pages.rs` what each tab shows, `map.rs` the Region screen, `tailscale.rs` the Tailscale screen, and `dialogs.rs` the prompts and the log. `burrow.rs` draws the ferret burrows behind it all and their pulses, `widgets.rs` and `theme.rs` the controls, `tray.rs` the tray icon, `wake.rs` wakes the app from background threads, `platform.rs` login items and updates, `smoke.rs` the headless `--smoke-test` |
| `core/src/openvpn3_client.rs`, `service/openvpn3.cpp` | The `--openvpn3-client` process. Rust reads the profile, handles stopping (standard input closed, or SIGTERM on Linux) and writes the ready file; the C++ file, shared by both platforms, only drives OpenVPN 3 Core and reports the tunnel |
| `core/src/connect_ip/` | WARP MASQUE: HTTP/3 CONNECT-IP (RFC 9484) on quinn, with the client certificate, key pinning and datagram framing |
| `core/src/route_guard.rs` | Linux: a policy rule (priority 11028, table 42425) that keeps OpenVPN and MASQUE traffic in the tunnel when a network's DHCP server pushes more specific routes (TunnelVision). Private addresses still follow the main table. OpenVPN's own marked packets are refused rather than sent into its tunnel, where the kernel offload would loop until the system crashed. Rules at priority 11029 refuse packets from a WireGuard or MASQUE tunnel's IPv6 addresses once it has closed, because open connections send their data again; the last eight addresses are kept |
| `core/src/firewall_watch.rs` | Linux: puts the kill switch and the IPv6 block back when another program removes them, as `nft flush ruleset` does |
| `core/src/nft.rs` | Linux: applies those rules. It loads their kernel modules at service start, because a system update can delete them, and uses stricter rules if one is missing |
| `core/src/mtu.rs` | Linux: lets a full WARP tunnel (WireGuard or MASQUE) use packets above 1280 bytes once a full-size echo crosses it. The device starts large while the routes hold traffic at 1280, so nothing waits on the probe |
| `core/src/sys/service.rs`, `sys/windows/service.rs` | Installing and removing the app and the service together: `mustela-service --install-service` and `--uninstall-service`. On Linux it installs the copy it is run from, so a new version always brings its own installer. It checks every path first, keeps the state, and puts the previous version back if the new one doesn't start |
| `core/src/sys/app_group.rs`, `sys/unix.rs`, `sys/windows/ipc.rs` | Who may use the service: only the installed app. On Linux by the app file's own group, on Windows by the caller's program path. [INSTALL.md](INSTALL.md#who-may-use-the-service) says what that does and doesn't stop |
| `core/src/store.rs` | What the app remembers between runs (settings, which Riseup servers worked), kept by the service in `state/app/`, so no other program can change it. Android keeps it in the app's private storage |
| `ui/src/diagnostics.rs` | The app's log: the last 256 KB in memory, and `mustela.log` in the home folder only when the user turns that on |
| `packaging/` | CMake modules (`OpenVPN3*.cmake` for the C++ library, `Rust.cmake` for Cargo), the systemd unit, the Linux package (`package.sh`) and uninstaller (`uninstall.sh`: what the app left in the home folder, and the installation when it is too broken to remove itself), and the Inno Setup installer. `OpenVPN3Revision.cmake` pins OpenVPN 3 for the desktop and Android; GotaTun is pinned in both `Cargo.toml` files |
| `.github/workflows/build.yml` | Builds and releases |

## Android

`android/` is a separate app with the same providers. `android/native` is a Rust crate that includes the core's provider, DNS and HTTPS modules by path (`#[path]` in `android/native/src/lib.rs`) and replaces the service, firewall and system layer with Android's `VpnService`:

```
MainActivity / MustelaVpnService (Kotlin)  ──JNI──>  libmustela.so (android/native, Rust + OpenVPN 3)
        ▲ establishTunnel, blockTraffic, protect          ├─ GotaTun (WARP, Proton)     src/wireguard.rs
        └──────────────────────────────────────────────── ├─ OpenVPN 3 TunBuilder       openvpn/client.cpp, src/openvpn.rs
                                                          ├─ MASQUE (CONNECT-IP)        core connect_ip/, src/masque.rs
                                                          └─ tunnel DNS (UDP and TCP)   core dns/, src/tunnel_dns.rs, src/tcp_dns.rs
```

| Path | What it does |
|---|---|
| `android/native/src/controller.rs` | Connect, disconnect, status and setup requests; the Android form of `change()` in `core/src/desktop.rs` |
| `android/native/src/tun.rs` | The VPN interface. Android's **Block connections without VPN** is the kill switch, which the Settings page shows and opens. The app's own one, from 1.18.1 and older, stays on for whoever had it on until they switch: closing the interface then puts a blocking one in its place first (`oldKillSwitch` in `Settings.kt`) |
| `android/native/src/tailnet_link.rs` | Tailscale on the VPN interface: takes the packets for Tailscale's addresses that the engines read from it, and writes back the answers (see "Tailscale") |
| `android/native/src/bridge.rs` | JNI: the natives on `net.mustela.vpn.Native` and the calls back into the service |
| `android/native/CMakeLists.txt` | Builds OpenVPN 3 (on the core's AWS-LC, as on the desktop) and the Rust library for one ABI; Gradle runs it |
| `android/app/` | The Kotlin service (`MustelaVpnService.kt`), `Updater.kt`, which installs new releases, and the screen: `MainActivity.kt` holds the pages and what they do, `Pager.kt` slides between them, `RegionScreen.kt` is the map with its springy list (`BounceScroll.kt`), `Burrow.kt` the background, `PopOut.kt` the menus, `Dialogs.kt` the prompts, `Widgets.kt` the controls, and `Theme.kt` reads the colors from `core/src/design.rs` |

### What the two apps share

Both apps build the same files from `core/src/`: a fix there reaches the desktop and Android in one change. Android's own code is only what a phone does differently: the `VpnService` interface instead of a service and firewall, `protect()` instead of routing marks, and DNS answered inside the tunnel instead of a local forwarder.

| Shared module (`core/src/`) | What both apps get from it | Android's own part |
|---|---|---|
| `riseup_servers/directory.rs`, `riseup_servers/pem.rs`, `riseup_servers/state.rs` | Riseup gateway list, credential checks, the cached directory with stale-while-revalidate, location, DNS verdicts, endpoint ranking and the remembered gateway | `src/riseup.rs`: which data directory, and the profile header |
| `openvpn_profile.rs` | The OpenVPN profile's credential block and `remote` lines | `src/openvpn.rs`: OpenVPN 3's TunBuilder on `VpnService` |
| `auto/fastest.rs` | Server timing (TCP handshakes) and the nearest-by-time-zone fallback | `sys::probe_socket` protects each probe from the tunnel |
| `wireguard_profile.rs` | Profile validation, parsing (`parse`, `dns`), the Cloudflare trace reader and egress check | `src/wireguard.rs`: GotaTun on the VPN interface, MTU capped at 1500 |
| `connect_ip/` | WARP MASQUE: CONNECT-IP over HTTP/3 or HTTP/2, opening it (QUIC first, TCP after a head start), and carrying packets and reconnecting | `src/masque.rs`: the `exempt` hook is `protect()`, and `App` is the session's `Host` |
| `dns/` | The encrypted DNS `Forwarder` (DoH3, DoH2, DoQ), server choice, health and refusal retries | `src/tunnel_dns.rs`, `tcp_dns.rs`: answering the tunnel's own resolver address |
| `windscribe.rs`, `proton/`, `vpngate.rs` | Windscribe's hashed account, captcha and WireGuard profiles; Proton's guest sign-in, server choice and local-agent sign-in; VPN Gate's list, checks, server choice and failure memory | `src/controller.rs` connects them; `src/vpngate_connect.rs` connects a listed VPN Gate server through OpenVPN 3, under Automatic through `src/masque_entry.rs`: a Warp MASQUE tunnel in process that OpenVPN reaches at a loopback port |
| `connect_options.rs`, `service_api.rs`, `md5.rs` | The connect request's form and DNS-failure advice; what the service answers about providers (account, region lists, timings), which the desktop serves over its socket and Android calls in its own process (`src/control.rs`); Windscribe's request hash | none |
| `switches.rs` | The on/off settings (id, name, note, default) of the Settings page and of a provider's page; both apps draw and save them from it (request `switches`), so a new setting is one entry here plus the code that acts on it | `Settings.kt` and `MainActivity.switched`: saving them and what turning one on does |
| `providers.rs` | The provider and DNS cards (names, tags, notes, privacy links), their protocol menus (request `providers`), the transport each choice starts with (`first_transport`) and the Home line (`connected_summary`, and `route_summary` for what a connect would use); both UIs draw from it, so a new protocol or wording is one edit here | none |
| `release.rs`, `signing.rs` | Finding, downloading and checking a release (Mustela's signature) | `Updater.kt`: installing it |
| `setup_hops.rs`, `setup_tunnel.rs`, `tunnel_stream.rs` | How Windscribe's account calls avoid the user's address: the hops (WARP MASQUE, then Proton Stealth servers) and their order, shared by the desktop service (`setup_route.rs`) and Android (`android/native/src/setup_route.rs`). An in-process tunnel carries the one HTTPS exchange over a userspace TCP/IP stack (`tunnel_stream.rs`, a `DuplexStream` per connection) with no VPN interface; only the desktop's Proton Stealth hop is a real entry layer | none |
| `auto/` | Automatic: compares every provider's protocols afresh on every connect, remembering nothing, with in-process tunnels and download bursts. Android runs it in `controller.rs` (`start_auto`), with the network id from the app (`network` request) | none |
| `tailnet.rs`, `packet.rs` | Tailscale: signing in, the options, names, and address translation of its packets | `src/tailnet_link.rs` and `TailscaleScreen.kt`; the desktop's are `core/src/tailnet_link.rs` and `ui/src/app/tailscale.rs` |
| `fallback.rs` | `next(&Failure)`: what to try after a failed connect (Riseup TCP, Proton Stealth or another server, Windscribe another server, WARP MASQUE); the desktop and `android/native/src/controller.rs` both ask it | none |
| `warp.rs`, `control_http/`, `json.rs`, `user.rs`, `attempt.rs` | WARP registration, the app's own HTTPS (with Tor), JSON, settings files, connect attempts | none |

Shared modules reach the system only through `crate::sys::...` and `crate::diagnostic`: each crate supplies its own `sys` (`core/src/sys/` on the desktop, `android/native/src/sys.rs` on Android) with the same function names. When a shared module needs a new system call, add it to both, with a no-op where a platform has nothing to do. Small shims (`android/native/src/routing_service.rs`, `gota.rs`, `control.rs`, and the `chrome_tls`, `layer` and `stealth` stubs in `lib.rs`) stand in for desktop modules that shared code names.

### Adding a provider feature for both apps

1. Write the provider's logic in `core/` as a function that returns data (a profile, a list, a JSON reply), and give a service-side request a handler in `core/src/service_api.rs` when the desktop reaches it through the service. Keep process, firewall and tunnel steps out of it: those go in `lib.rs` (desktop) and `android/native/src/controller.rs` (Android).
2. Include the module in `android/native/src/lib.rs`. If it names a desktop-only module, add a small shim there rather than a `#[cfg]` in the shared file.
3. Add the connect arm in `controller.rs` and the same action names the desktop UI sends, then the Kotlin screen. CI compiles the arm64 APK only. To exercise the app, build the x86_64 APK (see [INSTALL.md](INSTALL.md#android)) and run `.github/scripts/android-emulator-test.sh APK OUTPUT_DIR` with an emulator running.

## Rules of thumb

- Put new logic in Rust in `core/`, not in `ui/`. The interface only shows state and calls actions.
- Platform differences belong in `core/src/sys/`. Shared modules call `crate::sys::...` and stay free of `#[cfg]` where possible.
- The app starts with `mustela_core::start_app()`, before any thread or library: it gives up the app group and cleans the environment. Nothing may run before it.
- The service trusts nothing from the desktop: every request is parsed and validated in `control.rs`, `kill_switch.rs` or the module it is handed to. No request carries a WireGuard profile: the service saves only those it registered itself.
- CI builds Linux, Windows and Android. Pull requests limited to Markdown, `tests/` or the emulator test script skip the workflow. Run tests locally before merging.
- After a CMake build, test Riseup's speed test against a real OpenVPN server on this computer (Linux, needs `openvpn`): build the core's tests with `MUSTELA_OPENVPN3_TEST_LINK=<build>/openvpn3-link-Release.txt cargo test --lib --no-run`, then run the printed program as root with `unshare --net sh -c 'ip link set lo up; <program> --ignored --nocapture without_an_adapter'`.
- Releases come from `main`. CI publishes the Linux package, the Windows installer and the arm64 APK together.
- A change to a shared core module affects the Android app too: run `cargo test --manifest-path android/native/Cargo.toml` as well.
- Before copying logic into `android/native`, check whether it can move into a shared module instead. Keep only what differs on a phone in `android/native/src/`.

## Updates

- The desktop checks the latest release (`check_updates`) every 6 hours and, with Auto update on, downloads it, installs it and restarts into it with no prompt. It never cuts a connection: a found release waits (`readyUpdate` in settings) until the VPN is off, or goes just before the next Auto connect, which the restarted app then makes. The Updates button installs a waiting release at once and connects again after.
- On Windows the desktop sends the same `service-update vX.Y.Z` as on Linux. The service downloads and checks the Inno Setup installer and runs it as LocalSystem with `/OWNER=<SID>`, so Windows shows no administrator prompt. The installer replaces both executables. A copy of the desktop in its data folder (`--finish-update`) waits for the new service and starts the new desktop as the user.
- On Linux the service updates the app and itself: the desktop sends `service-update vX.Y.Z`, the service downloads `MustelaVPN-vX.Y.Z-linux-x64.tar.gz` from the release, checks its signature, unpacks it in `state/update`, and starts the new `mustela-service --install-service` as a transient systemd unit (`mustela-service-update`). Only newer releases are accepted. The desktop waits for the new service and restarts into the new app. If any of that fails, the old version stays and the desktop says why.
- On Android (`Updater.kt`) a job looks for a release every 6 hours, but only while the phone is idle, and installs it at once, since Android stops the app for an update and cannot reopen its screen. `BootReceiver` then brings the VPN back. Android 12 and later install it without asking. Older versions, and a phone that still uses the app's old kill switch (whose block would lift during the update), get a notification that opens Android's question. The button in Settings checks and installs right away. A release that Android refused (`failedUpdate`) is left to that button.
- The service, the Android app and the website's install scripts install only files that a Mustela release key signed (`core/src/signing.rs`, `release.rs`). The signature covers the file's name, so its version, and its SHA-256. `releases/latest/download/SIGNATURES` also tells which release is the latest, without GitHub's API, whose hourly limit a VPN's shared address often reaches. Until a release is signed, update checks fail with HTTP 404. The private key is never on GitHub, so someone who takes over the repository cannot push an update. A release without a valid `SIGNATURES` asset is not installed.
- Signing a release: after CI has published it, download its files with `gh release download`, compare them with the CI run's own files, run `cargo run -p mustela-core --example release-sign -- sign KEY FILES... > SIGNATURES`, and add that file with `gh release upload`. `KEYS` holds two public keys, the one in use and an offline spare. The install scripts hold a copy of them. If the first is lost, sign with the spare and ship a new pair in that release.
- To exercise the service update path manually, use a disposable systemd machine and run `mustela-service --apply-service-update <package>` inside the unit’s sandbox.

## Automatic provider

Automatic is the first provider and the default. Its page has only VPN region (countries any provider serves) and VPN protocol. On every connect the desktop asks `auto_pick <region> <protocol>`: the core times each provider's best server at once (`fastest::best`) and makes one offer per protocol, each timed the way it travels: TCP protocols by the TCP handshake, MASQUE by a QUIC Version Negotiation from Cloudflare, OpenVPN UDP by an OpenVPN hard reset to the server's UDP port (`udp_probe`). WireGuard cannot be probed without a key, so it takes the server's TCP round trip and counts as measured only when some UDP probe answered. VPN Gate is never compared: its volunteer servers take seconds to connect and often fail. Its countries are in the region menu though, and one that no compared provider lists connects through VPN Gate inside Warp MASQUE (`without_offers`). If a provider's list can't be read, that is an error rather than a reason to use VPN Gate. Offers are compared by round trip × measured speed only: no provider or protocol is marked down, and a server's reported load only picks among its own provider's servers. Nothing is remembered between connects: no cached speeds, round trips or failure history, and no background comparison while disconnected. The speed is the download's once two windows of 0.15 to 0.3 s are about equal (`tunnel_speed::Meter`), not its whole average, which mostly shows TCP's slow start. With the kill switch on, the speed servers are reached at fixed addresses, as a lookup would go over Tor. It multiplies a tunnel's cost by how far it fell short of the fastest one timed now, and a tunnel with no measured speed counts as the slowest timed. A protocol that fails is sent back as `skip=provider:protocol` (a failed setup skips the whole provider) and the rest are compared again, up to four tries per connect. The protocol choice "stealth" (Stealth / MASQUE) covers Proton Stealth and WARP MASQUE. WARP is timed at its anycast entries and left out when a country is chosen. Windscribe needs a signed-in account with data left. A missing account, or one out of data, is made anew during the comparison, which waits up to 5 s and then tests it on that same connect; one that takes longer is finished in the background for the next (`windscribe::prepare_later`), through a WARP MASQUE tunnel in process with a device used only for it, the one registered ahead when there is one (`setup_tunnel::alone`), so it cannot disturb a connect. Only a comparison starts that, never opening the app. If Windscribe wants a captcha, Automatic goes on without Windscribe and never shows it; only choosing Windscribe does. Unless one is solved there, Automatic asks for no account for a day, restarts included (state file `captcha`). An account over a day old is replaced only by a connect to Windscribe with Daily Accounts on. A sign-up's hash is saved before it is sent (`unconfirmed`), so a try after a lost reply signs in to that account instead of making a second one. When its data runs out while connected, the desktop disconnects and compares again without it. Proton is compared only once a guest session is warm; `auto_regions` starts one in the background.

## Layered VPN

Every provider's page has the same rows: VPN region (where the provider has regions), VPN protocol (Automatic by default) and Route through (Direct by default; VPN Gate defaults to Warp MASQUE). Automatic may fall back to another transport (Riseup UDP to TCP, WARP WireGuard to MASQUE, Proton WireGuard to Stealth), but only on a Direct connection: a routed one keeps to UDP, since TCP inside the entry layer adds nothing but TCP-over-TCP.

Route through runs the exit VPN inside an entry layer. **Warp MASQUE** carries Riseup, VPN Gate or Proton. **Proton Stealth** carries Riseup, VPN Gate or WARP over MASQUE; it runs on the WireGuard engine, which carries one tunnel at a time, so neither WARP WireGuard nor Proton can run inside it (Proton picks Stealth as its protocol instead). The desktop names the entry with a prefix on the connection settings, such as `masque>auto/udp/default` for `connect riseup`, `masque>endpoint/wireguard/default` for `connect proton`, or `stealth>endpoint/masque/default` for `connect warp`.

1. The desktop resolves the exit's servers, then asks the service for `masque-layer <addresses>` (or opens a Proton guest Stealth layer for them).
2. The service starts the MASQUE transport on a second adapter (`mustela1`, or `MustelaVPN-Entry` on Windows) that routes only those addresses and the Cloudflare egress probe: policy rules at priority 11026 (table 42426) on Linux, host routes on Windows. It verifies the layer with the WARP egress probe. The transport's QUIC socket carries the service's routing mark, 42427.
3. The exit then connects as usual on `mustela0` and takes the default route. Its connection to the server leaves through the entry layer. OpenVPN's adapter uses an MTU of 1220 to fit the entry's 1280. A WireGuard exit's own rules (priority 11027) come after the layer's, so its packets to its server take the layer too.
4. With the kill switch on, the firewall admits both adapters and only the entry layer's server directly (`arm <tunnel> layer ...`).

Stopping the exit stops its entry layer too, and DNS follows the exit's session. The service starts a Proton Stealth entry with `wireguard-layer proton <addresses>`.

## Tailscale

`core/src/tailnet.rs` runs Tailscale's own Rust client (`ts_runtime`) for both apps. Its sockets are ordinary ones, so they follow the default route into the VPN, and it runs only while a tunnel is up. It also checks and keeps the options of the Tailscale page. Four crates of the client are replaced through `[patch.crates-io]` in both `Cargo.toml` files; their versions must equal the ones `ts_runtime` asks for (a test checks this):

- `core/tailscale/pipe/` stands in for its TCP/IP stack: two queues of whole packets, as the system's own stack does the rest.
- `core/tailscale/netmon/` stands in for its network monitor and reports nothing, so the computer's local addresses never reach the Tailscale server.
- `core/tailscale/tls/` stands in for its TLS setup and sends small packets at once (`TCP_NODELAY`). The original holds them until the relay confirms the packet before, up to a round trip.
- `core/tailscale/runtime/` is `ts_runtime` itself with fixes in `path_discoverer.rs`, marked "Mustela:". A direct path is used as soon as it answers (originally about 5 seconds later) and given up for the relay within 5 to 10 seconds once it stops answering (originally never). The log says when a direct path comes or goes. To update it, follow its `Cargo.toml`.

`tailnet_link.rs` is each app's way for the packets. The desktop's runs in the service, on an adapter of its own:

- **Adapter**: `mustela-ts`, or `MustelaVPN-Tailscale` on Windows, with an MTU of 1200. It exists only while Tailscale runs. The kill switch lets it through.
- **Routes**: 100.64.0.0/10 and the user's home networks. On Linux, policy rules at priority 11025 (table 42424), ahead of the tunnels' own (11026 to 11028), and only for packets without a mark, so the tunnels' own packets are never taken.
- **Start and stop**: the service loop compares the tunnel in use with the one Tailscale runs over (`sync`). It starts Tailscale only once the tunnel's DNS works, and stops it before that DNS changes, so its lookups never reach the network's own server. Every request that stops a tunnel stops Tailscale first (`hold`), so it never falls back to the open network. WireGuard then removes its adapter before its routes, so no old connection goes on outside it. When a tunnel dies by itself, the loop sees it within about a second.
- **Names**: the encrypted DNS forwarder answers the network's device names itself.
- **State**: keys, options and the switches are in `/usr/local/mustela/state/tailscale/`, readable by the service only. The desktop changes them with the `tailscale` request and never reads them; an auth key is used once and not logged.
