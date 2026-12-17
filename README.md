<p align="center">
  <img src="ui/assets/mustela.png" width="92" height="92" alt="Mustela VPN ferret">
</p>
<h1 align="center">Mustela VPN</h1>
<p align="center">An open-source VPN client for Linux and Windows with encrypted DNS and a system-wide kill switch.</p>
<p align="center"><a href="../../releases">Downloads</a> · <a href="#choose-a-vpn">VPN providers</a> · <a href="#dns-and-traffic-protection">DNS and traffic protection</a></p>

## Choose a VPN

| Provider | Transport | Setup |
| --- | --- | --- |
| Riseup VPN | OpenVPN UDP or TCP | Connect with **Automatic**, or choose a region from Riseup’s live directory. Mustela VPN renews its own certificate when needed. |
| Cloudflare WARP | WireGuard or experimental MASQUE | Choose a transport and accept the enrollment prompt. Each transport uses its own credentials. |
| Proton VPN | WireGuard | Download a dual-stack Linux WireGuard profile from your Proton account and import it in **VPN Settings**. |

## Install on Linux

### AppImage

Download the prebuilt x86-64 AppImage from [GitHub Releases](../../releases), mark it executable, and open it. Approve the desktop authorization prompt to install the system service bundled in the AppImage. The AppImage stays where you saved it. CachyOS Package Installer or your preferred desktop integration tool can register and manage it.

```sh
chmod +x MustelaVPN-v1.0.2-x86_64.AppImage
./MustelaVPN-v1.0.2-x86_64.AppImage
```

The desktop setup uses Polkit and a running authentication agent. A terminal alternative is to run the AppImage with `--install`. The service installer can run offline. The host needs systemd 252 or newer, systemd-resolved, nftables, iproute2, iputils, and curl. With FUSE, the desktop runs from a private disk cache and releases the AppImage mount after launch. If FUSE is unavailable, run with `APPIMAGE_EXTRACT_AND_RUN=1`.

### Build from source

On CachyOS or Arch, run these commands from the source directory.

```sh
sudo pacman -S --needed base-devel rust go cmake pkgconf qt6-base curl openssl asio jsoncpp libnl nftables iproute2 iputils
./install.sh
```

Run the installer as your desktop user. It builds Mustela VPN, asks for administrator access to install `mustela.service`, and adds a launcher to your application menu. The desktop app runs as your user. The headless `mustela-service` executable lives in the root-owned `/usr/local/mustela` directory. The service authorizes privileged requests from the installing account.

For other distributions, use systemd 252 or newer with `systemd-resolved` running. The source build needs CMake 3.20+, a C++20 compiler, Qt Widgets 6.4+, Rust 1.95+, Go 1.26.3+ with cgo, standalone Asio, OpenSSL 3 or 4, JsonCpp, libnl-genl, and `patch`. Runtime networking uses nftables, iproute2, iputils, and curl for VPN egress checks.

## Install on Windows

Windows 10 version 2004 or later and Windows 11, x64. The Windows build supports **Riseup** (OpenVPN UDP or TCP), **Cloudflare WARP** over WireGuard or MASQUE, and **Proton VPN**, with encrypted DNS and the kill switch. Riseup on Windows runs OpenVPN 3 Core over Wintun without the Linux kernel offload.

Run the installer from the `windows` build job as the account that will use Mustela VPN. It installs Mustela VPN in `C:\Program Files\Mustela VPN`, registers the `Mustela VPN` Windows service, and authorizes the account that ran Setup. To authorize a different account, run `"C:\Program Files\Mustela VPN\mustela-service.exe" --install-service DOMAIN\user` from an administrator prompt. The CI installer is unsigned. Sign `mustela.exe` and `mustela-service.exe` with your certificate before building the installer for others.

How the Windows build maps the Linux design:

| Linux | Windows |
| --- | --- |
| TUN device `mustela0` | Wintun adapter `Mustela VPN` (signed `wintun.dll` next to the executable) |
| fwmark policy routing | Half-default routes on the adapter, plus a host route that keeps the VPN endpoint on the physical network |
| nftables kill switch | Windows Filtering Platform filters in a Mustela VPN sublayer, replaced in one transaction |
| nftables Riseup IPv6 guard | Filters in a dynamic firewall session that block non-loopback IPv6 until Riseup stops |
| Go MASQUE archive linked into the service | `mustela-transport.dll`, built with cgo and MinGW-w64, loaded by the service from its own folder |
| OpenVPN 3 with the Linux `ovpn` driver | OpenVPN 3 Core on a Wintun adapter that the service creates; the client sets its routes with `netsh` |
| systemd-resolved `~.` domain | DNS servers on the tunnel adapter, and a filter that blocks port 53 outside the tunnel while connected |
| systemd unit as root | Windows service running as LocalSystem |
| Unix socket with `SO_PEERCRED` | Named pipe; the service checks the caller's user SID and the desktop checks that the server runs as LocalSystem |
| `/run`, `/usr/local/mustela` | `%ProgramData%\MustelaVPN`, writable only by SYSTEM and administrators |
| `~/.local/share/mustela` | `%LOCALAPPDATA%\MustelaVPN` |

Service logs go to `%ProgramData%\MustelaVPN\service.log`. The desktop log is `%LOCALAPPDATA%\MustelaVPN\app.log`. Kill switch filters are not persistent across reboots: the service re-applies the saved kill switch when it starts at boot.

To build from source, install Visual Studio 2022 with C++, Rust 1.95+, Go, MinGW-w64 gcc (for cgo), CMake 3.20+, Qt 6.4+ for MSVC and vcpkg. Install OpenVPN 3's dependencies with `vcpkg install asio jsoncpp openssl tap-windows6 --triplet x64-windows-static-md`, then run `cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static-md` and `cmake --build build --config Release`. See the `windows` job in `.github/workflows/build.yml` for staging `wintun.dll`, `windeployqt` and the Inno Setup installer in `packaging/windows`.

### Update or uninstall

On Linux, **Check for updates** verifies the new AppImage and replaces the running AppImage at its existing path. When running a source build, choose where to save the AppImage. Automatic checks are on by default. You can also update through your package manager. Reopen the updated AppImage to approve installation of its bundled system service.

Update checks and downloads use the VPN when connected. While disconnected with the kill switch enabled, the service uses a scoped direct HTTPS exception.

On Windows, Mustela VPN asks before each update, then verifies the downloaded installer’s SHA-256 digest and runs it. Source developers can use the dependency update options in `./install.sh --help`.

Run the AppImage with `--uninstall`, or run `bash uninstall.sh` from the source tree. Uninstallation closes Mustela VPN, stops the service, restores system DNS and firewall settings, and removes app data. Add `--audit` to audit its installation paths. For a package-managed AppImage, remove the AppImage and its desktop entry using that same package manager. For a standalone download, pass `--uninstall --remove-appimage` to delete the original file too.

### Linux storage

| Directory | Contents |
| --- | --- |
| `$XDG_DATA_HOME/mustela` (usually `~/.local/share/mustela`) | Desktop settings, logs, public provider cache and the extracted AppImage cache |
| `/usr/local/mustela` | Service executable, libraries and unit. The root-only `state/` directory holds WARP WireGuard and MASQUE identities, Proton profiles, Riseup credentials, Tor state and firewall preferences. |

systemd links to the service unit. Sockets, status and the active DNS configuration live under `/run` until reboot.

## Install on Android

Android 10 or later. The Android app supports **Riseup** (OpenVPN UDP or TCP), **Cloudflare WARP** over WireGuard or MASQUE, and **Proton VPN** (import a WireGuard profile from your Proton account), with encrypted DNS (Quad9 or AdGuard over DoH3 or DoQ, with HTTP/2 fallback), the kill switch and Tor for setup requests. It uses the same Rust, Go and OpenVPN 3 code as the desktop, inside Android's VPN service.

Install the APK from the `android` build job (`android-apk` artifact): `MustelaVPN-android-arm64.apk` for phones, `MustelaVPN-android-x86_64.apk` for x86_64 emulators. Without a release key, CI signs it with a debug key that it keeps between runs, so test builds install over each other. To sign with your own key, set `MUSTELA_KEYSTORE`, `MUSTELA_KEYSTORE_PASSWORD`, `MUSTELA_KEY_ALIAS` and `MUSTELA_KEY_PASSWORD` for a local build, or add the keystore as base64 in the `MUSTELA_KEYSTORE_BASE64` repository secret, with the other three as secrets, for CI. Keep that key: Android only installs updates signed with the same key.

How the Android app maps the desktop design:

| Desktop | Android |
| --- | --- |
| Privileged service | The app's `VpnService`; no root needed |
| Firewall kill switch | While no tunnel is up, the app keeps a VPN interface that takes every route and forwards nothing. Tunnels hand over to it without a gap. For protection while the app is not running, turn on **Always-on VPN** and **Block connections without VPN** in Android's VPN settings |
| Socket marks for tunnel and setup traffic | `VpnService.protect()` on the tunnel transports and setup sockets |
| Local DNS forwarder | Android's resolver points at an address inside the tunnel, 198.18.53.53. Its queries are answered in the app, over UDP and TCP, from the same encrypted upstreams, and never leave unencrypted |
| Riseup IPv6 guard | Riseup sessions get no IPv6 address or route, so Android blocks IPv6 for them |
| OpenVPN 3 subprocess with `ovpn` offload | OpenVPN 3 Core in the app, on the VPN interface through its TunBuilder |
| `libmasque.a` | `libmustela_transport.so` (Android has no cgo archive mode) |

To build it yourself, install JDK 17, the Android SDK with NDK 27.2.12479018 and CMake 3.22.1, Rust 1.95+ with the `aarch64-linux-android` target, Go 1.26.3+ and Perl, then run `gradle assembleRelease` in `android/` with Gradle 8.11+. Set `mustela.abis` in `android/gradle.properties` to build other ABIs. The Rust library's tests run on Linux with `cargo test --manifest-path android/native/Cargo.toml`.

## DNS and traffic protection

- **Quad9** with DoH3 and encrypted fallbacks is the default for new installations. **VPN Default** uses the VPN’s resolver. **Quad9** and **AdGuard DNS** support DoH3 and DoQ, with optional encrypted fallbacks to the same provider. Mustela VPN implements both transports in Rust, binds their sockets to the VPN tunnel, and uses systemd-resolved for local caching.
- **Kill switch** blocks ordinary traffic when disconnected, during connection, and after tunnel failure. It also covers LAN and Tailscale traffic. Loopback, DHCP, and the required tunnel endpoints have scoped allowances. While the kill switch is blocking traffic offline, provider registration and Riseup directory and certificate requests use embedded Arti by default. With **Use Tor in app** off, the service makes those requests directly over HTTPS, including the DNS bootstrap. Each mode opens a temporary firewall exception for its own marked sockets. A failed Tor request is reported without a direct retry. VPN handshake traffic still uses the provider endpoint.
- **IPv6** is available on the dual-stack transports. Riseup sessions temporarily block non-loopback IPv6. The guard is removed when the Riseup tunnel stops.

## Troubleshooting

- **Riseup regions** are refreshed from the provider’s directory as needed. Mustela VPN uses the last saved directory if a refresh fails. The available locations depend on the transport you select.
- **Kernel offload** is available for Riseup OpenVPN UDP with the Linux `ovpn` driver, included upstream since Linux 6.16. While connected, run `ip -d link show dev mustela0` and look for `ovpn mode p2p`.
- **Logs** are available from the tray. For the privileged service, run `journalctl -b -u mustela.service --no-pager`.
- **Cloudflare enrollment** uses an undocumented API, so it can break if Cloudflare changes the service.

## Development

```sh
./build.sh --test
./build/mustela
```

`core/` contains the Rust controller, certificate validation, DNS forwarding, and service orchestration. `ui/` contains the Qt application and the embedded OpenVPN adapter. `transport/` contains the Go MASQUE adapter and the Rust engine-version resolver. `packaging/` contains source-build and service-install files.

The desktop runs as your user. Privileged requests use a local socket with kernel-checked peer credentials. Linux CI covers the Rust controller, Qt, isolated network cleanup, and an OpenVPN client/server smoke test. The Arch job checks the native build against Arch’s toolchain and OpenSSL.

### License and upstream projects

Mustela VPN’s original code uses the [MIT License](LICENSE). This project builds and integrates [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3), [Mullvad GotaTun](https://github.com/mullvad/gotatun), and [usque](https://github.com/Diniboy1123/usque). Those projects retain their own license terms. Mustela VPN uses OpenVPN 3 Core’s MPL-2.0 option and keeps its compatibility patches under `packaging/`.
