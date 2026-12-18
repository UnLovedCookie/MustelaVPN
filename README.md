<p align="center">
  <img src="ui/assets/mustela.png" width="92" height="92" alt="Mustela VPN ferret">
</p>
<h1 align="center">Mustela VPN</h1>
<p align="center">An open-source VPN client for Linux and Windows with encrypted DNS, a system-wide kill switch, and no account needed for any provider.</p>
<p align="center"><a href="#quick-install">Quick install</a> · <a href="../../releases">Downloads</a> · <a href="#choose-a-vpn">VPN providers</a> · <a href="#dns-and-traffic-protection">DNS and traffic protection</a></p>

## Choose a VPN

| Provider | Transport | Setup |
| --- | --- | --- |
| Riseup VPN | OpenVPN UDP or TCP | Connect with **Automatic**, or choose a region from Riseup’s live directory. Mustela VPN renews its own certificate when needed. |
| Cloudflare WARP | WireGuard or MASQUE | Choose a transport and accept the enrollment prompt. Each transport uses its own credentials. |
| Proton VPN | WireGuard or Stealth | Connect as a Proton guest with no account, on Proton's free servers. **Stealth** carries WireGuard over TLS, so it looks like ordinary HTTPS to a network filter. You can also import a WireGuard profile from your own Proton account in **VPN Settings**. |
| VPN Gate | OpenVPN UDP or TCP | Choose a region from VPN Gate's live server list. Servers are run by volunteers, not a company, so they are **not private**: the operator can see traffic that is not encrypted end to end, and the VPN Gate project keeps connection logs for 3 months. |

Every provider has the same options: **VPN region**, **VPN protocol** and **Route through**, all **Automatic** or **Direct** by default.

- **Automatic region** picks the fastest server. Mustela VPN times a TCP handshake to a shortlist of servers spread over several countries, weighs it by each provider's load or speed figures, and connects to the best one. When it can't measure (for example while another VPN is in the way), it picks by distance from your time zone.
- **Automatic protocol** starts with the fastest transport and falls back when a network blocks it: Riseup UDP to TCP, WARP WireGuard to MASQUE, and Proton WireGuard to Stealth.
- The **Automatic provider** measures every provider's protocols on your network and connects with the fastest provider, region and protocol. UDP protocols are timed with a packet their servers answer (QUIC for MASQUE, an OpenVPN reset for OpenVPN UDP), so a protocol only wins when it gets through. After connecting with a protocol it hasn't measured on this network for a week, Mustela VPN downloads 10 MB from speed.cloudflare.com through the tunnel and remembers the speed, so a protocol that runs slower here (for example because the network throttles UDP) stops winning. If a protocol fails, the next fastest takes over. Its **Stealth / MASQUE** protocol choice covers both Proton Stealth and Warp MASQUE.

### Layered VPN

**Route through** runs one VPN inside another, for example You → Warp MASQUE → Riseup. The exit server sees the entry's address instead of yours, and the entry sees only the exit VPN's encrypted traffic.

- **Warp MASQUE** can carry Riseup, VPN Gate and Proton VPN. VPN Gate uses it by default, since that is the safe way to use VPN Gate.
- **Proton Stealth** can carry Riseup, VPN Gate and Cloudflare WARP (over MASQUE), so the network sees only TLS to a Proton server.

With **Use Tor in app** on, everything Mustela VPN fetches itself (provider registration, Riseup's and VPN Gate's server lists, and Proton's regions) goes through Tor, whether or not the kill switch is on. Update checks and downloads always go directly to GitHub, because GitHub blocks Tor.

## Quick install

**Linux** (x86-64, run as your desktop user):

```sh
curl -fsSL https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.sh | sh
```

**Windows** (x64, in PowerShell):

```powershell
irm https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.ps1 | iex
```

Both commands download the latest release from [GitHub Releases](../../releases), check it against the release's SHA-256 checksums, and stop without installing anything if a checksum does not match. On Linux, the script asks for your password once to install the system service, saves the AppImage to `~/Applications/MustelaVPN.AppImage` and adds Mustela VPN to your application menu. On Windows, the script runs Setup, which asks for administrator approval, installs the service for your account and opens Mustela VPN.

To install a specific version, pass it to the script: `curl -fsSL https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.sh | sh -s -- --version v1.7.0` on Linux, or set `$env:MUSTELA_VERSION = 'v1.7.0'` before the PowerShell command. Running the command again updates or repairs an existing installation.

## Install on Linux

### AppImage

Download the prebuilt x86-64 AppImage from [GitHub Releases](../../releases), mark it executable, and open it. Approve the desktop authorization prompt to install the system service bundled in the AppImage. The AppImage stays where you saved it. CachyOS Package Installer or your preferred desktop integration tool can register and manage it.

```sh
chmod +x MustelaVPN-v1.7.0-x86_64.AppImage
./MustelaVPN-v1.7.0-x86_64.AppImage
```

The desktop setup uses Polkit and a running authentication agent. A terminal alternative is to run the AppImage with `--install`. The service installer can run offline. The host needs systemd 252 or newer, systemd-resolved, nftables, iproute2, iputils, and curl. With FUSE, the desktop runs from a private disk cache and releases the AppImage mount after launch. If FUSE is unavailable, run with `APPIMAGE_EXTRACT_AND_RUN=1`.

### Build from source

On CachyOS or Arch, run these commands from the source directory.

```sh
sudo pacman -S --needed base-devel rust cmake pkgconf curl openssl asio jsoncpp libnl nftables iproute2 iputils
./install.sh
```

Run the installer as your desktop user. It builds Mustela VPN, asks for administrator access to install `mustela.service`, and adds a launcher to your application menu. The desktop app runs as your user. The headless `mustela-service` executable lives in the root-owned `/usr/local/mustela` directory. The service authorizes privileged requests from the installing account.

For other distributions, use systemd 252 or newer with `systemd-resolved` running. The source build needs CMake 3.20+, a C++20 compiler (for the OpenVPN 3 client), Rust 1.95+, standalone Asio, OpenSSL 3 or 4, JsonCpp, libnl-genl, and `patch`. Runtime networking uses nftables, iproute2, iputils, and curl for VPN egress checks.

## Install on Windows

Windows 10 version 2004 or later and Windows 11, x64. The Windows build supports **Riseup** and **VPN Gate** (OpenVPN UDP or TCP), **Cloudflare WARP** over WireGuard or MASQUE, and **Proton VPN** over WireGuard or Stealth, with Route through, encrypted DNS and the kill switch. Riseup on Windows runs OpenVPN 3 Core over Wintun without the Linux kernel offload.

Use the [quick install](#quick-install) command, or download `MustelaVPN-<version>-windows-x64.exe` from [GitHub Releases](../../releases) and run it as the account that will use Mustela VPN. It installs Mustela VPN in `C:\Program Files\Mustela VPN`, registers the `Mustela VPN` Windows service, and authorizes the account that ran Setup. To authorize a different account, run `"C:\Program Files\Mustela VPN\mustela-service.exe" --install-service DOMAIN\user` from an administrator prompt. The CI installer is unsigned. Sign `mustela.exe` and `mustela-service.exe` with your certificate before building the installer for others.

How the Windows build maps the Linux design:

| Linux | Windows |
| --- | --- |
| TUN device `mustela0` | Wintun adapter `Mustela VPN` (signed `wintun.dll` next to the executable) |
| fwmark policy routing | Half-default routes on the adapter, plus a host route that keeps the VPN endpoint on the physical network |
| nftables kill switch | Windows Filtering Platform filters in a Mustela VPN sublayer, replaced in one transaction |
| nftables Riseup IPv6 guard | Filters in a dynamic firewall session that block non-loopback IPv6 until Riseup stops |
| MASQUE on TUN device `mustela0` (Rust, in the service) | MASQUE on Wintun adapter `Mustela VPN` (same Rust code) |
| OpenVPN 3 with the Linux `ovpn` driver | OpenVPN 3 Core on a Wintun adapter that the service creates; the client sets its routes with `netsh` |
| systemd-resolved `~.` domain | DNS servers on the tunnel adapter, and a filter that blocks port 53 outside the tunnel while connected |
| systemd unit as root | Windows service running as LocalSystem |
| Unix socket with `SO_PEERCRED` | Named pipe; the service checks the caller's user SID and the desktop checks that the server runs as LocalSystem |
| `/run`, `/usr/local/mustela` | `%ProgramData%\MustelaVPN`, writable only by SYSTEM and administrators |
| `~/.local/share/mustela` | `%LOCALAPPDATA%\MustelaVPN` |

Service logs go to `%ProgramData%\MustelaVPN\service.log`. The desktop log is `%LOCALAPPDATA%\MustelaVPN\app.log`. Kill switch filters are not persistent across reboots: the service re-applies the saved kill switch when it starts at boot.

To build from source, install Visual Studio 2022 with C++, Rust 1.95+, CMake 3.20+ and vcpkg. Install OpenVPN 3's dependencies with `vcpkg install asio jsoncpp openssl tap-windows6 --triplet x64-windows-static-md`, then run `cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static-md` and `cmake --build build --config Release`. See the `windows` job in `.github/workflows/build.yml` for staging `wintun.dll` and the Inno Setup installer in `packaging/windows`.

## Install on Android

Android 10 or later. The Android app supports **Riseup** (OpenVPN UDP or TCP), **Cloudflare WARP** over WireGuard or MASQUE, and **Proton VPN** (import a WireGuard profile from your Proton account), with the desktop's encrypted DNS choices (Automatic DNS by default, or Quad9, AdGuard, Control D or Cloudflare with their filtering configurations, over Automatic, DoH3 or DoQ), the kill switch and **Use Tor in app**. It uses the same Rust and OpenVPN 3 code as the desktop, inside Android's VPN service. VPN Gate, native Proton sign-in, Proton Stealth, layered connections and the Automatic provider picker are desktop-only for now.

Install the APK from the `android` build jobs: `MustelaVPN-android-arm64.apk` (artifact `android-apk-arm64`) for phones, `MustelaVPN-android-x86_64.apk` (artifact `android-apk-x86_64`) for x86_64 emulators. Without a release key, CI signs it with a debug key that it keeps between runs, so test builds install over each other. To sign with your own key, set `MUSTELA_KEYSTORE`, `MUSTELA_KEYSTORE_PASSWORD`, `MUSTELA_KEY_ALIAS` and `MUSTELA_KEY_PASSWORD` for a local build, or add the keystore as base64 in the `MUSTELA_KEYSTORE_BASE64` repository secret, with the other three as secrets, for CI. Keep that key: Android only installs updates signed with the same key.

How the Android app maps the desktop design:

| Desktop | Android |
| --- | --- |
| Privileged service | The app's `VpnService`; no root needed |
| Firewall kill switch | While no tunnel is up, the app keeps a VPN interface that takes every route and forwards nothing. Tunnels hand over to it without a gap. For protection while the app is not running, turn on **Always-on VPN** and **Block connections without VPN** in Android's VPN settings |
| Socket marks for tunnel and setup traffic | `VpnService.protect()` on the tunnel transports and setup sockets |
| Local DNS forwarder | Android's resolver points at an address inside the tunnel, 198.18.53.53. Its queries are answered in the app, over UDP and TCP, from the same encrypted upstreams, and never leave unencrypted |
| Riseup IPv6 guard | Riseup sessions get no IPv6 address or route, so Android blocks IPv6 for them |
| OpenVPN 3 subprocess with `ovpn` offload | OpenVPN 3 Core in the app, on the VPN interface through its TunBuilder |
| MASQUE over HTTP/3, or HTTP/2 when UDP is blocked | The same Rust CONNECT-IP code, on a protected socket; the QUIC connection moves to a new network without reconnecting |

To build it yourself, install JDK 17, the Android SDK with NDK 27.2.12479018 and CMake 3.22.1, Rust 1.100+ with the `aarch64-linux-android` target, and Perl, then run `gradle assembleRelease` in `android/` with Gradle 8.11+. Set `mustela.abis` in `android/gradle.properties` to build other ABIs. The Rust library's tests run on Linux with `cargo test --manifest-path android/native/Cargo.toml`.

### Update or uninstall

On Linux, **Check for updates** verifies the new AppImage and replaces the running AppImage at its existing path. When running a source build, choose where to save the AppImage. Automatic checks are on by default. You can also update through your package manager. Reopen the updated AppImage to approve installation of its bundled system service.

Update checks and downloads use the VPN when connected, and never Tor, because GitHub blocks it. While disconnected with the kill switch enabled, the service uses a scoped direct HTTPS exception.

On Windows, Mustela VPN asks before each update, then verifies the downloaded installer’s SHA-256 digest and runs it. Source developers can use the dependency update options in `./install.sh --help`.

**Linux** (run as your desktop user):

```sh
curl -fsSL https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.sh | sh -s -- --uninstall
```

From a source checkout, run `./install.sh --uninstall`. Both commands close Mustela VPN, stop the service, restore DNS and firewall settings, and remove app data. The quick-installed AppImage is removed along with its launcher entry. Add `--audit` after `--uninstall` to list the installed paths without removing them.

For a standalone AppImage, run it with `--uninstall --remove-appimage` to remove the downloaded file too. If a package manager manages your AppImage and desktop entry, remove those through that package manager.

**Windows** (in PowerShell):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/UnLovedCookie/MustelaVPN/main/install.ps1))) -Uninstall
```

If you downloaded the script, run `.\install.ps1 -Uninstall`. Both commands open the uninstaller registered by Mustela VPN Setup.

### Linux storage

| Directory | Contents |
| --- | --- |
| `$XDG_DATA_HOME/mustela` (usually `~/.local/share/mustela`) | Desktop settings, logs, public provider cache and the extracted AppImage cache |
| `/usr/local/mustela` | Service executable, libraries and unit. The root-only `state/` directory holds WARP WireGuard and MASQUE identities, Proton profiles, Riseup credentials, Tor state and firewall preferences. |

systemd links to the service unit. Sockets, status and the active DNS configuration live under `/run` until reboot.

## DNS and traffic protection

- **Automatic** is the default DNS provider for new installations. Its **DNS filtering** picker offers **Automatic**, **Ad Blocking**, **Malware Filtering**, and **Unfiltered**. Mustela probes compatible presets through the VPN and uses the first successful one for the connection. If that resolver stops answering during the session, or keeps refusing queries (as rate limiting on a busy shared VPN exit does), Automatic compares the presets again, leaving out a refusing resolver, and switches without a reconnect. The Automatic configuration compares presets across all three filtering choices. Select a provider manually for its specialized presets, such as family filtering or ECS.
- **Quad9** offers malware blocking and unfiltered configurations, each with an optional ECS variant. **AdGuard DNS** offers ads and tracker blocking, unfiltered DNS, and family protection. **Control D** offers its built-in Free DNS presets, including Unfiltered and Ads & Tracking. **Cloudflare 1.1.1.1** offers unfiltered DNS and two Families configurations. **VPN Default** uses the VPN’s resolver.
- The **Automatic** DNS protocol starts with DoH3 and can fall back to encrypted DoH2 on the same configuration. During setup, DoH2 joins the race if DoH3 has not answered within 0.9 s, so a network that blocks UDP no longer delays the connection by the full DoH3 timeout. It keeps using the working protocol for that VPN session and retries the other if the working one fails. Over Proton Stealth, Automatic uses DoH2. You can also select DoH3 or DoQ explicitly where supported. Encrypted DNS sockets are bound to the VPN tunnel, and Linux uses systemd-resolved for local caching.
- **Kill switch** blocks ordinary traffic when disconnected, during connection, and after tunnel failure. It also covers LAN and Tailscale traffic. Loopback, DHCP, and the required tunnel endpoints have scoped allowances. While the kill switch is blocking traffic offline, provider registration, server lists and Riseup certificate requests use embedded Arti by default. With **Use Tor in app** off, the service makes those requests directly over HTTPS, including the DNS bootstrap. Each mode opens a temporary firewall exception for its own marked sockets. A failed Tor request is reported without a direct retry. VPN handshake traffic still uses the provider endpoint.
- **BBR congestion control** is used for TCP tunnel sockets (OpenVPN TCP, Proton Stealth, Tor) on Linux, and for WARP MASQUE's QUIC connection on every platform, so speed holds up on lossy or long-distance links.
- **IPv6** is available on the dual-stack transports. Riseup sessions temporarily block non-loopback IPv6. The guard is removed when the Riseup tunnel stops.

## Troubleshooting

- **Riseup regions** are refreshed from the provider’s directory as needed. Mustela VPN uses the last saved directory if a refresh fails. The available locations depend on the transport you select.
- **Kernel offload** is used for Riseup OpenVPN (UDP and TCP) with the Linux `ovpn` driver, included upstream since Linux 6.16: encryption and packet forwarding run in the kernel on every CPU core instead of in one userspace thread. While connected, run `ip -d link show dev mustela0` and look for `ovpn mode p2p`. VPN Gate servers (SoftEther) cannot use it.
- **Tray on Wayland:** Wayland can't hide a window, so sending Mustela VPN to the tray closes its window while the app keeps running in the tray. Clicking the tray icon opens it again.
- **Logs** are available from the tray. For the privileged service, run `journalctl -b -u mustela.service --no-pager`.
- **Cloudflare enrollment** uses an undocumented API, so it can break if Cloudflare changes the service.

## Development

```sh
./build.sh --test
./build/mustela
```

`core/` contains the Rust controller, certificate validation, DNS forwarding, and service orchestration. `ui/` contains the egui desktop application, and `service/` the service executable with its OpenVPN 3 adapter. `packaging/` contains the CMake modules, service-install files, the AppImage and Windows installer, and `engines.rs`, which resolves the upstream engine versions for `install.sh`. The whole client is Rust and C++: WireGuard runs on GotaTun, WARP MASQUE on Mustela VPN's own HTTP/3 CONNECT-IP client on quinn, and Riseup and VPN Gate on OpenVPN 3 Core. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for where each part lives.

The desktop runs as your user. Privileged requests use a local socket with kernel-checked peer credentials. CI builds Linux and Windows on every pull request and covers the Rust controller, the desktop UI, isolated network cleanup, an OpenVPN client/server smoke test, the service self-update under systemd, and the Windows service install. Every push to `main` with a new version publishes the release.

### License and upstream projects

Mustela VPN’s original code uses the [MIT License](LICENSE). This project builds and integrates [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3), and [Mullvad GotaTun](https://github.com/mullvad/gotatun). The WARP MASQUE transport is Mustela VPN's own Rust code; it follows the protocol behaviour that [usque](https://github.com/Diniboy1123/usque) documented. Those projects retain their own license terms. Mustela VPN uses OpenVPN 3 Core’s MPL-2.0 option and keeps its compatibility patches under `packaging/`.
