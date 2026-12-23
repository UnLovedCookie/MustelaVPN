# Install, build and uninstall

Details moved out of the README. Quick install commands are in the [README](../README.md#install).


## Linux: AppImage

Download the prebuilt x86-64 AppImage from [GitHub Releases](https://github.com/UnLovedCookie/MustelaVPN/releases), mark it executable, and open it. Approve the desktop authorization prompt to install the system service bundled in the AppImage. The AppImage stays where you saved it. CachyOS Package Installer or your preferred desktop integration tool can register and manage it.

```sh
chmod +x MustelaVPN-v1.15.0-x86_64.AppImage
./MustelaVPN-v1.15.0-x86_64.AppImage
```

The desktop setup uses Polkit and a running authentication agent. A terminal alternative is to run the AppImage with `--install`. The service installer can run offline. The host needs systemd 252 or newer, systemd-resolved, nftables, iproute2, iputils, and curl. With FUSE, the desktop runs from a private disk cache and releases the AppImage mount after launch. If FUSE is unavailable, run with `APPIMAGE_EXTRACT_AND_RUN=1`.

## Linux: build from source

On CachyOS or Arch, run these commands from the source directory.

```sh
sudo pacman -S --needed base-devel rust cmake pkgconf curl asio jsoncpp libnl nftables iproute2 iputils
./install.sh
```

Run the installer as your desktop user. It builds Mustela VPN, asks for administrator access to install `mustela.service`, and adds a launcher to your application menu. The desktop app runs as your user. The headless `mustela-service` executable lives in the root-owned `/usr/local/mustela` directory. The service authorizes privileged requests from the installing account.

For other distributions, use systemd 252 or newer with `systemd-resolved` running. The source build needs CMake 3.20+, a C++20 compiler (for the OpenVPN 3 client), Rust 1.95+, standalone Asio, JsonCpp, libnl-genl, and `patch`. Runtime networking uses nftables, iproute2, iputils, and curl for VPN egress checks.

## Windows

Windows 10 version 2004 or later and Windows 11, x64. The Windows build supports **Riseup** and **VPN Gate** (OpenVPN UDP or TCP), **Cloudflare WARP** over WireGuard or MASQUE, and **Proton VPN** over WireGuard or Stealth, with Route through, encrypted DNS and the kill switch. Riseup on Windows runs OpenVPN 3 Core over Wintun without the Linux kernel offload.

Use the [quick install](../README.md#install) command, or download `MustelaVPN-<version>-windows-x64.exe` from [GitHub Releases](https://github.com/UnLovedCookie/MustelaVPN/releases) and run it as the account that will use Mustela VPN. It installs Mustela VPN in `C:\Program Files\Mustela VPN`, registers the `Mustela VPN` Windows service, and authorizes the account that ran Setup. To authorize a different account, run `"C:\Program Files\Mustela VPN\mustela-service.exe" --install-service DOMAIN\user` from an administrator prompt. The CI installer is unsigned. Sign `mustela.exe` and `mustela-service.exe` with your certificate before building the installer for others.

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

Service logs go to `%ProgramData%\MustelaVPN\service.log`. The desktop log is `%LOCALAPPDATA%\MustelaVPN\app.log`. An enabled kill switch also blocks traffic while Windows starts, before the service runs, and stays on if the service fails to start. Turning it off or uninstalling Mustela VPN removes the block. If neither works, set the `Mustela VPN` service to **Disabled** in Windows Services and restart: Windows then skips the block.

To build from source, install Visual Studio 2022 with C++, Rust 1.95+, CMake 3.20+ and vcpkg. Install OpenVPN 3's dependencies with `vcpkg install asio jsoncpp tap-windows6 --triplet x64-windows-static-md`, then run `cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static-md` and `cmake --build build --config Release`. See the `windows` job in `.github/workflows/build.yml` for staging `wintun.dll` and the Inno Setup installer in `packaging/windows`.

## Android

Android 10 or later. The Android app supports **Automatic** (the desktop's provider comparison), **Riseup** (OpenVPN UDP or TCP), **VPN Gate**, **Cloudflare WARP** over WireGuard or MASQUE, **Proton VPN** (signs in as a guest; WireGuard or Stealth) and **Windscribe** (a hashed account, with its captcha), with the desktop's encrypted DNS choices (Automatic DNS by default, or Quad9, AdGuard, Control D or Cloudflare with their filtering configurations, over Automatic, DoH3 or DoQ), the kill switch, **Auto connect**, **Start at login** and **Use Tor in app**. It uses the same Rust and OpenVPN 3 code as the desktop, inside Android's VPN service. The **Route through** setting is desktop-only for now; Automatic still routes VPN Gate through Warp MASQUE.

Each release carries `MustelaVPN-<version>-android-arm64.apk` for phones, and the app keeps itself updated (**Auto update** in its settings). Obtainium can install and update it too. Without a release key, CI signs it with a debug key that it keeps between runs, so test builds install over each other. To sign with your own key, set `MUSTELA_KEYSTORE`, `MUSTELA_KEYSTORE_PASSWORD`, `MUSTELA_KEY_ALIAS` and `MUSTELA_KEY_PASSWORD` for a local build, or add the keystore as base64 in the `MUSTELA_KEYSTORE_BASE64` repository secret, with the other three as secrets, for CI. Keep that key: Android only installs updates signed with the same key.

How the Android app maps the desktop design:

| Desktop | Android |
| --- | --- |
| Privileged service | The app's `VpnService`; no root needed |
| Firewall kill switch | While no tunnel is up, the app keeps a VPN interface that takes every route and forwards nothing. Tunnels hand over to it without a gap. For protection while the app is not running, turn on **Always-on VPN** and **Block connections without VPN** in Android's VPN settings |
| Socket marks for tunnel and setup traffic | `VpnService.protect()` on the tunnel transports and setup sockets |
| Local DNS forwarder | Android's resolver points at an address inside the tunnel, 198.18.53.53. Its queries are answered in the app, over UDP and TCP, from the same encrypted upstreams, and never leave unencrypted |
| Riseup IPv6 guard | Riseup sessions get no IPv6 address or route, so Android blocks IPv6 for them |
| OpenVPN 3 subprocess with `ovpn` offload | OpenVPN 3 Core in the app, on the VPN interface through its TunBuilder |
| MASQUE over HTTP/3, or HTTP/2 when UDP is blocked | The same Rust CONNECT-IP code, on a protected socket; it reconnects at once on a new network, and the VPN interface stays |

To build it yourself, install JDK 17, the Android SDK with platform 35, Build Tools 36.0.0, NDK 27.3.13750724 and CMake 3.31.5, Rust 1.100+ with the `aarch64-linux-android` target, Perl, and (for the x86 ABIs, where AWS-LC ships no prebuilt bindings) `cargo install --locked bindgen-cli` with libclang, then run `gradle assembleRelease` in `android/` with Gradle 9.3.1. For an x86_64 emulator, add the `x86_64-linux-android` Rust target and run `gradle -Pmustela.abis=x86_64 assembleRelease`; other ABIs work the same way. The Rust library's tests run on Linux with `cargo test --manifest-path android/native/Cargo.toml`.

## Update or uninstall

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

## Linux storage

| Directory | Contents |
| --- | --- |
| `$XDG_DATA_HOME/mustela` (usually `~/.local/share/mustela`) | Desktop settings, logs, public provider cache and the extracted AppImage cache |
| `/usr/local/mustela` | Service executable, libraries and unit. The root-only `state/` directory holds WARP WireGuard and MASQUE identities, Proton profiles, the Windscribe account hash and WireGuard key, Riseup credentials, Tor state and firewall preferences. |

systemd links to the service unit. Sockets, status and the active DNS configuration live under `/run` until reboot.
