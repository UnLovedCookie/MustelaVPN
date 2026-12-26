# Install, build and uninstall

Details moved out of the README. Quick install commands are in the [README](../README.md#install).


## Linux

The [quick install](../README.md#install) command downloads `MustelaVPN-<version>-linux-x64.tar.gz` from [GitHub Releases](https://github.com/UnLovedCookie/MustelaVPN/releases), checks its signature and runs its installer. To do it by hand, as your desktop user:

```sh
mkdir mustela && tar -xzf MustelaVPN-*-linux-x64.tar.gz -C mustela
sudo mustela/mustela-service --install-service "$(id -u)" disconnect
```

This puts the app and its service in the root-owned `/usr/local/mustela`, and adds `mustela.service` and a menu entry. Both are installed, updated and removed together. The installer works offline. The computer needs an x86-64 CPU, systemd 252 or newer, systemd-resolved, nftables, iproute2, iputils and curl.

## Linux: build from source

On CachyOS or Arch, run these commands from the source directory.

```sh
sudo pacman -S --needed base-devel rust cmake pkgconf curl asio jsoncpp libnl nftables iproute2 iputils
./build.sh --install
```

Run the installer as your desktop user. It builds Mustela VPN and asks for administrator access to install it as a release is installed. A copy started from `build/` cannot use the service, so install it to try it.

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
| Unix socket; `SO_PEERCRED` shows the caller's user and the app's own group | Named pipe; the service checks the caller's user SID and that its program is the installed `mustela.exe`, and the desktop checks that the server runs as LocalSystem |
| `/run`, `/usr/local/mustela` | `%ProgramData%\MustelaVPN`, writable only by SYSTEM and administrators |

Service logs go to `%ProgramData%\MustelaVPN\service.log`. The app's log is in **Diagnostic log**, and in `%USERPROFILE%\mustela.log` if you turn on saving there. An enabled kill switch also blocks traffic while Windows starts, before the service runs, and stays on if the service fails to start. Turning it off or uninstalling Mustela VPN removes the block. If neither works, set the `Mustela VPN` service to **Disabled** in Windows Services and restart: Windows then skips the block.

To build from source, install Visual Studio 2022 with C++, Rust 1.95+, CMake 3.20+ and vcpkg. Install OpenVPN 3's dependencies with `vcpkg install asio jsoncpp tap-windows6 --triplet x64-windows-static-md`, then run `cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static-md` and `cmake --build build --config Release`. See the `windows` job in `.github/workflows/build.yml` for staging `wintun.dll` and the Inno Setup installer in `packaging/windows`.

## Android

Android 10 or later. The Android app supports **Automatic** (the desktop's provider comparison), **Riseup** (OpenVPN UDP or TCP), **VPN Gate**, **Cloudflare WARP** over WireGuard or MASQUE, **Proton VPN** (signs in as a guest; WireGuard or Stealth) and **Windscribe** (a hashed account, with its captcha), with the desktop's encrypted DNS choices (Automatic DNS by default, or Quad9, AdGuard, Control D or Cloudflare with their filtering configurations, over Automatic, DoH3 or DoQ), **Auto connect** (after a restart too) and **Use Tor relays**. It uses the same Rust and OpenVPN 3 code as the desktop, inside Android's VPN service. The **Route through** setting is desktop-only for now; Automatic still routes VPN Gate through Warp MASQUE.

Each release carries `MustelaVPN-<version>-android-arm64.apk` for phones, and the app keeps itself updated (**Auto update** in its settings). Obtainium can install and update it too. Without a release key, CI signs it with a debug key that it keeps between runs, so test builds install over each other. To sign with your own key, set `MUSTELA_KEYSTORE`, `MUSTELA_KEYSTORE_PASSWORD`, `MUSTELA_KEY_ALIAS` and `MUSTELA_KEY_PASSWORD` for a local build, or add the keystore as base64 in the `MUSTELA_KEYSTORE_BASE64` repository secret, with the other three as secrets, for CI. Keep that key: Android only installs updates signed with the same key.

How the Android app maps the desktop design:

| Desktop | Android |
| --- | --- |
| Privileged service | The app's `VpnService`; no root needed |
| Firewall kill switch | Android's own, which also blocks while the app connects or is not running. Tap **Kill switch** in the app's settings, then **Open**, tap the gear next to Mustela VPN, and turn on **Always-on VPN** and **Block connections without VPN**. Only Android's settings can turn it off again |
| Socket marks for tunnel and setup traffic | `VpnService.protect()` on the tunnel transports and setup sockets |
| Local DNS forwarder | Android's resolver points at an address inside the tunnel, 198.18.53.53. Its queries are answered in the app, over UDP and TCP, from the same encrypted upstreams, and never leave unencrypted |
| Riseup IPv6 guard | Riseup sessions get no IPv6 address or route, so Android blocks IPv6 for them |
| OpenVPN 3 subprocess with `ovpn` offload | OpenVPN 3 Core in the app, on the VPN interface through its TunBuilder |
| MASQUE over HTTP/3, or HTTP/2 when UDP is blocked | The same Rust CONNECT-IP code, on a protected socket; it reconnects at once on a new network, and the VPN interface stays |

To build it yourself, install JDK 17, the Android SDK with platform 37.0, Build Tools 36.0.0, NDK 30.0.16248370 and CMake 4.1.2, Rust 1.101+ with the `aarch64-linux-android` target, Perl, and (for the x86 ABIs, where AWS-LC ships no prebuilt bindings) `cargo install --locked bindgen-cli` with libclang, then run `gradle assembleRelease` in `android/` with Gradle 9.9.4. For an x86_64 emulator, add the `x86_64-linux-android` Rust target and run `gradle -Pmustela.abis=x86_64 assembleRelease`; other ABIs work the same way. The Rust library's tests run on Linux with `cargo test --manifest-path android/native/Cargo.toml`.

## Update or uninstall

**Check for updates** has the service download the new release, check its signature and replace both the app and itself, without a password. The app then restarts. Automatic updates are on by default. Running the install command again also updates.

Update checks and downloads use Tor while **Use Tor relays** is on, and otherwise the VPN when connected or a direct connection. While disconnected with the kill switch enabled, the service opens the firewall only for them.

On Windows, updates install without a question once 1.17.0 or later is installed.

**Linux** (run as your desktop user):

```sh
curl -fsSL https://mustelavpn.pages.dev/install.sh | sh -s -- --uninstall
```

From a source checkout, run `./build.sh --uninstall`. Both commands close Mustela VPN, stop the service, restore DNS and firewall settings, and remove the app, its menu and login entries, its settings and a saved log. Add `--audit` after `--uninstall` to list the installed paths without removing them. The service removes itself; if it is damaged, the uninstaller does it. If the service refuses, for example because of a file it doesn't know, add `--force` instead.

**Windows** (in PowerShell):

```powershell
& ([scriptblock]::Create((irm https://mustelavpn.pages.dev/install.ps1))) -Uninstall
```

If you downloaded the script, run `.\install.ps1 -Uninstall`. Both commands open the uninstaller registered by Mustela VPN Setup.

## Linux storage

| Path | Contents |
| --- | --- |
| `/usr/local/mustela` | The app, the service, its libraries and unit. The root-only `state/` directory holds WARP WireGuard and MASQUE identities, Proton profiles, the Windscribe account hash and WireGuard key, Riseup credentials, Tor state and firewall preferences. `state/app/` holds the app's settings. |
| `/usr/local/share/applications/mustela.desktop` | The menu entry |
| `~/.config/autostart/mustela-login.desktop` | Only with **Start at login** on |
| `~/mustela.log`, `~/mustela.log.1` | The app's log, at most 1 MiB each, only with saving turned on in **Diagnostic log** |

systemd links to the service unit. Sockets, status and the active DNS configuration live under `/run` until reboot.

## Who may use the service

The service answers only the installed app, run by the account that installed it. The app's settings, such as the kill switch and DNS choices, go through the service too, so other programs cannot edit them.

- **Linux:** the app file has the set-group-ID bit of `mustela-vpn`, a group with no members. The kernel gives that group to the installed file only, and not when it runs under a debugger or with `no_new_privs`. The service checks it on every connection. The app holds the group only while it opens a connection, passes it to no child, and clears its environment of anything that could load code.
- **Windows:** the service looks up the calling process and accepts only the `mustela.exe` beside it in Program Files.

This does not stop a program that already runs as you from operating the app's own window or tray menu, or from closing the app (the VPN and kill switch stay on). On Windows, such a program can also inject code into the app. An administrator can do anything.
