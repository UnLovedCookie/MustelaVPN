<p align="center">
  <img src="ui/assets/mustela.png" width="92" height="92" alt="Mustela VPN ferret">
</p>
<h1 align="center">Mustela VPN</h1>
<p align="center"><b>A free, open-source VPN client for Linux, Windows and Android.</b><br>
Five providers, no account needed, encrypted DNS and a system-wide kill switch.</p>
<p align="center">
  <a href="https://mustelavpn.pages.dev/">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="../../releases">Downloads</a> ·
  <a href="#providers">Providers</a> ·
  <a href="#privacy-and-protection">Privacy</a> ·
  <a href="docs/INSTALL.md">Install details</a>
</p>

## Highlights

- 🚀 **One click, fastest server.** **Automatic** tests every provider on your network and connects to the best one.
- 🔑 **No sign-up.** Every provider works without an account or payment.
- 🛡️ **Kill switch** that also covers connect time and tunnel failures.
- 🔒 **Encrypted DNS** (DoH3, DoH2, DoQ) with ad and malware filtering, picked automatically.
- 🪆 **Layered VPN.** Run one VPN inside another, such as You → Warp MASQUE → Riseup.
- 🕵️ **Gets through filters.** Automatic protocol fallback, plus Proton Stealth, which looks like ordinary HTTPS.
- ⚡ **Fast.** Kernel OpenVPN offload on Linux, BBR congestion control, quick connects. Games and calls go ahead of uploads when a tunnel has to run over TCP.

## Providers

| Provider | Transport | Notes |
| --- | --- | --- |
| **Riseup VPN** | OpenVPN UDP or TCP | Certificates are renewed automatically. |
| **Cloudflare WARP** | WireGuard or MASQUE | Each transport has its own registration. Mustela rotates them after 24 hours, or sooner if rejected. |
| **Proton VPN** | WireGuard or Stealth | Free guest servers, no account. Connections share one guest identity for up to 24 hours, so Proton can link them. |
| **Windscribe** | WireGuard | Mustela manages a free hashed account and replaces it when the allowance runs out or Windscribe no longer accepts it. If that happens while connected, the VPN stays up and moves to the new account on the same server. **Daily Accounts** (off by default) also replaces one over 24 hours old when you connect to Windscribe. Automatic makes the account during its first comparison and keeps it for its speed tests. Windscribe may ask for a CAPTCHA, which you only see when you choose Windscribe yourself: Automatic goes on without Windscribe and tries again after a day. Paid or imported accounts are left alone. |
| **VPN Gate** | OpenVPN UDP or TCP | Run by volunteers, so **not private**: operators can see unencrypted traffic and the project keeps logs for 3 months. Mustela routes it through Warp MASQUE by default. |

Each provider has three settings, all **Automatic** by default: **VPN region**, **VPN protocol** and **Route through**.

- **Automatic region** times a handshake to servers in several countries, weighs it by load or speed, and picks the best. If it can't measure, it falls back to distance from your time zone.
- **Automatic protocol** starts with the fastest transport and falls back when a network blocks it (Riseup UDP → TCP, WARP WireGuard → MASQUE, Proton WireGuard → Stealth).
- **Automatic provider** tests every provider afresh on every connect and keeps no history. Proton, WARP, Windscribe and Riseup each run a real tunnel inside the app and time a short download (about 0.4 s), all set up in parallel, on every platform. Only measured round trip and speed count, and no provider or protocol is favored. The fastest wins, a failed one is skipped, and the whole comparison takes about 4–5 s. VPN Gate is not tested. Its countries are in the region list, and one that only VPN Gate serves connects through Warp MASQUE.
- **Tailscale** (Settings → Tailscale, on every platform) reaches your Tailscale devices while the VPN is on. Tailscale's traffic itself goes through the VPN, so it does not see your address. The page shows the device's Tailscale address, to copy. You can set the device name, reach networks behind your devices (subnet routes), block incoming connections, sign in with an auth key, and use your own server such as Headscale. Device names resolve with any encrypted DNS provider. Exit nodes are not supported. A firewall of your own, such as ufw, still decides which connections other devices may open to this computer. On a computer that already runs the Tailscale app, turn one of the two off.

### Layered VPN

**Route through** sends one VPN's traffic through another. The exit sees the entry's address instead of yours, and the entry sees only encrypted traffic.

- **Warp MASQUE** carries Riseup, VPN Gate and Proton.
- **Proton Stealth** carries Riseup, VPN Gate and Cloudflare WARP (over MASQUE), so the network sees only TLS to a Proton server.

## Privacy and protection

- **Kill switch** blocks normal traffic while disconnected, connecting, or after a tunnel failure, including LAN and the Tailscale app. Mustela's own Tailscale runs inside the tunnel, so it keeps working while the VPN is connected. Loopback, DHCP and the tunnel endpoints are allowed. Offline lookups (registrations, server lists) go through embedded Tor, or direct HTTPS if **Use Tor relays** is off. On Android, the app's settings show and open Android's own kill switch.
- **Use Tor relays** sends everything Mustela fetches itself, updates included, through Tor. Where a network blocks Tor, it switches to a WebTunnel bridge by itself, which looks like an ordinary HTTPS website. Windscribe's API refuses Tor, so those requests go direct.
- **Automatic DNS** (default) tests resolvers through the VPN and uses the first that works. Choose **Ad Blocking**, **Malware Filtering** or **Unfiltered**, or pick a provider yourself: Quad9, AdGuard, Control D, Cloudflare 1.1.1.1, or the VPN's own resolver. If a resolver stops answering or starts refusing queries, Mustela switches without a reconnect.
- **Automatic DNS protocol** uses DoH3 and falls back to DoH2 within 0.9 s, so a UDP-blocking network adds almost no delay. DoQ is available where supported. A protocol you choose yourself gives way to the same provider's other encrypted ones when the VPN server blocks it. DNS sockets are bound to the tunnel.
- **Only Mustela controls the VPN.** Its service refuses every other program, even one running as you, and keeps the app's settings where only administrators can change them. [What that does and doesn't stop](docs/INSTALL.md#who-may-use-the-service).
- **IPv6** works on the dual-stack transports. Riseup sessions block non-loopback IPv6 while connected.

## Install

**Linux** (x86-64, as your desktop user):

```sh
curl -fsSL https://mustelavpn.pages.dev/install.sh | sh
```

**Windows** (x64, in PowerShell):

```powershell
irm https://mustelavpn.pages.dev/install.ps1 | iex
```

Both commands download the latest release from [GitHub Releases](../../releases), check that a Mustela VPN release key signed it, and install nothing otherwise. Linux asks for your password to install the app and its system service in `/usr/local/mustela`, where only administrators can change them. Windows asks for administrator approval. Run the command again to update or repair.

To pick a version, use `... | sh -s -- --version v1.19.0` on Linux, or set `$env:MUSTELA_VERSION = 'v1.19.0'` first on Windows. Releases from v1.15.0 on are signed.

**Android** (10 or later, arm64): download `MustelaVPN-v1.19.0-android-arm64.apk` from [Releases](../../releases), or add it to Obtainium. The app then updates itself:

<a href="obtainium://add/https://github.com/UnLovedCookie/MustelaVPN"><img src="https://raw.githubusercontent.com/ImranR98/Obtainium/main/assets/graphics/badge_obtainium.png" alt="Get it on Obtainium" height="54"></a>

**Manual install:** download the `linux-x64.tar.gz` or `windows-x64.exe` file from [Releases](../../releases). On Windows, open it. On Linux, see [docs/INSTALL.md](docs/INSTALL.md#linux).

**Uninstall:**

```sh
curl -fsSL https://mustelavpn.pages.dev/install.sh | sh -s -- --uninstall
```

```powershell
& ([scriptblock]::Create((irm https://mustelavpn.pages.dev/install.ps1))) -Uninstall
```

Requirements, building from source, the Windows design, the Android app, updates and where files are stored are in [docs/INSTALL.md](docs/INSTALL.md).

## Troubleshooting

- **Kernel offload:** Riseup OpenVPN uses the Linux `ovpn` driver (Linux 6.16+), so encryption runs on every CPU core. Check with `ip -d link show dev mustela0` and look for `ovpn mode p2p`. VPN Gate can't use it.
- **Wayland tray:** Wayland can't hide a window, so sending Mustela to the tray closes the window and the app keeps running. Click the tray icon to reopen it.
- **Logs:** open them from the tray. They stay in memory unless you turn on saving there, which writes `mustela.log` in your home folder. For the service, run `journalctl -b -u mustela.service --no-pager`. On Windows, see `%ProgramData%\MustelaVPN\service.log`.
- **Cloudflare enrollment** uses an undocumented API and may break if Cloudflare changes it.

## Development

```sh
./build.sh --test
./build.sh --install
```

`core/` is the Rust controller, `ui/` the egui desktop app, `service/` the privileged service with its OpenVPN 3 adapter, and `packaging/` the build and installer files. WireGuard runs on [GotaTun](https://github.com/mullvad/gotatun), WARP MASQUE on Mustela's own HTTP/3 CONNECT-IP client on quinn, and Riseup and VPN Gate on [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [AGENTS.md](AGENTS.md).

CI builds Linux, Windows and Android for code changes. Tests run locally. Every push to `main` with a new version publishes a release.

## License

Original code is [MIT](LICENSE). OpenVPN 3 Core is used under its MPL-2.0 option, with compatibility patches in `packaging/`. The MASQUE transport is Mustela's own Rust code, following the protocol behaviour [usque](https://github.com/Diniboy1123/usque) documented. The flags are drawn from [flag-icons](https://github.com/lipis/flag-icons) (MIT). Upstream projects keep their own licenses.
