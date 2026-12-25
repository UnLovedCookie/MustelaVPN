//! What both apps show about each provider and how a connection reads: the
//! provider and DNS cards (name, summary, note, privacy policy), their protocol
//! choices, and the Home line ("Warp Masque · Quad9 DoH3"). The
//! desktop's egui screens and the Android app's Kotlin screens read this one
//! table (`table` is what the `providers` request returns), so a wording or
//! link change happens once.
use crate::switches::{self, Switch};

pub const AUTO: &str = "auto";
pub const DEFAULT_DNS_PROVIDER: &str = "auto";

/// A menu's entries: (the setting it saves, the label it shows). Automatic comes first and is the default.
pub type Choices = &'static [(&'static str, &'static str)];

const OPENVPN: Choices = &[("auto", "Automatic"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")];

/// The "DNS protocol" menu. `dns::valid_mode` says which ones a resolver offers.
pub const DNS_PROTOCOLS: Choices = &[
    ("auto", "Automatic"), ("h3", "DoH3"), ("h2", "DoH2"), ("dot", "DoT"), ("doq", "DoQ"), ("dnscrypt", "DNSCrypt"),
];

/// One card on the VPN or DNS page.
pub struct Card {
    pub id: &'static str,
    pub title: &'static str,
    /// The name on the Home line, where `title` is long. Empty: the title.
    pub short: &'static str,
    /// One line under the title.
    pub summary: &'static str,
    pub note: &'static str,
    pub policy: Option<&'static str>,
    /// The "VPN protocol" menu, and what it does. Empty where there is nothing to choose.
    pub protocols: Choices,
    pub protocol_note: &'static str,
    /// The "VPN region" menu's tooltip. Empty for a provider without regions.
    pub region_note: &'static str,
    /// The provider's own on/off settings.
    pub switches: &'static [Switch],
}

/// The parts of a card that most do not have.
const PLAIN: Card = Card { id: "", title: "", short: "", summary: "", note: "", policy: None, protocols: &[], protocol_note: "", region_note: "", switches: &[] };

pub const VPNGATE_WARNING: &str = "VPN Gate servers are run by volunteers, not a company. They are not private: \
    the operator can see traffic that is not encrypted end to end, and VPN Gate keeps connection logs for 3 months.";

const WINDSCRIBE_NOTE: &str = "Mustela manages a free hashed account and replaces it when the data allowance \
    runs out or Windscribe rejects it, and with Daily Accounts after 24 hours. Windscribe may request a captcha.";

/// The VPN providers, in display order, Automatic first.
pub const VPN: [Card; 6] = [
    Card { id: AUTO, title: "Automatic", summary: "Picks the fastest provider",
        note: "Compare every provider and connect to the fastest, in its fastest region, with its fastest protocol.", policy: None,
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth / MASQUE"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")],
        protocol_note: "Automatic times every provider's protocols on this network and connects with the fastest, then moves to the next fastest if it fails. Stealth / MASQUE (Proton Stealth or Warp MASQUE) gets through networks that block VPNs. Choosing a protocol compares only the providers that offer it.",
        region_note: "Countries any provider serves. Automatic compares every provider's fastest server anywhere, except VPN Gate's. A country leaves out Cloudflare WARP, which has no regions. One that only VPN Gate serves uses its volunteer servers, through Warp MASQUE.", ..PLAIN },
    Card { id: "riseup", title: "Riseup VPN", short: "Riseup", summary: "Open source, no logs", note: "",
        policy: Some("https://riseup.net/en/about-us/policy/privacy-policy"),
        protocols: OPENVPN, protocol_note: "Automatic uses UDP and retries over TCP when this network blocks UDP.",
        region_note: "Regions advertised by Riseup for the selected protocol.", ..PLAIN },
    Card { id: "warp", title: "Cloudflare WARP", short: "Warp", summary: "Closed source, minimal logs", note: "",
        policy: Some("https://developers.cloudflare.com/warp-client/privacy/"),
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("masque", "MASQUE")],
        protocol_note: "Automatic uses WireGuard and retries over MASQUE when this network blocks WireGuard. MASQUE carries WARP over HTTP/3, or HTTP/2 when UDP is blocked.", ..PLAIN },
    Card { id: "proton", title: "Proton VPN", short: "Proton", summary: "Open source, no logs", note: "Mustela signs in to Proton as a guest. No account is needed.",
        policy: Some("https://protonvpn.com/privacy-policy"),
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth")],
        protocol_note: "Automatic uses WireGuard and retries over Stealth (WireGuard over TLS, which looks like HTTPS) when this network blocks WireGuard.",
        region_note: "Free Proton guest regions. Automatic picks an available server anywhere.", ..PLAIN },
    Card { id: "windscribe", title: "Windscribe", summary: "Open source, no logs", note: WINDSCRIBE_NOTE,
        policy: Some("https://windscribe.com/privacy"),
        region_note: "Countries your Windscribe account's servers are in. Automatic picks the fastest server anywhere.",
        switches: switches::WINDSCRIBE, ..PLAIN },
    Card { id: "vpngate", title: "VPN Gate", summary: "Volunteer servers, keeps logs for 3 months", note: VPNGATE_WARNING,
        policy: Some("https://www.vpngate.net/en/about_abuse.aspx"),
        protocols: OPENVPN, protocol_note: "Each VPN Gate server offers one protocol. Automatic tries either.",
        region_note: "Regions VPN Gate lists servers in right now. Automatic picks the best-rated servers anywhere.", ..PLAIN },
];

/// The encrypted DNS choices, in display order.
pub const DNS: [Card; 6] = [
    Card { id: DEFAULT_DNS_PROVIDER, title: "Automatic", summary: "Picks the fastest response",
        note: "Choose the fastest compatible encrypted DNS configuration when connecting.", policy: None, ..PLAIN },
    Card { id: "quad9", title: "Quad9", summary: "No logs",
        note: "Use Quad9’s encrypted resolver on the Mustela VPN connection.", policy: Some("https://quad9.net/privacy/policy/"), ..PLAIN },
    Card { id: "adguard", title: "AdGuard DNS", short: "AdGuard", summary: "Minimal logs",
        note: "Use AdGuard’s encrypted resolver on the Mustela VPN connection.", policy: Some("https://adguard-dns.io/en/privacy.html"), ..PLAIN },
    Card { id: "controld", title: "Control D", summary: "No logs",
        note: "Use one of Control D’s free encrypted DNS configurations.", policy: Some("https://docs.controld.com/docs/free-dns"), ..PLAIN },
    Card { id: "cloudflare", title: "Cloudflare 1.1.1.1", short: "1.1.1.1", summary: "Minimal logs",
        note: "Use the standard or Families configuration of Cloudflare’s encrypted resolver.",
        policy: Some("https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/"), ..PLAIN },
    Card { id: "default", title: "VPN Default", summary: "Uses the VPN’s own DNS", note: "Use DNS from the VPN profile.", policy: None, ..PLAIN },
];

pub fn privacy_policy(id: &str) -> Option<&'static str> {
    VPN.iter().chain(DNS.iter()).find(|card| card.id == id).and_then(|card| card.policy)
}

fn card(id: &str) -> &'static Card { VPN.iter().find(|card| card.id == id).unwrap_or(&PLAIN) }

/// The provider's "VPN protocol" menu.
pub fn protocols(provider: &str) -> Choices { card(provider).protocols }

/// The transport a provider's protocol choice connects with first. Automatic
/// may move to another one afterwards (`fallback::next`); VPN Gate's servers
/// offer one each, so there the choice stays "auto".
pub fn first_transport<'a>(provider: &str, choice: &'a str) -> &'a str {
    match (provider, choice) {
        ("riseup", "auto") => "udp",
        ("warp" | "proton" | "windscribe", "auto") => "wireguard",
        _ => choice,
    }
}

pub fn provider_title(id: &str) -> &'static str { card(id).title }

pub fn dns_title(id: &str) -> &'static str { DNS.iter().find(|card| card.id == id).map_or("Encrypted DNS", |card| card.title) }

/// The table as JSON: `{"ok":true,"vpn":[...],"dns":[...],"dns_protocols":[{id,label}]}`,
/// each card with the fields of `Card`.
pub fn table() -> String {
    let list = |items: Vec<String>| format!("[{}]", items.join(","));
    let menu = |choices: Choices| list(choices.iter().map(|(id, label)|
        crate::object(&[("id", crate::quote(id)), ("label", crate::quote(label))])).collect());
    let rows = |cards: &[Card]| list(cards.iter().map(|card| crate::object(&[
        ("id", crate::quote(card.id)), ("title", crate::quote(card.title)),
        ("summary", crate::quote(card.summary)), ("note", crate::quote(card.note)), ("policy", crate::quote(card.policy.unwrap_or(""))),
        ("protocols", menu(card.protocols)), ("protocol_note", crate::quote(card.protocol_note)),
        ("region_note", crate::quote(card.region_note)), ("switches", switches::rows(card.switches)),
    ])).collect());
    crate::object(&[("ok", "true".into()), ("vpn", rows(&VPN)), ("dns", rows(&DNS)), ("dns_protocols", menu(DNS_PROTOCOLS))])
}

/// What a connect with these options would use, such as "Riseup UDP · Automatic".
pub fn route_summary(provider: &str, options: &str) -> String {
    let (entry, options) = options.split_once('>').unwrap_or(("", options));
    let mut fields = options.split('/').skip(1);
    let (protocol, mode) = (fields.next().unwrap_or(""), fields.next().unwrap_or(""));
    let vpn = vpn_summary(entry, provider, first_transport(provider, protocol));
    let (resolver, dns_protocol) = mode.split_once('-').unwrap_or((mode, ""));
    let dns = dns_summary(resolver, dns_protocol);
    if vpn == dns { vpn } else { format!("{vpn} · {dns}") }
}

/// The Home line while connected: "Warp Masque · Quad9 DoH3". A layered connection starts with
/// its entry layer: "Warp Masque → Riseup UDP · VPN Default". `resolver` is a configuration id
/// such as "quad9_unfiltered", "default", "system", or "auto" while the resolver is not known yet.
pub fn connected_summary(entry: &str, provider: &str, protocol: &str, (resolver, dns_protocol): (&str, &str)) -> String {
    let vpn = vpn_summary(entry, provider, protocol);
    if resolver.split('_').next() == Some(AUTO) { vpn } else { format!("{vpn} · {}", dns_summary(resolver, dns_protocol)) }
}

fn vpn_summary(entry: &str, provider: &str, protocol: &str) -> String {
    let vpn = with_protocol(short_title(&VPN, provider), match protocol {
        "udp" => "UDP", "tcp" => "TCP", "masque" => "Masque", "wireguard" => "WireGuard", "stealth" => "Stealth", _ => "",
    });
    match entry { "masque" => format!("Warp Masque → {vpn}"), "stealth" => format!("Proton Stealth → {vpn}"), _ => vpn }
}

fn dns_summary(resolver: &str, protocol: &str) -> String {
    let title = match resolver { "" => "VPN Default", "system" => "System DNS", id => short_title(&DNS, id.split('_').next().unwrap_or(id)) };
    let protocol = DNS_PROTOCOLS.iter().find(|(id, _)| *id == protocol && *id != AUTO).map_or("", |(_, label)| label);
    with_protocol(title, protocol)
}

fn with_protocol(title: &str, protocol: &str) -> String { if protocol.is_empty() { title.into() } else { format!("{title} {protocol}") } }

/// A card's name on the Home line.
fn short_title<'a>(cards: &'static [Card], id: &'a str) -> &'a str {
    cards.iter().find(|card| card.id == id).map_or(id, |card| if card.short.is_empty() { card.title } else { card.short })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_summaries_name_what_a_connect_would_use() {
        assert_eq!(route_summary("riseup", "masque>auto/udp/default"), "Warp Masque → Riseup UDP · VPN Default");
        assert_eq!(route_summary("vpngate", "jp/auto/quad9-h3"), "VPN Gate · Quad9 DoH3");
        assert_eq!(route_summary("riseup", "auto/auto/default"), "Riseup UDP · VPN Default");
        assert_eq!(route_summary(AUTO, "auto/auto/auto"), "Automatic");
        assert_eq!(route_summary("riseup", "auto/tcp/auto_ads-auto"), "Riseup TCP · Automatic");
        assert_eq!(route_summary("proton", "endpoint/stealth/default/guard"), "Proton Stealth · VPN Default");
    }
    #[test]
    fn the_home_line_names_the_vpn_and_dns_with_their_protocols() {
        let line = |provider, protocol, dns| connected_summary("", provider, protocol, dns);
        assert_eq!(line("warp", "masque", ("adguard", "dot")), "Warp Masque · AdGuard DoT");
        assert_eq!(line("riseup", "tcp", ("cloudflare_family", "h2")), "Riseup TCP · 1.1.1.1 DoH2");
        assert_eq!(line("proton", "wireguard", ("quad9", "auto")), "Proton WireGuard · Quad9");
        assert_eq!(line("windscribe", "wireguard", ("system", "")), "Windscribe WireGuard · System DNS");
        assert_eq!(line("proton", "stealth", ("auto_ads", "auto")), "Proton Stealth");
        assert_eq!(connected_summary("masque", "vpngate", "udp", ("default", "")), "Warp Masque → VPN Gate UDP · VPN Default");
    }
    #[test]
    fn protocol_menus_start_with_automatic() {
        for card in &VPN {
            assert!(card.protocols.first().is_none_or(|first| first.0 == "auto"), "{}", card.id);
            assert_eq!(card.protocols.is_empty(), card.protocol_note.is_empty(), "{}", card.id);
        }
        assert_eq!(first_transport("proton", "auto"), "wireguard");
        assert_eq!(first_transport("proton", "stealth"), "stealth");
        assert_eq!(first_transport("vpngate", "auto"), "auto");
    }
    #[test]
    fn the_table_covers_every_provider_with_its_policy() {
        for id in ["riseup", "warp", "proton", "windscribe", "vpngate", "quad9", "adguard", "controld", "cloudflare"] {
            assert!(privacy_policy(id).is_some_and(|url| url.starts_with("https://")), "{id}");
        }
        assert_eq!(provider_title("windscribe"), "Windscribe");
        assert_eq!(dns_title("nothing"), "Encrypted DNS");
        let json = table();
        assert!(json.starts_with(r#"{"ok":true,"vpn":[{"id":"auto""#) && json.contains(r#""dns":[{"id":"auto""#));
    }
}
