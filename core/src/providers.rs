//! What both apps show about each provider and how a connection reads: the
//! provider and DNS cards (name, summary, note, privacy policy), their protocol
//! choices, and the route summary line ("Warp Masque - Quad9 DoH3"). The
//! desktop's egui screens and the Android app's Kotlin screens read this one
//! table (`table` is what the `providers` request returns), so a wording or
//! link change happens once.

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
    /// One line under the title.
    pub summary: &'static str,
    pub note: &'static str,
    pub policy: Option<&'static str>,
    /// The "VPN protocol" menu, and what it does. Empty where there is nothing to choose.
    pub protocols: Choices,
    pub protocol_note: &'static str,
    /// The "VPN region" menu's tooltip. Empty for a provider without regions.
    pub region_note: &'static str,
    /// What Daily Accounts does, for a provider with that setting.
    pub daily_accounts_note: &'static str,
}

/// The parts of a card that most do not have.
const PLAIN: Card = Card { id: "", title: "", summary: "", note: "", policy: None, protocols: &[], protocol_note: "", region_note: "", daily_accounts_note: "" };

pub const VPNGATE_WARNING: &str = "VPN Gate servers are run by volunteers, not a company. They are not private: \
    the operator can see traffic that is not encrypted end to end, and VPN Gate keeps connection logs for 3 months.";

const DAILY_ACCOUNTS_NOTE: &str = "Connecting to Windscribe replaces a free account over 24 hours old, so days cannot be linked. \
    Windscribe may ask for a captcha more often. When off, an account is kept until its data runs out or it stops working.";
const WINDSCRIBE_NOTE: &str = "Mustela manages a free hashed account and replaces it when the data allowance \
    runs out or Windscribe rejects it, and with Daily Accounts after 24 hours. Windscribe may request a captcha.";

/// The VPN providers, in display order, Automatic first.
pub const VPN: [Card; 6] = [
    Card { id: AUTO, title: "Automatic", summary: "Picks the fastest provider",
        note: "Compare every provider and connect to the fastest, in its fastest region, with its fastest protocol.", policy: None,
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth / MASQUE"), ("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP")],
        protocol_note: "Automatic times every provider's protocols on this network and connects with the fastest, then moves to the next fastest if it fails. Stealth / MASQUE (Proton Stealth or Warp MASQUE) gets through networks that block VPNs. Choosing a protocol compares only the providers that offer it.",
        region_note: "Countries any provider serves. Automatic compares every provider's fastest server anywhere, except VPN Gate's. A country leaves out Cloudflare WARP, which has no regions. One that only VPN Gate serves uses its volunteer servers, through Warp MASQUE.", ..PLAIN },
    Card { id: "riseup", title: "Riseup VPN", summary: "Open source, no logs", note: "",
        policy: Some("https://riseup.net/en/about-us/policy/privacy-policy"),
        protocols: OPENVPN, protocol_note: "Automatic uses UDP and retries over TCP when this network blocks UDP.",
        region_note: "Regions advertised by Riseup for the selected protocol.", ..PLAIN },
    Card { id: "warp", title: "Cloudflare WARP", summary: "Closed source, minimal logs", note: "",
        policy: Some("https://developers.cloudflare.com/warp-client/privacy/"),
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("masque", "MASQUE")],
        protocol_note: "Automatic uses WireGuard and retries over MASQUE when this network blocks WireGuard. MASQUE carries WARP over HTTP/3, or HTTP/2 when UDP is blocked.", ..PLAIN },
    Card { id: "proton", title: "Proton VPN", summary: "Open source, no logs", note: "Mustela signs in to Proton as a guest. No account is needed.",
        policy: Some("https://protonvpn.com/privacy-policy"),
        protocols: &[("auto", "Automatic"), ("wireguard", "WireGuard"), ("stealth", "Stealth")],
        protocol_note: "Automatic uses WireGuard and retries over Stealth (WireGuard over TLS, which looks like HTTPS) when this network blocks WireGuard.",
        region_note: "Free Proton guest regions. Automatic picks an available server anywhere.", ..PLAIN },
    Card { id: "windscribe", title: "Windscribe", summary: "Open source, no logs", note: WINDSCRIBE_NOTE,
        policy: Some("https://windscribe.com/privacy"),
        region_note: "Countries your Windscribe account's servers are in. Automatic picks the fastest server anywhere.",
        daily_accounts_note: DAILY_ACCOUNTS_NOTE, ..PLAIN },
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
    Card { id: "adguard", title: "AdGuard DNS", summary: "Minimal logs",
        note: "Use AdGuard’s encrypted resolver on the Mustela VPN connection.", policy: Some("https://adguard-dns.io/en/privacy.html"), ..PLAIN },
    Card { id: "controld", title: "Control D", summary: "No logs",
        note: "Use one of Control D’s free encrypted DNS configurations.", policy: Some("https://docs.controld.com/docs/free-dns"), ..PLAIN },
    Card { id: "cloudflare", title: "Cloudflare 1.1.1.1", summary: "Minimal logs",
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

/// The provider of a resolver such as "quad9_ecs". Empty while Automatic has not picked one.
pub fn resolver_title(id: &str) -> &'static str {
    let provider = id.split_once('_').map_or(id, |(provider, _)| provider);
    if provider == AUTO { "" } else { dns_title(provider) }
}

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
        ("region_note", crate::quote(card.region_note)), ("daily_accounts_note", crate::quote(card.daily_accounts_note)),
    ])).collect());
    crate::object(&[("ok", "true".into()), ("vpn", rows(&VPN)), ("dns", rows(&DNS)), ("dns_protocols", menu(DNS_PROTOCOLS))])
}

/// "Warp Masque - Quad9 DoH3": provider and transport, then resolver and DNS protocol.
/// A layered connection starts with its entry layer: "Warp → Riseup UDP - VPN Default".
pub fn route_summary(provider: &str, options: &str) -> String { route_summary_with_dns(provider, options, None) }

/// The same, naming the resolver and protocol the DNS service reports
/// (`active_dns` is the configuration id, such as "quad9_unfiltered", and the protocol).
pub fn route_summary_with_dns(provider: &str, options: &str, active_dns: Option<(&str, &str)>) -> String {
    let name = |key: &str| -> String {
        match key {
            "riseup" => "Riseup", "warp" => "Warp", "proton" => "Proton", "windscribe" => "Windscribe", "vpngate" => "VPN Gate", "udp" => "UDP", "tcp" => "TCP",
            "masque" => "Masque", "wireguard" => "WireGuard", "stealth" => "Stealth",
            "auto" => "",
            _ => DNS_PROTOCOLS.iter().find(|(id, _)| *id == key).map_or("", |(_, label)| label),
        }.to_owned()
    };
    let (entry, options) = options.split_once('>').map_or(("", options), |(entry, rest)| (entry, rest));
    let field = |index: usize| options.split('/').nth(index).unwrap_or("");
    let (configuration, protocol) = active_dns.unwrap_or_else(|| {
        let mode = field(2);
        mode.split_once('-').unwrap_or((mode, ""))
    });
    let resolver = if configuration.is_empty() || configuration == "default" {
        "VPN Default".to_owned()
    } else if configuration == "system" {
        "System DNS".to_owned()
    } else {
        let id = configuration.split_once('_').map_or(configuration, |(provider, _)| provider);
        let title = if id == "adguard" { "AdGuard" } else { dns_title(id) };
        let protocol = name(protocol);
        if provider == AUTO && entry.is_empty() && field(1) == "auto" && id == DEFAULT_DNS_PROVIDER && protocol.is_empty() {
            return "Automatic".to_owned();
        }
        if protocol.is_empty() { title.to_owned() } else { format!("{title} {protocol}") }
    };
    let provider_name = if provider == AUTO { "Automatic".to_owned() } else { let n = name(provider); if n.is_empty() { provider.to_owned() } else { n } };
    let entry_name = match entry { "masque" => "Warp Masque".to_owned(), "stealth" => "Proton Stealth".to_owned(), other => name(other) };
    let provider_name = if entry.is_empty() { provider_name } else { format!("{entry_name} → {provider_name}") };
    let transport = name(first_transport(provider, field(1)));
    if transport.is_empty() { format!("{provider_name} - {resolver}") } else { format!("{provider_name} {transport} - {resolver}") }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_summaries_read_like_the_desktops() {
        assert_eq!(route_summary("riseup", "masque>auto/udp/default"), "Warp Masque → Riseup UDP - VPN Default");
        assert_eq!(route_summary("vpngate", "jp/auto/quad9-h3"), "VPN Gate - Quad9 DoH3");
        assert_eq!(route_summary("riseup", "auto/auto/default"), "Riseup UDP - VPN Default");
        assert_eq!(route_summary(AUTO, "auto/auto/auto"), "Automatic");
        assert_eq!(route_summary_with_dns("warp", "endpoint/masque/auto-auto", Some(("quad9_unfiltered", "h2"))), "Warp Masque - Quad9 DoH2");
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
