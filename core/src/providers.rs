//! What both apps show about each provider and how a connection reads: the
//! provider and DNS cards (name, tags, note, privacy policy), and the route
//! summary line ("Warp Masque - Quad9 DoH3"). The desktop's egui screens and
//! the Android app's Kotlin screens read this one table (`table` is what the
//! `providers` request returns), so a wording or link change happens once.

pub const AUTO: &str = "auto";
pub const DEFAULT_DNS_PROVIDER: &str = "auto";

/// One card on the VPN or DNS page.
pub struct Card {
    pub id: &'static str,
    pub title: &'static str,
    pub tags: &'static [&'static str],
    pub note: &'static str,
    pub policy: Option<&'static str>,
}

pub const VPNGATE_WARNING: &str = "VPN Gate servers are run by volunteers, not a company. They are not private: \
    the operator can see traffic that is not encrypted end to end, and VPN Gate keeps connection logs for 3 months.";

const WINDSCRIBE_NOTE: &str = "Mustela manages a free hashed account and replaces it after 24 hours, when the data allowance \
    runs out, or if Windscribe rejects the hash. Windscribe may request a captcha.";

/// The VPN providers, in display order, Automatic first.
pub const VPN: [Card; 6] = [
    Card { id: AUTO, title: "Automatic", tags: &["Fastest Provider"],
        note: "Compare every provider and connect to the fastest, in its fastest region, with its fastest protocol.", policy: None },
    Card { id: "riseup", title: "Riseup VPN", tags: &["Open Source", "No Logs"], note: "",
        policy: Some("https://riseup.net/en/about-us/policy/privacy-policy") },
    Card { id: "warp", title: "Cloudflare WARP", tags: &["Closed Source", "Minimal Logs"], note: "",
        policy: Some("https://developers.cloudflare.com/warp-client/privacy/") },
    Card { id: "proton", title: "Proton VPN", tags: &["Open Source", "No Logs"], note: "",
        policy: Some("https://protonvpn.com/privacy-policy") },
    Card { id: "windscribe", title: "Windscribe", tags: &["Open Source", "No Logs"], note: WINDSCRIBE_NOTE,
        policy: Some("https://windscribe.com/privacy") },
    Card { id: "vpngate", title: "VPN Gate", tags: &["Keeps logs for 3 Months"], note: VPNGATE_WARNING,
        policy: Some("https://www.vpngate.net/en/about_abuse.aspx") },
];

/// The encrypted DNS choices, in display order.
pub const DNS: [Card; 6] = [
    Card { id: DEFAULT_DNS_PROVIDER, title: "Automatic", tags: &["Fastest Response"],
        note: "Choose the fastest compatible encrypted DNS configuration when connecting.", policy: None },
    Card { id: "quad9", title: "Quad9", tags: &["No Logs"],
        note: "Use Quad9’s encrypted resolver on the Mustela VPN connection.", policy: Some("https://quad9.net/privacy/policy/") },
    Card { id: "adguard", title: "AdGuard DNS", tags: &["Minimal Logs"],
        note: "Use AdGuard’s encrypted resolver on the Mustela VPN connection.", policy: Some("https://adguard-dns.io/en/privacy.html") },
    Card { id: "controld", title: "Control D", tags: &["No Logs"],
        note: "Use one of Control D’s free encrypted DNS configurations.", policy: Some("https://docs.controld.com/docs/free-dns") },
    Card { id: "cloudflare", title: "Cloudflare 1.1.1.1", tags: &["Minimal Logs"],
        note: "Use the standard or Families configuration of Cloudflare’s encrypted resolver.",
        policy: Some("https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/") },
    Card { id: "default", title: "VPN Default", tags: &[], note: "Use DNS from the VPN profile.", policy: None },
];

pub fn privacy_policy(id: &str) -> Option<&'static str> {
    VPN.iter().chain(DNS.iter()).find(|card| card.id == id).and_then(|card| card.policy)
}

pub fn provider_title(id: &str) -> &'static str { VPN.iter().find(|card| card.id == id).map_or("", |card| card.title) }

pub fn dns_title(id: &str) -> &'static str { DNS.iter().find(|card| card.id == id).map_or("Encrypted DNS", |card| card.title) }

/// The table as JSON: `{"ok":true,"vpn":[{id,title,tags,note,policy}],"dns":[...]}`.
pub fn table() -> String {
    let rows = |cards: &[Card]| format!("[{}]", cards.iter().map(|card| crate::object(&[
        ("id", crate::quote(card.id)), ("title", crate::quote(card.title)),
        ("tags", format!("[{}]", card.tags.iter().map(|tag| crate::quote(tag)).collect::<Vec<_>>().join(","))),
        ("note", crate::quote(card.note)), ("policy", crate::quote(card.policy.unwrap_or(""))),
    ])).collect::<Vec<_>>().join(","));
    crate::object(&[("ok", "true".into()), ("vpn", rows(&VPN)), ("dns", rows(&DNS))])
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
            "h3" => "DoH3", "h2" => "DoH2", "dot" => "DoT", "doq" => "DoQ", "dnscrypt" => "DNSCrypt", _ => "",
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
    let transport = name(field(1));
    if transport.is_empty() { format!("{provider_name} - {resolver}") } else { format!("{provider_name} {transport} - {resolver}") }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_summaries_read_like_the_desktops() {
        assert_eq!(route_summary("riseup", "masque>auto/udp/default"), "Warp Masque → Riseup UDP - VPN Default");
        assert_eq!(route_summary("vpngate", "jp/auto/quad9-h3"), "VPN Gate - Quad9 DoH3");
        assert_eq!(route_summary(AUTO, "auto/auto/auto"), "Automatic");
        assert_eq!(route_summary_with_dns("warp", "endpoint/masque/auto-auto", Some(("quad9_unfiltered", "h2"))), "Warp Masque - Quad9 DoH2");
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
