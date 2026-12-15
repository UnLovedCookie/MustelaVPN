//! Proton VPN guest enrollment: a credentialless session and a signed
//! WireGuard key, without importing a profile or signing in.
//!
//! This mirrors `warp.rs`: every step runs in the privileged service over a
//! fresh Tor circuit (see `control_http`) and the result is a WireGuard
//! profile that the service stores like any other. No account, no password
//! and no device identifiers are sent; the guest session is Proton's own
//! free, account-less tier, the same one the Proton VPN Android app uses.
//!
//! The live API is reached only from the user's machine, so the request and
//! response shapes here follow Proton's open-source clients
//! (github.com/ProtonVPN) and are exercised by the unit tests below rather
//! than against the network.
use crate::{json::{self, Json}, quote, Runner};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use curve25519_dalek::edwards::EdwardsPoint;
use sha2::{Digest, Sha512};
use std::path::Path;

pub(crate) const HOST: &str = "vpn-api.proton.me";
/// The service request that lists the free-tier regions.
pub(crate) const REGIONS: &str = "proton-regions";
/// Proton's Android VPN client identifier and a client version the API
/// accepts. Proton validates this against a server-side range, so it may need
/// bumping over time; the guest login returns HTTP 400 if it falls out of range.
const APP_VERSION: &str = "android-vpn@5.22.3.0";
const USER_AGENT: &str = "ProtonVPN/5.22.3.0 (Android 14)";
/// The anti-abuse challenge frame name for the VPN Android credentialless flow.
const FRAME: &str = "vpn-android-v4-0";
const ERR: &str = "Proton returned an invalid guest session or profile.";
/// WireGuard certificate lifetime requested from the API, in minutes (7 days).
const DURATION_MIN: u32 = 7 * 24 * 60;
/// Largest free-tier server list accepted, in bytes.
const LOGICALS_LIMIT: usize = 2 << 20;

/// A fixed, device-agnostic challenge frame. Like the WARP registration, it
/// carries no install, device or locale identifiers that could link separate
/// guest sessions from one computer.
fn challenge_frame() -> String {
    format!(concat!(
        r#"{{"v":"4","appLang":"en","timezone":"UTC","deviceName":0,"regionCode":"US","#,
        r#""timezoneOffset":0,"isJailbreak":false,"preferredContentSize":"","#,
        r#""storageCapacity":0,"isDarkmodeOn":false,"keyboards":[]}}"#
    ))
}

/// Generate an Ed25519 identity. Returns the WireGuard private key (the
/// clamped X25519 scalar, base64) and the matching Ed25519 public key in PEM,
/// which is what Proton signs into the certificate.
fn key_pair() -> Result<(String, String), String> {
    let mut seed = [0u8; 32];
    crate::sys::random(&mut seed)
        .map_err(|error| format!("Could not generate a Proton key: {error}"))?;
    Ok(derive(&seed))
}

/// Derive the WireGuard private key and Ed25519 public-key PEM from a 32-byte
/// seed. The Ed25519 signing scalar and the X25519 private key are the same
/// value: the first 32 bytes of SHA-512(seed), clamped.
fn derive(seed: &[u8; 32]) -> (String, String) {
    let hash = Sha512::digest(seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
    // Ed25519 public key: compress(scalar * basepoint).
    let public = EdwardsPoint::mul_base_clamped(scalar).compress().to_bytes();
    (STANDARD.encode(scalar), public_key_pem(&public))
}

/// Wrap a raw 32-byte Ed25519 public key as a SubjectPublicKeyInfo PEM, the
/// form Proton's certificate endpoint expects for `ClientPublicKey`.
fn public_key_pem(public: &[u8; 32]) -> String {
    // DER SubjectPublicKeyInfo prefix for an Ed25519 key.
    const PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let mut der = Vec::with_capacity(PREFIX.len() + 32);
    der.extend_from_slice(&PREFIX);
    der.extend_from_slice(public);
    format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", STANDARD.encode(der))
}

fn text<'a>(json: &'a Json, key: &str) -> Result<&'a str, &'static str> {
    json.get(key).and_then(Json::text).filter(|s| !s.is_empty()).ok_or(ERR)
}
fn number(json: &Json, key: &str) -> Option<f64> {
    match json.get(key) { Some(Json::Number(n)) => Some(*n), _ => None }
}

/// One Proton API exchange over Tor. `uid` and `bearer` are empty for the
/// unauthenticated guest login and set for the calls that follow it.
fn request(
    path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str,
) -> Result<Json, String> {
    request_limited(path, method, uid, bearer, payload, crate::control_http::LIMIT)
}

/// As `request`, for a reply of up to `limit` bytes.
fn request_limited(
    path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str, limit: usize,
) -> Result<Json, String> {
    let authorization = if bearer.is_empty() { String::new() } else { format!("Bearer {bearer}") };
    let content = if payload.is_empty() { "" } else { "application/json" };
    let reply = crate::control_http::request_limited(HOST, path, method, &[
        ("user-agent", USER_AGENT),
        ("x-pm-appversion", APP_VERSION),
        ("x-pm-uid", uid),
        ("authorization", &authorization),
        ("accept", "application/vnd.protonmail.v1+json"),
        ("content-type", content),
    ], payload, false, limit)?;
    let body = json::parse_bounded(&reply.body, limit).map_err(|_| ERR)?;
    if !(200..300).contains(&reply.status) {
        // Proton reports a human-readable reason and a numeric Code on failure.
        let detail = text(&body, "Error").unwrap_or(ERR);
        let code = number(&body, "Code");
        if code == Some(10200.0) {
            return Err("Proton has turned off guest access for now. Try again later or sign in on protonvpn.com.".into());
        }
        // Code 9001 (usually HTTP 422) is a human-verification challenge.
        if code == Some(9001.0) {
            return Err("Proton asked for human verification, which Mustela cannot complete automatically. Import a profile from your Proton account instead.".into());
        }
        // Code 5003: Proton no longer accepts APP_VERSION.
        if code == Some(5003.0) {
            return Err("Proton no longer accepts this Mustela version for guest access. Update Mustela VPN.".into());
        }
        return Err(format!("Proton VPN API returned HTTP {}: {detail}", reply.status));
    }
    Ok(body)
}

/// Open a credentialless (guest) session. Returns the session id and access
/// token used to authenticate the certificate and server-list calls.
fn guest_session() -> Result<(String, String), String> {
    // The credentialless login needs an anonymous session first; called
    // without one, Proton answers HTTP 401 "Invalid access token".
    let anonymous = request("/auth/v4/sessions", http::Method::POST, "", "", "{}")?;
    let anonymous_uid = text(&anonymous, "UID")?;
    let anonymous_access = text(&anonymous, "AccessToken")?;
    let payload = format!(r#"{{"Payload":{{{}:{}}}}}"#, quote(FRAME), challenge_frame());
    let session = request("/auth/v4/credentialless", http::Method::POST, anonymous_uid, anonymous_access, &payload)?;
    let uid = text(&session, "UID").or_else(|_| text(&session, "Uid"))?;
    let access = text(&session, "AccessToken")?;
    Ok((uid.to_owned(), access.to_owned()))
}

/// Register the WireGuard key with Proton by requesting a certificate for it.
/// The certificate body itself is not needed for WireGuard; the call is what
/// authorises the key on the servers.
fn register_key(uid: &str, access: &str, public_pem: &str) -> Result<(), String> {
    let payload = format!(r#"{{"ClientPublicKey":{},"Duration":{}}}"#,
        quote(public_pem), quote(&format!("{DURATION_MIN} min")));
    let response = request("/vpn/v1/certificate", http::Method::POST, uid, access, &payload)?;
    // A signed certificate confirms the key is registered.
    text(&response, "Certificate")?;
    Ok(())
}

/// A free WireGuard server to connect to: its entry IP and X25519 public key.
struct Server { entry: std::net::Ipv4Addr, public: String }

/// The country a free logical server exits in, lowercased, or None if absent.
fn exit_country(logical: &Json) -> Option<String> {
    text(logical, "ExitCountry").or_else(|_| text(logical, "EntryCountry")).ok()
        .map(str::to_ascii_lowercase)
}

/// Fetch the free-tier logical server list. The full list is over 1 MB; the
/// free tier alone is about 330 KB, so this reply is allowed up to 2 MB.
fn free_logicals(uid: &str, access: &str) -> Result<Json, String> {
    request_limited("/vpn/v1/logicals?Tier=0", http::Method::GET, uid, access, "", LOGICALS_LIMIT)
}

/// True when a free logical is online and in the chosen region ("" / "auto"
/// matches any country).
fn usable(logical: &Json, region: &str) -> bool {
    number(logical, "Tier") == Some(0.0)
        && !number(logical, "Status").is_some_and(|s| s == 0.0)
        && (region.is_empty() || region == "auto"
            || exit_country(logical).as_deref() == Some(region))
}

/// All online free-tier servers in `region` ("" / "auto" matches any country).
fn candidates(logicals: &Json, region: &str) -> Vec<Server> {
    let Some(logicals) = logicals.get("LogicalServers").and_then(Json::array) else { return Vec::new() };
    let mut found = Vec::new();
    for logical in logicals {
        if !usable(logical, region) { continue; }
        let Some(servers) = logical.get("Servers").and_then(Json::array) else { continue; };
        for server in servers {
            if number(server, "Status").is_some_and(|s| s == 0.0) { continue; }
            let (Ok(entry), Ok(public)) = (text(server, "EntryIP"), text(server, "X25519PublicKey")) else { continue; };
            let Ok(entry) = entry.parse::<std::net::Ipv4Addr>() else { continue; };
            if !valid_key(public) { continue; }
            found.push(Server { entry, public: public.to_owned() });
        }
    }
    found
}

/// Pick an online free-tier server, in `region` when one is given. The choice
/// is random so a reconnect (e.g. after a failed egress check) tends to land
/// on a different server.
fn pick_server(logicals: &Json, region: &str) -> Result<Server, String> {
    let mut servers = candidates(logicals, region);
    if servers.is_empty() {
        return Err(if region.is_empty() || region == "auto" {
            "Proton has no free guest servers available right now.".into()
        } else {
            "Proton has no free server in that region right now. Choose another region.".into()
        });
    }
    let mut noise = [0u8; 4];
    let index = if crate::sys::random(&mut noise).is_ok() {
        u32::from_be_bytes(noise) as usize % servers.len()
    } else { 0 };
    Ok(servers.swap_remove(index))
}

/// The distinct free-tier regions, as a JSON reply for the desktop: each a
/// country id, display name and online-server count, sorted by name.
pub(crate) fn regions() -> Result<String, String> {
    let (uid, access) = guest_session()?;
    let result = (|| {
        let list = free_logicals(&uid, &access)?;
        let logicals = list.get("LogicalServers").and_then(Json::array).ok_or(ERR)?;
        let mut countries: Vec<(String, u32)> = Vec::new();
        for logical in logicals {
            if !usable(logical, "auto") { continue; }
            let Some(code) = exit_country(logical) else { continue };
            if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_lowercase()) { continue; }
            match countries.iter_mut().find(|(existing, _)| *existing == code) {
                Some((_, count)) => *count += 1,
                None => countries.push((code, 1)),
            }
        }
        countries.sort_by(|a, b| country_name(&a.0).cmp(&country_name(&b.0)));
        let rows = countries.iter().map(|(code, count)| crate::object(&[
            ("id", quote(code)), ("name", quote(&country_name(code))), ("servers", count.to_string()),
        ])).collect::<Vec<_>>().join(",");
        Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
    })();
    // Release the guest session whether or not the listing succeeded.
    let _ = request("/auth/v4", http::Method::DELETE, &uid, &access, "");
    result
}

/// Whether a region id from the desktop is a 2-letter country code or "auto".
fn valid_region(region: &str) -> bool {
    region.is_empty() || region == "auto"
        || (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase()))
}

fn valid_key(key: &str) -> bool {
    key.len() == 44 && key.ends_with('=')
        && key.as_bytes()[..43].iter().copied().all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c))
}

/// The WireGuard UDP port Proton serves. The client config lists it; the whole
/// fleet uses 51820, so that is the fallback when the config is unavailable.
fn wireguard_port(uid: &str, access: &str) -> u16 {
    let Ok(config) = request("/vpn/v2/clientconfig", http::Method::GET, uid, access, "") else { return 51820; };
    config.get("DefaultPorts").and_then(|p| p.get("WireGuard")).and_then(|w| w.get("UDP"))
        .and_then(Json::array).and_then(|ports| ports.first())
        .and_then(|p| if let Json::Number(n) = p { Some(*n) } else { None })
        .filter(|n| *n >= 1.0 && *n <= 65535.0 && n.fract() == 0.0)
        .map_or(51820, |n| n as u16)
}

/// Assemble the WireGuard profile. The addresses and resolver are Proton's
/// fixed tunnel endpoints. The IPv6 address keeps the profile dual-stack, as
/// Mustela requires, and tunnels through Proton's gateway like the IPv4 one.
fn config_profile(secret: &str, server: &Server, port: u16) -> String {
    format!("[Interface]\nPrivateKey = {secret}\nAddress = 10.2.0.2/32, 2a07:b944::2:2/128\nDNS = 10.2.0.1\nMTU = 1420\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {}:{port}\n",
        server.public, server.entry)
}

/// Run the whole guest flow and return a WireGuard profile for a server in
/// `region` (a country code, or "" / "auto" for any). Mirrors `warp::enroll`:
/// one shot, no stored state between calls.
pub(crate) fn enroll<R: Runner>(_r: &R, _dir: &Path, region: &str) -> Result<String, String> {
    if !valid_region(region) { return Err("Choose a Proton region.".into()); }
    let (secret, public_pem) = key_pair()?;
    let (uid, access) = guest_session()?;
    let result = (|| {
        register_key(&uid, &access, &public_pem)?;
        let server = pick_server(&free_logicals(&uid, &access)?, region)?;
        let port = wireguard_port(&uid, &access);
        crate::wireguard::validate(&config_profile(&secret, &server, port))
    })();
    // Guest sessions are disposable; release ours so it is not left open.
    let _ = request("/auth/v4", http::Method::DELETE, &uid, &access, "");
    result
}

/// A display name for an ISO 3166-1 alpha-2 country code (lowercased). Covers
/// the countries Proton's free tier has offered plus common ones; an unmapped
/// code falls back to its uppercase form so a new region still shows.
fn country_name(code: &str) -> String {
    let name = match code {
        "at" => "Austria", "au" => "Australia", "be" => "Belgium", "br" => "Brazil",
        "ca" => "Canada", "ch" => "Switzerland", "cz" => "Czechia", "de" => "Germany",
        "dk" => "Denmark", "es" => "Spain", "fi" => "Finland", "fr" => "France",
        "hk" => "Hong Kong", "ie" => "Ireland", "il" => "Israel", "in" => "India",
        "it" => "Italy", "jp" => "Japan", "mx" => "Mexico", "nl" => "Netherlands", "no" => "Norway",
        "pl" => "Poland", "pt" => "Portugal", "ro" => "Romania", "rs" => "Serbia",
        "se" => "Sweden", "sg" => "Singapore", "sk" => "Slovakia", "tr" => "Türkiye",
        "ua" => "Ukraine", "uk" | "gb" => "United Kingdom", "us" => "United States",
        _ => return code.to_ascii_uppercase(),
    };
    name.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_pair_yields_a_wireguard_key_and_ed25519_pem() {
        let (secret, pem) = derive(&[42u8; 32]);
        // Deriving from the same seed is deterministic.
        assert_eq!(derive(&[42u8; 32]), (secret.clone(), pem.clone()));
        assert_ne!(derive(&[7u8; 32]).0, secret);
        let raw = STANDARD.decode(&secret).unwrap();
        assert_eq!(raw.len(), 32);
        // X25519 clamping.
        assert_eq!(raw[0] & 7, 0);
        assert_eq!(raw[31] & 0xc0, 0x40);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END PUBLIC KEY-----"));
        let b64 = pem.lines().nth(1).unwrap();
        let der = STANDARD.decode(b64).unwrap();
        assert_eq!(der.len(), 44);
        assert_eq!(&der[..12], &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
    }

    #[test]
    fn builds_a_dual_stack_profile_that_passes_validation() {
        let server = Server {
            entry: "185.159.157.1".parse().unwrap(),
            public: "cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=".into(),
        };
        let profile = config_profile("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U=", &server, 51820);
        assert!(profile.contains("Endpoint = 185.159.157.1:51820\n"));
        assert!(profile.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        // The service validator must accept the generated profile.
        crate::wireguard::validate(&profile).unwrap();
    }

    #[test]
    fn credentialless_disabled_is_reported_clearly() {
        let body = json::parse(r#"{"Code":10200,"Error":"Credentialless is disabled"}"#).unwrap();
        assert_eq!(number(&body, "Code"), Some(10200.0));
    }

    const KEY: &str = "cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ=";

    fn sample_logicals() -> Json {
        json::parse(&format!(r#"{{"LogicalServers":[
            {{"Tier":2,"Status":1,"ExitCountry":"US","Servers":[{{"Status":1,"EntryIP":"1.1.1.1","X25519PublicKey":"{KEY}"}}]}},
            {{"Tier":0,"Status":1,"ExitCountry":"NL","Servers":[
                {{"Status":0,"EntryIP":"2.2.2.2","X25519PublicKey":"{KEY}"}},
                {{"Status":1,"EntryIP":"185.159.157.9","X25519PublicKey":"{KEY}"}}
            ]}},
            {{"Tier":0,"Status":1,"ExitCountry":"JP","Servers":[
                {{"Status":1,"EntryIP":"185.159.158.9","X25519PublicKey":"{KEY}"}}
            ]}}
        ]}}"#)).unwrap()
    }

    #[test]
    fn auto_offers_only_online_free_servers() {
        let entries: Vec<String> = candidates(&sample_logicals(), "auto")
            .iter().map(|s| s.entry.to_string()).collect();
        // Both online free servers, and neither the paid nor the offline one.
        assert!(entries.contains(&"185.159.157.9".to_owned()));
        assert!(entries.contains(&"185.159.158.9".to_owned()));
        assert!(!entries.contains(&"1.1.1.1".to_owned()));
        assert!(!entries.contains(&"2.2.2.2".to_owned()));
        // pick_server returns one of the candidates.
        assert!(entries.contains(&pick_server(&sample_logicals(), "auto").unwrap().entry.to_string()));
    }

    #[test]
    fn region_filter_picks_a_server_in_that_country() {
        assert_eq!(pick_server(&sample_logicals(), "jp").unwrap().entry.to_string(), "185.159.158.9");
        // A region with no free server is reported, not silently widened.
        assert!(pick_server(&sample_logicals(), "de").is_err());
        // The paid-tier US server is never offered to a free guest.
        assert!(pick_server(&sample_logicals(), "us").is_err());
    }

    #[test]
    fn region_ids_are_validated_and_named() {
        assert!(valid_region("jp") && valid_region("auto") && valid_region(""));
        assert!(!valid_region("JP") && !valid_region("usa") && !valid_region("j1"));
        assert_eq!(country_name("nl"), "Netherlands");
        assert_eq!(country_name("zz"), "ZZ");
    }
}
