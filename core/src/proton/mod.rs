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
use crate::{json::{self, Json}, quote};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use curve25519_dalek::edwards::EdwardsPoint;
use sha2::{Digest, Sha512};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod agent;
mod device;
mod guest;
mod servers;
use agent::*;
use device::*;
use guest::*;
use servers::*;
pub(crate) use agent::{agent_signin, start_refresh, AGENT_CONNECT};
pub(crate) use servers::{service_fastest, FASTEST};

pub(crate) const HOST: &str = "vpn-api.proton.me";
/// The service request that lists the free-tier regions.
pub(crate) const REGIONS: &str = "proton-regions";
const ERR: &str = "Proton returned an invalid guest session or profile.";
/// Largest free-tier server list accepted, in bytes.
const LOGICALS_LIMIT: usize = 2 << 20;

/// Generate an Ed25519 identity. Returns the WireGuard private key (the
/// clamped X25519 scalar, base64) and the matching Ed25519 public key in PEM,
/// which is what Proton signs into the certificate.
fn key_pair() -> Result<(String, String, [u8; 32]), String> {
    let mut seed = [0u8; 32];
    crate::sys::random(&mut seed)
        .map_err(|error| format!("Could not generate a Proton key: {error}"))?;
    let (secret, pem) = derive(&seed);
    Ok((secret, pem, seed))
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

/// Largest number of attempts for a single exchange: a fresh Tor circuit is
/// opened per request, and a circuit occasionally stalls, so a timed-out
/// request is retried on a new one rather than failing the whole sign-up.
const ATTEMPTS: usize = 3;

/// Whether an error is a transient Tor timeout worth retrying on a fresh
/// circuit, as opposed to a cancellation or a real API error.
fn is_timeout(error: &str) -> bool {
    error != crate::attempt::CANCELLED && error.to_ascii_lowercase().contains("timed out")
}

/// One Proton API exchange over Tor, returning the raw response body. Retries
/// on a fresh circuit when a request times out; a cancelled attempt or an API
/// error is returned at once. `uid` and `bearer` are empty for the
/// unauthenticated guest login and set for the calls that follow it.
///
/// The request carries the headers Proton's Android app sends, in its order
/// (`ProtonApiBackend.prepareHeaders`, then OkHttp's own), for `device`.
fn exchange(
    device: &Device, path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str, limit: usize,
) -> Result<String, String> {
    let authorization = if bearer.is_empty() { String::new() } else { format!("Bearer {bearer}") };
    let content = if payload.is_empty() { "" } else { "application/json; charset=UTF-8" };
    let (app_version, user_agent) = (device.app_version(), device.user_agent());
    let mut last = ERR.to_owned();
    for _ in 0..ATTEMPTS {
        match crate::control_http::request_like_app(HOST, path, method.clone(), &[
            ("x-pm-appversion", &app_version),
            ("x-pm-locale", "en"),
            ("user-agent", &user_agent),
            ("accept", "application/vnd.protonmail.v1+json"),
            ("x-pm-uid", uid),
            ("authorization", &authorization),
            ("content-type", content),
        ], payload, limit) {
            Ok(reply) => return check(reply, limit),
            Err(error) if is_timeout(&error) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// Turn a reply into its body on success, or a clear message on failure.
fn check(reply: crate::control_http::Reply, limit: usize) -> Result<String, String> {
    if (200..300).contains(&reply.status) {
        return Ok(reply.body);
    }
    // Proton reports a human-readable reason and a numeric Code on failure.
    let body = json::parse_bounded(&reply.body, limit).map_err(|_| ERR)?;
    let detail = text(&body, "Error").unwrap_or(ERR);
    match number(&body, "Code") {
        Some(10200.0) =>
            Err("Proton has turned off guest access for now. Try again later or sign in on protonvpn.com.".into()),
        // Code 9001 (usually HTTP 422) is a human-verification challenge.
        Some(9001.0) =>
            Err("Proton asked for human verification, which Mustela cannot complete automatically. Import a profile from your Proton account instead.".into()),
        // Code 5003: Proton no longer accepts APP_VERSION.
        Some(5003.0) =>
            Err("Proton no longer accepts this Mustela version for guest access. Update Mustela VPN.".into()),
        _ => Err(format!("Proton VPN API returned HTTP {}: {detail}", reply.status)),
    }
}

/// One Proton API exchange over Tor, parsing the JSON reply.
fn request(
    device: &Device, path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str,
) -> Result<Json, String> {
    let body = exchange(device, path, method, uid, bearer, payload, crate::control_http::LIMIT)?;
    json::parse_bounded(&body, crate::control_http::LIMIT).map_err(|_| ERR.to_owned())
}

/// Open a credentialless (guest) session for `device`. Returns the session id
/// and access token used to authenticate the certificate and server-list calls.
fn guest_session(device: &Device) -> Result<(String, String, String), String> {
    // The app sends its device challenge frame with both calls.
    let payload = format!(r#"{{"Payload":{{{}:{}}}}}"#, quote(FRAME), device.frame(SystemTime::now()));
    // The credentialless login needs an anonymous session first; called
    // without one, Proton answers HTTP 401 "Invalid access token".
    let anonymous = request(device, "/auth/v4/sessions", http::Method::POST, "", "", &payload)?;
    let anonymous_uid = text(&anonymous, "UID")?;
    let anonymous_access = text(&anonymous, "AccessToken")?;
    let session = request(device, "/auth/v4/credentialless", http::Method::POST, anonymous_uid, anonymous_access, &payload)?;
    let uid = text(&session, "UID").or_else(|_| text(&session, "Uid"))?;
    let access = text(&session, "AccessToken")?;
    // The refresh token renews the session if it expires before the cert does.
    let refresh = session.get("RefreshToken").and_then(Json::text).unwrap_or_default();
    Ok((uid.to_owned(), access.to_owned(), refresh.to_owned()))
}

/// A certificate Proton signed for the WireGuard key, and when Proton says to
/// renew it.
pub(super) struct Signed { pub(super) cert: String, pub(super) renew: SystemTime }

/// Register the WireGuard key with Proton by requesting a certificate for it.
/// The call authorises the key on the servers, and the returned certificate is
/// the client credential for the per-server local agent (see `agent_signin`),
/// so it is kept rather than discarded.
///
/// The request body is the Android app's (`ProtonApiRetroFit.getCertificate`):
/// a session certificate, no features, the phone model as the device name, and
/// no lifetime, which Proton then chooses and reports as `RefreshTime`.
fn register_key(device: &Device, uid: &str, access: &str, public_pem: &str) -> Result<Signed, String> {
    let payload = crate::object(&[
        ("ClientPublicKey", quote(public_pem)), ("ClientPublicKeyMode", quote("EC")),
        ("DeviceName", quote(device.model())), ("Mode", quote("session")), ("Features", "[]".into()),
    ]);
    let response = request(device, "/vpn/v1/certificate", http::Method::POST, uid, access, &payload)?;
    // A signed certificate confirms the key is registered.
    let cert = text(&response, "Certificate")?.to_owned();
    Ok(Signed { cert, renew: renew_time(&response, SystemTime::now()) })
}

/// When to renew a certificate: Proton's `RefreshTime` (Unix seconds), kept
/// between 5 minutes and `REFRESH_AFTER` from `now`, or `REFRESH_AFTER` when
/// the reply has none.
fn renew_time(response: &Json, now: SystemTime) -> SystemTime {
    let latest = now + REFRESH_AFTER;
    match number(response, "RefreshTime").filter(|time| time.is_finite() && *time > 0.0) {
        Some(time) => (UNIX_EPOCH + Duration::from_secs(time as u64)).clamp(now + Duration::from_secs(300), latest),
        None => latest,
    }
}

/// A free WireGuard server to connect to: its entry IP, X25519 public key,
/// and where it takes Proton Stealth (WireGuard over TLS).
struct Server {
    entry: std::net::Ipv4Addr,
    public: String,
    stealth: std::net::SocketAddrV4,
    /// The exit country, lowercased, for spreading timing over countries.
    country: String,
    /// Where the server is, when the list says.
    place: Option<(f64, f64)>,
    /// Its logical server's load, 0 to 100.
    load: f64,
}

/// The server's Stealth entry: its "WireGuardTLS" address and first port when
/// the server list names them, else its usual entry IP on TCP 443, as
/// Proton's apps do.
fn stealth_entry(server: &Json, entry: std::net::Ipv4Addr) -> std::net::SocketAddrV4 {
    let tls = server.get("EntryPerProtocol").and_then(|entries| entries.get("WireGuardTLS"));
    let address = tls.and_then(|tls| text(tls, "IPv4").ok()).and_then(|ip| ip.parse().ok()).unwrap_or(entry);
    let port = tls.and_then(|tls| tls.get("Ports")).and_then(Json::array).and_then(|ports| ports.first())
        .and_then(|port| if let Json::Number(n) = port { Some(*n) } else { None })
        .filter(|n| *n >= 1.0 && *n <= 65535.0 && n.fract() == 0.0)
        .map_or(crate::stealth::DEFAULT_PORT, |n| n as u16);
    std::net::SocketAddrV4::new(address, port)
}

/// The country a free logical server exits in, lowercased, or None if absent.
fn exit_country(logical: &Json) -> Option<String> {
    text(logical, "ExitCountry").or_else(|_| text(logical, "EntryCountry")).ok()
        .map(str::to_ascii_lowercase)
}

/// Fetch the free-tier logical server list as its raw JSON body. The full list
/// is over 1 MB; the free tier alone is about 330 KB, so this reply is allowed
/// up to 2 MB. The body is cached and reparsed on use rather than kept as a
/// parsed tree, which is not cheap to clone.
fn free_logicals(device: &Device, uid: &str, access: &str) -> Result<String, String> {
    exchange(device, "/vpn/v1/logicals?Tier=0", http::Method::GET, uid, access, "", LOGICALS_LIMIT)
}

/// A guest identity: its session, the signed WireGuard key and the
/// free-server list. Signing up costs four API round trips, 12 to 16 s over
/// Tor, so one is signed up ahead of time and kept, on disk too, until a
/// connect uses it. Each connect then takes a new one (see `connect_guest`),
/// so Proton cannot link one connection to the next by its key or session.
#[derive(Clone)]
struct Guest {
    /// The phone this identity presents itself as to Proton's API.
    device: Device,
    /// Whether a connect has used this identity. A used one still serves the
    /// server list and its own tunnel's renewals, but never another connect.
    used: bool,
    /// When Proton asked for the certificate to be renewed.
    renew: SystemTime,
    /// The WireGuard private key whose public half is registered with Proton.
    secret: String,
    /// The certificate Proton signed for this key, the client credential for
    /// the local agent that clears the new peer's jail.
    cert: String,
    /// The 32-byte Ed25519 seed behind the certificate, for the agent's
    /// PKCS#8 client key.
    seed: [u8; 32],
    /// The raw free-tier logicals JSON, reparsed on use.
    logicals: String,
    /// Session and key material kept so the certificate can be renewed before
    /// it expires, without a fresh sign-up (see `refresh_certificate`).
    uid: String,
    access: String,
    refresh: String,
    public_pem: String,
    /// When the certificate was signed, and when the server list was fetched.
    at: SystemTime,
    listed: SystemTime,
}

pub(crate) fn country_title(code: &str) -> String { country_name(code) }

/// The distinct free-tier regions, as a JSON reply for the desktop: each a
/// country id, display name and online-server count, sorted by name.
pub(crate) fn regions() -> Result<String, String> {
    let start = Instant::now();
    let guest = cached_guest()?;
    crate::timing("Proton guest sign-up (cached when quick)", start);
    // Have the next connect's identity ready while the region list is shown.
    if guest.used { prepare_next_later(); }
    let list = json::parse_bounded(&guest.logicals, LOGICALS_LIMIT).map_err(|_| ERR)?;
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
    countries.sort_by_key(|a| country_name(&a.0));
    let rows = countries.iter().map(|(code, count)| crate::object(&[
        ("id", quote(code)), ("name", quote(&country_name(code))), ("servers", count.to_string()),
    ])).collect::<Vec<_>>().join(",");
    Ok(crate::object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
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

/// The WireGuard UDP port Proton's whole fleet serves. Proton's client config
/// lists it, but the value is fixed across the fleet, so it is used directly
/// rather than spending a Tor round trip on `/vpn/v2/clientconfig`.
const WG_PORT: u16 = 51820;

/// Assemble the WireGuard profile. The addresses and resolver are Proton's
/// fixed tunnel endpoints. The IPv6 address keeps the profile dual-stack, as
/// Mustela requires, and tunnels through Proton's gateway like the IPv4 one.
/// With `stealth`, the endpoint is the server's Stealth (TLS) entry.
fn config_profile(secret: &str, server: &Server, stealth: bool) -> String {
    let endpoint = if stealth { server.stealth } else { std::net::SocketAddrV4::new(server.entry, WG_PORT) };
    format!("[Interface]\nPrivateKey = {secret}\nAddress = 10.2.0.2/32, 2a07:b944::2:2/128\nDNS = 10.2.0.1\nMTU = 1420\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\n",
        server.public)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retry { New, Server, Transport }

impl Retry {
    fn guest<T>(self, new: impl FnOnce() -> T, current: impl FnOnce() -> T) -> T {
        match self { Self::New => new(), Self::Server | Self::Transport => current() }
    }
}

/// Run the whole guest flow and return a WireGuard profile for a server in
/// `region` (a country code, or "" / "auto" for any), over UDP or, with
/// `stealth`, through the server's Proton Stealth entry.
///
/// With `Retry::Server`, the server handed out last failed (no egress, or encrypted
/// DNS failed on it), so it is skipped for a while.
pub(crate) fn enroll(region: &str, stealth: bool, retry: Retry) -> Result<String, String> {
    if !valid_region(region) { return Err("Choose a Proton region.".into()); }
    // A new connect takes an identity no earlier connection used, normally the
    // one signed up ahead of time, so it needs no Tor round trips at all. A
    // retry on another server or transport is the same connect, so it keeps its identity.
    let guest = retry.guest(connect_guest, tunnel_guest)?;
    let list = json::parse_bounded(&guest.logicals, LOGICALS_LIMIT).map_err(|_| ERR)?;
    if retry == Retry::Server { skip_last_pick(); }
    let start = Instant::now();
    let server = pick_server(&list, region, crate::fastest::can_probe(false))?;
    crate::timing("Proton server choice", start);
    crate::wireguard::validate(&config_profile(&guest.secret, &server, stealth))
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
    fn only_a_new_connection_consumes_the_next_guest() {
        for retry in [Retry::Server, Retry::Transport] {
            assert_eq!(retry.guest(|| panic!("consumed a new guest"), || 42), 42);
        }
        assert_eq!(Retry::New.guest(|| 7, || panic!("reused a guest")), 7);
    }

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
            stealth: "185.159.157.2:443".parse().unwrap(),
            country: "nl".into(), place: None, load: 0.0,
        };
        let profile = config_profile("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U=", &server, false);
        assert!(profile.contains("Endpoint = 185.159.157.1:51820\n"));
        assert!(profile.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
        // The service validator must accept the generated profile.
        crate::wireguard::validate(&profile).unwrap();
        let stealth = config_profile("c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2U=", &server, true);
        assert!(stealth.contains("Endpoint = 185.159.157.2:443\n"));
        crate::wireguard::validate(&stealth).unwrap();
    }

    #[test]
    fn stealth_uses_the_wireguard_tls_entry_or_falls_back_to_443() {
        let entry = "185.159.157.1".parse().unwrap();
        let listed = json::parse(r#"{"EntryPerProtocol":{"WireGuardTLS":{"IPv4":"185.159.157.7","Ports":[8443]}}}"#).unwrap();
        assert_eq!(stealth_entry(&listed, entry).to_string(), "185.159.157.7:8443");
        let bare = json::parse(r#"{"EntryIP":"185.159.157.1"}"#).unwrap();
        assert_eq!(stealth_entry(&bare, entry).to_string(), "185.159.157.1:443");
    }

    fn reply(status: u16, body: &str) -> crate::control_http::Reply {
        crate::control_http::Reply { status, body: body.into() }
    }

    #[test]
    fn api_error_codes_map_to_clear_messages() {
        // A successful reply passes its body straight through.
        assert_eq!(check(reply(200, "{\"ok\":1}"), crate::control_http::LIMIT).unwrap(), "{\"ok\":1}");
        let disabled = check(reply(422, r#"{"Code":10200,"Error":"x"}"#), crate::control_http::LIMIT);
        assert!(disabled.unwrap_err().contains("turned off guest access"));
        let human = check(reply(422, r#"{"Code":9001,"Error":"x"}"#), crate::control_http::LIMIT);
        assert!(human.unwrap_err().contains("human verification"));
        let version = check(reply(400, r#"{"Code":5003,"Error":"x"}"#), crate::control_http::LIMIT);
        assert!(version.unwrap_err().contains("Update Mustela VPN"));
        let other = check(reply(500, r#"{"Error":"boom"}"#), crate::control_http::LIMIT);
        assert!(other.unwrap_err().contains("HTTP 500: boom"));
    }

    #[test]
    fn agent_status_requires_connected_and_unjailed() {
        // Connected and not jailed, in either field casing, clears the jail.
        assert!(agent_ready(br#"{"state":"connected","jail":false}"#));
        assert!(agent_ready(b"{\"features\":{}}\n{\"State\":\"Connected\",\"Jailed\":0}\n"));
        // Still jailed, or not yet connected, does not.
        assert!(!agent_ready(br#"{"state":"connected","jail":true}"#));
        assert!(!agent_ready(br#"{"state":"connecting","jail":false}"#));
        assert!(!agent_ready(b"not json yet"));
        // The real agent's reply, as captured on a Proton free server: binary
        // framing before the object and the jail flag nested under "features".
        let live = b"\0\0\0i{\"status\": {\"state\": \"connected\", \"features\": {\"netshield-level\": 1, \"jail\": false, \"safe-mode\": false}, \"restrictions\": [], \"connection-details\": {\"device-country\": \"US\"}}}";
        assert!(agent_ready(live));
        assert!(!agent_ready(b"\0\0\0i{\"status\": {\"state\": \"connected\", \"features\": {\"jail\": true}}}"));
        // A message cut off mid-way is not read as ready yet.
        assert!(!agent_ready(b"\0\0\0i{\"status\": {\"state\": \"connected\""));
    }

    #[test]
    fn pkcs8_wraps_the_ed25519_seed() {
        let key = pkcs8_key(&[9u8; 32]);
        let der = key.secret_pkcs8_der();
        assert_eq!(der.len(), 48);
        assert_eq!(&der[..16], &[0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
        assert_eq!(&der[16..], &[9u8; 32]);
    }

    #[test]
    fn pem_chain_parses_and_rejects_junk() {
        let der = [0x30, 0x03, 0x02, 0x01, 0x05];
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", STANDARD.encode(der));
        let certs = pem_certificates(&pem).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), der);
        assert!(pem_certificates("no pem here").is_err());
    }

    #[test]
    fn a_saved_guest_session_reads_back() {
        let (secret, public_pem, seed) = super::key_pair().unwrap();
        let at = super::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
        let guest = super::Guest {
            device: super::Device::random(), used: false, renew: at + std::time::Duration::from_secs(3600),
            secret, cert: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".into(), seed,
            logicals: "{}".into(), uid: "u".into(), access: "a\"b".into(), refresh: String::new(), public_pem,
            at, listed: at + std::time::Duration::from_secs(60),
        };
        let saved = super::guest_text(&guest);
        let back = super::guest_from(&saved, "{}".into()).unwrap();
        assert_eq!((back.secret, back.cert, back.seed, back.access, back.public_pem, back.at, back.listed),
            (guest.secret, guest.cert, guest.seed, guest.access, guest.public_pem, guest.at, guest.listed));
        assert_eq!((back.device, back.used, back.renew), (guest.device, false, guest.renew));
        assert!(super::guest_from("{}", "{}".into()).is_none());
        // A session saved by an older Mustela, without a device, was used by
        // earlier connects, so no new connect takes it.
        let old = saved.replace(r#","used":false"#, "").replace(&format!(r#","device":"{}""#, back.device.text()), "");
        assert!(super::guest_from(&old, "{}".into()).unwrap().used);
    }

    #[test]
    fn renewal_follows_protons_refresh_time_within_bounds() {
        let now = super::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
        let reply = |time: u64| json::parse(&format!(r#"{{"RefreshTime":{time}}}"#)).unwrap();
        assert_eq!(renew_time(&reply(1_800_003_600), now), now + std::time::Duration::from_secs(3600));
        // Too soon or too late is held to 5 minutes and REFRESH_AFTER.
        assert_eq!(renew_time(&reply(1_800_000_010), now), now + std::time::Duration::from_secs(300));
        assert_eq!(renew_time(&reply(1_900_000_000), now), now + REFRESH_AFTER);
        assert_eq!(renew_time(&json::parse("{}").unwrap(), now), now + REFRESH_AFTER);
    }

    #[test]
    fn only_timeouts_are_retried() {
        assert!(is_timeout("HTTPS setup request timed out"));
        assert!(is_timeout("Tor setup for vpn-api.proton.me: Timed out while waiting for answer from exit"));
        // A cancellation and a real API error are not retried.
        assert!(!is_timeout(crate::attempt::CANCELLED));
        assert!(!is_timeout("Proton VPN API returned HTTP 400: bad request"));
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
        assert!(entries.contains(&pick_server(&sample_logicals(), "auto", false).unwrap().entry.to_string()));
    }

    #[test]
    fn region_filter_picks_a_server_in_that_country() {
        assert_eq!(pick_server(&sample_logicals(), "jp", false).unwrap().entry.to_string(), "185.159.158.9");
        // A region with no free server is reported, not silently widened.
        assert!(pick_server(&sample_logicals(), "de", false).is_err());
        // The paid-tier US server is never offered to a free guest.
        assert!(pick_server(&sample_logicals(), "us", false).is_err());
    }

    #[test]
    fn automatic_prefers_low_load_and_skips_a_failed_server() {
        let list = json::parse(&format!(r#"{{"LogicalServers":[
            {{"Tier":0,"Status":1,"ExitCountry":"NL","Load":90,"Servers":[{{"Status":1,"EntryIP":"192.0.2.10","X25519PublicKey":"{KEY}"}}]}},
            {{"Tier":0,"Status":1,"ExitCountry":"NL","Load":10,"Servers":[{{"Status":1,"EntryIP":"192.0.2.11","X25519PublicKey":"{KEY}"}}]}}
        ]}}"#)).unwrap();
        let servers = candidates(&list, "auto");
        assert_eq!((servers[0].load, servers[1].load), (90.0, 10.0));
        assert_eq!(pick_server(&list, "nl", false).unwrap().entry.to_string(), "192.0.2.11");
        // After that server failed, the next pick moves on, and back once
        // nothing else is left.
        let fail = |ip: &str| FAILED.lock().unwrap().push((ip.parse().unwrap(), Instant::now()));
        fail("192.0.2.11");
        assert_eq!(pick_server(&list, "nl", false).unwrap().entry.to_string(), "192.0.2.10");
        fail("192.0.2.10");
        assert!(pick_server(&list, "nl", false).is_ok());
        FAILED.lock().unwrap().retain(|(ip, _)| !ip.to_string().starts_with("192.0.2."));
    }

    #[test]
    fn reads_server_positions() {
        let logical = json::parse(r#"{"Location":{"Lat":52.37,"Long":4.89}}"#).unwrap();
        assert_eq!(place(&logical), Some((52.37, 4.89)));
        assert_eq!(place(&json::parse(r#"{"Location":{"Lat":152,"Long":4}}"#).unwrap()), None);
    }

    #[test]
    fn region_ids_are_validated_and_named() {
        assert!(valid_region("jp") && valid_region("auto") && valid_region(""));
        assert!(!valid_region("JP") && !valid_region("usa") && !valid_region("j1"));
        assert_eq!(country_name("nl"), "Netherlands");
        assert_eq!(country_name("zz"), "ZZ");
    }
}
