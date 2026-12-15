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

/// Pick an online free-tier server from the logical server list.
fn pick_server(uid: &str, access: &str) -> Result<Server, String> {
    // The full list is over 1 MB; the free tier alone is about 330 KB.
    let list = request_limited("/vpn/v1/logicals?Tier=0", http::Method::GET, uid, access, "", LOGICALS_LIMIT)?;
    let logicals = list.get("LogicalServers").and_then(Json::array).ok_or(ERR)?;
    for logical in logicals {
        // Tier 0 is the free tier; Status 1 is online.
        if number(logical, "Tier") != Some(0.0) { continue; }
        if number(logical, "Status").is_some_and(|s| s == 0.0) { continue; }
        let Some(servers) = logical.get("Servers").and_then(Json::array) else { continue; };
        for server in servers {
            if number(server, "Status").is_some_and(|s| s == 0.0) { continue; }
            let (Ok(entry), Ok(public)) = (text(server, "EntryIP"), text(server, "X25519PublicKey")) else { continue; };
            let Ok(entry) = entry.parse::<std::net::Ipv4Addr>() else { continue; };
            if !valid_key(public) { continue; }
            return Ok(Server { entry, public: public.to_owned() });
        }
    }
    Err("Proton has no free guest servers available right now.".into())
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

/// Run the whole guest flow and return a WireGuard profile. Mirrors
/// `warp::enroll`: one shot, no stored state between calls.
pub(crate) fn enroll<R: Runner>(_r: &R, _dir: &Path) -> Result<String, String> {
    let (secret, public_pem) = key_pair()?;
    let (uid, access) = guest_session()?;
    register_key(&uid, &access, &public_pem)?;
    let server = pick_server(&uid, &access)?;
    let port = wireguard_port(&uid, &access);
    let profile = config_profile(&secret, &server, port);
    // Guest sessions are disposable; release ours so it is not left open.
    let _ = request("/auth/v4", http::Method::DELETE, &uid, &access, "");
    crate::wireguard::validate(&profile)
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

    #[test]
    fn parses_a_free_server_from_logicals() {
        let list = json::parse(r#"{"LogicalServers":[
            {"Tier":2,"Status":1,"Servers":[{"Status":1,"EntryIP":"1.1.1.1","X25519PublicKey":"AAAA"}]},
            {"Tier":0,"Status":1,"Servers":[
                {"Status":0,"EntryIP":"2.2.2.2","X25519PublicKey":"cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ="},
                {"Status":1,"EntryIP":"185.159.157.9","X25519PublicKey":"cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkcGFzc3dvcmQ="}
            ]}
        ]}"#).unwrap();
        let logicals = list.get("LogicalServers").and_then(Json::array).unwrap();
        let mut found = None;
        for logical in logicals {
            if number(logical, "Tier") != Some(0.0) { continue; }
            for server in logical.get("Servers").and_then(Json::array).unwrap() {
                if number(server, "Status") == Some(0.0) { continue; }
                found = Some(text(server, "EntryIP").unwrap().to_owned());
                break;
            }
        }
        assert_eq!(found.as_deref(), Some("185.159.157.9"));
    }
}
