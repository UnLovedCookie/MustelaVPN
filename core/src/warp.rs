//! Cloudflare WARP enrollment for WireGuard and MASQUE.
use crate::{json::{self, Json}, quote, user, Runner};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::x25519::{PublicKey, StaticSecret};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

const API: &str = "/v0a5641/reg";
const ERR: &str = "Cloudflare returned an invalid WARP registration or profile.";

/// The terms-of-service acceptance time sent with a new registration.
///
/// The device clock's exact offset from Cloudflare's would link separate
/// registrations from one computer, so the time is moved back by a random
/// 5 to 120 seconds, with random milliseconds, as if the terms were accepted
/// shortly before the request.
fn tos_timestamp() -> Result<String, String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?.as_millis() as i64;
    let mut noise = [0u8; 4];
    crate::sys::random(&mut noise).map_err(|error| format!("Could not generate a timestamp: {error}"))?;
    Ok(format_utc_millis(backdate(now, u32::from_be_bytes(noise))))
}
fn backdate(now_ms: i64, noise: u32) -> i64 {
    now_ms - 5_000 - i64::from(noise % 115_001)
}
fn format_utc_millis(ms: i64) -> String {
    let text = format_utc(ms.div_euclid(1000));
    format!("{}.{:03}Z", &text[..19], ms.rem_euclid(1000))
}
pub(crate) fn format_utc(seconds: i64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let (days, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000Z", time / 3600, time % 3600 / 60, time % 60)
}

fn key_pair() -> Result<(String,String),String> {
    let mut secret = [0u8; 32];
    crate::sys::random(&mut secret)
        .map_err(|error| format!("Could not generate a WireGuard key: {error}"))?;
    // WireGuard uses the clamped representation of the X25519 private key.
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
    let public = PublicKey::from(&StaticSecret::from(secret));
    Ok((STANDARD.encode(secret), STANDARD.encode(public.as_bytes())))
}
fn text<'a>(json: &'a Json, key: &str) -> Result<&'a str,&'static str> {
    json.get(key).and_then(Json::text).filter(|s| !s.is_empty()).ok_or(ERR)
}
fn config_profile(response: &Json, secret: &str) -> Result<String,&'static str> {
    let config = response.get("config").ok_or(ERR)?;
    let addresses = config.get("interface").and_then(|v|v.get("addresses")).ok_or(ERR)?;
    let v4: Ipv4Addr = text(addresses,"v4")?.parse().map_err(|_|ERR)?;
    let v6: Ipv6Addr = text(addresses,"v6")?.parse().map_err(|_|ERR)?;
    let peer = config.get("peers").and_then(Json::array).and_then(|a|a.first()).ok_or(ERR)?;
    let key = text(peer,"public_key")?;
    if key.len()!=44 || !key.ends_with('=') ||
        !key.as_bytes()[..43].iter().copied().all(|c| c.is_ascii_alphanumeric() || b"+/".contains(&c)) { return Err(ERR); }
    let endpoint = peer.get("endpoint").ok_or(ERR)?;
    let port = endpoint.get("ports").and_then(Json::array).and_then(|p|p.first()).and_then(|p| {
        if let Json::Number(n)=p {
            if *n>=1.0 && *n<=65535.0 && n.fract()==0.0 { return Some(*n as u16); }
        }
        None
    }).unwrap_or(2408);
    // Prefer the authenticated numeric endpoint so first connect works with offline blocking.
    let remote = text(endpoint,"v4").ok().and_then(|value| {
        let host = value.parse::<Ipv4Addr>().ok()
            .or_else(|| value.parse::<std::net::SocketAddrV4>().ok().map(|addr| *addr.ip()))?;
        Some(SocketAddr::from((host, port)).to_string())
    }).or_else(|| text(endpoint,"host").ok().and_then(|host| {
        if let Ok(addr)=host.parse::<SocketAddr>() { return Some(addr.to_string()); }
        let (name,port)=host.rsplit_once(':')?;
        if port.parse::<u16>().ok()? == 0 || !name.ends_with(".cloudflareclient.com") ||
            !name.bytes().all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c)) { return None; }
        Some(host.to_owned())
    })).or_else(|| {
        let host=text(endpoint,"v6").ok()?.parse::<Ipv6Addr>().ok()
            .or_else(|| text(endpoint,"v6").ok()?.parse::<std::net::SocketAddrV6>().ok().map(|a|*a.ip()))?;
        Some(SocketAddr::from((host,port)).to_string())
    }).ok_or(ERR)?;
    Ok(format!("[Interface]\nPrivateKey = {secret}\nAddress = {v4}/32, {v6}/128\nDNS = 1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001\nMTU = 1280\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {remote}\n"))
}
/// Every Mustela install sends the same request: no install, push or device
/// identifiers, a fixed locale and model, and one header set per API version
/// that matches the client it names. The registration itself goes over a
/// fresh Tor circuit without TLS resumption (see `control_http`).
fn request(
    path: &str, method: http::Method, token: &str, payload: &str, masque: bool,
) -> Result<Json, String> {
    let agent = if masque { "WARP for Android" } else { "1.1.1.1/6.38.9-5641 (Android 16.0.0)" };
    let version = if masque { "a-6.35-4471" } else { "a-6.38.9-5641" };
    let bearer = if token.is_empty() { String::new() } else { format!("Bearer {token}") };
    let content = if payload.is_empty() { "" } else { "application/json; charset=UTF-8" };
    let reply = crate::control_http::request(crate::control_http::WARP_HOST, path, method, &[
        ("user-agent", agent), ("cf-client-version", version),
        ("content-type", content), ("authorization", &bearer),
    ], payload)?;
    if !(200..300).contains(&reply.status) {
        return Err(format!("Cloudflare WARP API returned HTTP {}", reply.status));
    }
    json::parse(&reply.body).map_err(|_| ERR.into())
}

/// The registration body. The serial number is random for each registration
/// and never reused, so it carries no information about the device.
fn registration(public: &str, timestamp: &str, serial: &str, os_version: &str) -> String {
    format!(r#"{{"key":{},"tos":{},"install_id":"","fcm_token":"","serial_number":{},"locale":"en_US","model":"PC","os_version":{},"key_type":"curve25519","tunnel_type":"wireguard"}}"#,
        quote(public), quote(timestamp), quote(serial), quote(os_version))
}

fn credentials(device: &Json) -> Result<(&str, &str), String> {
    let id = text(device, "id")?;
    let token = text(device, "token")?;
    if id.len() > 128 || !id.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)) ||
        token.len() > 4096 || !token.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_./+=~".contains(&c)) {
        return Err(ERR.into());
    }
    Ok((id, token))
}
pub(crate) fn enroll<R:Runner>(r: &R, dir: &Path) -> Result<String,String> {
    enroll_once(r, dir, true)
}
fn enroll_once<R:Runner>(r: &R, dir: &Path, renew: bool) -> Result<String,String> {
    let pending=dir.join("wireguard-registration.json");
    let (secret,device)=match std::fs::read_to_string(&pending) {
        Ok(stored) => {
            let device=json::parse(&stored).map_err(|_|ERR)?;
            (text(&device,"private_key")?.to_owned(),device)
        }
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => {
            let (secret,public)=key_pair()?;
            let payload=registration(&public,&tos_timestamp()?,"","16.0.0");
            let device=request(API, http::Method::POST, "", &payload, false)?;
            if let Ok(profile)=config_profile(&device,&secret) { return Ok(profile); }
            let stored=format!(r#"{{"private_key":{},"id":{},"token":{}}}"#,quote(&secret),quote(text(&device,"id")?),quote(text(&device,"token")?));
            user::write_private(&pending,stored.as_bytes())?;
            (secret,device)
        }
        Err(_) => return Err("Could not read the saved WARP registration.".into()),
    };
    let (id, token) = credentials(&device)?;
    let result = request(&format!("{API}/{id}"), http::Method::GET, token, "", false);
    match result {
        Err(error) if renew && ["401", "404", "410"].iter().any(|status| {
            error.ends_with(&format!("returned HTTP {status}"))
        }) => {
            crate::diagnostic("INFO","Cloudflare invalidated the pending WARP registration. Registering a new identity.");
            std::fs::remove_file(&pending).map_err(|e| format!("Could not discard the stale registration: {e}"))?;
            enroll_once(r, dir, false)
        }
        result => Ok(config_profile(&result?,&secret)?)
    }
}

// Go's SEC1 parser needs the named curve in the key document.
fn masque_key_der(key: &p256::SecretKey) -> Result<Vec<u8>, String> {
    use p256::pkcs8::{der::{Decode, Encode}, AssociatedOid};
    use sec1::{EcParameters, EcPrivateKey};
    let der = key.to_sec1_der().map_err(|error| error.to_string())?;
    let mut sec1 = EcPrivateKey::from_der(der.as_slice()).map_err(|error| error.to_string())?;
    sec1.parameters = Some(EcParameters::NamedCurve(p256::NistP256::OID));
    sec1.to_der().map_err(|error| error.to_string())
}

fn masque_identity(secret: &str, pin: &str, endpoint: &str, ipv4: &str, ipv6: &str) -> String {
    format!(r#"{{"Secret":{},"Pin":{},"Endpoint":{},"IPv4":{},"IPv6":{}}}"#,
        quote(secret), quote(pin), quote(endpoint), quote(ipv4), quote(ipv6))
}

const MASQUE_IDENTITY: &str = "/usr/local/mustela/state/masque.json";

pub(crate) fn prepare_masque() -> Result<(), String> {
    use p256::{pkcs8::EncodePublicKey, SecretKey};
    let path = crate::sys::path(MASQUE_IDENTITY);
    const REGISTER: &str = "/v0a4471/reg";
    let path = path.as_path();
    if path.is_file() { return Ok(()); }
    let (_, public) = key_pair()?;
    let mut serial = [0u8; 8];
    crate::sys::random(&mut serial)
        .map_err(|error| format!("Could not generate a WARP device identifier: {error}"))?;
    let serial = format!("{:016x}", u64::from_be_bytes(serial));
    let payload = registration(&public, &tos_timestamp()?, &serial, "");
    let account = request(REGISTER, http::Method::POST, "", &payload, true)?;
    let (id, token) = credentials(&account)?;
    let mut key_bytes = [0u8; 32];
    crate::sys::random(&mut key_bytes)
        .map_err(|error| format!("Could not generate a MASQUE key: {error}"))?;
    let key = SecretKey::from_slice(&key_bytes).map_err(|error| error.to_string())?;
    let public = key.public_key().to_public_key_der().map_err(|error| error.to_string())?;
    let secret = masque_key_der(&key)?;
    // No device name: Cloudflare would store "Mustela VPN" on every account.
    let payload = format!(r#"{{"key":{},"key_type":"secp256r1","tunnel_type":"masque"}}"#,
        quote(&STANDARD.encode(public.as_bytes())));
    let record = request(&format!("{REGISTER}/{id}"), http::Method::PATCH, token, &payload, true)?;
    let config = record.get("config").ok_or(ERR)?;
    let addresses = config.get("interface").and_then(|v| v.get("addresses")).ok_or(ERR)?;
    let ipv4: Ipv4Addr = text(addresses, "v4")?.parse().map_err(|_| ERR)?;
    let ipv6: Ipv6Addr = text(addresses, "v6")?.parse().map_err(|_| ERR)?;
    let peer = config.get("peers").and_then(Json::array).and_then(|v| v.first()).ok_or(ERR)?;
    let pin = text(peer, "public_key")?;
    let host = text(peer.get("endpoint").ok_or(ERR)?, "v4")?;
    let endpoint = host.parse::<Ipv4Addr>().or_else(|_| host.parse::<std::net::SocketAddrV4>()
        .map(|addr| *addr.ip())).map_err(|_| ERR)?;
    let identity = masque_identity(&STANDARD.encode(secret), pin,
        &endpoint.to_string(), &ipv4.to_string(), &ipv6.to_string());
    user::write_private_file(path, identity.as_bytes())?;
    crate::sys::restrict_file(path)
}

/// The tunnel addresses Cloudflare assigned to the saved MASQUE identity.
#[cfg(windows)]
pub(crate) fn masque_addresses() -> Result<(Ipv4Addr, Ipv6Addr), String> {
    let stored = std::fs::read_to_string(crate::sys::path(MASQUE_IDENTITY))
        .map_err(|error| format!("Could not read the saved MASQUE identity: {error}"))?;
    let identity = json::parse(&stored)?;
    let ipv4 = text(&identity, "IPv4")?.parse().map_err(|_| ERR)?;
    let ipv6 = text(&identity, "IPv6")?.parse().map_err(|_| ERR)?;
    Ok((ipv4, ipv6))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_enrollment_timestamps_like_date() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00.000Z");
        assert_eq!(format_utc(1_796_947_199), "2026-12-10T23:59:59.000Z");
        assert_eq!(format_utc_millis(1_796_947_199_042), "2026-12-10T23:59:59.042Z");
        assert_eq!(format_utc_millis(-1), "1969-12-31T23:59:59.999Z");
    }
    #[test]
    fn backdates_terms_acceptance_by_five_seconds_to_two_minutes() {
        let now = 1_796_947_199_000;
        assert_eq!(backdate(now, 0), now - 5_000);
        assert_eq!(backdate(now, 115_000), now - 120_000);
        assert_eq!(backdate(now, 115_001), now - 5_000);
        assert!((0..=u32::MAX).step_by(7_919_191).all(|n| (5_000..=120_000).contains(&(now - backdate(now, n)))));
    }
    #[test]
    fn registrations_carry_no_device_identifiers() {
        let body = registration("KEY", "2026-12-10T23:59:59.042Z", "", "16.0.0");
        let parsed = json::parse(&body).unwrap();
        for field in ["install_id", "fcm_token", "serial_number"] {
            assert_eq!(parsed.get(field).and_then(Json::text), Some(""), "{field}");
        }
        assert_eq!(parsed.get("model").and_then(Json::text), Some("PC"));
        assert_eq!(parsed.get("locale").and_then(Json::text), Some("en_US"));
        assert!(!body.contains("Mustela"));
    }
    #[test]
    fn masque_key_names_the_p256_curve() {
        use p256::{pkcs8::{der::Decode, AssociatedOid}, SecretKey};
        use sec1::{EcParameters, EcPrivateKey};
        let key = SecretKey::from_slice(&[7; 32]).unwrap();
        let der = masque_key_der(&key).unwrap();
        let parsed = EcPrivateKey::from_der(&der).unwrap();
        assert!(matches!(parsed.parameters, Some(EcParameters::NamedCurve(oid)) if oid == p256::NistP256::OID));
        assert_eq!(SecretKey::from_sec1_der(&der).unwrap().public_key(), key.public_key());
    }

    #[test]
    fn produces_a_dual_stack_profile_from_registration() {
        let (secret, public)=key_pair().unwrap();
        assert_eq!(secret.len(),44);
        assert_ne!(secret,public);
        let response=json::parse(&format!(r#"{{"config":{{"interface":{{"addresses":{{"v4":"172.16.0.2","v6":"2606:4700::2"}}}},"peers":[{{"public_key":"{public}","endpoint":{{"host":"engage.cloudflareclient.com:2408","v4":"162.159.192.1:0","ports":[2408]}}}}]}}}}"#)).unwrap();
        let profile=config_profile(&response,&secret).unwrap();
        assert!(profile.contains("Endpoint = 162.159.192.1:2408\n"));
        assert!(profile.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
    }
}
