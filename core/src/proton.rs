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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
fn exchange(
    path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str, limit: usize,
) -> Result<String, String> {
    let authorization = if bearer.is_empty() { String::new() } else { format!("Bearer {bearer}") };
    let content = if payload.is_empty() { "" } else { "application/json" };
    let mut last = ERR.to_owned();
    for _ in 0..ATTEMPTS {
        match crate::control_http::request_limited(HOST, path, method.clone(), &[
            ("user-agent", USER_AGENT),
            ("x-pm-appversion", APP_VERSION),
            ("x-pm-uid", uid),
            ("authorization", &authorization),
            ("accept", "application/vnd.protonmail.v1+json"),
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
    path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str,
) -> Result<Json, String> {
    request_limited(path, method, uid, bearer, payload, crate::control_http::LIMIT)
}

/// As `request`, for a reply of up to `limit` bytes.
fn request_limited(
    path: &str, method: http::Method, uid: &str, bearer: &str, payload: &str, limit: usize,
) -> Result<Json, String> {
    let body = exchange(path, method, uid, bearer, payload, limit)?;
    json::parse_bounded(&body, limit).map_err(|_| ERR.to_owned())
}

/// Open a credentialless (guest) session. Returns the session id and access
/// token used to authenticate the certificate and server-list calls.
fn guest_session() -> Result<(String, String, String), String> {
    // The credentialless login needs an anonymous session first; called
    // without one, Proton answers HTTP 401 "Invalid access token".
    let anonymous = request("/auth/v4/sessions", http::Method::POST, "", "", "{}")?;
    let anonymous_uid = text(&anonymous, "UID")?;
    let anonymous_access = text(&anonymous, "AccessToken")?;
    let payload = format!(r#"{{"Payload":{{{}:{}}}}}"#, quote(FRAME), challenge_frame());
    let session = request("/auth/v4/credentialless", http::Method::POST, anonymous_uid, anonymous_access, &payload)?;
    let uid = text(&session, "UID").or_else(|_| text(&session, "Uid"))?;
    let access = text(&session, "AccessToken")?;
    // The refresh token renews the session if it expires before the cert does.
    let refresh = session.get("RefreshToken").and_then(Json::text).unwrap_or_default();
    Ok((uid.to_owned(), access.to_owned(), refresh.to_owned()))
}

/// Register the WireGuard key with Proton by requesting a certificate for it.
/// The call authorises the key on the servers, and the returned certificate is
/// the client credential for the per-server local agent (see `agent_signin`),
/// so it is kept rather than discarded.
fn register_key(uid: &str, access: &str, public_pem: &str) -> Result<String, String> {
    let payload = format!(r#"{{"ClientPublicKey":{},"Duration":{}}}"#,
        quote(public_pem), quote(&format!("{DURATION_MIN} min")));
    let response = request("/vpn/v1/certificate", http::Method::POST, uid, access, &payload)?;
    // A signed certificate confirms the key is registered.
    Ok(text(&response, "Certificate")?.to_owned())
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
fn free_logicals(uid: &str, access: &str) -> Result<String, String> {
    exchange("/vpn/v1/logicals?Tier=0", http::Method::GET, uid, access, "", LOGICALS_LIMIT)
}

/// A warmed guest session: its credentials, the signed WireGuard key and the
/// free-server list, kept so a connect does not repeat the sign-up. Signing up
/// costs four API round trips, 12 to 16 s over Tor, so the session is reused
/// for as long as its certificate is (see `GUEST_FOR`) and kept on disk across
/// service restarts.
#[derive(Clone)]
struct Guest {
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

/// How long a guest session and its certificate are reused before a fresh
/// sign-up: the certificate has lasted about a day, and a connected tunnel
/// renews it after `REFRESH_AFTER`, so this stays well inside its life.
const GUEST_FOR: Duration = REFRESH_AFTER;
/// A server list younger than this is used as it is.
const LIST_FRESH: Duration = Duration::from_secs(5 * 60);
/// An older list, up to this age, still picks the server at once while a
/// newer one is fetched in the background. A server that went away since then
/// fails the connect, and the desktop's retry picks another.
const LIST_USABLE: Duration = Duration::from_secs(6 * 60 * 60);

static CACHE: Mutex<Option<Guest>> = Mutex::new(None);
static LISTING: AtomicBool = AtomicBool::new(false);

fn cache() -> std::sync::MutexGuard<'static, Option<Guest>> {
    CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn age(time: SystemTime) -> Duration {
    // A clock set back makes the age unknown: treat it as expired.
    SystemTime::now().duration_since(time).unwrap_or(Duration::MAX)
}

/// The saved guest session, beside the Proton profile in the service's state.
fn guest_file() -> std::path::PathBuf { crate::sys::path("/usr/local/mustela/state/proton-wireguard/guest.json") }
fn logicals_file() -> std::path::PathBuf { crate::sys::path("/usr/local/mustela/state/proton-wireguard/logicals.json") }

fn seconds(time: SystemTime) -> u64 { time.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs()) }

fn guest_text(guest: &Guest) -> String {
    crate::object(&[
        ("secret", quote(&guest.secret)), ("cert", quote(&guest.cert)), ("seed", quote(&STANDARD.encode(guest.seed))),
        ("uid", quote(&guest.uid)), ("access", quote(&guest.access)), ("refresh", quote(&guest.refresh)),
        ("public", quote(&guest.public_pem)), ("at", seconds(guest.at).to_string()), ("listed", seconds(guest.listed).to_string()),
    ])
}

fn save_guest(guest: &Guest, with_list: bool) {
    let text = guest_text(guest);
    let saved = (!with_list || crate::user::write_private(&logicals_file(), guest.logicals.as_bytes()).is_ok())
        && crate::user::write_private(&guest_file(), text.as_bytes()).is_ok();
    if !saved { eprintln!("Mustela VPN Proton: could not save the guest session; the next restart signs up again"); }
}

fn load_guest() -> Option<Guest> {
    guest_from(&std::fs::read_to_string(guest_file()).ok()?, std::fs::read_to_string(logicals_file()).ok()?)
}

fn guest_from(text: &str, logicals: String) -> Option<Guest> {
    let saved = json::parse_bounded(text, crate::control_http::LIMIT).ok()?;
    let field = |key| saved.get(key).and_then(Json::text).map(str::to_owned);
    let time = |key| number(&saved, key).map(|value| UNIX_EPOCH + Duration::from_secs(value as u64));
    let seed: [u8; 32] = STANDARD.decode(field("seed")?).ok()?.try_into().ok()?;
    if logicals.len() > LOGICALS_LIMIT { return None; }
    Some(Guest {
        secret: field("secret")?, cert: field("cert")?, seed, logicals,
        uid: field("uid")?, access: field("access")?, refresh: field("refresh")?, public_pem: field("public")?,
        at: time("at")?, listed: time("listed")?,
    })
}

/// Fetch a newer server list on the guest's session, in the background, unless
/// one is already being fetched. Skipped while the kill switch is armed, so it
/// never opens the setup exception behind a connect's back.
fn refresh_list_later(guest: &Guest) {
    if crate::kill_switch::armed() || LISTING.swap(true, Ordering::SeqCst) { return; }
    let (uid, access) = (guest.uid.clone(), guest.access.clone());
    std::thread::spawn(move || {
        let start = Instant::now();
        match free_logicals(&uid, &access) {
            Ok(logicals) => {
                crate::timing("Proton server list refresh", start);
                let mut cache = cache();
                if let Some(current) = cache.as_mut().filter(|current| current.uid == uid) {
                    current.logicals = logicals;
                    current.listed = SystemTime::now();
                    save_guest(current, true);
                }
            }
            Err(error) => eprintln!("Mustela VPN Proton: server list refresh failed: {error}"),
        }
        LISTING.store(false, Ordering::SeqCst);
    });
}

/// A guest session, reusing the warmed one (in memory or saved) while its
/// certificate is young, otherwise signing up (key, credentialless session,
/// then the certificate and server list together) and caching the result.
fn cached_guest() -> Result<Guest, String> {
    // One sign-up at a time: the region list, a connect and Automatic's
    // background warm-up can all ask at once, and each would otherwise sign
    // up its own guest over Tor. A caller that waited finds the new one cached.
    static SIGNUP: Mutex<()> = Mutex::new(());
    let _signup = SIGNUP.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    cached_guest_now()
}

fn cached_guest_now() -> Result<Guest, String> {
    // Take the in-memory copy in its own statement: the guard must be gone
    // before the closure locks the cache again.
    let in_memory = cache().clone();
    let current = in_memory.or_else(|| {
        let saved = load_guest()?;
        *cache() = Some(saved.clone());
        Some(saved)
    });
    if let Some(guest) = current.filter(|guest| age(guest.at) < GUEST_FOR) {
        let listed = age(guest.listed);
        if listed < LIST_FRESH { return Ok(guest); }
        if listed < LIST_USABLE { refresh_list_later(&guest); return Ok(guest); }
        // Too old to pick from: fetch the list now, on the same session.
        if let Ok(logicals) = free_logicals(&guest.uid, &guest.access) {
            let mut cache = cache();
            let current = cache.get_or_insert(guest);
            current.logicals = logicals;
            current.listed = SystemTime::now();
            save_guest(current, true);
            return Ok(current.clone());
        }
    }
    let (secret, public_pem, seed) = key_pair()?;
    let start = Instant::now();
    let (uid, access, refresh) = guest_session()?;
    crate::timing("Proton guest session", start);
    // The certificate and the server list need only the session, so fetch
    // them together: over Tor each round trip takes 2 to 3 s.
    let step = Instant::now();
    let source = crate::attempt::source();
    let (cert, logicals) = std::thread::scope(|scope| {
        let list = scope.spawn(|| crate::attempt::scoped(source, || free_logicals(&uid, &access)));
        let cert = register_key(&uid, &access, &public_pem);
        (cert, list.join().unwrap_or_else(|_| Err(ERR.to_owned())))
    });
    let (cert, logicals) = (cert?, logicals?);
    crate::timing("Proton certificate and server list", step);
    let now = SystemTime::now();
    let guest = Guest {
        secret, cert, seed, logicals, uid, access, refresh, public_pem, at: now, listed: now,
    };
    *cache() = Some(guest.clone());
    save_guest(&guest, true);
    Ok(guest)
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
            found.push(Server {
                entry, public: public.to_owned(), stealth: stealth_entry(server, entry),
                country: exit_country(logical).unwrap_or_default(), place: place(logical),
                load: number(logical, "Load").filter(|load| (0.0..=100.0).contains(load)).unwrap_or(50.0),
            });
        }
    }
    found
}

/// A logical server's position from its "Location", when given.
fn place(logical: &Json) -> Option<(f64, f64)> {
    let location = logical.get("Location")?;
    let (lat, long) = (number(location, "Lat")?, number(location, "Long")?);
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&long)).then_some((lat, long))
}

/// Servers handed out recently that then failed, skipped for a while so a
/// retry lands elsewhere. The last pick moves here when the desktop asks for
/// another server.
static FAILED: Mutex<Vec<(std::net::Ipv4Addr, Instant)>> = Mutex::new(Vec::new());
static LAST_PICK: Mutex<Option<std::net::Ipv4Addr>> = Mutex::new(None);
const FAILED_FOR: Duration = Duration::from_secs(15 * 60);

/// Marks the server handed out last as failed, so the next pick avoids it.
fn skip_last_pick() {
    let Some(last) = LAST_PICK.lock().ok().and_then(|mut last| last.take()) else { return };
    if let Ok(mut failed) = FAILED.lock() {
        failed.retain(|(ip, at)| *ip != last && at.elapsed() < FAILED_FOR);
        failed.push((last, Instant::now()));
    }
}

fn recently_failed(ip: std::net::Ipv4Addr) -> bool {
    FAILED.lock().is_ok_and(|failed| failed.iter().any(|(known, at)| *known == ip && at.elapsed() < FAILED_FOR))
}

/// Pick the fastest online free-tier server, in `region` when one is given.
/// Servers are timed with a TCP handshake to their Stealth port (the same
/// host as the WireGuard entry), and a busy server's round trip counts for
/// more, as Proton's apps weigh load. A server that just failed is skipped.
fn pick_server(logicals: &Json, region: &str, probe: bool) -> Result<Server, String> {
    let mut servers = working_candidates(logicals, region);
    if servers.is_empty() {
        return Err(if region.is_empty() || region == "auto" {
            "Proton has no free guest servers available right now.".into()
        } else {
            "Proton has no free server in that region right now. Choose another region.".into()
        });
    }
    let choices = timing_choices(&servers);
    let ranked = crate::fastest::order(&choices, probe);
    let (index, time) = ranked.first().copied().ok_or(ERR)?;
    let server = servers.swap_remove(index);
    crate::diagnostic("INFO", &format!("Proton chose {} ({}, load {:.0}%{}) from {} servers.",
        server.entry, server.country.to_ascii_uppercase(), server.load,
        time.map_or_else(|| ", not timed".to_owned(), |t| format!(", {} ms", t.as_millis())), choices.len()));
    if let Ok(mut last) = LAST_PICK.lock() { *last = Some(server.entry); }
    Ok(server)
}

/// The servers in `region`, leaving out ones that just failed unless no
/// others are left.
fn working_candidates(logicals: &Json, region: &str) -> Vec<Server> {
    let mut servers = candidates(logicals, region);
    if servers.iter().any(|server| !recently_failed(server.entry)) {
        servers.retain(|server| !recently_failed(server.entry));
    }
    servers
}

/// Each server as `crate::fastest` times it: a TCP handshake to its Stealth
/// port, counting a busy server's round trip for more.
fn timing_choices(servers: &[Server]) -> Vec<crate::fastest::Candidate> {
    servers.iter().map(|server| crate::fastest::Candidate {
        probe: server.stealth.into(),
        group: server.country.clone(),
        place: server.place,
        // Load 0 is neutral, a full server counts as 50% slower.
        factor: 1.0 + server.load / 200.0,
    }).collect()
}

/// The guest session when one is already warm (in memory or saved, with a
/// server list that can still pick a server), without signing up. Otherwise
/// starts a sign-up in the background, so the next call has one, and returns
/// None: Automatic does not hold a connect for a 5 to 16 s sign-up just to
/// compare Proton with providers that answer at once.
fn warm_guest() -> Option<Guest> {
    static WARMING: AtomicBool = AtomicBool::new(false);
    let in_memory = cache().clone();
    let current = in_memory.or_else(|| {
        let saved = load_guest()?;
        *cache() = Some(saved.clone());
        Some(saved)
    });
    if let Some(guest) = current.filter(|guest| age(guest.at) < GUEST_FOR && age(guest.listed) < LIST_USABLE) {
        if age(guest.listed) >= LIST_FRESH { refresh_list_later(&guest); }
        return Some(guest);
    }
    if !crate::kill_switch::armed() && !WARMING.swap(true, Ordering::SeqCst) {
        std::thread::spawn(|| {
            let start = Instant::now();
            match cached_guest() {
                Ok(_) => crate::timing("Proton guest sign-up for Automatic", start),
                Err(error) => eprintln!("Mustela VPN Proton: guest sign-up for Automatic failed: {error}"),
            }
            WARMING.store(false, Ordering::SeqCst);
        });
    }
    None
}

/// The service request for Automatic's Proton offer: "proton-fastest <region> <probe 0|1>".
/// The guest session and its server list live in the service's state, which
/// only the service can read, so the comparison runs there.
pub(crate) const FASTEST: &str = "proton-fastest ";

/// Service side of `FASTEST`: Proton's fastest free server in the region, as
/// JSON with its cost, whether it was timed, its country and a description,
/// or `{"none":true}` when no guest session is warm yet (one is then started
/// in the background) or no server is free there.
pub(crate) fn service_fastest(request: &str) -> Result<String, String> {
    let (region, probe) = request.split_once(' ').ok_or("Invalid Proton comparison request.")?;
    if !valid_region(region) || region.is_empty() { return Err("Choose a Proton region.".into()); }
    let probe = match probe { "1" => true, "0" => false, _ => return Err("Invalid Proton comparison request.".into()) };
    let Some((best, detail, country)) = fastest(region, probe) else { return Ok(crate::object(&[("none", "true".into())])) };
    Ok(crate::object(&[
        ("cost", best.cost_ms.map_or_else(|| "null".into(), |cost| format!("{cost:.3}"))),
        ("measured", best.time.is_some().to_string()),
        ("country", quote(&country)),
        ("detail", quote(&detail)),
    ]))
}

/// Proton's fastest free server in `region`: its cost (see
/// `crate::fastest::best`), a description, and the server's country as Proton
/// names it, the region to enroll in when one was asked for (Proton has used
/// "uk" for the ISO code "gb"). None when no guest session is warm yet or no
/// server is free there.
fn fastest(region: &str, probe: bool) -> Option<(crate::fastest::Best, String, String)> {
    let guest = warm_guest()?;
    let list = json::parse_bounded(&guest.logicals, LOGICALS_LIMIT).ok()?;
    let mut servers = working_candidates(&list, region);
    if servers.is_empty() && region == "gb" { servers = working_candidates(&list, "uk"); }
    let best = crate::fastest::best(&timing_choices(&servers), probe)?;
    let server = &servers[best.index];
    Some((best, format!("{} {} load {:.0}%", server.entry, server.country.to_ascii_uppercase(), server.load), server.country.clone()))
}

pub(crate) fn country_title(code: &str) -> String { country_name(code) }

/// The distinct free-tier regions, as a JSON reply for the desktop: each a
/// country id, display name and online-server count, sorted by name.
pub(crate) fn regions() -> Result<String, String> {
    let start = Instant::now();
    let guest = cached_guest()?;
    crate::timing("Proton guest sign-up (cached when quick)", start);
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
    countries.sort_by(|a, b| country_name(&a.0).cmp(&country_name(&b.0)));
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

/// Run the whole guest flow and return a WireGuard profile for a server in
/// `region` (a country code, or "" / "auto" for any), over UDP or, with
/// `stealth`, through the server's Proton Stealth entry.
///
/// With `another`, the server handed out last failed (no egress, or encrypted
/// DNS failed on it), so it is skipped for a while.
pub(crate) fn enroll<R: Runner>(_r: &R, _dir: &Path, region: &str, stealth: bool, another: bool) -> Result<String, String> {
    if !valid_region(region) { return Err("Choose a Proton region.".into()); }
    // Reuse the session, key and server list warmed by the region list when it
    // is still fresh, so a connect normally needs no Tor round trips at all.
    // The key is already registered; only a server has to be chosen.
    let guest = cached_guest()?;
    let list = json::parse_bounded(&guest.logicals, LOGICALS_LIMIT).map_err(|_| ERR)?;
    if another { skip_last_pick(); }
    let start = Instant::now();
    let server = pick_server(&list, region, crate::fastest::can_probe(false))?;
    crate::timing("Proton server choice", start);
    crate::wireguard::validate(&config_profile(&guest.secret, &server, stealth))
}

/// The per-server local agent, reached through the tunnel once it is up.
const AGENT_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 2, 0, 1);
const AGENT_PORT: u16 = 65432;
/// How long a connect waits in all for the local agent to report the peer is
/// out of jail. When the agent stays silent, new connections inside the same
/// tunnel stay silent too (five in 13.5 s on the laptop), while a new tunnel to
/// the same server got an answer in 0.3 s. So give up after two attempts and
/// let the desktop connect again on another server.
pub(crate) const AGENT_CONNECT: Duration = Duration::from_millis(5500);
/// A renewal on a long-lived tunnel has no faster way out, so it waits longer.
const AGENT_RENEW: Duration = Duration::from_secs(15);
/// How long one sign-in attempt may take. The agent normally answers in under
/// half a second, and a silent attempt rarely answers later (one waited 3 s
/// on the laptop), so a new attempt starts after this.
const AGENT_ATTEMPT: Duration = Duration::from_millis(1200);
/// The error when the agent never answers. The desktop matches "local agent"
/// to retry on another server, and it must not say "timed out", which would
/// repeat the whole check in the same tunnel.
pub(crate) const AGENT_SILENT: &str = "Proton's local agent did not answer through this tunnel.";

/// Clear the jail Proton puts a new guest WireGuard peer in. Until the client
/// authenticates to the per-server local agent with the enrollment
/// certificate, Proton drops most of the peer's traffic, so the egress probe
/// fails on an otherwise working tunnel. This connects to the agent over mTLS
/// inside the tunnel and returns once it reports the peer connected and
/// unjailed, opening a new connection when one stays silent, for up to
/// `budget`. `device` is the tunnel interface, so the connection routes
/// through Proton rather than the normal uplink.
pub(crate) fn agent_signin(device: &str, budget: Duration) -> Result<(), String> {
    let guest = cache().clone().ok_or("No Proton guest session to authenticate.")?;
    if guest.cert.is_empty() { return Err("Proton enrollment returned no certificate.".into()); }
    let config = agent_tls(&guest)?;
    let device = device.to_owned();
    let start = Instant::now();
    crate::control_http::wait(budget + Duration::from_secs(1), async move {
        let mut attempt = 1;
        loop {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() { return Err(AGENT_SILENT.to_owned()); }
            let result = match tokio::time::timeout(AGENT_ATTEMPT.min(left), agent_attempt(config.clone(), &device)).await {
                Ok(result) => result,
                Err(_) => Err("no answer".into()),
            };
            match result {
                Ok(()) => return Ok(()),
                Err(error) => eprintln!("Mustela VPN Proton: local-agent sign-in attempt {attempt} failed: {error}"),
            }
            attempt += 1;
            // A refused or reset connection fails at once; pace those retries.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
}

async fn agent_attempt(config: Arc<rustls::ClientConfig>, device: &str) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let socket = tokio::net::TcpSocket::new_v4().map_err(|e| e.to_string())?;
    crate::sys::bind_device(socket2::SockRef::from(&socket), device, false)
        .map_err(|e| format!("Could not bind the local-agent socket to the tunnel: {e}"))?;
    let stream = socket.connect((AGENT_IP, AGENT_PORT).into()).await
        .map_err(|e| format!("Could not reach the Proton local agent: {e}"))?;
    let name = rustls::pki_types::ServerName::IpAddress(AGENT_IP.into());
    let mut tls = tokio_rustls::TlsConnector::from(config).connect(name, stream).await
        .map_err(|e| format!("Local-agent TLS handshake failed: {e}"))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = tls.read(&mut chunk).await
            .map_err(|e| format!("Local-agent read failed: {e}"))?;
        if read == 0 { return Err("The Proton local agent closed before clearing the jail.".into()); }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 64 * 1024 { return Err("The Proton local agent sent too much data.".into()); }
        if agent_ready(&buffer) { return Ok(()); }
    }
}

/// How long after a sign-in to renew the certificate. Proton's guest cert has
/// lasted about 24h in testing (shorter than the 7 days requested), so renew
/// well inside that; a short retry covers a failed renewal.
const REFRESH_AFTER: Duration = Duration::from_secs(12 * 60 * 60);
const REFRESH_RETRY: Duration = Duration::from_secs(20 * 60);
/// Granularity of the refresh wait, so a disconnect ends the task promptly.
const REFRESH_STEP: Duration = Duration::from_secs(30);

/// Only the newest connection's refresh task keeps running; each connect bumps
/// this and older tasks see the change and exit.
static REFRESH_GEN: AtomicU64 = AtomicU64::new(0);

/// Keep the certificate and local-agent sign-in fresh for the life of the
/// tunnel. Proton's guest certificate expires within a day, and once it does
/// the peer is dropped, so a long-lived connection must renew it and sign in
/// again. Runs in the background and ends when the tunnel stops or another
/// connection supersedes it.
pub(crate) fn start_refresh(device: &str) {
    let generation = REFRESH_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let device = device.to_owned();
    std::thread::spawn(move || refresh_loop(generation, &device));
}

fn refresh_loop(generation: u64, device: &str) {
    let mut wait = REFRESH_AFTER;
    loop {
        let mut slept = Duration::ZERO;
        while slept < wait {
            std::thread::sleep(REFRESH_STEP);
            slept += REFRESH_STEP;
            // A newer connection, or a disconnect, ends this task.
            if REFRESH_GEN.load(Ordering::SeqCst) != generation { return; }
            if !proton_tunnel_active() { return; }
        }
        wait = match refresh_certificate().and_then(|()| agent_signin(device, AGENT_RENEW)) {
            Ok(()) => {
                crate::diagnostic("INFO", "Renewed the Proton guest certificate and local-agent sign-in.");
                REFRESH_AFTER
            }
            Err(error) => {
                crate::diagnostic("WARN", &format!("Proton certificate renewal failed, will retry: {error}"));
                REFRESH_RETRY
            }
        };
    }
}

/// Whether the active tunnel is Proton's (so a refresh task should keep going).
fn proton_tunnel_active() -> bool {
    crate::gota::active().is_some_and(|(provider, _, _)| provider == crate::wireguard::Provider::Proton)
}

/// Renew the certificate for the existing key, refreshing the session token
/// first if Proton has expired it. Updates the cached guest in place.
fn refresh_certificate() -> Result<(), String> {
    let guest = cache().clone().ok_or("No Proton guest session to renew.")?;
    let (uid, access, refresh, cert) = match register_key(&guest.uid, &guest.access, &guest.public_pem) {
        Ok(cert) => (guest.uid, guest.access, guest.refresh, cert),
        Err(_) if !guest.refresh.is_empty() => {
            let (uid, access, refresh) = refresh_session(&guest.uid, &guest.refresh)?;
            let cert = register_key(&uid, &access, &guest.public_pem)?;
            (uid, access, refresh, cert)
        }
        Err(error) => return Err(error),
    };
    if let Some(current) = cache().as_mut() {
        current.uid = uid;
        current.access = access;
        current.refresh = refresh;
        current.cert = cert;
        current.at = SystemTime::now();
        save_guest(current, false);
    }
    Ok(())
}

/// Exchange a refresh token for a new access token on the same session.
fn refresh_session(uid: &str, refresh: &str) -> Result<(String, String, String), String> {
    let payload = format!(
        r#"{{"GrantType":"refresh_token","ResponseType":"token","RefreshToken":{},"RedirectURI":"https://protonvpn.com"}}"#,
        quote(refresh));
    let session = request("/auth/v4/refresh", http::Method::POST, uid, "", &payload)?;
    let new_uid = text(&session, "UID").unwrap_or(uid).to_owned();
    let access = text(&session, "AccessToken")?.to_owned();
    let new_refresh = session.get("RefreshToken").and_then(Json::text).unwrap_or(refresh).to_owned();
    Ok((new_uid, access, new_refresh))
}

/// True once an agent status message in `buffer` reports the peer connected and
/// not jailed. The agent frames each JSON message with a few binary bytes
/// (seen on the laptop: `\0\0\0i{"status": {...}}`), so every top-level JSON
/// object in the buffer is cut out and checked.
fn agent_ready(buffer: &[u8]) -> bool {
    json_objects(buffer).iter().filter_map(|piece| json::parse(piece).ok())
        .any(|message| connected_and_free(message.get("status").unwrap_or(&message)))
}

/// The complete top-level `{...}` objects in `buffer`, skipping framing bytes
/// between them. A trailing object that has not fully arrived is left out.
fn json_objects(buffer: &[u8]) -> Vec<String> {
    let (mut objects, mut depth, mut start, mut in_string, mut escaped) = (Vec::new(), 0usize, 0usize, false, false);
    for (index, &byte) in buffer.iter().enumerate() {
        if in_string {
            if escaped { escaped = false; }
            else if byte == b'\\' { escaped = true; }
            else if byte == b'"' { in_string = false; }
            continue;
        }
        match byte {
            b'"' if depth > 0 => in_string = true,
            b'{' => { if depth == 0 { start = index; } depth += 1; }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 { objects.push(String::from_utf8_lossy(&buffer[start..=index]).into_owned()); }
            }
            _ => {}
        }
    }
    objects
}

/// Whether a local-agent status object says the peer is connected and unjailed.
/// The agent nests the jail flag under "features"; older shapes put it at the top.
fn connected_and_free(status: &Json) -> bool {
    let state = status.get("State").or_else(|| status.get("state")).and_then(Json::text);
    fn flag(json: &Json) -> Option<&Json> { json.get("Jailed").or_else(|| json.get("jailed")).or_else(|| json.get("jail")) }
    let jail = flag(status).or_else(|| status.get("features").or_else(|| status.get("Features")).and_then(flag));
    let jailed = match jail {
        Some(Json::Bool(flag)) => *flag,
        Some(Json::Number(value)) => *value != 0.0,
        _ => false,
    };
    state.is_some_and(|state| state.eq_ignore_ascii_case("connected")) && !jailed
}

/// A TLS client config for the local agent: the enrollment certificate and its
/// Ed25519 key as client credentials, and a verifier scoped to Proton. The
/// agent sits on a fixed private address inside the tunnel we just built, so a
/// public PKI root does not apply; the verifier requires the server
/// certificate to be Proton's (its DER names "ProtonVPN") and still checks the
/// handshake signature cryptographically.
fn agent_tls(guest: &Guest) -> Result<Arc<rustls::ClientConfig>, String> {
    let certs = pem_certificates(&guest.cert)?;
    let key = pkcs8_key(&guest.seed);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(ProtonAgentVerifier {
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Local-agent TLS setup failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key.into())
        .map_err(|e| format!("Local-agent client certificate rejected: {e}"))?;
    Ok(Arc::new(config))
}

/// Extract every certificate from a PEM chain as DER.
fn pem_certificates(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certificates = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let body = &rest[start + BEGIN.len()..];
        let end = body.find(END).ok_or("Malformed Proton certificate.")?;
        let base64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
        let der = STANDARD.decode(&base64).map_err(|_| "Invalid Proton certificate encoding.")?;
        certificates.push(rustls::pki_types::CertificateDer::from(der));
        rest = &body[end + END.len()..];
    }
    if certificates.is_empty() { return Err("Proton returned no certificate.".into()); }
    Ok(certificates)
}

/// Wrap a 32-byte Ed25519 seed as a PKCS#8 private key (the form rustls wants
/// for client auth).
fn pkcs8_key(seed: &[u8; 32]) -> rustls::pki_types::PrivatePkcs8KeyDer<'static> {
    // PKCS#8 PrivateKeyInfo prefix for an Ed25519 key, then the 32-byte seed.
    const PREFIX: [u8; 16] =
        [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    let mut der = Vec::with_capacity(PREFIX.len() + seed.len());
    der.extend_from_slice(&PREFIX);
    der.extend_from_slice(seed);
    rustls::pki_types::PrivatePkcs8KeyDer::from(der)
}

/// A certificate verifier scoped to the Proton local agent: it accepts the
/// server certificate only when its DER names ProtonVPN, and otherwise defers
/// to the crypto provider for the handshake-signature checks.
#[derive(Debug)]
struct ProtonAgentVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for ProtonAgentVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().windows(PROTON_NAME.len()).any(|window| window == PROTON_NAME) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("The local-agent certificate is not Proton's.".into()))
        }
    }

    fn verify_tls12_signature(
        &self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

const PROTON_NAME: &[u8] = b"ProtonVPN";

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
            secret, cert: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".into(), seed,
            logicals: "{}".into(), uid: "u".into(), access: "a\"b".into(), refresh: String::new(), public_pem,
            at, listed: at + std::time::Duration::from_secs(60),
        };
        let back = super::guest_from(&super::guest_text(&guest), "{}".into()).unwrap();
        assert_eq!((back.secret, back.cert, back.seed, back.access, back.public_pem, back.at, back.listed),
            (guest.secret, guest.cert, guest.seed, guest.access, guest.public_pem, guest.at, guest.listed));
        assert!(super::guest_from("{}", "{}".into()).is_none());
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
