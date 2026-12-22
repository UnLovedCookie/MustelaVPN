//! One Proton guest for both transports, retries and benchmarks. A live
//! tunnel keeps its own copy so rotation never tears down a connection.
use super::*;

pub(super) const GUEST_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// A server list younger than this is used as it is.
pub(super) const LIST_FRESH: Duration = Duration::from_secs(5 * 60);
/// An older list, up to this age, still picks the server at once while a
/// newer one is fetched in the background. A server that went away since then
/// fails the connect, and the desktop's retry picks another.
pub(super) const LIST_USABLE: Duration = Duration::from_secs(6 * 60 * 60);

/// The guest available for new connections, persisted across service restarts.
pub(super) static CACHE: Mutex<Option<Guest>> = Mutex::new(None);
/// The identity the latest connect took, for its tunnel's local-agent sign-in
/// and certificate renewals. Kept in memory only.
pub(super) static TUNNEL: Mutex<Option<Guest>> = Mutex::new(None);
pub(super) static LISTING: AtomicBool = AtomicBool::new(false);
/// Serialize sign-up and certificate renewal, including refresh-token use.
static SIGNUP: Mutex<()> = Mutex::new(());

pub(super) fn cache() -> std::sync::MutexGuard<'static, Option<Guest>> {
    CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
pub(super) fn tunnel() -> std::sync::MutexGuard<'static, Option<Guest>> {
    TUNNEL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
pub(super) fn signup_lock() -> std::sync::MutexGuard<'static, ()> {
    SIGNUP.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn age(time: SystemTime) -> Duration {
    // A clock set back makes the age unknown: treat it as expired.
    SystemTime::now().duration_since(time).unwrap_or(Duration::MAX)
}

/// The saved guest session, beside the Proton profile in the service's state.
pub(super) fn guest_file() -> std::path::PathBuf { crate::sys::path("/usr/local/mustela/state/proton-wireguard/guest.json") }
pub(super) fn logicals_file() -> std::path::PathBuf { crate::sys::path("/usr/local/mustela/state/proton-wireguard/logicals.json") }

pub(super) fn seconds(time: SystemTime) -> u64 { time.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs()) }

pub(super) fn guest_text(guest: &Guest) -> String {
    crate::object(&[
        ("secret", quote(&guest.secret)), ("cert", quote(&guest.cert)), ("seed", quote(&STANDARD.encode(guest.seed))),
        ("uid", quote(&guest.uid)), ("access", quote(&guest.access)), ("refresh", quote(&guest.refresh)),
        ("public", quote(&guest.public_pem)), ("at", seconds(guest.at).to_string()), ("listed", seconds(guest.listed).to_string()),
        ("device", quote(&guest.device.text())), ("renew", seconds(guest.renew).to_string()),
    ])
}

pub(super) fn save_guest(guest: &Guest, with_list: bool) {
    let text = guest_text(guest);
    let saved = (!with_list || crate::user::write_private(&logicals_file(), guest.logicals.as_bytes()).is_ok())
        && crate::user::write_private(&guest_file(), text.as_bytes()).is_ok();
    if !saved { eprintln!("Mustela VPN Proton: could not save the guest session; the next restart signs up again"); }
}

pub(super) fn load_guest() -> Option<Guest> {
    guest_from(&std::fs::read_to_string(guest_file()).ok()?, std::fs::read_to_string(logicals_file()).ok()?)
}

pub(super) fn guest_from(text: &str, logicals: String) -> Option<Guest> {
    let saved = json::parse_bounded(text, crate::control_http::LIMIT).ok()?;
    let field = |key| saved.get(key).and_then(Json::text).map(str::to_owned);
    let time = |key| number(&saved, key).map(|value| UNIX_EPOCH + Duration::from_secs(value as u64));
    let seed: [u8; 32] = STANDARD.decode(field("seed")?).ok()?.try_into().ok()?;
    if logicals.len() > LOGICALS_LIMIT { return None; }
    // Older versions reset "at" on renewal, so retire previously used
    // credentials on upgrade. Unused pre-generated guests have a reliable age.
    if matches!(saved.get("used"), Some(Json::Bool(true))) { return None; }
    let device = Device::from_text(&field("device")?)?;
    let at = time("at")?;
    Some(Guest {
        device, renew: time("renew").unwrap_or(at + REFRESH_AFTER),
        secret: field("secret")?, cert: field("cert")?, seed, logicals,
        uid: field("uid")?, access: field("access")?, refresh: field("refresh")?, public_pem: field("public")?,
        at, listed: time("listed")?,
    })
}

/// Fetch a newer server list on the guest's session, in the background, unless
/// one is already being fetched. Skipped while the kill switch is armed, so it
/// never opens the setup exception behind a connect's back.
pub(super) fn refresh_list_later(guest: &Guest) {
    if crate::kill_switch::armed() || LISTING.swap(true, Ordering::SeqCst) { return; }
    let (device, uid, access) = (guest.device, guest.uid.clone(), guest.access.clone());
    std::thread::spawn(move || {
        let start = Instant::now();
        match free_logicals(&device, &uid, &access) {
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

pub(super) fn cached_guest() -> Result<Guest, String> {
    let _signup = signup_lock();
    cached_guest_now()
}

/// The cached identity from memory, or else from disk.
fn current() -> Option<Guest> {
    // Take the in-memory copy in its own statement: the guard must be gone
    // before the closure locks the cache again.
    let in_memory = cache().clone();
    in_memory.or_else(|| {
        let saved = load_guest()?;
        *cache() = Some(saved.clone());
        Some(saved)
    })
}

/// A clock rollback also ends reuse. Certificate renewal never changes at.
fn reusable(at: SystemTime, now: SystemTime) -> bool {
    now.duration_since(at).is_ok_and(|age| age < GUEST_FOR)
}

pub(super) fn unauthorized(error: &str) -> bool {
    error.starts_with("Proton VPN API returned HTTP 401:")
}

/// Called under SIGNUP. An old tunnel must never evict a newer identity.
pub(super) fn invalidate(guest: &Guest) {
    let mut cached = cache();
    if cached.as_ref().is_some_and(|g| g.seed == guest.seed) {
        *cached = None;
        if let Err(error) = std::fs::remove_file(guest_file()) {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!("Mustela VPN Proton: could not retire guest: {error}");
            }
        }
    }
}

fn cached_guest_now() -> Result<Guest, String> {
    let Some(mut guest) = current().filter(|g| reusable(g.at, SystemTime::now())) else {
        return sign_up();
    };
    match update(&mut guest) {
        Ok(()) if reusable(guest.at, SystemTime::now()) => Ok(guest),
        Ok(()) => sign_up(),
        Err(error) if unauthorized(&error) => {
            invalidate(&guest);
            sign_up()
        }
        Err(error) => Err(error),
    }
}

fn update(guest: &mut Guest) -> Result<(), String> {
    let due = SystemTime::now() >= guest.renew;
    if due { renew_guest(guest)?; }
    let listed = age(guest.listed);
    if listed < LIST_USABLE {
        if listed >= LIST_FRESH { refresh_list_later(guest); }
        return Ok(());
    }
    let list = || free_logicals(&guest.device, &guest.uid, &guest.access);
    let logicals = match list() {
        Err(error) if !due && unauthorized(&error) => {
            renew_guest(guest)?;
            free_logicals(&guest.device, &guest.uid, &guest.access)?
        }
        result => result?,
    };
    guest.logicals = logicals;
    guest.listed = SystemTime::now();
    *cache() = Some(guest.clone());
    save_guest(guest, true);
    Ok(())
}

/// Sign up a new identity (key, phone, credentialless session, then the
/// certificate and server list together) and cache it.
fn sign_up() -> Result<Guest, String> {
    let device = Device::random();
    let (secret, public_pem, seed) = key_pair()?;
    let start = Instant::now();
    let (uid, access, refresh) = guest_session(&device)?;
    crate::timing("Proton guest session", start);
    // The certificate and the server list need only the session, so fetch
    // them together: over Tor each round trip takes 2 to 3 s.
    let step = Instant::now();
    let source = crate::attempt::source();
    let (signed, logicals) = std::thread::scope(|scope| {
        let list = scope.spawn(|| crate::attempt::scoped(source, || free_logicals(&device, &uid, &access)));
        let signed = register_key(&device, &uid, &access, &public_pem);
        (signed, list.join().unwrap_or_else(|_| Err(ERR.to_owned())))
    });
    let (signed, logicals) = (signed?, logicals?);
    crate::timing("Proton certificate and server list", step);
    let now = SystemTime::now();
    let guest = Guest {
        device, renew: signed.renew,
        secret, cert: signed.cert, seed, logicals, uid, access, refresh, public_pem, at: now, listed: now,
    };
    *cache() = Some(guest.clone());
    save_guest(&guest, true);
    Ok(guest)
}

/// A renewal or the next guest starts this long before it is due, so a
/// connect seldom waits for one (a sign-up costs 12 to 16 s over Tor).
const PREPARE_AHEAD: Duration = Duration::from_secs(60 * 60);

/// Whether `guest` needs a renewal or a replacement within `PREPARE_AHEAD`.
fn prepare_due(guest: &Guest, now: SystemTime) -> bool {
    !reusable(guest.at, now + PREPARE_AHEAD) || now + PREPARE_AHEAD >= guest.renew
}

/// Renews the cached guest's certificate, or signs up its successor, in the
/// background when either falls due within `PREPARE_AHEAD`. Skipped while
/// the kill switch is armed (it never opens the setup exception behind a
/// connect's back) and while a tunnel is up with the Tor setting off: the
/// request would leave through that tunnel and tie the guest to it. A live
/// Proton tunnel renews its own guest.
pub(super) fn prepare_later() {
    static PREPARING: AtomicBool = AtomicBool::new(false);
    let blocked = || {
        let tunnel_up = crate::gota::active().is_some() || crate::sys::interface_exists(crate::TUNNEL);
        (crate::kill_switch::armed() && !crate::kill_switch::offline_armed())
            || (tunnel_up && !crate::kill_switch::tor_setup_enabled())
    };
    if blocked() || !cache().as_ref().is_some_and(|g| prepare_due(g, SystemTime::now())) { return; }
    if PREPARING.swap(true, Ordering::SeqCst) { return; }
    std::thread::spawn(move || {
        let start = Instant::now();
        let result = (|| {
            let _signup = signup_lock();
            let Some(mut guest) = current() else { return Ok(false) };
            let now = SystemTime::now();
            if !prepare_due(&guest, now) || blocked() { return Ok(false); }
            if !reusable(guest.at, now + PREPARE_AHEAD) { return sign_up().map(|_| true); }
            if proton_tunnel_active() && tunnel().as_ref().is_some_and(|t| t.seed == guest.seed) { return Ok(false); }
            match renew_guest(&mut guest) {
                Err(error) if unauthorized(&error) => { invalidate(&guest); Err(error) }
                result => result.map(|()| true),
            }
        })();
        match result {
            Ok(true) => crate::timing("Proton guest prepared ahead", start),
            Ok(false) => {}
            Err(error) => eprintln!("Mustela VPN Proton: preparing the guest ahead failed: {error}"),
        }
        PREPARING.store(false, Ordering::SeqCst);
    });
}

/// Every enrollment, including a fallback, observes the same age limit.
pub(super) fn connect_guest() -> Result<Guest, String> {
    let _signup = signup_lock();
    let guest = cached_guest_now()?;
    *tunnel() = Some(guest.clone());
    Ok(guest)
}

/// The guest session when one is already warm (in memory or saved, with a
/// server list that can still pick a server), without signing up. Otherwise
/// starts a sign-up in the background, so the next call has one, and returns
/// None: Automatic does not hold a connect for a 5 to 16 s sign-up just to
/// compare Proton with providers that answer at once.
pub(super) fn warm_guest() -> Option<Guest> {
    static WARMING: AtomicBool = AtomicBool::new(false);
    {
        let _signup = SIGNUP.try_lock().ok()?;
        if let Some(guest) = current().filter(|g| reusable(g.at, SystemTime::now()) && age(g.listed) < LIST_USABLE) {
            if age(guest.listed) >= LIST_FRESH { refresh_list_later(&guest); }
            drop(_signup);
            prepare_later();
            return Some(guest);
        }
    }
    if !crate::kill_switch::armed() && !WARMING.swap(true, Ordering::SeqCst) {
        std::thread::spawn(|| {
            // A Tor exit can time out; the next try gets another circuit. Without a
            // retry, Proton stayed out of every comparison until one happened to work.
            for pause in [0, 5, 30] {
                std::thread::sleep(Duration::from_secs(pause));
                if crate::kill_switch::armed() { break; }
                let start = Instant::now();
                match cached_guest() {
                    Ok(_) => { crate::timing("Proton guest setup for Automatic", start); break; }
                    Err(error) => eprintln!("Mustela VPN Proton: guest sign-up for Automatic failed: {error}"),
                }
            }
            WARMING.store(false, Ordering::SeqCst);
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_follows_creation_even_across_renewals_and_restarts() {
        let created = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(reusable(created, created));
        assert!(reusable(created, created + Duration::from_secs(86_399)));
        assert!(!reusable(created, created + Duration::from_secs(86_400)));
        assert!(!reusable(created, created - Duration::from_secs(1)));
    }

    #[test]
    fn prepares_an_hour_before_renewal_or_rotation() {
        let created = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let (secret, public_pem, seed) = key_pair().unwrap();
        let guest = Guest {
            device: Device::random(), renew: created + Duration::from_secs(12 * 3600), secret, cert: String::new(), seed,
            logicals: String::new(), uid: String::new(), access: String::new(), refresh: String::new(), public_pem,
            at: created, listed: created,
        };
        assert!(!prepare_due(&guest, created));
        assert!(!prepare_due(&guest, created + Duration::from_secs(11 * 3600 - 1)));
        assert!(prepare_due(&guest, created + Duration::from_secs(11 * 3600)));
        let renewed = Guest { renew: created + Duration::from_secs(30 * 3600), ..guest };
        assert!(!prepare_due(&renewed, created + Duration::from_secs(23 * 3600 - 1)));
        assert!(prepare_due(&renewed, created + Duration::from_secs(23 * 3600)));
    }

    #[test]
    fn network_and_policy_errors_do_not_rotate_guests() {
        assert!(unauthorized("Proton VPN API returned HTTP 401: Invalid access token"));
        for error in ["timeout", "Proton VPN API returned HTTP 429: slow down",
            "Proton VPN API returned HTTP 403: guest access disabled", "Proton VPN API returned HTTP 503: unavailable"] {
            assert!(!unauthorized(error));
        }
    }
}
