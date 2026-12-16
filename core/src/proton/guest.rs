//! The guest session: signing up, caching it in memory and on disk, and
//! keeping its server list fresh.
use super::*;

/// How long a guest session and its certificate are reused before a fresh
/// sign-up: the certificate has lasted about a day, and a connected tunnel
/// renews it after `REFRESH_AFTER`, so this stays well inside its life.
pub(super) const GUEST_FOR: Duration = REFRESH_AFTER;
/// A server list younger than this is used as it is.
pub(super) const LIST_FRESH: Duration = Duration::from_secs(5 * 60);
/// An older list, up to this age, still picks the server at once while a
/// newer one is fetched in the background. A server that went away since then
/// fails the connect, and the desktop's retry picks another.
pub(super) const LIST_USABLE: Duration = Duration::from_secs(6 * 60 * 60);

pub(super) static CACHE: Mutex<Option<Guest>> = Mutex::new(None);
pub(super) static LISTING: AtomicBool = AtomicBool::new(false);

pub(super) fn cache() -> std::sync::MutexGuard<'static, Option<Guest>> {
    CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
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
    Some(Guest {
        secret: field("secret")?, cert: field("cert")?, seed, logicals,
        uid: field("uid")?, access: field("access")?, refresh: field("refresh")?, public_pem: field("public")?,
        at: time("at")?, listed: time("listed")?,
    })
}

/// Fetch a newer server list on the guest's session, in the background, unless
/// one is already being fetched. Skipped while the kill switch is armed, so it
/// never opens the setup exception behind a connect's back.
pub(super) fn refresh_list_later(guest: &Guest) {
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
pub(super) fn cached_guest() -> Result<Guest, String> {
    // One sign-up at a time: the region list, a connect and Automatic's
    // background warm-up can all ask at once, and each would otherwise sign
    // up its own guest over Tor. A caller that waited finds the new one cached.
    static SIGNUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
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

/// The guest session when one is already warm (in memory or saved, with a
/// server list that can still pick a server), without signing up. Otherwise
/// starts a sign-up in the background, so the next call has one, and returns
/// None: Automatic does not hold a connect for a 5 to 16 s sign-up just to
/// compare Proton with providers that answer at once.
pub(super) fn warm_guest() -> Option<Guest> {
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
