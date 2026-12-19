//! Guest identities: signing them up, keeping the next one ready in memory
//! and on disk, handing a new one to each connect, and keeping the server
//! list fresh.
//!
//! Each connect takes an identity (session and WireGuard key) that no earlier
//! connection used. Proton sees the computer's address on every WireGuard
//! connection, so a key kept across connects would tie together connections
//! made from different networks (home, then a café). The next identity is
//! signed up in the background once one is taken, so a connect normally does
//! not wait for a sign-up. When none is ready, a connect from the same network
//! as the latest one takes that one again (see `connect_guest`).
use super::*;

/// How long a signed-up identity that no connect has used yet stays usable:
/// the certificate has lasted about a day, so this stays well inside its life.
pub(super) const GUEST_FOR: Duration = REFRESH_AFTER;
/// A server list younger than this is used as it is.
pub(super) const LIST_FRESH: Duration = Duration::from_secs(5 * 60);
/// An older list, up to this age, still picks the server at once while a
/// newer one is fetched in the background. A server that went away since then
/// fails the connect, and the desktop's retry picks another.
pub(super) const LIST_USABLE: Duration = Duration::from_secs(6 * 60 * 60);

/// The newest identity, used or not, and the server list it fetched. It is
/// what is kept on disk.
pub(super) static CACHE: Mutex<Option<Guest>> = Mutex::new(None);
/// The identity the latest connect took, for its tunnel's local-agent sign-in
/// and certificate renewals. Kept in memory only.
pub(super) static TUNNEL: Mutex<Option<Guest>> = Mutex::new(None);
/// The network the latest connect took its identity on, and when.
static TAKEN_ON: Mutex<Option<(String, Instant)>> = Mutex::new(None);
/// How long a connect on the same network may take the identity the latest
/// connect took, when no unused one is ready (see `connect_guest`).
const SAME_NETWORK_FOR: Duration = Duration::from_secs(60 * 60);
pub(super) static LISTING: AtomicBool = AtomicBool::new(false);
static PREPARING: AtomicBool = AtomicBool::new(false);
/// One sign-up at a time: the region list, a connect, Automatic's warm-up and
/// the next identity can all ask at once, and each would otherwise sign up
/// its own guest over Tor. A caller that waited finds the new one cached.
static SIGNUP: Mutex<()> = Mutex::new(());

pub(super) fn cache() -> std::sync::MutexGuard<'static, Option<Guest>> {
    CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
pub(super) fn tunnel() -> std::sync::MutexGuard<'static, Option<Guest>> {
    TUNNEL.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}
fn signup_lock() -> std::sync::MutexGuard<'static, ()> {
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
        ("device", quote(&guest.device.text())), ("used", guest.used.to_string()), ("renew", seconds(guest.renew).to_string()),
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
    // An identity saved before identities were per connect has no device and
    // was used by earlier connects: it still serves its server list.
    let device = field("device").and_then(|text| Device::from_text(&text));
    let used = device.is_none() || !matches!(saved.get("used"), Some(Json::Bool(false)));
    let at = time("at")?;
    Some(Guest {
        device: device.unwrap_or_else(Device::random), used, renew: time("renew").unwrap_or(at + REFRESH_AFTER),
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

/// The newest guest identity, for its server list: the cached one (in memory
/// or saved) while its certificate is young, otherwise a new sign-up.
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

/// Whether an identity's certificate is still young enough to connect with.
fn fresh(guest: &Guest) -> bool { age(guest.at) < GUEST_FOR && SystemTime::now() < guest.renew }

fn cached_guest_now() -> Result<Guest, String> {
    if let Some(guest) = current().filter(fresh) {
        let listed = age(guest.listed);
        if listed < LIST_FRESH { return Ok(guest); }
        if listed < LIST_USABLE { refresh_list_later(&guest); return Ok(guest); }
        // Too old to pick from: fetch the list now, on the same session.
        if let Ok(logicals) = free_logicals(&guest.device, &guest.uid, &guest.access) {
            let mut cache = cache();
            let current = cache.get_or_insert(guest);
            current.logicals = logicals;
            current.listed = SystemTime::now();
            save_guest(current, true);
            return Ok(current.clone());
        }
    }
    sign_up()
}

/// Sign up a new identity (key, phone, credentialless session, then the
/// certificate and server list together) and cache it, unused.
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
        device, used: false, renew: signed.renew,
        secret, cert: signed.cert, seed, logicals, uid, access, refresh, public_pem, at: now, listed: now,
    };
    *cache() = Some(guest.clone());
    save_guest(&guest, true);
    Ok(guest)
}

/// The identity for a new connect: the one signed up ahead of time when no
/// connect has used it; else the one the latest connect took, when that was
/// on this same network within `SAME_NETWORK_FOR`; otherwise a new sign-up
/// now. It is marked used, and the next one is signed up in the background.
///
/// A new identity keeps connections from different networks apart. Proton
/// already saw this network's address with the latest one, so a connect again
/// from here (after a cancel, a failed connect, or a reconnect with the kill
/// switch armed, which holds back the next sign-up) tells it nothing new, and
/// it no longer waits 12 to 60 s for a sign-up over Tor.
pub(super) fn connect_guest() -> Result<Guest, String> {
    let network = crate::sys::network_id();
    let ready = || current().filter(|guest| !guest.used && fresh(guest));
    let again = || same_network(network.as_deref(), TAKEN_ON.lock().ok()?.clone())
        .then(|| tunnel().clone()).flatten().filter(fresh);
    let guest = {
        // Neither waits for a sign-up already running in the background (the
        // next identity after the latest connect), which takes as long as one.
        let mut guest = match ready().or_else(again) {
            Some(guest) => guest,
            None => {
                let _signup = signup_lock();
                match ready() { Some(guest) => guest, None => sign_up()? }
            }
        };
        guest.used = true;
        let mut cache = cache();
        if cache.as_ref().is_some_and(|cached| cached.uid == guest.uid) {
            *cache = Some(guest.clone());
            save_guest(&guest, false);
        }
        guest
    };
    *tunnel() = Some(guest.clone());
    if let Ok(mut taken) = TAKEN_ON.lock() { *taken = network.map(|network| (network, Instant::now())); }
    // A list too old to pick from is fetched before the connect goes on.
    let guest = if age(guest.listed) < LIST_USABLE { guest } else { cached_guest()?.clone_list_into(guest) };
    prepare_next_later();
    Ok(guest)
}

/// Whether the latest connect took its identity on `network` (known on both
/// sides) within `SAME_NETWORK_FOR`.
fn same_network(network: Option<&str>, taken: Option<(String, Instant)>) -> bool {
    matches!((network, taken), (Some(network), Some((taken, at))) if taken == network && at.elapsed() < SAME_NETWORK_FOR)
}

/// The identity the latest connect took, for a retry of that connect on
/// another server; a new one when there is none.
pub(super) fn tunnel_guest() -> Result<Guest, String> {
    let taken = tunnel().clone();
    match taken { Some(guest) => Ok(guest), None => connect_guest() }
}

impl Guest {
    /// `guest` with this identity's newer server list.
    fn clone_list_into(&self, mut guest: Guest) -> Guest {
        guest.logicals = self.logicals.clone();
        guest.listed = self.listed;
        guest
    }
}

/// Sign up the next identity in the background, unless an unused one is
/// already cached or being signed up. Skipped while a connected tunnel's kill
/// switch is armed, so it never opens the setup exception behind a connect's
/// back, and while a tunnel is up with the Tor setting off: the sign-up would
/// then leave through that tunnel, and Proton could tie the next identity to
/// this connection.
pub(super) fn prepare_next_later() {
    let tunnel_up = crate::gota::active().is_some() || crate::sys::interface_exists(crate::TUNNEL);
    if (crate::kill_switch::armed() && !crate::kill_switch::offline_armed())
        || (tunnel_up && !crate::kill_switch::tor_setup_enabled()) {
        return;
    }
    if current().is_some_and(|guest| !guest.used && fresh(&guest)) || PREPARING.swap(true, Ordering::SeqCst) { return; }
    std::thread::spawn(|| {
        let start = Instant::now();
        let result = {
            let _signup = signup_lock();
            if current().is_some_and(|guest| !guest.used && fresh(&guest)) { Ok(()) } else { sign_up().map(drop) }
        };
        match result {
            Ok(()) => crate::timing("Proton next guest identity", start),
            Err(error) => eprintln!("Mustela VPN Proton: signing up the next guest identity failed: {error}"),
        }
        PREPARING.store(false, Ordering::SeqCst);
    });
}

/// The guest session when one is already warm (in memory or saved, with a
/// server list that can still pick a server), without signing up. Otherwise
/// starts a sign-up in the background, so the next call has one, and returns
/// None: Automatic does not hold a connect for a 5 to 16 s sign-up just to
/// compare Proton with providers that answer at once.
pub(super) fn warm_guest() -> Option<Guest> {
    static WARMING: AtomicBool = AtomicBool::new(false);
    if let Some(guest) = current().filter(|guest| (guest.used || fresh(guest)) && age(guest.listed) < LIST_USABLE) {
        if age(guest.listed) >= LIST_FRESH { refresh_list_later(&guest); }
        // Have the next connect's identity ready too.
        if guest.used { prepare_next_later(); }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_latest_identity_again_only_on_the_same_network() {
        let taken = |network: &str, ago: Duration| Some((network.to_owned(), Instant::now().checked_sub(ago).unwrap()));
        assert!(same_network(Some("a"), taken("a", Duration::from_secs(60))));
        assert!(!same_network(Some("b"), taken("a", Duration::from_secs(60))));
        assert!(!same_network(Some("a"), taken("a", SAME_NETWORK_FOR + Duration::from_secs(1))));
        // An unknown network (Windows, or no default route) never matches.
        assert!(!same_network(None, taken("a", Duration::from_secs(60))));
        assert!(!same_network(Some("a"), None));
    }
}
