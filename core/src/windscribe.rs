//! Windscribe with a hashed account: the anonymous account Windscribe's own
//! apps offer, where a random 32-character hash is the whole login (no email,
//! no username, no password). Connecting asks Windscribe's API for a WireGuard
//! configuration for that account and builds an ordinary WireGuard profile.
//!
//! Every step runs in the privileged service over `control_http`, like Proton
//! and WARP. Windscribe's API closes connections from Tor exits
//! (`control_http::refuses_tor`), so making or signing in to an account and
//! enrolling a key go through Cloudflare WARP (MASQUE), else Proton Stealth,
//! else other Proton Stealth servers, and fail rather than go straight from
//! the user's address (`routed`, `setup_route`). The account hash and session
//! live in the service's root-only state directory.
//!
//! Automatic makes the account by itself (`prepare_later`).
//! Windscribe sometimes asks for a captcha, as text (ASCII art), which only the
//! user solves, on Windscribe's own page. Automatic never asks: it goes on without Windscribe. A free
//! account's allowance and status come from Windscribe. Managed accounts
//! are replaced when their data runs out or Windscribe rejects them, and with
//! Daily Accounts once a day, by a connect. Never replace a disabled
//! account, or interpret a network error as a credential rejection.
//!
//! The requests follow Windscribe's open-source clients
//! (github.com/Windscribe/Desktop-App, github.com/Windscribe/wsnet): the same
//! endpoints, form fields, `platform` / `app_version` parameters and captcha
//! signature, and the same WireGuard address derivation.
use crate::{control_http::both, json::{self, Json}, object, quote};
use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD}, Engine as _};
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::{Digest, Sha256};
use std::{fs, net::{Ipv4Addr, Ipv6Addr, SocketAddr}, path::PathBuf, sync::{atomic::{AtomicBool, Ordering}, Mutex}, time::{Duration, Instant}};

pub(crate) const HOST: &str = "api.windscribe.com";
/// The platform Windscribe's desktop app reports for this system.
const PLATFORM: &str = if cfg!(windows) { "windows" } else { "linux_deb_x64" };
/// The Windscribe desktop release whose requests these follow.
const APP_VERSION: &str = "2.26.8";
/// Windscribe's apps sign a captcha token with this value (wsnet `signatureToken`).
const SIGNATURE: &str = "if_you_copy_this_you_might_die_a_painful_death";
/// The key every request's `client_auth_hash` is made with (wsnet
/// `serverSharedKey`). The API refuses any call without that hash, even the
/// public port map ("Missing client authentication values").
const SHARED_KEY: &str = "952b4412f002315aa50751032fcaab03";
/// `session_type_id` 3 is a desktop session.
const SESSION_TYPE: &str = "3";
/// The DNS resolver inside every Windscribe WireGuard tunnel.
const TUNNEL_DNS: &str = "10.255.255.1";
/// Largest server list accepted, in bytes.
const LIST_LIMIT: usize = 4 << 20;
/// How long the server list and port map are reused.
const LIST_FOR: Duration = Duration::from_secs(15 * 60);
/// How long a comparison waits for the first list, and for a new account with its list. Both leave
/// time for the tunnel's own test within the comparison (`crate::auto::WAIT`).
const LIST_WAIT: Duration = Duration::from_secs(2);
const ACCOUNT_WAIT: Duration = Duration::from_secs(5);
/// How long an account's data use is reused before asking again.
const STATUS_FOR: Duration = Duration::from_secs(60);
/// How long Windscribe takes an answer to a captcha (it refused one after about 75 s).
const ANSWER_FOR: Duration = Duration::from_secs(60);
/// How long the background sign-in waits after Windscribe refused it (a limit,
/// a disabled account), and after it could not be reached.
const REFUSED_FOR: Duration = Duration::from_secs(3600);
const UNREACHED_FOR: Duration = Duration::from_secs(300);
/// How long a server that failed is skipped.
const FAILED_FOR: Duration = Duration::from_secs(15 * 60);
/// How many seconds Automatic leaves Windscribe alone after a captcha nobody solved.
const CAPTCHA_AGAIN: u64 = 24 * 60 * 60;
const ERR: &str = "Windscribe returned an invalid reply.";
/// Starts an error that means the API host could not be reached or would not
/// answer (a blocked exit, a dead route), not that it replied with an error.
/// Routing the call through the next entry layer may help (see `routed`).
const UNREACHABLE: &str = "Windscribe's API did not answer: ";

/// The start of the error a connect gets when the free data is used up. The
/// desktop looks for it to tell the user and to move Automatic elsewhere.
pub(crate) const OUT_OF_DATA: &str = "Windscribe free data is used up";

/// Service requests (see `control.rs`).
pub(crate) const ACCOUNT: &str = "windscribe-account";
pub(crate) const REGIONS: &str = "windscribe-regions";
pub(crate) const FASTEST: &str = "windscribe-fastest ";
const HASH_REJECTED: &str = "Windscribe did not accept this account hash.";
const CAPTCHA_EXPIRED: &str = "The captcha expired. Try again.";
const CAPTCHA_NEEDED: &str = "Windscribe asks for a captcha first.";
const SIGNED_OUT: &str = "Windscribe signed this account out.";
pub(crate) const SIGNUP: &str = "windscribe-signup";
pub(crate) const CAPTCHA: &str = "windscribe-captcha ";

fn directory() -> PathBuf { crate::sys::path("/usr/local/mustela/state/windscribe") }

// ----- HTTP -----

/// The query or body text for `fields`, as wsnet builds it: the fields sorted
/// by name (they come from a `std::map`), empty ones left out, then `time`
/// and `client_auth_hash` (MD5 of the shared key and the time, wsnet
/// `addAuthQueryItems`), then `platform` and `app_version`, encoded as a URL
/// search string (space as `+`, only letters, digits and `*-._` left as
/// they are).
fn form(fields: &[(&str, &str)]) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    form_at(fields, now)
}

/// The hex MD5 of `SHARED_KEY` followed by the Unix time `time`.
fn client_auth_hash(time: &str) -> String {
    let text = format!("{SHARED_KEY}{time}");
    let digest = crate::md5::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn form_at(fields: &[(&str, &str)], now: u64) -> String {
    let encode = |text: &str| text.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => (b as char).to_string(),
        b' ' => "+".to_owned(),
        _ => format!("%{b:02X}"),
    }).collect::<String>();
    let mut fields: Vec<(&str, &str)> = fields.iter().filter(|(_, value)| !value.is_empty()).copied().collect();
    fields.sort_by(|a, b| a.0.cmp(b.0));
    let time = now.to_string();
    let hash = client_auth_hash(&time);
    fields.into_iter().chain([("time", time.as_str()), ("client_auth_hash", hash.as_str()), ("platform", PLATFORM), ("app_version", APP_VERSION)])
        .map(|(key, value)| format!("{}={}", encode(key), encode(value))).collect::<Vec<_>>().join("&")
}

/// The `Content-type` wsnet sets for each request it sends: most POSTs say
/// `text/html` (the server reads the body either way), the sign-up says
/// nothing (curl's form type), and the port map's GET carries a form type.
fn content_type(method: &http::Method, endpoint: &str) -> &'static str {
    match (method.as_str(), endpoint) {
        ("POST", "Users") => "application/x-www-form-urlencoded",
        ("POST", _) => "text/html; charset=utf-8",
        ("GET", "PortMap") => "application/x-www-form-urlencoded",
        _ => "",
    }
}

/// One Windscribe API call. GET carries the fields in the query,
/// POST and PUT in the body. Returns the reply's `data`, or the API's error.
fn call(method: http::Method, endpoint: &str, bearer: &str, fields: &[(&str, &str)], limit: usize) -> Result<Json, String> {
    let fields = form(fields);
    let in_query = method == http::Method::GET;
    let path = if in_query { format!("/{endpoint}?{fields}") } else { format!("/{endpoint}") };
    let body = if in_query { String::new() } else { fields };
    let authorization = if bearer.is_empty() { String::new() } else { format!("Bearer {bearer}") };
    let user_agent = format!("Windscribe/{APP_VERSION} ({PLATFORM})");
    let content = content_type(&method, endpoint);
    // The headers curl sends for wsnet, in its order: its own Accept and
    // Accept-Encoding, then wsnet's list (content type, session token,
    // user agent). HTTP/2 and a compressed reply, as curl negotiates them.
    let reply = crate::control_http::request_like_curl(HOST, &path, method, &[
        ("accept", "*/*"), ("accept-encoding", "deflate, gzip"),
        ("content-type", content), ("authorization", &authorization), ("user-agent", &user_agent),
    ], &body, limit).map_err(|error| if error == crate::attempt::CANCELLED { error } else { format!("{UNREACHABLE}{error}") })?;
    let parsed = json::parse_bounded(&reply.body, limit)
        .map_err(|_| format!("{UNREACHABLE}HTTP {} without a readable reply.", reply.status))?;
    if let Some(error) = api_error(&parsed) {
        if number(&parsed, "errorCode") == Some(701.0) { forget_session(bearer); }
        return Err(error);
    }
    match parsed {
        Json::Object(mut map) => map.remove("data").ok_or_else(|| ERR.to_owned()),
        _ => Err(ERR.into()),
    }
}

/// Whether `error` says the API could not be reached (see `UNREACHABLE`).
fn unreachable(error: &str) -> bool { error.starts_with(UNREACHABLE) }

/// Runs `exchange`, which makes Windscribe API calls, through an entry layer:
/// Cloudflare WARP over MASQUE, else Proton Stealth, else other Proton Stealth
/// servers (see `setup_route`). The API refuses Tor exits, so this stands in
/// for Tor; it never sends the calls straight from the user's address. An
/// account is made or signed in only through here.
pub(crate) fn routed<T>(mut exchange: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    crate::setup_route::run(&mut crate::setup_route::Service::new(), &crate::setup_route::PLAN, HOST, unreachable,
        || crate::control_http::session(&mut exchange))
}

fn number(json: &Json, key: &str) -> Option<f64> {
    match json.get(key) { Some(Json::Number(n)) => Some(*n), _ => None }
}
fn text<'a>(json: &'a Json, key: &str) -> &'a str { json.get(key).and_then(Json::text).unwrap_or("") }

/// The user-facing message for an API `errorCode` (see wsnet `SessionStatus`).
fn api_error(reply: &Json) -> Option<String> {
    let code = number(reply, "errorCode")?;
    let detail: String = text(reply, "errorMessage").chars().filter(|c| !c.is_control()).take(200).collect();
    Some(match code as i64 {
        1310 => PSK_FAILED.into(),
        1313 => KEY_LIMIT.into(),
        _ if key_error(&detail) && !matches!(code as i64, 502 | 701..=708 | 1340 | 1341) => KEY_REJECTED.into(),
        701 => SIGNED_OUT.into(),
        702 | 502 => HASH_REJECTED.into(),
        703 | 706 => format!("Windscribe disabled this account: {detail}"),
        707 => "Windscribe is limiting sign-ins from this address. Try again in a few minutes.".into(),
        708 => CAPTCHA_EXPIRED.into(),
        1340 | 1341 => "This Windscribe account uses two-factor authentication, which Mustela VPN does not support yet.".into(),
        _ if detail.is_empty() => format!("Windscribe API error {code}."),
        _ => format!("Windscribe: {detail}"),
    })
}

// ----- Account -----

/// A hashed-account login: "0x" and 32 lowercase hex digits.
fn valid_hash(hash: &str) -> bool {
    hash.len() == 34 && hash.starts_with("0x") && hash[2..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A new random account hash, as Windscribe's apps make one.
fn new_hash() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    crate::sys::random(&mut bytes).map_err(|error| format!("Could not make an account hash: {error}"))?;
    Ok(format!("0x{}", bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// The saved account: its hash and, while signed in, the session token.
#[derive(Clone, PartialEq)]
struct Account { hash: String, session: String, daily_since: Option<u64> }

// Serialize account changes with enrollment. Background comparisons only
// read the cache and never initiate a signup.
static AUTH: Mutex<()> = Mutex::new(());

fn now() -> Result<u64, String> {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).map_err(|_| "Check the system clock before using Windscribe.".into())
}

/// Whether a managed free account is to be replaced: its data is used up, or with `daily` (the Daily
/// Accounts setting) it is over a day old. Age only counts when a connect is about to use the account,
/// so one kept for Automatic's speed tests brings no sign-ups.
fn due(account: &Account, status: &Status, time: u64, daily: bool) -> bool {
    matches!(status.state, 1 | 2) && !status.premium && status.max > 0.0
        && account.daily_since.is_some_and(|start| status.out_of_data() || (daily && time.saturating_sub(start) >= 86_400))
}

/// Where the hash of a sign-up waits from just before it is sent until its account is saved.
fn unconfirmed_path() -> PathBuf { directory().join("signup") }

/// A sign-up that was sent but whose reply never came: Windscribe may have made the account.
fn unconfirmed() -> Option<String> {
    let hash = fs::read_to_string(unconfirmed_path()).ok()?;
    (valid_hash(&hash) && load_account().is_none_or(|account| account.hash != hash)).then_some(hash)
}

fn rejected_hash(account: &Account, error: &str) -> bool {
    account.daily_since.is_some() && error == HASH_REJECTED
}

fn load_account() -> Option<Account> {
    let text = fs::read_to_string(directory().join("account")).ok()?;
    parse_account(&text)
}

fn parse_account(text: &str) -> Option<Account> {
    let mut lines = text.lines();
    let hash = lines.next()?.trim().to_owned();
    let session = lines.next().unwrap_or("").trim().to_owned();
    let session_ok = session.bytes().all(|b| b.is_ascii_graphic()) && session.len() <= 512;
    // Legacy and manually imported hashes are persistent by default.
    let daily_since = lines.next().and_then(|line| line.strip_prefix("daily ")).and_then(|s| s.parse().ok());
    (valid_hash(&hash) && session_ok).then_some(Account { hash, session, daily_since })
}

fn save_account(account: &Account) -> Result<(), String> {
    let daily = account.daily_since.map(|t| format!("daily {t}\n")).unwrap_or_default();
    crate::user::write_private(&directory().join("account"), format!("{}\n{}\n{daily}", account.hash, account.session).as_bytes())
}

/// Drops the session but keeps the hash, so signing in again needs no typing.
fn forget_session(bearer: &str) {
    let Some(mut account) = load_account().filter(|a| !bearer.is_empty() && a.session == bearer) else { return };
    account.session.clear();
    let _ = save_account(&account);
    if let Ok(mut status) = STATUS.lock() { *status = None; }
}

/// A sign-in or sign-up waiting for the user to solve its captcha.
struct Pending { rejected: bool, previous: Option<Account>, signup: bool, hash: String, token: String, art: String, at: Instant }
impl Pending {
    /// Whether it is for another account, or Windscribe no longer takes an answer to it.
    fn outdated(&self) -> bool { self.previous != load_account() || self.at.elapsed() >= ANSWER_FOR }
    fn reply(&self) -> String { object(&[("captcha", quote(&self.art)), ("signup", self.signup.to_string())]) }
}
static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// `windscribe-signup`: makes a new hashed account. Replies with the captcha
/// to solve, or, when Windscribe asks for none, with the finished account.
/// The app may ask again before it has heard that the account exists (Connect
/// pressed right after the sign-up): that carries on with the saved account,
/// unless its data is used up. A captcha that is already waiting is shown at once: opening
/// the entry layer can take half a minute, and only the answer needs it.
pub(crate) fn signup() -> Result<String, String> { captcha_ready().map_or_else(|| routed(sign_up), Ok) }

/// The waiting captcha, while Windscribe still takes an answer to it.
fn captcha_ready() -> Option<String> { PENDING.lock().ok()?.as_ref().filter(|pending| !pending.outdated()).map(Pending::reply) }

pub(crate) fn sign_up() -> Result<String, String> {
    let _lock = AUTH.lock().map_err(|_| ERR)?;
    match load_account() {
        None => new_account(false),
        Some(account) if account.session.is_empty() => authenticate(&account.hash),
        Some(account) => {
            let time = now()?;
            if status(&account, false).is_ok_and(|status| due(&account, &status, time, false)) { new_account(false) } else { Ok(done(false)) }
        }
    }
}

/// The reply once an account is signed in; `rotated` when it is a new one.
fn done(rotated: bool) -> String { object(&[("done", "true".into()), ("rotated", rotated.to_string())]) }

fn authenticate(hash: &str) -> Result<String, String> {
    let result = waiting().unwrap_or_else(|| begin(false, hash, false));
    recover_login(hash, result)
}

fn recover_login(hash: &str, result: Result<String, String>) -> Result<String, String> {
    match result {
        Err(error) if load_account().is_some_and(|a| a.hash == hash && rejected_hash(&a, &error)) =>
            new_account(true),
        // The sign-up that got no reply never arrived: send it again, still for the same account.
        Err(error) if error == HASH_REJECTED && unconfirmed().as_deref() == Some(hash) => begin(true, hash, true),
        other => other,
    }
}

fn begin(signup: bool, hash: &str, rejected: bool) -> Result<String, String> {
    *PENDING.lock().map_err(|_| ERR)? = None;
    let previous = load_account();
    let endpoint = if signup { "AuthToken/signup" } else { "AuthToken/login" };
    let data = call(http::Method::POST, endpoint, "", &[("username", hash), ("captcha_type", "ascii")], crate::control_http::LIMIT)?;
    let token = text(&data, "token");
    if token.is_empty() || token.len() > 1024 { return Err(ERR.into()); }
    let Some(captcha) = data.get("captcha") else { return finish(signup, hash, token, "") };
    let art = captcha_art(text(captcha, "ascii_art"));
    if art.is_empty() {
        return Err("Windscribe asked for a picture captcha, which Mustela VPN cannot show. Try again in a few minutes.".into());
    }
    crate::diagnostic("INFO", &format!("Windscribe asks for a captcha to {}.", if signup { "make an account" } else { "sign in" }));
    crate::user::write_private(&captcha_path(), now()?.to_string().as_bytes())?;
    let pending = Pending { rejected, previous, signup, hash: hash.to_owned(), token: token.to_owned(), art, at: Instant::now() };
    let reply = pending.reply();
    if let Ok(mut slot) = PENDING.lock() { *slot = Some(pending); }
    Ok(reply)
}

/// The captcha already waiting for this account, so that asking again does not start another sign-up.
/// One that Windscribe no longer takes an answer to is swapped for a new one.
fn waiting() -> Option<Result<String, String>> {
    if let Some(reply) = captcha_ready() { return Some(Ok(reply)); }
    let old = PENDING.lock().ok()?.take().filter(|old| old.previous == load_account())?;
    Some(begin(old.signup, &old.hash, old.rejected))
}

/// Replaces the saved account with a new one. One replacement never makes two accounts: it carries on
/// with a waiting captcha, or signs in to the account of a sign-up whose reply was lost.
fn new_account(rejected: bool) -> Result<String, String> {
    if let Some(reply) = waiting() { return reply; }
    // The old account's calls must not share a connection with the new one's.
    crate::control_http::new_connection();
    match unconfirmed() {
        Some(hash) => recover_login(&hash, begin(false, &hash, rejected)),
        None => begin(true, &new_hash()?, rejected),
    }
}

/// Where the time of Windscribe's last captcha is kept until an account is saved, so that a restart
/// does not ask for another one.
fn captcha_path() -> PathBuf { directory().join("captcha") }

/// Whether Windscribe asked for a captcha within the last day and nobody has solved it.
fn captcha_unsolved() -> bool {
    fs::read_to_string(captcha_path()).is_ok_and(|note| now().is_ok_and(|now| captcha_recent(&note, now)))
}

/// Whether the time a captcha note starts with (up to 1.19.0 a word follows it) is less than a day from `now`.
fn captcha_recent(note: &str, now: u64) -> bool {
    note.split_whitespace().next().and_then(|time| time.parse().ok()).is_some_and(|asked| now.abs_diff(asked) < CAPTCHA_AGAIN)
}

/// Whether the sign-in a connect needed made a new account, or why the connect cannot go on
/// without the user: Windscribe asked for a captcha.
pub(crate) fn signed_in_again(reply: &str) -> Result<bool, String> {
    let reply = json::parse(reply)?;
    if reply.get("captcha").is_some() { return Err(CAPTCHA_NEEDED.into()); }
    Ok(matches!(reply.get("rotated"), Some(Json::Bool(true))))
}

/// Whether the kill switch admits only the running tunnel.
fn setup_blocked() -> bool { crate::kill_switch::armed() && !crate::kill_switch::offline_armed() }

/// Whether `prepare_later` is at work.
static PREPARING: AtomicBool = AtomicBool::new(false);

/// Makes the account Automatic lacks, replaces one that is due, or signs in to the saved one again,
/// in the background. The comparison that starts it waits a while for it (`service_fastest`); opening
/// the app never starts it. It goes through a WARP tunnel of its own (`setup_tunnel::alone`). When Windscribe
/// wants a captcha, Automatic does without it, and unless the user solves one on Windscribe's
/// page nothing more is asked for a day, restarts included. False when nothing is under way.
fn prepare_later() -> bool {
    static NOT_BEFORE: Mutex<Option<Instant>> = Mutex::new(None);
    if captcha_unsolved() || setup_blocked() { return false; }
    if NOT_BEFORE.lock().is_ok_and(|at| at.is_some_and(|at| Instant::now() < at)) { return false; }
    if PREPARING.swap(true, Ordering::SeqCst) { return true; }
    std::thread::spawn(|| {
        let start = Instant::now();
        let mut answered = false;
        let result = crate::setup_tunnel::alone(HOST, || crate::control_http::session(|| {
            let result = sign_up();
            answered = !result.as_ref().is_err_and(|error| unreachable(error));
            signed_in_again(&result?)?;
            // The account is ready even if the list has to wait for the next comparison.
            if let Err(error) = regions() { crate::diagnostic("WARN", &format!("Windscribe server list: {error}")); }
            Ok(())
        }));
        match result {
            Ok(()) => crate::timing("Windscribe account setup for Automatic", start),
            Err(error) => {
                let pause = if answered { REFUSED_FOR } else { UNREACHED_FOR };
                if let Ok(mut at) = NOT_BEFORE.lock() { *at = Some(Instant::now() + pause); }
                crate::diagnostic("WARN", &format!("Windscribe stays out of Automatic, next try in {} min or later: {error}", pause.as_secs() / 60));
            }
        }
        PREPARING.store(false, Ordering::SeqCst);
    });
    true
}

/// The captcha's lines of text. Windscribe sends them in base64; text that is
/// not base64 is shown as it came.
fn captcha_art(sent: &str) -> String {
    let packed: String = sent.trim().trim_end_matches('=').split(['\r', '\n']).collect();
    let art = STANDARD_NO_PAD.decode(packed).ok().and_then(|bytes| String::from_utf8(bytes).ok()).unwrap_or_else(|| sent.to_owned());
    art.chars().filter(|c| *c == '\n' || !c.is_control()).collect()
}

/// `windscribe-captcha <solution>`: finishes the waiting sign-in or sign-up.
pub(crate) fn solve(solution: &str) -> Result<String, String> {
    let solution = solution.trim();
    if solution.is_empty() || solution.len() > 64 || solution.chars().any(char::is_control) {
        return Err("Type the characters shown in the captcha.".into());
    }
    let _lock = AUTH.lock().map_err(|_| ERR)?;
    let pending = PENDING.lock().ok().and_then(|mut pending| pending.take()).ok_or(CAPTCHA_EXPIRED)?;
    // The user is answering: a mistyped captcha does not count as skipped.
    let _ = fs::remove_file(captcha_path());
    if pending.previous != load_account() { return Err("The Windscribe account changed. Connect again.".into()); }
    if pending.signup && !pending.rejected && pending.previous.is_some() {
        let account = signed_in()?;
        if !due(&account, &status(&account, true)?, now()?, true) {
            return Err("Windscribe account rotation is no longer due.".into());
        }
    }
    let result = finish(pending.signup, &pending.hash, &pending.token, solution);
    // Windscribe takes an answer for about a minute. After that, show a new captcha.
    if result.as_ref().is_err_and(|error| error == CAPTCHA_EXPIRED) { return begin(pending.signup, &pending.hash, pending.rejected); }
    if pending.signup { result } else { recover_login(&pending.hash, result) }
}

/// Sends the account and the signed captcha token, and saves the session.
fn finish(signup: bool, hash: &str, token: &str, solution: &str) -> Result<String, String> {
    let signature = Sha256::digest(format!("{token}{SIGNATURE}").as_bytes())
        .iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut fields = vec![
        ("session_type_id", SESSION_TYPE), ("username", hash), ("password", hash),
        ("secure_token", token), ("secure_token_sig", signature.as_str()), ("captcha_solution", solution),
    ];
    // Windscribe treats a signup without `installer` as from an old app.
    if signup { fields.push(("installer", "none")); }
    // Kept first, so that a try after a lost reply finds this account instead of making another.
    if signup { crate::user::write_private(&unconfirmed_path(), hash.as_bytes())?; }
    let data = call(http::Method::POST, if signup { "Users" } else { "Session" }, "", &fields, crate::control_http::LIMIT)?;
    let new = signup || unconfirmed().as_deref() == Some(hash);
    let session = text(&data, "session_auth_hash");
    if session.is_empty() || session.len() > 512 || !session.bytes().all(|b| b.is_ascii_graphic()) { return Err(ERR.into()); }
    let previous = load_account();
    let same = previous.as_ref().filter(|a| a.hash == hash);
    let daily_since = if number(&data, "is_premium") == Some(1.0) { None }
        else if new { Some(now()?) } else { same.and_then(|a| a.daily_since) };
    save_account(&Account { hash: hash.to_owned(), session: session.to_owned(), daily_since })?;
    for path in [unconfirmed_path(), captcha_path()] { let _ = fs::remove_file(path); }
    if same.is_none() {
        // No previous key, registration or server list follows a new hash. The server in use is kept for `renew`.
        for file in ["wireguard-key", "wireguard-config"] { let _ = fs::remove_file(directory().join(file)); }
        if let Ok(mut list) = LIST.lock() { *list = None; }
        if let Ok(mut failed) = FAILED.lock() { failed.clear(); }
    }
    if let Ok(mut status) = STATUS.lock() { *status = parse_status(&data).map(|status| (status, Instant::now())); }
    Ok(done(new))
}

/// The account's data use, as Windscribe's session reports it.
#[derive(Clone, Debug, PartialEq)]
struct Status {
    /// 1 active, 2 out of data, 3 banned.
    state: i64,
    premium: bool,
    used: f64,
    /// The monthly allowance in bytes, or -1 for unlimited.
    max: f64,
    /// The date the allowance last reset (YYYY-MM-DD).
    last_reset: String,
}

impl Status {
    fn out_of_data(&self) -> bool { self.state == 2 || (!self.premium && self.max > 0.0 && self.used >= self.max) }
}

fn parse_status(data: &Json) -> Option<Status> {
    let last_reset: String = text(data, "last_reset").chars().take(10).collect();
    Some(Status {
        state: number(data, "status")? as i64,
        premium: number(data, "is_premium")? != 0.0,
        used: number(data, "traffic_used")?.max(0.0),
        max: number(data, "traffic_max")?,
        last_reset: if last_reset.len() == 10 && last_reset.bytes().all(|b| b.is_ascii_digit() || b == b'-') { last_reset } else { String::new() },
    })
}

static STATUS: Mutex<Option<(Status, Instant)>> = Mutex::new(None);

/// The account's data use, at most `STATUS_FOR` old unless `fresh`.
fn status(account: &Account, fresh: bool) -> Result<Status, String> {
    if !fresh {
        if let Some((status, at)) = STATUS.lock().ok().and_then(|status| status.clone()) {
            if at.elapsed() < STATUS_FOR { return Ok(status); }
        }
    }
    let data = call(http::Method::GET, "Session", &account.session, &[], crate::control_http::LIMIT)?;
    let status = parse_status(&data).ok_or(ERR)?;
    // Preserve an upgraded account even if a later sign-in fails.
    if status.premium && account.daily_since.is_some() {
        save_account(&Account { hash: account.hash.clone(), session: account.session.clone(), daily_since: None })?;
    }
    if let Ok(mut cached) = STATUS.lock() { *cached = Some((status.clone(), Instant::now())); }
    Ok(status)
}

/// The cached data use, without asking Windscribe, and whether it is at most `STATUS_FOR` old.
fn cached_status() -> Option<(Status, bool)> {
    STATUS.lock().ok()?.as_ref().map(|(status, at)| (status.clone(), at.elapsed() < STATUS_FOR))
}

/// The date a free allowance resets: a month after its last reset.
fn reset_date(last_reset: &str) -> Option<String> {
    let mut parts = last_reset.split('-').map(|part| part.parse::<u32>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) { return None; }
    let (year, month) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
    // A reset on the 31st falls on the last day of a shorter month.
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month { 2 if leap => 29, 2 => 28, 4 | 6 | 9 | 11 => 30, _ => 31 };
    Some(format!("{year:04}-{month:02}-{:02}", day.min(last)))
}

/// Why `status` keeps this account from connecting, if it does.
fn blocked(status: &Status) -> Option<String> {
    if status.state == 3 { return Some("Windscribe has disabled this account.".into()); }
    if !status.out_of_data() { return None; }
    let reset = reset_date(&status.last_reset).map_or_else(String::new, |date| format!(" It resets on {date}."));
    Some(format!("{OUT_OF_DATA} for this month.{reset} Confirm an email address on the account at windscribe.com for more \
        free data, or choose another provider."))
}

/// `windscribe-account`: whether an account is saved, whether it is signed
/// in, and its data use, as JSON for the desktop.
pub(crate) fn account_summary() -> Result<String, String> {
    let _lock = AUTH.lock().map_err(|_| ERR)?;
    let Some(account) = load_account() else { return Ok(object(&[("account", "false".into())])) };
    let hint = format!("{}…{}", &account.hash[..6], &account.hash[30..]);
    let mut fields = vec![("account", "true".to_owned()), ("hint", quote(&hint)), ("daily", account.daily_since.is_some().to_string())];
    if account.session.is_empty() {
        fields.push(("signed_in", "false".into()));
        return Ok(object(&fields));
    }
    match status(&account, false) {
        Ok(status) => {
            fields.extend([
                ("signed_in", "true".to_owned()), ("premium", status.premium.to_string()),
                ("used", format!("{:.0}", status.used)), ("max", format!("{:.0}", status.max)),
                ("out_of_data", status.out_of_data().to_string()),
                ("replace", (status.out_of_data() && due(&account, &status, now()?, false)).to_string()),
                ("reset", quote(&reset_date(&status.last_reset).unwrap_or_default())),
            ]);
            if let Some(reason) = blocked(&status) { fields.push(("blocked", quote(&reason))); }
        }
        Err(error) if rejected_hash(&account, &error) => {
            fields.push(("signed_in", "true".into()));
            fields.push(("replace", "true".into()));
        }
        // Signed out on Windscribe's side: `api_error` already dropped the session.
        Err(_) if load_account().is_some_and(|account| account.session.is_empty()) => fields.push(("signed_in", "false".into())),
        Err(error) => { fields.push(("signed_in", "true".into())); fields.push(("error", quote(&error))); }
    }
    Ok(object(&fields))
}

/// The signed-in account, or why there is none.
fn signed_in() -> Result<Account, String> {
    let account = load_account().ok_or("Connect to Windscribe to set up an account.")?;
    if account.session.is_empty() { return Err("Reconnect to Windscribe to sign in again.".into()); }
    Ok(account)
}

// ----- Servers -----

/// One Windscribe server a free account can use.
#[derive(Clone, Debug, PartialEq)]
struct Server {
    host: String,
    /// The WireGuard endpoint and the TCP address timed for it.
    endpoint: SocketAddr,
    probe: SocketAddr,
    /// The datacenter's WireGuard key.
    public: String,
    country: String,
    load: f64,
}

/// The server list and port map for the signed-in account.
static LIST: Mutex<Option<(Vec<Server>, Instant)>> = Mutex::new(None);
static FAILED: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());
static LAST_PICK: Mutex<Option<String>> = Mutex::new(None);

/// Which address of a server a protocol uses ("ip", "ip2" or "ip3") and its
/// first port, from the port map's entry headed `heading`.
fn port_entry<'a>(portmap: &'a Json, names: &[&str]) -> Option<(&'a str, u16)> {
    // The desktop app reads `heading` ("WireGuard", "TCP"); the reply also
    // carries a short `protocol` ("wg", "tcp"), so either names the entry.
    let named = |entry: &Json| ["heading", "protocol"].iter()
        .any(|field| names.iter().any(|name| text(entry, field).eq_ignore_ascii_case(name)));
    portmap.get("portmap")?.array()?.iter().find(|entry| named(entry)).and_then(|entry| {
        let port = entry.get("ports")?.array()?.iter().find_map(|port| match port {
            Json::String(port) => port.parse::<u16>().ok(),
            Json::Number(port) if (1.0..=65535.0).contains(port) => Some(*port as u16),
            _ => None,
        })?;
        Some((text(entry, "use"), port))
    })
}

/// Free servers from `/Inventory/locations` and `/Inventory/servers`, with
/// the WireGuard and TCP entries the port map names.
fn servers_from(locations: &Json, servers: &Json, portmap: &Json) -> Vec<Server> {
    let (wg_use, wg_port) = port_entry(portmap, &["wireguard", "wg"]).unwrap_or(("ip3", 443));
    let (tcp_use, tcp_port) = port_entry(portmap, &["tcp"]).unwrap_or(("ip2", 443));
    // Datacenter id → (country, WireGuard key).
    let mut datacenters: Vec<(f64, String, String)> = Vec::new();
    for location in locations.get("locations").and_then(Json::array).unwrap_or_default() {
        let country = crate::auto::fastest::iso(text(location, "country_code"));
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_lowercase()) { continue; }
        for dc in location.get("datacenters").and_then(Json::array).unwrap_or_default() {
            let (Some(id), key) = (number(dc, "id"), text(dc, "wg_pubkey")) else { continue };
            // Premium-only and retired datacenters are not for a free account.
            if number(dc, "premium").is_some_and(|p| p != 0.0) || number(dc, "status") == Some(0.0) || !valid_key(key) { continue; }
            datacenters.push((id, country.clone(), key.to_owned()));
        }
    }
    let address = |server: &Json, field: &str| text(server, if matches!(field, "ip" | "ip2" | "ip3") { field } else { "ip3" })
        .parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified());
    let mut found = Vec::new();
    for server in servers.get("servers").and_then(Json::array).unwrap_or_default() {
        if number(server, "fd") == Some(1.0) { continue; }
        let Some((_, country, public)) = number(server, "dc_id").and_then(|dc| datacenters.iter().find(|known| known.0 == dc)) else { continue };
        let (Some(wg), Some(tcp)) = (address(server, wg_use), address(server, tcp_use).or_else(|| address(server, "ip"))) else { continue };
        let host: String = text(server, "host").chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-')).take(80).collect();
        found.push(Server {
            host: if host.is_empty() { wg.to_string() } else { host },
            endpoint: SocketAddr::from((wg, wg_port)), probe: SocketAddr::from((tcp, tcp_port)),
            public: public.clone(), country: country.clone(),
            load: number(server, "net_load").filter(|load| (0.0..=100.0).contains(load)).unwrap_or(50.0),
        });
    }
    found
}

fn valid_key(key: &str) -> bool {
    key.len() == 44 && key.ends_with('=')
        && key.as_bytes()[..43].iter().all(|c| c.is_ascii_alphanumeric() || b"+/".contains(c))
}

/// The account's servers, from memory when recent.
fn server_list(account: &Account, fresh: bool) -> Result<Vec<Server>, String> {
    if !fresh {
        if let Some((list, at)) = LIST.lock().ok().and_then(|list| list.clone()) {
            if at.elapsed() < LIST_FOR { return Ok(list); }
        }
    }
    let start = Instant::now();
    let session = account.session.as_str();
    let get = |endpoint, fields: &[(&str, &str)], limit| call(http::Method::GET, endpoint, session, fields, limit);
    let ((locations, servers), portmap) = both(
        || both(|| get("Inventory/locations", &[], LIST_LIMIT), || get("Inventory/servers", &[], LIST_LIMIT)),
        || get("PortMap", &[("version", "6")], crate::control_http::LIMIT));
    let (locations, servers, portmap) = (locations?, servers?, portmap?);
    crate::timing("Windscribe server list", start);
    let list = servers_from(&locations, &servers, &portmap);
    if list.is_empty() { return Err("Windscribe listed no servers this account can use.".into()); }
    if let Ok(mut cached) = LIST.lock() { *cached = Some((list.clone(), Instant::now())); }
    Ok(list)
}

/// The list in memory, without asking Windscribe.
fn cached_list() -> Option<Vec<Server>> { LIST.lock().ok()?.as_ref().map(|(list, _)| list.clone()) }

fn recently_failed(host: &str) -> bool {
    FAILED.lock().is_ok_and(|failed| failed.iter().any(|(known, at)| known == host && at.elapsed() < FAILED_FOR))
}

/// The servers in `region` ("auto" for any), leaving out ones that just
/// failed unless no others are left.
fn candidates(list: &[Server], region: &str) -> Vec<Server> {
    let mut servers: Vec<Server> = list.iter().filter(|server| region == "auto" || server.country == region).cloned().collect();
    if servers.iter().any(|server| !recently_failed(&server.host)) { servers.retain(|server| !recently_failed(&server.host)); }
    servers
}

/// Each server as `crate::auto::fastest` times it: a busy server counts for more.
fn timing(servers: &[Server]) -> Vec<crate::auto::fastest::Candidate> {
    servers.iter().map(|server| crate::auto::fastest::Candidate {
        probe: server.probe, group: server.country.clone(), place: crate::auto::fastest::country_place(&server.country),
        factor: 1.0 + server.load / 200.0,
    }).collect()
}

/// `windscribe-regions`: the countries the account's servers are in, or none without an
/// account. Only Windscribe's page with an account, and
/// Automatic, ask for them. Also keeps the data use at hand for the first comparison.
pub(crate) fn regions() -> Result<String, String> {
    let _lock = AUTH.lock().map_err(|_| ERR)?;
    let Ok(account) = signed_in() else { return Ok(object(&[("ok", "true".into()), ("regions", "[]".into())])) };
    status(&account, false)?;
    let list = server_list(&account, false)?;
    let mut countries: Vec<String> = list.iter().map(|server| server.country.clone()).collect();
    countries.sort_unstable();
    countries.dedup();
    let mut named: Vec<(String, String)> = countries.into_iter().map(|code| { let name = crate::proton::country_title(&code); (code, name) }).collect();
    named.sort_by(|a, b| a.1.cmp(&b.1));
    let rows = named.iter().map(|(code, name)| object(&[("id", quote(code)), ("name", quote(name))])).collect::<Vec<_>>().join(",");
    Ok(object(&[("ok", "true".into()), ("regions", format!("[{rows}]"))]))
}

/// `windscribe-fastest <region> <probe 0|1>`: Automatic's Windscribe offer, or
/// `{"none":true}` when a signed-in account with data left and its server list are not
/// ready in time. What is missing is made or fetched meanwhile, and goes on in the background.
pub(crate) fn service_fastest(request: &str) -> Result<String, String> {
    let (region, probe) = request.split_once(' ').ok_or("Invalid Windscribe comparison request.")?;
    if !crate::auto::fastest::valid_region(region) { return Err("Choose a Windscribe region.".into()); }
    let probe = match probe { "1" => true, "0" => false, _ => return Err("Invalid Windscribe comparison request.".into()) };
    let none = || Ok(object(&[("none", "true".into())]));
    // Data use is asked anew once it is a minute old (the data may have run out since), and the
    // server list when there is none. A comparison waits for them, about 1 s, and one without a
    // usable account for a new one.
    let start = Instant::now();
    let (account, status, list) = loop {
        let account = signed_in().ok();
        let (running, wait) = match account {
            _ if PREPARING.load(Ordering::SeqCst) => (true, ACCOUNT_WAIT),
            None => (prepare_later(), ACCOUNT_WAIT),
            Some(account) => match (cached_status(), cached_list()) {
                // With no data left it cannot be tested and so would never win: replace it now.
                (Some((status, true)), Some(_)) if due(&account, &status, now()?, false) => (prepare_later(), ACCOUNT_WAIT),
                (Some((status, true)), Some(list)) => break (account, status, list),
                (known, list) => {
                    let running = warm(&account) && start.elapsed() < LIST_WAIT;
                    // Windscribe's API does not answer, but its servers may.
                    if let (false, Some((status, _)), Some(list)) = (running, known, list) { break (account, status, list); }
                    (running, LIST_WAIT)
                }
            },
        };
        if !running || start.elapsed() >= wait {
            eprintln!("Mustela VPN Windscribe: left out of Automatic after {} ms: {}", start.elapsed().as_millis(),
                if captcha_unsolved() { CAPTCHA_NEEDED } else { "its account or server list is not ready" });
            return none();
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    if let Some(reason) = blocked(&status) {
        eprintln!("Mustela VPN Windscribe: left out of Automatic: {reason}");
        return none();
    }
    let servers = candidates(&list, region);
    let Some(best) = crate::auto::fastest::best(&timing(&servers), probe) else { return none() };
    let server = &servers[best.index];
    // The chosen server's tunnel is tried in process, with the profile a connect would make.
    let tunnel = if probe {
        let found = AUTH.lock().ok().and_then(|_lock| registered_profile(&account, server, false, false).ok())
            .and_then(|config| crate::auto::handshake_probe::profile(&config, false, None, crate::auto::handshake_probe::now()));
        found.map(|found| (found.handshake.as_secs_f64() * 1000.0, found.mbps))
    } else { None };
    let number = |value: Option<f64>| value.map_or_else(|| "null".to_owned(), |value| format!("{value:.1}"));
    Ok(object(&[
        ("wireguard_ms", number(tunnel.map(|(ms, _)| ms))), ("wireguard_mbps", number(tunnel.and_then(|(_, mbps)| mbps))),
        ("cost", best.cost_ms.map_or_else(|| "null".into(), |cost| format!("{cost:.3}"))),
        ("measured", best.time.is_some().to_string()),
        ("country", quote(&server.country)),
        ("detail", quote(&format!("{} {} load {:.0}%", server.host, server.country.to_ascii_uppercase(), server.load))),
    ]))
}

/// Fetches data use and the server list in the background, once at a time and not again right
/// after a failure. False when no fetch is running.
fn warm(account: &Account) -> bool {
    static WARMING: AtomicBool = AtomicBool::new(false);
    static NOT_BEFORE: Mutex<Option<Instant>> = Mutex::new(None);
    if setup_blocked() { return false; }
    if WARMING.swap(true, Ordering::SeqCst) { return true; }
    if NOT_BEFORE.lock().is_ok_and(|time| time.is_some_and(|time| Instant::now() < time)) {
        WARMING.store(false, Ordering::SeqCst);
        return false;
    }
    let account = account.clone();
    std::thread::spawn(move || {
        if let Ok(_lock) = AUTH.lock() {
            if load_account().as_ref() == Some(&account) {
                if let Err(error) = crate::control_http::session(|| status(&account, false).and_then(|_| server_list(&account, false))) {
                    eprintln!("Mustela VPN Windscribe: background refresh failed: {error}");
                    if let Ok(mut time) = NOT_BEFORE.lock() { *time = Some(Instant::now() + LIST_WAIT); }
                }
            }
        }
        WARMING.store(false, Ordering::SeqCst);
    });
    true
}

// ----- WireGuard -----

/// The account survives key rotation. Only commit a candidate key after
/// Windscribe has registered it and the addresses form a usable profile.
fn saved_key(account: &Account) -> Option<[u8; 32]> {
    let path = directory().join("wireguard-key");
    if !crate::wireguard::key_current(&path) { return None; }
    let stored = fs::read_to_string(path).ok()?;
    let mut lines = stored.lines();
    let key = lines.next()?;
    // Bind the key to its owner even across a crash between file writes.
    match lines.next() {
        Some(owner) if owner != STANDARD.encode(Sha256::digest(account.hash.as_bytes())) => return None,
        None if account.daily_since.is_some() => return None,
        _ => {}
    }
    STANDARD.decode(key).ok()?.try_into().ok()
}

fn new_key() -> Result<[u8; 32], String> {
    let mut secret = [0u8; 32];
    crate::sys::random(&mut secret).map_err(|error| format!("Could not make a WireGuard key: {error}"))?;
    secret[0] &= 248;
    secret[31] = (secret[31] & 127) | 64;
    Ok(secret)
}

const KEY_LIMIT: &str = "Windscribe has no available WireGuard key slots.";
const KEY_REJECTED: &str = "Windscribe rejected the WireGuard public key.";
const PSK_FAILED: &str = "Windscribe could not generate the preshared key.";

fn key_error(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    ["public key", "public_key", "pubkey"].iter().any(|field| detail.contains(*field))
        && ["invalid", "revoked", "rejected", "not found", "expired"].iter().any(|word| detail.contains(*word))
}

fn with_key<T>(saved: Option<[u8; 32]>, mut setup: impl FnMut([u8; 32], bool) -> Result<T, String>) -> Result<T, String> {
    if let Some(key) = saved {
        match setup(key, false) {
            Err(error) if error == KEY_REJECTED => {}
            result => return result,
        }
    }
    crate::attempt::check()?;
    setup(new_key()?, true)
}

/// What `WgConfigs/init` gives a key: the preshared key and the client's
/// IPv4 and IPv6 address ranges.
#[derive(Debug, PartialEq)]
struct Registration { preshared: String, cidr4: String, cidr6: String }

/// Registers the key with the account, or reuses the registration saved
/// within the last day unless `fresh`.
fn register(account: &Account, public: &str, fresh: bool, replace: bool) -> Result<Registration, String> {
    let path = directory().join("wireguard-config");
    let young = fs::metadata(&path).and_then(|meta| meta.modified()).ok()
        .and_then(|at| at.elapsed().ok()).is_some_and(|age| age < Duration::from_secs(86_400));
    if !fresh && young {
        if let Some(saved) = fs::read_to_string(&path).ok().and_then(|text| {
            let mut lines = text.lines().map(str::to_owned);
            let (key, preshared, cidr4, cidr6) = (lines.next()?, lines.next()?, lines.next()?, lines.next().unwrap_or_default());
            (key == public).then_some(Registration { preshared, cidr4, cidr6 })
        }) { return Ok(saved); }
    }
    let attempt = |force: bool| call(http::Method::POST, "WgConfigs/init", &account.session,
        &[("wg_pubkey", public), ("force_init", if force { "1" } else { "" })], crate::control_http::LIMIT);
    let first = match attempt(false) {
        Err(error) if error == PSK_FAILED => attempt(false),
        result => result,
    };
    let data = match first {
        Err(error) if error == KEY_LIMIT && replace => attempt(true)?,
        result => result?,
    };
    let config = data.get("config").ok_or(ERR)?;
    let preshared = text(config, "PresharedKey");
    let first = |key: &str| config.get(key).and_then(Json::array).and_then(|list| list.first())
        .and_then(Json::text).unwrap_or("").to_owned();
    let registration = Registration { preshared: preshared.to_owned(), cidr4: first("HashedCIDR"), cidr6: first("HashedCIDRv6") };
    if !valid_key(&registration.preshared) || registration.cidr4.is_empty() { return Err(ERR.into()); }
    crate::user::write_private(&path, format!("{public}\n{}\n{}\n{}\n", registration.preshared, registration.cidr4, registration.cidr6).as_bytes())?;
    Ok(registration)
}

/// The client's IPv4 address: the range's network bits, and the host bits
/// from the first four bytes of SHA-256(public key) (Windscribe's
/// `generateClientAddress`).
fn client_ipv4(cidr: &str, public: &[u8]) -> Option<Ipv4Addr> {
    let (network, prefix) = cidr.split_once('/')?;
    let (network, prefix) = (network.parse::<Ipv4Addr>().ok()?, prefix.parse::<u32>().ok().filter(|p| *p <= 32)?);
    let hash = Sha256::digest(public);
    let host_mask = if prefix == 0 { u32::MAX } else { (1u32 << (32 - prefix)).wrapping_sub(1) };
    let value = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    Some(Ipv4Addr::from((u32::from(network) & !host_mask) | (value & host_mask)))
}

/// The client's IPv6 address: the range's network bits, and the host bits
/// from SHA-256(public key) in order (`generateClientIpv6Address`).
fn client_ipv6(cidr: &str, public: &[u8]) -> Option<Ipv6Addr> {
    let (network, prefix) = cidr.split_once('/')?;
    let (network, prefix) = (network.parse::<Ipv6Addr>().ok()?, prefix.parse::<usize>().ok().filter(|p| *p <= 128)?);
    let hash = Sha256::digest(public);
    let mut bytes = network.octets();
    for bit in prefix..128 {
        let source = bit - prefix;
        let set = source < 256 && hash[source / 8] & (1 << (7 - source % 8)) != 0;
        if set { bytes[bit / 8] |= 1 << (7 - bit % 8); } else { bytes[bit / 8] &= !(1 << (7 - bit % 8)); }
    }
    Some(Ipv6Addr::from(bytes))
}

fn profile(secret: &str, public: &str, registration: &Registration, server: &Server) -> Result<String, String> {
    let public_bytes = STANDARD.decode(public).map_err(|_| ERR)?;
    let ipv4 = client_ipv4(&registration.cidr4, &public_bytes).ok_or(ERR)?;
    let ipv6 = client_ipv6(&registration.cidr6, &public_bytes).unwrap_or(crate::wireguard_profile::NO_IPV6);
    Ok(format!("[Interface]\nPrivateKey = {secret}\nAddress = {ipv4}/32, {ipv6}/128\nDNS = {TUNNEL_DNS}\n\
        [Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {}\n",
        server.public, registration.preshared, server.endpoint))
}

/// A profile and its server's country code, or what the desktop has to do first. Android reads the country
/// from its egress check instead.
#[allow(dead_code)]
pub(crate) enum Enrollment { Profile(String, String), Rotation(String) }

/// How a connect asks for its profile, sent as words: at most one of the first four, and "daily".
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Ask {
    /// "another": a server other than the one handed out last, which failed.
    pub another: bool,
    /// "resume": carry on with the account just made.
    pub resume: bool,
    /// "reauth": carry on after signing in to the saved account again.
    pub reauthenticated: bool,
    /// "replace-oldest": take the oldest key's slot when none is free.
    pub replace: bool,
    /// "daily": the Daily Accounts setting, which replaces an account over a day old.
    pub daily: bool,
}

impl Ask {
    pub(crate) fn parse(words: &str) -> Result<Self, String> {
        let mut ask = Self::default();
        for word in words.split_ascii_whitespace() {
            let chosen = ask.another || ask.resume || ask.reauthenticated || ask.replace;
            match word {
                "daily" if !ask.daily => ask.daily = true,
                "another" if !chosen => ask.another = true,
                "resume" if !chosen => ask.resume = true,
                "reauth" if !chosen => ask.reauthenticated = true,
                "replace-oldest" if !chosen => ask.replace = true,
                _ => return Err("Invalid Windscribe request.".into()),
            }
        }
        Ok(ask)
    }
}

/// A WireGuard profile for the signed-in account on the fastest free server
/// in `region` ("auto" for any).
pub(crate) fn enroll(region: &str, ask: Ask) -> Result<Enrollment, String> { enroll_on(None, region, ask) }

/// While connected: replaces an account that is due and gives the new one's profile for the server in
/// use, so that the tunnel can move over without closing. The old account may already carry nothing,
/// so this goes beside the tunnel where the kill switch lets it, and else through it.
pub(crate) fn renew() -> Result<Enrollment, String> {
    let host = LAST_PICK.lock().map_err(|_| ERR)?.clone().ok_or("The Windscribe server in use is not known.")?;
    let exchange = || {
        // A profile at once: the account changed already, as after a captcha.
        let reply = match enroll_on(Some(&host), "auto", Ask::default())? { Enrollment::Rotation(reply) => reply, profile => return Ok(profile) };
        let Ok(rotated) = signed_in_again(&reply) else { return Ok(Enrollment::Rotation(reply)) };
        enroll_on(Some(&host), "auto", Ask { resume: rotated, reauthenticated: !rotated, ..Ask::default() })
    };
    if !setup_blocked() {
        let mut answered = false;
        let result = crate::setup_tunnel::alone(HOST, || crate::control_http::session(|| {
            let result = exchange();
            answered = !result.as_ref().is_err_and(|error| unreachable(error));
            result
        }));
        match result {
            Err(error) if !answered => crate::diagnostic("WARN", &format!("Windscribe account change beside the tunnel: {error}")),
            result => return result,
        }
    }
    routed(exchange)
}

/// `enroll`, on the server `keep` if one is named.
fn enroll_on(keep: Option<&str>, region: &str, Ask { another, resume, reauthenticated, replace, daily }: Ask) -> Result<Enrollment, String> {
    let _lock = AUTH.lock().map_err(|_| ERR)?;
    if !crate::auto::fastest::valid_region(region) { return Err("Choose a Windscribe region.".into()); }
    let account = load_account().ok_or("No Windscribe account is saved.")?;
    if account.session.is_empty() && !resume && !reauthenticated {
        return authenticate(&account.hash).map(Enrollment::Rotation);
    }
    if account.session.is_empty() { return Err(SIGNED_OUT.into()); }
    if another {
        if let Some(last) = LAST_PICK.lock().ok().and_then(|mut last| last.take()) {
            if let Ok(mut failed) = FAILED.lock() {
                failed.retain(|(host, at)| *host != last && at.elapsed() < FAILED_FOR);
                failed.push((last, Instant::now()));
            }
        }
    }
    let start = Instant::now();
    let status = match status(&account, true) {
        Err(error) if !resume && rejected_hash(&account, &error) =>
            return new_account(true).map(Enrollment::Rotation),
        // A managed account whose fresh sign-in is refused at once no longer works.
        Err(error) if reauthenticated && account.daily_since.is_some() && error == SIGNED_OUT =>
            return new_account(true).map(Enrollment::Rotation),
        Err(error) if !resume && !reauthenticated && error == SIGNED_OUT =>
            return authenticate(&account.hash).map(Enrollment::Rotation),
        result => result?,
    };
    if !resume && !replace && due(&account, &status, now()?, daily) {
        crate::attempt::check()?;
        return new_account(false).map(Enrollment::Rotation);
    }
    if let Some(reason) = blocked(&status) { return Err(reason); }
    let list = server_list(&account, false)?;
    let mut servers = match keep {
        Some(host) => list.into_iter().filter(|server| server.host == host).collect(),
        None => candidates(&list, region),
    };
    if servers.is_empty() {
        return Err(if keep.is_some() { "Windscribe no longer lists the server in use.".into() } else if region == "auto" { "Windscribe has no server available right now.".into() }
            else { "Windscribe has no free server in that region. Choose another region.".into() });
    }
    let ranked = crate::auto::fastest::order(&timing(&servers), keep.is_none() && crate::auto::fastest::can_probe(false));
    let (index, time) = ranked.first().copied().ok_or(ERR)?;
    let server = servers.swap_remove(index);
    crate::diagnostic("INFO", &format!("Windscribe chose {} ({}, load {:.0}%{}).", server.host, server.country.to_ascii_uppercase(),
        server.load, time.map_or_else(|| ", not timed".to_owned(), |t| format!(", {} ms", t.as_millis()))));
    if let Ok(mut last) = LAST_PICK.lock() { *last = Some(server.host.clone()); }
    let config = registered_profile(&account, &server, another, replace)?;
    crate::timing("Windscribe setup", start);
    Ok(Enrollment::Profile(config, server.country))
}

/// The account's WireGuard profile for `server`: registers its key (a new one when none is
/// saved or Windscribe rejected it) and builds the profile. The caller holds `AUTH`.
fn registered_profile(account: &Account, server: &Server, another: bool, replace: bool) -> Result<String, String> {
    with_key(saved_key(account), |key, new| {
        let public = STANDARD.encode(MontgomeryPoint::mul_base_clamped(key).to_bytes());
        let secret = STANDARD.encode(key);
        let registration = register(account, &public, new || another || replace, replace)?;
        let config = profile(&secret, &public, &registration, server)?;
        if new {
            crate::attempt::check()?;
            let owner = STANDARD.encode(Sha256::digest(account.hash.as_bytes()));
            crate::user::write_private(&directory().join("wireguard-key"), format!("{secret}\n{owner}\n").as_bytes())?;
        }
        Ok(config)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_name_one_way_to_carry_on() {
        assert_eq!(Ask::parse(""), Ok(Ask::default()));
        assert_eq!(Ask::parse("another daily"), Ok(Ask { another: true, daily: true, ..Ask::default() }));
        assert_eq!(Ask::parse("replace-oldest"), Ok(Ask { replace: true, ..Ask::default() }));
        for words in ["another resume", "daily daily", "x"] { assert!(Ask::parse(words).is_err(), "{words}"); }
    }

    #[test]
    fn rejected_key_is_replaced_once_without_rotating_on_account_errors() {
        assert!(key_error("WireGuard public key revoked"));
        assert!(!key_error("Invalid session"));
        let mut calls = Vec::new();
        let result: Result<(), String> = with_key(Some([1; 32]), |_, new| {
            calls.push(new);
            Err(KEY_REJECTED.into())
        });
        assert!(result.is_err());
        assert_eq!(calls, vec![false, true]);
        for error in [KEY_LIMIT, PSK_FAILED, "timeout", "disabled account", OUT_OF_DATA] {
            let result: Result<(), String> = with_key(Some([1; 32]), |_, new| {
                assert!(!new);
                Err(error.into())
            });
            assert_eq!(result.unwrap_err(), error);
        }
    }

    #[test]
    fn rotation_requires_a_managed_free_account_and_a_specific_trigger() {
        let legacy = "0x0123456789abcdef0123456789abcdef\nsession\n";
        let free = Status { state: 1, premium: false, used: 1.0, max: 2.0, last_reset: String::new() };
        assert!(!due(&parse_account(legacy).unwrap(), &free, 100_000, true));
        let account = parse_account(&format!("{legacy}daily 100\n")).unwrap();
        assert!(!due(&account, &free, 99, true));
        assert!(!due(&account, &free, 86_499, true));
        assert!(due(&account, &free, 86_500, true));
        // Without Daily Accounts age does not count, but used-up data does.
        assert!(!due(&account, &free, 86_500, false));
        assert!(due(&account, &Status { state: 2, ..free.clone() }, 101, false));
        assert!(!due(&account, &Status { premium: true, ..free.clone() }, 90_000, true));
        assert!(!due(&account, &Status { state: 3, ..free.clone() }, 90_000, true));
        assert!(due(&account, &Status { used: 2.0, ..free.clone() }, 101, true));
        assert!(due(&account, &Status { state: 2, ..free.clone() }, 101, true));
        assert!(!due(&parse_account(legacy).unwrap(), &Status { state: 2, ..free }, 101, true));
        assert!(rejected_hash(&account, HASH_REJECTED));
        assert!(!rejected_hash(&parse_account(legacy).unwrap(), HASH_REJECTED));
        for error in [SIGNED_OUT, "timeout", "disabled", "rate limited", KEY_REJECTED] {
            assert!(!rejected_hash(&account, error));
        }
    }

    #[test]
    fn a_captcha_stops_a_connect_that_cannot_ask_for_it() {
        assert_eq!(signed_in_again(&done(true)), Ok(true));
        assert_eq!(signed_in_again(&done(false)), Ok(false));
        assert_eq!(signed_in_again(&object(&[("captcha", quote("+-+")), ("signup", "true".into())])), Err(CAPTCHA_NEEDED.into()));
    }

    #[test]
    fn a_waiting_captcha_is_shown_again_rather_than_signing_up_again() {
        *PENDING.lock().unwrap() = Some(Pending { rejected: false, previous: load_account(), signup: true, hash: new_hash().unwrap(),
            token: "token".into(), art: "+-+".into(), at: Instant::now() });
        let reply = object(&[("captcha", quote("+-+")), ("signup", "true".into())]);
        // A repeat would need the network, which this reply does not.
        assert_eq!((new_account(false), new_account(true)), (Ok(reply.clone()), Ok(reply.clone())));
        assert_eq!(captcha_ready(), Some(reply));
        PENDING.lock().unwrap().as_mut().unwrap().at = Instant::now().checked_sub(ANSWER_FOR).unwrap();
        assert_eq!(captcha_ready(), None, "Windscribe takes no answer to an old one");
        *PENDING.lock().unwrap() = None;
    }

    #[test]
    fn an_unsolved_captcha_keeps_automatic_away_for_a_day() {
        for note in ["1766000000", "1766000000 waiting", "1766000000 shown"] {
            assert!(captcha_recent(note, 1_766_000_000 + CAPTCHA_AGAIN - 1), "{note}");
            assert!(!captcha_recent(note, 1_766_000_000 + CAPTCHA_AGAIN), "{note}");
        }
        for note in ["", "x shown"] { assert!(!captcha_recent(note, 1_766_000_000), "{note}"); }
    }

    #[test]
    fn captcha_art_is_decoded_from_base64() {
        let art = " +-+  +\\\n | |  | |\n";
        assert_eq!(captcha_art(&STANDARD.encode(art)), art);
        assert_eq!(captcha_art(&STANDARD_NO_PAD.encode(art)), art);
        assert_eq!(captcha_art(&STANDARD.encode(art.replace('\n', "\r\n"))), art);
        assert_eq!(captcha_art(art), art, "plain text stays as it is");
    }

    #[test]
    fn hashes_match_the_apps_format() {
        assert!(valid_hash("0x0123456789abcdef0123456789abcdef"));
        assert!(!valid_hash("0x0123456789ABCDEF0123456789abcdef"));
        assert!(!valid_hash("0123456789abcdef0123456789abcdef"));
        assert!(!valid_hash("0x0123456789abcdef0123456789abcde"));
        assert!(valid_hash(&new_hash().unwrap()));
    }

    #[test]
    fn form_fields_are_sorted_encoded_and_empty_ones_left_out() {
        let body = form_at(&[("username", "0xab"), ("email", ""), ("captcha_solution", "a b&c~")], 1_766_000_000);
        // md5("952b4412f002315aa50751032fcaab03" + "1766000000"), worked out apart from this code.
        const MD5_1766000000: &str = "2f988bae0115759d297836e377bc0929";
        assert_eq!(client_auth_hash("1766000000"), MD5_1766000000);
        assert_eq!(body, format!("captcha_solution=a+b%26c%7E&username=0xab&time=1766000000&client_auth_hash={MD5_1766000000}&platform={PLATFORM}&app_version={APP_VERSION}"));
    }

    #[test]
    fn client_addresses_follow_the_public_key() {
        let public = [7u8; 32];
        let hash = Sha256::digest(public);
        let ipv4 = client_ipv4("100.64.0.0/10", &public).unwrap();
        let host = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) & 0x003f_ffff;
        assert_eq!(u32::from(ipv4), 0x6440_0000 | host);
        assert!(client_ipv4("100.64.0.0/33", &public).is_none());
        let ipv6 = client_ipv6("fd00:1::/64", &public).unwrap();
        assert_eq!(&ipv6.octets()[..8], &[0xfd, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(&ipv6.octets()[8..], &hash[..8]);
    }

    #[test]
    fn data_cap_blocks_connecting_and_names_the_reset() {
        let status = Status { state: 2, premium: false, used: 2.0e9, max: 2.0e9, last_reset: "2026-12-04".into() };
        let reason = blocked(&status).unwrap();
        assert!(reason.starts_with(OUT_OF_DATA) && reason.contains("resets on 2027-01-04"));
        assert_eq!(reset_date("2026-05-31").as_deref(), Some("2026-06-30"));
        assert_eq!(reset_date("2028-01-31").as_deref(), Some("2028-02-29"));
        assert_eq!(reset_date("bad"), None);
        assert!(blocked(&Status { state: 1, used: 1.0e9, ..status.clone() }).is_none());
        assert!(blocked(&Status { state: 1, premium: true, max: -1.0, ..status.clone() }).is_none());
        assert!(blocked(&Status { state: 3, ..status }).unwrap().contains("disabled"));
    }

    #[test]
    fn free_servers_take_their_ports_from_the_port_map() {
        let locations = json::parse(r#"{"locations":[{"id":1,"name":"US East","country_code":"US","short_name":"US","datacenters":[
            {"id":10,"city":"NY","nick":"x","iata":"JFK","status":1,"p2p":1,"premium":0,"wg_pubkey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","wg_endpoint":"","ovpn_x509":"","link_speed":1000},
            {"id":11,"city":"DC","nick":"y","iata":"IAD","status":1,"p2p":1,"premium":1,"wg_pubkey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","wg_endpoint":"","ovpn_x509":"","link_speed":1000}]},
            {"id":2,"name":"UK","country_code":"GB","short_name":"GB","datacenters":[
            {"id":20,"city":"London","nick":"z","iata":"LHR","status":1,"p2p":1,"premium":0,"wg_pubkey":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=","wg_endpoint":"","ovpn_x509":"","link_speed":1000}]}]}"#).unwrap();
        let servers = json::parse(r#"{"servers":[
            {"id":1,"host":"us-east-1.windscribe.com","ip":"198.51.100.1","ip2":"198.51.100.2","ip3":"198.51.100.3","dc_id":10,"net_load":20},
            {"id":2,"host":"us-dc-1.windscribe.com","ip":"198.51.100.4","ip2":"198.51.100.5","ip3":"198.51.100.6","dc_id":11,"net_load":20},
            {"id":3,"host":"gb-1.windscribe.com","ip":"203.0.113.1","ip2":"203.0.113.2","ip3":"203.0.113.3","dc_id":20,"net_load":80,"fd":1}],"revision":5}"#).unwrap();
        let portmap = json::parse(r#"{"portmap":[{"heading":"wireguard","use":"ip3","ports":["443","80"]},{"heading":"tcp","use":"ip2","ports":["1194"]}]}"#).unwrap();
        let list = servers_from(&locations, &servers, &portmap);
        let short = json::parse(r#"{"portmap":[{"protocol":"wg","use":"ip3","ports":["53"]}]}"#).unwrap();
        assert_eq!(port_entry(&short, &["wireguard", "wg"]), Some(("ip3", 53)));
        assert_eq!(list.len(), 1, "premium-only and force-disconnected servers are left out");
        assert_eq!(list[0].endpoint, "198.51.100.3:443".parse::<SocketAddr>().unwrap());
        assert_eq!(list[0].probe, "198.51.100.2:1194".parse::<SocketAddr>().unwrap());
        assert_eq!(list[0].country, "us");
        assert_eq!(candidates(&list, "gb"), Vec::new());
    }

    #[test]
    fn profiles_pass_the_wireguard_check_with_or_without_ipv6() {
        let (secret, public) = (STANDARD.encode([1u8; 32]), STANDARD.encode([2u8; 32]));
        let server = Server { host: "x".into(), endpoint: "198.51.100.3:443".parse().unwrap(), probe: "198.51.100.2:443".parse().unwrap(),
            public: STANDARD.encode([3u8; 32]), country: "us".into(), load: 0.0 };
        let mut registration = Registration { preshared: STANDARD.encode([4u8; 32]), cidr4: "100.64.0.0/10".into(), cidr6: "fd00:1::/64".into() };
        assert!(crate::wireguard::validate(&profile(&secret, &public, &registration, &server).unwrap()).is_ok());
        registration.cidr6.clear();
        let config = profile(&secret, &public, &registration, &server).unwrap();
        assert!(config.contains(&crate::wireguard_profile::NO_IPV6.to_string()) && crate::wireguard::validate(&config).is_ok());
    }

    #[test]
    fn only_a_silent_host_counts_as_unreachable() {
        assert!(unreachable(&format!("{UNREACHABLE}Could not reach api.windscribe.com: timed out")));
        assert!(unreachable(&format!("{UNREACHABLE}HTTP 403 without a readable reply.")));
        assert!(!unreachable("Windscribe did not accept this account hash.") && !unreachable(crate::attempt::CANCELLED));
    }

    #[test]
    fn api_errors_read_as_sentences() {
        let error = |code: i64| api_error(&json::parse(&format!(r#"{{"errorCode":{code},"errorMessage":"x"}}"#)).unwrap()).unwrap();
        assert!(error(707).contains("Try again"));
        assert!(error(702).contains("account hash"));
        assert!(api_error(&json::parse(r#"{"data":{}}"#).unwrap()).is_none());
    }
}
