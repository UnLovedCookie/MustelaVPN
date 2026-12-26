//! What the service answers about providers, apart from tunnels and the
//! firewall: account and region lists, setup files and server timings. Each
//! reply is the text the service sends back (`data\n...`). The desktop's
//! service answers them over its socket (control.rs); the Android app, which
//! has no service, calls them in its own process. Keeping them here means a
//! new provider feature written once is available to both.

pub(crate) fn is_download(message: &str) -> bool {
    message.starts_with("https ") || message == crate::proton::REGIONS || message == crate::riseup_servers::state::REQUEST || message == crate::vpngate::RESOURCE
        || windscribe_account_request(message)
}

/// Windscribe's account and list requests: each is one or two API calls that
/// change no tunnel state, so they run beside other requests like downloads.
pub(crate) fn windscribe_account_request(message: &str) -> bool {
    use crate::windscribe::*;
    [ACCOUNT, REGIONS, SIGNUP, WAITING].contains(&message) || message.starts_with(CAPTCHA)
}

/// The reply to a Windscribe account request (see `windscribe_account_request`).
fn windscribe_account(message: &str) -> Result<String, String> {
    use crate::windscribe::*;
    let reply = if message == ACCOUNT { account_summary() }
        else if message == REGIONS { regions() }
        else if message == WAITING { Ok(crate::object(&[("captcha", captcha_waiting().to_string())])) }
        else if message == SIGNUP { signup() }
        else if let Some(solution) = message.strip_prefix(CAPTCHA) { routed(|| solve(solution)) }
        else { Err("Unknown Windscribe request.".into()) };
    reply.map(|data| format!("data\n{data}"))
}

/// The reply to a download request (see `is_download`).
pub(crate) fn download(message: &str) -> Result<String, String> {
    if windscribe_account_request(message) { return windscribe_account(message); }
    if message == crate::proton::REGIONS {
        return crate::proton::regions().map(|regions| format!("data\n{regions}"));
    }
    if message == crate::riseup_servers::state::REQUEST {
        return crate::riseup::directory().map(|directory| format!("data\n{directory}"));
    }
    if message == crate::vpngate::RESOURCE {
        return crate::vpngate::service_summary().map(|summary| format!("data\n{summary}"));
    }
    let resource = message.strip_prefix("https ").ok_or("Unknown download.")?;
    crate::control_http::control_get(resource).map(|body| format!("data\n{body}"))
}

/// One of Automatic's timings, or None for another request.
fn timing(message: &str) -> Option<Result<String, String>> {
    Some(if let Some(args) = message.strip_prefix(crate::proton::FASTEST) { crate::proton::service_fastest(args) }
        else if let Some(args) = message.strip_prefix(crate::windscribe::FASTEST) { crate::windscribe::service_fastest(args) }
        else if let Some(args) = message.strip_prefix(crate::vpngate::ANSWERING) { crate::vpngate::service_answering(args) }
        else if message == crate::auto::HANDSHAKE_REQUEST { crate::auto::handshake_probe::service_warp() }
        else if message == crate::auto::MASQUE_REQUEST { crate::auto::masque_speed::service() }
        else if let Some(args) = message.strip_prefix(crate::auto::openvpn_speed::REQUEST) { crate::auto::openvpn_speed::service(args) }
        else { return None })
}

/// Whether `handle` knows this request.
#[allow(dead_code)] // Android has no socket to sort requests from.
pub(crate) fn answers(message: &str) -> bool {
    [crate::proton::FASTEST, crate::windscribe::FASTEST, crate::vpngate::ANSWERING, crate::auto::openvpn_speed::REQUEST].iter().any(|prefix| message.starts_with(prefix))
        || [crate::auto::HANDSHAKE_REQUEST, crate::auto::MASQUE_REQUEST].contains(&message)
        || is_download(message)
}

/// The reply to any request this module answers (`data\n...`), or None for
/// a request it does not know. The Android app's `control` module calls this
/// in place of the desktop's socket.
pub(crate) fn handle(message: &str) -> Option<Result<String, String>> {
    if let Some(reply) = timing(message) { return Some(reply.map(|data| format!("data\n{data}"))); }
    is_download(message).then(|| download(message))
}

/// A service reply (`{...}` fields) as a desktop reply: the same object with
/// `"ok":true` first.
pub(crate) fn with_ok(data: &str) -> String {
    match data.trim().strip_prefix('{') {
        Some(rest) if rest.trim_start().starts_with('}') => crate::object(&[("ok", "true".into())]),
        Some(rest) => format!("{{\"ok\":true,{rest}"),
        None => crate::failure("Mustela VPN service returned invalid data."),
    }
}
