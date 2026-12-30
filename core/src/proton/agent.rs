//! Proton's per-server local agent, reached through the tunnel: the
//! sign-in that activates a session, and the certificate refresh loop.
use super::*;

/// The per-server local agent, reached through the tunnel once it is up.
pub(super) const AGENT_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 2, 0, 1);
pub(super) const AGENT_PORT: u16 = 65432;
/// How long a connect waits in all for the local agent to report the peer is
/// out of jail. When the agent stays silent, new connections inside the same
/// tunnel stay silent too (five in 13.5 s on the laptop), while a new tunnel to
/// the same server got an answer in 0.3 s. So give up after two attempts and
/// let the desktop connect again on another server.
pub(crate) const AGENT_CONNECT: Duration = Duration::from_millis(5500);
/// A renewal on a long-lived tunnel has no faster way out, so it waits longer.
pub(super) const AGENT_RENEW: Duration = Duration::from_secs(15);
/// How long one sign-in attempt may take. The agent normally answers in under
/// half a second, and a silent attempt rarely answers later (one waited 3 s
/// on the laptop), so a new attempt starts after this.
pub(super) const AGENT_ATTEMPT: Duration = Duration::from_millis(1200);
/// The error when the agent never answers. The desktop matches "local agent"
/// to retry on another server, and it must not say "timed out", which would
/// repeat the whole check in the same tunnel.
const AGENT_SILENT: &str = "Proton's local agent did not answer through this tunnel.";

/// Clear the jail Proton puts a new guest WireGuard peer in. Until the client
/// authenticates to the per-server local agent with the enrollment
/// certificate, Proton drops most of the peer's traffic, so the egress probe
/// fails on an otherwise working tunnel. This connects to the agent over mTLS
/// inside the tunnel and returns once it reports the peer connected and
/// unjailed, opening a new connection when one stays silent, for up to
/// `budget`. `device` is the tunnel interface, so the connection routes
/// through Proton rather than the normal uplink.
pub(crate) fn agent_signin(device: &str, budget: Duration) -> Result<(), String> {
    let guest = tunnel().clone().ok_or("No Proton guest session to authenticate.")?;
    if guest.cert.is_empty() { return Err("Proton enrollment returned no certificate.".into()); }
    let config = agent_tls(&guest)?;
    let device = device.to_owned();
    let start = Instant::now();
    let result = crate::control_http::wait(budget + Duration::from_secs(1), async move {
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
                Err(error) if error == REJECTED => return Err(error),
                Err(error) => eprintln!("Mustela VPN Proton: local-agent sign-in attempt {attempt} failed: {error}"),
            }
            attempt += 1;
            // A refused or reset connection fails at once; pace those retries.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    if result.as_ref().is_err_and(|e| e == REJECTED) {
        let _signup = signup_lock();
        invalidate(&guest);
    }
    result
}

// The desktop retries a local agent failure after the failed tunnel closes.
// Only an explicit peer alert retires the key, never a silent server or a
// local failure to validate the server certificate.
const REJECTED: &str = "Proton's local agent rejected the guest certificate.";

fn agent_error(context: &str, error: std::io::Error) -> String {
    use rustls::{AlertDescription, Error};
    match error.get_ref().and_then(|e| e.downcast_ref::<Error>()) {
        Some(Error::AlertReceived(AlertDescription::CertificateRevoked | AlertDescription::CertificateExpired
            | AlertDescription::BadCertificate | AlertDescription::CertificateUnknown)) => REJECTED.into(),
        _ => format!("{context}: {error}"),
    }
}

pub(super) async fn agent_attempt(config: Arc<rustls::ClientConfig>, device: &str) -> Result<(), String> {
    let socket = tokio::net::TcpSocket::new_v4().map_err(|e| e.to_string())?;
    crate::sys::bind_device(socket2::SockRef::from(&socket), device, false)
        .map_err(|e| format!("Could not bind the local-agent socket to the tunnel: {e}"))?;
    let stream = socket.connect((AGENT_IP, AGENT_PORT).into()).await
        .map_err(|e| format!("Could not reach the Proton local agent: {e}"))?;
    agent_session(config, stream).await
}

/// Signs in through a tunnel that has no adapter, for Automatic's speed test: a server drops the
/// traffic of a key it does not know from a moment ago. Gives the tunnel back once it is out of jail.
pub(crate) async fn agent_signin_in_process(tunnel: &str, config: Arc<rustls::ClientConfig>, link: crate::auto::tunnel_speed::Link, local: std::net::Ipv4Addr)
    -> Result<crate::auto::tunnel_speed::Link, String> {
    let start = Instant::now();
    let (dialer, stack) = crate::tunnel_stream::Dialer::borrow(link, local)?;
    tokio::time::timeout(AGENT_ATTEMPT, async { agent_session(config, dialer.dial(AGENT_IP, AGENT_PORT).await?).await })
        .await.map_err(|_| AGENT_SILENT)??;
    crate::timing(&format!("Proton local agent over {tunnel}"), start);
    drop(dialer);
    tokio::task::spawn_blocking(move || stack.join()).await.ok().and_then(Result::ok).ok_or_else(|| "The tunnel's stack stopped.".into())
}

/// Signs in over `stream`, a connection to the agent, and waits until it reports the peer out of jail.
async fn agent_session(config: Arc<rustls::ClientConfig>, stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    let name = rustls::pki_types::ServerName::IpAddress(AGENT_IP.into());
    let mut tls = tokio_rustls::TlsConnector::from(config).connect(name, stream).await
        .map_err(|e| agent_error("Local-agent TLS handshake failed", e))?;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = tls.read(&mut chunk).await
            .map_err(|e| agent_error("Local-agent read failed", e))?;
        if read == 0 { return Err("The Proton local agent closed before clearing the jail.".into()); }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 64 * 1024 { return Err("The Proton local agent sent too much data.".into()); }
        if agent_ready(&buffer) { return Ok(()); }
        if let Some(held) = agent_hold(&buffer) { crate::diagnostic("WARN", &format!("Proton's local agent holds this connection back: {held}.")); }
    }
}

/// How long after a sign-in to renew the certificate. Proton's guest cert has
/// lasted about 24h in testing (shorter than the 7 days requested), so renew
/// well inside that; a short retry covers a failed renewal.
pub(super) const REFRESH_AFTER: Duration = Duration::from_secs(12 * 60 * 60);
pub(super) const REFRESH_RETRY: Duration = Duration::from_secs(20 * 60);
/// How often the refresh task checks the clock and whether its tunnel is still up.
pub(super) const REFRESH_STEP: Duration = Duration::from_secs(60);

/// Only the newest connection's refresh task keeps running; each connect bumps
/// this and older tasks see the change and exit.
pub(super) static REFRESH_GEN: AtomicU64 = AtomicU64::new(0);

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

pub(super) fn refresh_loop(generation: u64, device: &str) {
    let mut due = renewal_due();
    loop {
        // The clock decides, not the time slept: a sleeping phone or laptop stops timers.
        while SystemTime::now() < due {
            std::thread::sleep(REFRESH_STEP);
            // A newer connection, or a disconnect, ends this task.
            if REFRESH_GEN.load(Ordering::SeqCst) != generation { return; }
            if !proton_tunnel_active() { return; }
        }
        due = match refresh_certificate().and_then(|()| agent_signin(device, AGENT_RENEW)) {
            Ok(()) => {
                crate::diagnostic("INFO", "Renewed the Proton guest certificate and local-agent sign-in.");
                renewal_due()
            }
            Err(error) => {
                crate::diagnostic("WARN", &format!("Proton certificate renewal failed, will retry: {error}"));
                SystemTime::now() + REFRESH_RETRY
            }
        };
    }
}

/// When the tunnel's certificate is due for renewal, as Proton asked when it
/// signed it (see `renew_time`), and at least one step away.
fn renewal_due() -> SystemTime {
    let now = SystemTime::now();
    tunnel().as_ref().map(|guest| guest.renew).filter(|renew| *renew > now)
        .unwrap_or(now + REFRESH_RETRY).max(now + REFRESH_STEP)
}

/// Whether the active tunnel is Proton's (so a refresh task should keep going).
pub(super) fn proton_tunnel_active() -> bool {
    crate::gota::active().is_some_and(|(provider, _, _)| provider == crate::wireguard::Provider::Proton)
}

/// Renew the certificate for the tunnel's key, refreshing the session token
/// first if Proton has expired it. Updates the tunnel's identity in place, and
/// the cached copy when it is the same one.
pub(super) fn refresh_certificate() -> Result<(), String> {
    let _signup = signup_lock();
    let mut guest = tunnel().clone().ok_or("No Proton guest session to renew.")?;
    if let Err(error) = renew_guest(&mut guest) {
        if unauthorized(&error) { invalidate(&guest); }
        return Err(error);
    }
    *tunnel() = Some(guest);
    Ok(())
}

/// Caller holds SIGNUP. Preserve the creation time even if Proton changes
/// the session UID. Save rotated refresh tokens before retrying the request.
pub(super) fn renew_guest(guest: &mut Guest) -> Result<(), String> {
    let signed = match register_key(&guest.device, &guest.uid, &guest.access, &guest.public_pem) {
        Ok(signed) => signed,
        Err(error) if unauthorized(&error) && !guest.refresh.is_empty() => {
            let (uid, access, refresh) = refresh_session(&guest.device, &guest.uid, &guest.refresh)?;
            guest.uid = uid;
            guest.access = access;
            guest.refresh = refresh;
            persist_credentials(guest);
            if let Some(active) = tunnel().as_mut().filter(|active| active.seed == guest.seed) {
                *active = guest.clone();
            }
            register_key(&guest.device, &guest.uid, &guest.access, &guest.public_pem)?
        }
        Err(error) => return Err(error),
    };
    guest.cert = signed.cert;
    guest.renew = signed.renew;
    persist_credentials(guest);
    Ok(())
}

fn persist_credentials(guest: &Guest) {
    if let Some(current) = cache().as_mut().filter(|current| current.seed == guest.seed) {
        current.uid.clone_from(&guest.uid);
        current.access.clone_from(&guest.access);
        current.refresh.clone_from(&guest.refresh);
        current.cert.clone_from(&guest.cert);
        current.renew = guest.renew;
        save_guest(current, false);
    }
}

/// Exchange a refresh token for a new access token on the same session, with
/// the Android app's request body (`RefreshSessionRequest`).
pub(super) fn refresh_session(device: &Device, uid: &str, refresh: &str) -> Result<(String, String, String), String> {
    let payload = crate::object(&[
        ("UID", quote(uid)), ("RefreshToken", quote(refresh)), ("ResponseType", quote("token")),
        ("GrantType", quote("refresh_token")), ("RedirectURI", quote("http://protonmail.ch")),
    ]);
    let session = request(device, "/auth/v4/refresh", http::Method::POST, uid, "", &payload)?;
    let new_uid = text(&session, "UID").unwrap_or(uid).to_owned();
    let access = text(&session, "AccessToken")?.to_owned();
    let new_refresh = session.get("RefreshToken").and_then(Json::text).unwrap_or(refresh).to_owned();
    Ok((new_uid, access, new_refresh))
}

/// True once an agent status message in `buffer` reports the peer connected and
/// not jailed. The agent frames each JSON message with a few binary bytes
/// (seen on the laptop: `\0\0\0i{"status": {...}}`), so every top-level JSON
/// object in the buffer is cut out and checked.
pub(super) fn agent_ready(buffer: &[u8]) -> bool {
    json_objects(buffer).iter().filter_map(|piece| json::parse(piece).ok())
        .any(|message| connected_and_free(message.get("status").unwrap_or(&message)))
}

/// The newest state other than connected, with Proton's reason (such as 86103, a key in use
/// elsewhere, or 86111, too many free sessions; localAgent/client.go in ProtonVPN/go-vpn-lib).
pub(super) fn agent_hold(buffer: &[u8]) -> Option<String> {
    let message = json::parse(json_objects(buffer).last()?).ok()?;
    let status = message.get("status").unwrap_or(&message);
    let state = text(status, "state").ok()?;
    let reason = status.get("reason").map(|reason| format!(", reason {} {}", number(reason, "code").unwrap_or_default(),
        text(reason, "description").unwrap_or_default())).unwrap_or_default();
    Some(format!("{state}{reason}").chars().filter(|c| !c.is_control()).take(200).collect())
}

/// The complete top-level `{...}` objects in `buffer`, skipping framing bytes
/// between them. A trailing object that has not fully arrived is left out.
pub(super) fn json_objects(buffer: &[u8]) -> Vec<String> {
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
pub(super) fn connected_and_free(status: &Json) -> bool {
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
pub(super) fn agent_tls(guest: &Guest) -> Result<Arc<rustls::ClientConfig>, String> {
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
pub(super) fn pem_certificates(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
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
pub(super) fn pkcs8_key(seed: &[u8; 32]) -> rustls::pki_types::PrivatePkcs8KeyDer<'static> {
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
pub(super) struct ProtonAgentVerifier {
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

pub(super) const PROTON_NAME: &[u8] = b"ProtonVPN";

#[cfg(test)]
mod tests {
    #[test]
    fn a_jailed_status_names_its_reason() {
        let hold = |status: &str| super::agent_hold(format!("\0\0\0i{{\"status\": {status}}}").as_bytes());
        assert_eq!(hold(r#"{"state":"hard-jailed","reason":{"code":86103,"final":true,"description":"Key used"},"features":{"jail":true}}"#).unwrap(),
            "hard-jailed, reason 86103 Key used");
        assert_eq!(hold(r#"{"state":"jailed"}"#).unwrap(), "jailed");
        assert_eq!(super::agent_hold(b"\0\0\0i{\"status\": {"), None);
    }

    #[test]
    fn only_remote_certificate_rejection_retires_the_guest() {
        use rustls::{AlertDescription, Error};
        let peer = std::io::Error::other(Error::AlertReceived(AlertDescription::CertificateRevoked));
        assert_eq!(super::agent_error("TLS", peer), super::REJECTED);
        let network = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_ne!(super::agent_error("TLS", network), super::REJECTED);
    }
}
