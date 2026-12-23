//! TLS clients whose handshakes look like a known app's, on AWS-LC's libssl:
//! Chrome's for Proton Stealth, curl with OpenSSL's for Windscribe's API, and
//! Android's for the APIs of Proton, WARP and Riseup. Tor bridges use Chrome's
//! as it opens a WebSocket, with the certificate checked.
//!
//! Handshake fingerprints (JA3, JA4) tell a Rust TLS library apart from a
//! browser at a glance, even when the server name and port look like ordinary
//! HTTPS. Chrome is built on BoringSSL, and AWS-LC, the crypto library Mustela
//! already builds for rustls, is a BoringSSL fork with the same TLS stack and
//! the same knobs. So this drives AWS-LC's libssl directly, set up the way
//! Chrome sets up BoringSSL: its cipher suites, groups with the post-quantum
//! key share, signature algorithms, GREASE, a shuffled extension order, Brotli
//! certificate compression, OCSP and SCT requests, ALPS and ECH GREASE. The
//! result has current Chrome's JA4, `t13d1516h2_8daaf6152771_d8a2da3f94cd`
//! (checked by the tests below), as Proton's own apps look like Chrome through
//! uTLS. `build.rs` gives AWS-LC's libssl symbols a version prefix, as its
//! libcrypto's have, so they never clash with the OpenSSL OpenVPN 3 links.
//!
//! The server's certificate is not checked: Stealth's server authenticates
//! itself inside, with WireGuard, and Proton's apps do not check it either.
//! The handshake signature is still checked. Sessions are never resumed, since
//! a ticket would link connections.
//!
//! The curl profile ([`connect_as`]) is what Windscribe's own apps
//! send: their wsnet library is curl on OpenSSL, with its own signature
//! algorithm and group lists. Mustela copies those lists and OpenSSL's cipher
//! suites in OpenSSL's order, with no GREASE, no shuffling and none of
//! Chrome's extras, so a request carrying Windscribe's User-Agent also has a
//! handshake shaped like Windscribe's, not like Chrome's or rustls'. AWS-LC
//! lacks a few of OpenSSL's choices (x448, Ed448, brainpool, DSA, finite-field
//! DHE, encrypt-then-MAC), so it is close rather than identical. Unlike
//! Stealth, this one checks the server's certificate chain and name against
//! the bundled web roots, during the handshake.
//!
//! AWS-LC runs on a pair of memory BIOs, and this side moves the bytes between
//! them and the stream (TCP, or Tor for the curl profile), so it works with
//! Tokio.
use aws_lc_sys as ffi;
use std::{ffi::{c_int, c_void, CString}, io, pin::Pin, sync::Arc, task::{Context, Poll}};
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// AWS-LC's libssl functions, under the prefixed names `build.rs` gives them
/// (aws-lc-sys's own bindings use the unprefixed names, which are gone).
#[allow(non_snake_case)]
mod ssl {
    use super::ffi::{SSL, SSL_CTX, SSL_METHOD, BIO, CRYPTO_BUFFER};
    use std::ffi::{c_char, c_int};
    // From ssl.h and tls1.h (aws-lc-sys only binds them with its "ssl" feature).
    pub(super) const TLS1_2_VERSION: c_int = 0x0303;
    pub(super) const TLS1_3_VERSION: c_int = 0x0304;
    pub(super) const SSL_SESS_CACHE_OFF: c_int = 0;
    pub(super) const SSL_VERIFY_NONE: c_int = 0;
    pub(super) const SSL_VERIFY_PEER: c_int = 1;
    /// `ssl_verify_ok` and `ssl_verify_invalid` of `enum ssl_verify_result_t`.
    pub(super) const SSL_VERIFY_OK: c_int = 0;
    pub(super) const SSL_VERIFY_INVALID: c_int = 1;
    pub(super) const SSL_AD_BAD_CERTIFICATE: u8 = 42;
    pub(super) const SSL_ERROR_WANT_READ: c_int = 2;
    pub(super) const SSL_ERROR_WANT_WRITE: c_int = 3;
    pub(super) const SSL_ERROR_ZERO_RETURN: c_int = 6;
    macro_rules! prefixed {
        ($(fn $name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;)*) => {
            unsafe extern "C" { $(
                #[link_name = concat!(env!("MUSTELA_AWS_LC_PREFIX"), stringify!($name))]
                pub(super) fn $name($($arg: $ty),*) $(-> $ret)?;
            )* }
        };
    }
    /// Unpacks a compressed certificate (see `SSL_CTX_add_cert_compression_alg`).
    pub(super) type Decompress = unsafe extern "C" fn(*mut SSL, *mut *mut CRYPTO_BUFFER, usize, *const u8, usize) -> c_int;
    /// Checks the server's certificates (see `SSL_CTX_set_custom_verify`).
    pub(super) type Verify = unsafe extern "C" fn(*mut SSL, *mut u8) -> c_int;
    prefixed! {
        fn TLS_method() -> *const SSL_METHOD;
        fn SSL_CTX_new(method: *const SSL_METHOD) -> *mut SSL_CTX;
        fn SSL_CTX_free(context: *mut SSL_CTX);
        fn SSL_CTX_set_min_proto_version(context: *mut SSL_CTX, version: u16) -> c_int;
        fn SSL_CTX_set_max_proto_version(context: *mut SSL_CTX, version: u16) -> c_int;
        fn SSL_CTX_set_strict_cipher_list(context: *mut SSL_CTX, list: *const c_char) -> c_int;
        fn SSL_CTX_set1_sigalgs_list(context: *mut SSL_CTX, list: *const c_char) -> c_int;
        fn SSL_CTX_set1_curves_list(context: *mut SSL_CTX, list: *const c_char) -> c_int;
        fn SSL_CTX_set_alpn_protos(context: *mut SSL_CTX, protocols: *const u8, length: usize) -> c_int;
        fn SSL_CTX_add_cert_compression_alg(context: *mut SSL_CTX, id: u16, compress: Option<unsafe extern "C" fn()>, decompress: Option<Decompress>) -> c_int;
        fn SSL_CTX_set_grease_enabled(context: *mut SSL_CTX, enabled: c_int);
        fn SSL_CTX_enable_ocsp_stapling(context: *mut SSL_CTX);
        fn SSL_CTX_enable_signed_cert_timestamps(context: *mut SSL_CTX);
        fn SSL_CTX_set_session_cache_mode(context: *mut SSL_CTX, mode: c_int) -> c_int;
        fn SSL_CTX_set_verify(context: *mut SSL_CTX, mode: c_int, callback: Option<unsafe extern "C" fn()>);
        fn SSL_CTX_set_ciphersuites(context: *mut SSL_CTX, list: *const c_char) -> c_int;
        fn SSL_CTX_set_custom_verify(context: *mut SSL_CTX, mode: c_int, callback: Option<Verify>);
        fn SSL_get0_peer_certificates(ssl: *const SSL) -> *const super::ffi::OPENSSL_STACK;
        fn SSL_set_ex_data(ssl: *mut SSL, index: c_int, data: *mut std::ffi::c_void) -> c_int;
        fn SSL_get_ex_data(ssl: *const SSL, index: c_int) -> *mut std::ffi::c_void;
        fn SSL_get0_alpn_selected(ssl: *const SSL, data: *mut *const u8, length: *mut std::ffi::c_uint);
        fn SSL_new(context: *mut SSL_CTX) -> *mut SSL;
        fn SSL_free(ssl: *mut SSL);
        fn SSL_set_bio(ssl: *mut SSL, read: *mut BIO, write: *mut BIO);
        fn SSL_set_connect_state(ssl: *mut SSL);
        fn SSL_set_permute_extensions(ssl: *mut SSL, enabled: c_int);
        fn SSL_set_enable_ech_grease(ssl: *mut SSL, enabled: c_int);
        fn SSL_set_alps_use_new_codepoint(ssl: *mut SSL, enabled: c_int);
        fn SSL_set_tlsext_host_name(ssl: *mut SSL, name: *const c_char) -> c_int;
        fn SSL_add_application_settings(ssl: *mut SSL, protocol: *const u8, protocol_length: usize, settings: *const u8, settings_length: usize) -> c_int;
        fn SSL_do_handshake(ssl: *mut SSL) -> c_int;
        fn SSL_get_error(ssl: *const SSL, result: c_int) -> c_int;
        fn SSL_read(ssl: *mut SSL, buffer: *mut std::ffi::c_void, length: c_int) -> c_int;
        fn SSL_write(ssl: *mut SSL, buffer: *const std::ffi::c_void, length: c_int) -> c_int;
        fn SSL_shutdown(ssl: *mut SSL) -> c_int;
    }
}

/// Chrome's TLS 1.2 cipher suites, in its order. TLS 1.3's three come first
/// on their own, in the order the library picks for the CPU, as in Chrome.
const CIPHERS: &str = concat!(
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:",
    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:",
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
);
const SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:",
    "rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
);
const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";
const ALPN: &[u8] = b"\x02h2\x08http/1.1";
/// TLS certificate compression algorithm 2, Brotli (RFC 8879).
const BROTLI: u16 = 2;
/// OpenSSL 3's default TLS 1.3 suites, in its order (curl keeps them).
const CURL_TLS13: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
/// OpenSSL 3's default TLS 1.2 suites in its order, less those AWS-LC does
/// not have (finite-field DHE, ECDSA with CBC-SHA-2, AES256-SHA256).
const CURL_CIPHERS: &str = concat!(
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:",
    "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:",
    "ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA256:",
    "ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:",
    "AES256-GCM-SHA384:AES128-GCM-SHA256:AES128-SHA256:AES256-SHA:AES128-SHA",
);
/// wsnet's signature algorithm list (its CURLOPT_SSL_SIGNATURE_ALGORITHMS),
/// in its order, keeping those AWS-LC has.
const CURL_SIGALGS: &str = concat!(
    "mldsa65:mldsa87:mldsa44:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ed25519:",
    "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512",
);
/// wsnet's groups (CURLOPT_SSL_EC_CURVES "X25519MLKEM768:x448:secp384r1:
/// secp521r1"), without x448, which AWS-LC lacks.
const CURL_GROUPS: &str = "X25519MLKEM768:P-384:P-521";
/// OkHttp's TLS 1.2 suites in the order Android's BoringSSL offers them.
const ANDROID_CIPHERS: &str = concat!(
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:",
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:",
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
);
/// BoringSSL's default signature algorithms, which Android keeps.
const ANDROID_SIGALGS: &str = concat!(
    "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:",
    "rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
);
const ANDROID_GROUPS: &str = "X25519:P-256:P-384";
/// Ciphertext waiting for the socket, past which a write waits for it.
const BACKLOG: usize = 64 * 1024;

/// Which app's handshake a connection copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Profile {
    /// Chrome's, unverified (Proton Stealth).
    Chrome,
    /// Chrome's for a WebSocket, which only offers HTTP/1.1, verified (Tor bridges).
    WebSocket,
    /// curl with OpenSSL's, as Windscribe's apps send it, verified.
    Curl,
    /// An Android app's (OkHttp on the system's BoringSSL), verified.
    Android,
}

impl Profile {
    fn label(self) -> &'static str {
        match self { Profile::Chrome => "Stealth TLS", _ => "TLS" }
    }
    fn is_chrome(self) -> bool { matches!(self, Profile::Chrome | Profile::WebSocket) }
}

fn failed(profile: Profile, what: &str) -> io::Error { io::Error::other(format!("{}: {what}", profile.label())) }

/// The shared client settings, made once per profile.
struct Context_(*mut ffi::SSL_CTX);
// SAFETY: an SSL_CTX is thread-safe once configured, and this one is never changed again.
unsafe impl Send for Context_ {}
unsafe impl Sync for Context_ {}

fn context(profile: Profile) -> io::Result<*mut ffi::SSL_CTX> {
    type Made = std::sync::OnceLock<Result<Context_, String>>;
    static CHROME: Made = Made::new();
    static WEBSOCKET: Made = Made::new();
    static CURL: Made = Made::new();
    static ANDROID: Made = Made::new();
    let made = match profile { Profile::Chrome => &CHROME, Profile::WebSocket => &WEBSOCKET, Profile::Curl => &CURL, Profile::Android => &ANDROID }
        .get_or_init(|| unsafe { make_context(profile) });
    made.as_ref().map(|context| context.0).map_err(|error| failed(profile, error))
}

unsafe fn make_context(profile: Profile) -> Result<Context_, String> {
    let context = ssl::SSL_CTX_new(ssl::TLS_method());
    if context.is_null() { return Err("could not create the context".into()); }
    let text = |value: &str| CString::new(value).expect("constant has no NUL");
    let (ciphers, sigalgs, groups) = match profile {
        Profile::Chrome | Profile::WebSocket => (CIPHERS, SIGALGS, GROUPS),
        Profile::Curl => (CURL_CIPHERS, CURL_SIGALGS, CURL_GROUPS),
        Profile::Android => (ANDROID_CIPHERS, ANDROID_SIGALGS, ANDROID_GROUPS),
    };
    let alpn = if profile == Profile::WebSocket { &ALPN[3..] } else { ALPN };
    let checks = [
        ("TLS versions", ssl::SSL_CTX_set_min_proto_version(context, ssl::TLS1_2_VERSION as u16) == 1
            && ssl::SSL_CTX_set_max_proto_version(context, ssl::TLS1_3_VERSION as u16) == 1),
        ("TLS 1.3 suites", profile != Profile::Curl || ssl::SSL_CTX_set_ciphersuites(context, text(CURL_TLS13).as_ptr()) == 1),
        ("cipher suites", ssl::SSL_CTX_set_strict_cipher_list(context, text(ciphers).as_ptr()) == 1),
        ("signature algorithms", ssl::SSL_CTX_set1_sigalgs_list(context, text(sigalgs).as_ptr()) == 1),
        ("groups", ssl::SSL_CTX_set1_curves_list(context, text(groups).as_ptr()) == 1),
        // Unlike OpenSSL, ALPN setters return 0 on success.
        ("ALPN", ssl::SSL_CTX_set_alpn_protos(context, alpn.as_ptr(), alpn.len()) == 0),
        ("certificate compression", !profile.is_chrome()
            || ssl::SSL_CTX_add_cert_compression_alg(context, BROTLI, None, Some(brotli)) == 1),
    ];
    if let Some((what, _)) = checks.iter().find(|(_, ok)| !ok) {
        ssl::SSL_CTX_free(context);
        return Err(format!("could not set the {what}"));
    }
    if profile != Profile::Curl { ssl::SSL_CTX_enable_ocsp_stapling(context); }
    if profile.is_chrome() {
        ssl::SSL_CTX_set_grease_enabled(context, 1);
        ssl::SSL_CTX_enable_signed_cert_timestamps(context);
    }
    if profile == Profile::Chrome {
        ssl::SSL_CTX_set_verify(context, ssl::SSL_VERIFY_NONE as c_int, None);
    } else {
        ssl::SSL_CTX_set_custom_verify(context, ssl::SSL_VERIFY_PEER as c_int, Some(verify));
    }
    ssl::SSL_CTX_set_session_cache_mode(context, ssl::SSL_SESS_CACHE_OFF as c_int);
    Ok(Context_(context))
}

/// What [`verify`] checks a connection's certificates against: kept beside
/// the connection, and reached from the SSL through its app data (index 0).
pub(crate) struct Checker {
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
    name: rustls::pki_types::ServerName<'static>,
}

/// The bundled web roots, as `control_http` trusts for its other requests.
fn web_verifier() -> io::Result<Arc<rustls::client::WebPkiServerVerifier>> {
    static VERIFIER: std::sync::OnceLock<Result<Arc<rustls::client::WebPkiServerVerifier>, String>> = std::sync::OnceLock::new();
    VERIFIER.get_or_init(|| {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())).build().map_err(|error| error.to_string())
    }).clone().map_err(|error| failed(Profile::Curl, &error))
}

/// Checks the server's chain and name during the handshake, so a bad
/// certificate ends it with an alert before anything is sent. AWS-LC has
/// already checked that the server holds the leaf's key.
unsafe extern "C" fn verify(ssl: *mut ffi::SSL, alert: *mut u8) -> c_int {
    let result = std::panic::catch_unwind(|| {
        let checker = ssl::SSL_get_ex_data(ssl, 0).cast::<Checker>();
        let chain = ssl::SSL_get0_peer_certificates(ssl);
        if checker.is_null() || chain.is_null() { return false; }
        let certificates: Vec<rustls::pki_types::CertificateDer<'_>> = (0..ffi::OPENSSL_sk_num(chain)).map(|i| {
            let buffer = ffi::OPENSSL_sk_value(chain, i).cast::<ffi::CRYPTO_BUFFER>();
            std::slice::from_raw_parts(ffi::CRYPTO_BUFFER_data(buffer), ffi::CRYPTO_BUFFER_len(buffer)).into()
        }).collect();
        let Some((leaf, rest)) = certificates.split_first() else { return false };
        use rustls::client::danger::ServerCertVerifier;
        (*checker).verifier.verify_server_cert(leaf, rest, &(*checker).name, &[], rustls::pki_types::UnixTime::now()).is_ok()
    });
    if matches!(result, Ok(true)) { return ssl::SSL_VERIFY_OK; }
    *alert = ssl::SSL_AD_BAD_CERTIFICATE;
    ssl::SSL_VERIFY_INVALID
}

/// Unpacks a Brotli-compressed server certificate to exactly the length the
/// server declared.
unsafe extern "C" fn brotli(
    _ssl: *mut ffi::SSL, out: *mut *mut ffi::CRYPTO_BUFFER, length: usize, input: *const u8, input_length: usize,
) -> c_int {
    // A certificate chain is far smaller; refuse anything absurd.
    if length > 1 << 20 { return 0; }
    let mut data: *mut u8 = std::ptr::null_mut();
    let buffer = ffi::CRYPTO_BUFFER_alloc(&mut data, length);
    if buffer.is_null() { return 0; }
    let packed = std::slice::from_raw_parts(input, input_length);
    let target = std::slice::from_raw_parts_mut(data, length);
    let mut writer = std::io::Cursor::new(target);
    let unpacked = brotli_decompressor::BrotliDecompress(&mut &packed[..], &mut writer).is_ok()
        && writer.position() as usize == length;
    if !unpacked { ffi::CRYPTO_BUFFER_free(buffer); return 0; }
    *out = buffer;
    1
}

/// A Stealth connection: Chrome's handshake over TCP.
pub(crate) type ChromeTls = AppTls<TcpStream>;

/// A TLS connection over `S` with an app's handshake.
pub(crate) struct AppTls<S> {
    profile: Profile,
    ssl: *mut ffi::SSL,
    /// The network end of the BIO pair: ciphertext from AWS-LC is read here,
    /// and ciphertext from the server written here.
    network: *mut ffi::BIO,
    tcp: S,
    /// What the curl profile's certificate check reads; it must outlive `ssl`.
    checker: Option<Box<Checker>>,
    /// Ciphertext taken from AWS-LC that the socket has not taken yet.
    out: Vec<u8>,
    sent: usize,
    eof: bool,
}

// SAFETY: the SSL and BIOs are owned by this value alone and only touched
// through `&mut self`, so moving it to another thread is sound.
unsafe impl<S: Send> Send for AppTls<S> {}
// SAFETY: through `&self` the SSL and BIOs are only read.
unsafe impl<S: Sync> Sync for AppTls<S> {}

impl<S> Drop for AppTls<S> {
    fn drop(&mut self) {
        // SAFETY: both pointers are owned here; SSL_free also frees the
        // internal BIO it was given.
        unsafe {
            ssl::SSL_free(self.ssl);
            ffi::BIO_free(self.network);
        }
    }
}

/// Open TLS on `tcp` with Chrome's handshake, sending `server_name` as the
/// SNI. The certificate is not checked (see the module notes).
pub(crate) async fn connect(tcp: TcpStream, server_name: &str) -> io::Result<ChromeTls> {
    handshake(AppTls::new(tcp, server_name, Profile::Chrome, None)?).await
}

/// Open TLS to `host` on `stream` with the handshake of `profile` (any but
/// `Chrome`), checking the certificate against the web roots.
pub(crate) async fn connect_as<S: AsyncRead + AsyncWrite + Unpin>(profile: Profile, stream: S, host: &str) -> io::Result<AppTls<S>> {
    connect_verified(profile, stream, host, web_verifier()?).await
}

async fn connect_verified<S: AsyncRead + AsyncWrite + Unpin>(
    profile: Profile, stream: S, host: &str, verifier: Arc<rustls::client::WebPkiServerVerifier>,
) -> io::Result<AppTls<S>> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(|_| failed(profile, "invalid server name"))?;
    handshake(AppTls::new(stream, host, profile, Some(Box::new(Checker { verifier, name })))?).await
}

async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(mut tls: AppTls<S>) -> io::Result<AppTls<S>> {
    let profile = tls.profile;
    loop {
        // SAFETY: `tls.ssl` is a live SSL.
        let result = unsafe { ssl::SSL_do_handshake(tls.ssl) };
        if result == 1 { break; }
        let error = unsafe { ssl::SSL_get_error(tls.ssl, result) };
        tls.drain();
        tls.flush_all().await?;
        match error as u32 {
            e if e == ssl::SSL_ERROR_WANT_READ as u32 => {
                let mut chunk = vec![0u8; tls.room().max(1)];
                let read = tls.tcp.read(&mut chunk).await?;
                if read == 0 { return Err(failed(profile, "the server closed the connection during the handshake")); }
                tls.feed(&chunk[..read])?;
            }
            e if e == ssl::SSL_ERROR_WANT_WRITE as u32 => {}
            _ => return Err(failed(profile, &format!("handshake failed ({})", last_error()))),
        }
    }
    tls.drain();
    tls.flush_all().await?;
    Ok(tls)
}

/// The library's newest error, for a message.
fn last_error() -> String {
    // SAFETY: ERR_get_error and ERR_error_string_n only read the thread's queue.
    unsafe {
        let code = ffi::ERR_get_error();
        if code == 0 { return "no detail".into(); }
        let mut text = [0 as std::ffi::c_char; 256];
        ffi::ERR_error_string_n(code, text.as_mut_ptr(), text.len());
        std::ffi::CStr::from_ptr(text.as_ptr()).to_string_lossy().into_owned()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AppTls<S> {
    fn new(tcp: S, server_name: &str, profile: Profile, checker: Option<Box<Checker>>) -> io::Result<AppTls<S>> {
        let context = context(profile)?;
        let name = CString::new(server_name).map_err(|_| failed(profile, "invalid server name"))?;
        // SAFETY: every pointer comes from AWS-LC and is checked before use;
        // ownership of the internal BIO passes to the SSL.
        unsafe {
            let ssl = ssl::SSL_new(context);
            if ssl.is_null() { return Err(failed(profile, "could not create a connection")); }
            let (mut internal, mut network) = (std::ptr::null_mut(), std::ptr::null_mut());
            if ffi::BIO_new_bio_pair(&mut internal, 0, &mut network, 0) != 1 {
                ssl::SSL_free(ssl);
                return Err(failed(profile, "could not create buffers"));
            }
            ssl::SSL_set_bio(ssl, internal, internal);
            let mut tls = AppTls { profile, ssl, network, tcp, checker, out: Vec::new(), sent: 0, eof: false };
            ssl::SSL_set_connect_state(ssl);
            if ssl::SSL_set_tlsext_host_name(ssl, name.as_ptr()) != 1 {
                return Err(failed(profile, "could not set up the connection"));
            }
            if let Some(checker) = tls.checker.as_mut() {
                // The box stays put for the connection's life, so the pointer holds.
                ssl::SSL_set_ex_data(ssl, 0, std::ptr::from_mut::<Checker>(checker).cast());
            }
            if !profile.is_chrome() { return Ok(tls); }
            // What Chrome sets on each connection: a shuffled extension order,
            // ECH GREASE, and ALPS for HTTP/2 under its current code point.
            ssl::SSL_set_permute_extensions(ssl, 1);
            ssl::SSL_set_enable_ech_grease(ssl, 1);
            ssl::SSL_set_alps_use_new_codepoint(ssl, 1);
            if profile == Profile::Chrome && ssl::SSL_add_application_settings(ssl, b"h2".as_ptr(), 2, std::ptr::null(), 0) != 1 {
                return Err(failed(profile, "could not set up the connection"));
            }
            Ok(tls)
        }
    }

    /// Room in the BIO pair for ciphertext from the server.
    fn room(&self) -> usize {
        // SAFETY: `network` is live.
        unsafe { ffi::BIO_ctrl_get_write_guarantee(self.network) }.min(16 * 1024)
    }

    /// Hand ciphertext from the server to AWS-LC.
    fn feed(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            // SAFETY: `network` is live and `data` is a valid slice.
            let written = unsafe { ffi::BIO_write(self.network, data.as_ptr().cast::<c_void>(), data.len().min(c_int::MAX as usize) as c_int) };
            if written <= 0 { return Err(failed(self.profile, "buffer full")); }
            data = &data[written as usize..];
        }
        Ok(())
    }

    /// Move ciphertext AWS-LC produced into `out`.
    fn drain(&mut self) {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            // SAFETY: `network` is live and `chunk` is writable.
            let read = unsafe { ffi::BIO_read(self.network, chunk.as_mut_ptr().cast::<c_void>(), chunk.len() as c_int) };
            if read <= 0 { break; }
            self.out.extend_from_slice(&chunk[..read as usize]);
        }
    }

    /// Write `out` to the socket as far as it takes it now.
    fn poll_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.sent < self.out.len() {
            match Pin::new(&mut self.tcp).poll_write(cx, &self.out[self.sent..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => self.sent += n,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    /// Send all of `out`. The flush matters: a Tor stream keeps a small write
    /// back until then, so a handshake without it waits for ever.
    async fn flush_all(&mut self) -> io::Result<()> {
        self.tcp.write_all(&self.out[self.sent..]).await?;
        self.tcp.flush().await?;
        self.out.clear();
        self.sent = 0;
        Ok(())
    }

    /// The ALPN protocol the server chose, if any.
    pub(crate) fn alpn(&self) -> Option<Vec<u8>> {
        let (mut data, mut length) = (std::ptr::null(), 0);
        // SAFETY: `ssl` is live; the result points into it.
        unsafe { ssl::SSL_get0_alpn_selected(self.ssl, &mut data, &mut length) };
        (length > 0).then(|| unsafe { std::slice::from_raw_parts(data, length as usize) }.to_vec())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AppTls<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if buf.remaining() == 0 || this.eof { return Poll::Ready(Ok(())); }
            let space = buf.initialize_unfilled();
            // SAFETY: `ssl` is live and `space` is writable.
            let read = unsafe { ssl::SSL_read(this.ssl, space.as_mut_ptr().cast::<c_void>(), space.len().min(c_int::MAX as usize) as c_int) };
            if read > 0 {
                buf.advance(read as usize);
                return Poll::Ready(Ok(()));
            }
            let error = unsafe { ssl::SSL_get_error(this.ssl, read) };
            // Reading can produce records to send (alerts, key updates).
            this.drain();
            if !this.out.is_empty() {
                if let Poll::Ready(Err(error)) = Pin::new(&mut *this).poll_flush(cx) { return Poll::Ready(Err(error)); }
            }
            if error == ssl::SSL_ERROR_ZERO_RETURN as c_int { this.eof = true; return Poll::Ready(Ok(())); }
            if error != ssl::SSL_ERROR_WANT_READ as c_int {
                return Poll::Ready(Err(failed(this.profile, &format!("read failed ({})", last_error()))));
            }
            let mut chunk = [0u8; 16 * 1024];
            let room = this.room().max(1).min(chunk.len());
            let mut from_tcp = ReadBuf::new(&mut chunk[..room]);
            match Pin::new(&mut this.tcp).poll_read(cx, &mut from_tcp) {
                Poll::Ready(Ok(())) if from_tcp.filled().is_empty() => { this.eof = true; return Poll::Ready(Ok(())); }
                Poll::Ready(Ok(())) => { let data = from_tcp.filled().to_vec(); this.feed(&data)?; }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for AppTls<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Keep the backlog bounded: wait for the socket when it is full.
        if this.out.len() - this.sent >= BACKLOG {
            match this.poll_send(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if data.is_empty() { return Poll::Ready(Ok(0)); }
        loop {
            // SAFETY: `ssl` is live and `data` is a valid slice.
            let written = unsafe { ssl::SSL_write(this.ssl, data.as_ptr().cast::<c_void>(), data.len().min(16 * 1024) as c_int) };
            this.drain();
            if written > 0 {
                // Best effort now; the rest goes on the next write or flush.
                if let Poll::Ready(Err(error)) = this.poll_send(cx) { return Poll::Ready(Err(error)); }
                return Poll::Ready(Ok(written as usize));
            }
            let error = unsafe { ssl::SSL_get_error(this.ssl, written) };
            if error != ssl::SSL_ERROR_WANT_WRITE as c_int {
                return Poll::Ready(Err(failed(this.profile, &format!("write failed ({})", last_error()))));
            }
            // The BIO pair is full: what `drain` took out has made room.
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.drain();
        match this.poll_send(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.tcp).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // SAFETY: `ssl` is live. Sends close_notify once; repeat calls are harmless.
        unsafe { ssl::SSL_shutdown(this.ssl) };
        this.drain();
        match this.poll_send(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.tcp).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// The ClientHello the client sends, captured on a local socket.
    fn captured_hello() -> Vec<u8> { captured(Profile::Chrome) }

    fn captured(profile: Profile) -> Vec<u8> {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let client = tokio::spawn(async move {
                let tcp = TcpStream::connect(address).await.unwrap();
                let _ = match profile {
                    Profile::Chrome => connect(tcp, "www.gstatic.com").await.map(drop),
                    _ => connect_as(profile, tcp, "api.windscribe.com").await.map(drop),
                };
            });
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut hello = vec![0u8; 5];
            socket.read_exact(&mut hello).await.unwrap();
            let length = u16::from_be_bytes([hello[3], hello[4]]) as usize;
            hello.resize(5 + length, 0);
            socket.read_exact(&mut hello[5..]).await.unwrap();
            drop(socket);
            client.await.unwrap();
            hello
        })
    }

    fn grease(value: u16) -> bool { value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff }

    struct Hello { ciphers: Vec<u16>, extensions: Vec<u16>, alpn: Vec<String>, groups: Vec<u16>, sigalgs: Vec<u16> }

    /// The parts of a ClientHello a JA4 fingerprint is made from.
    fn parse(hello: &[u8]) -> Hello {
        let u16_at = |i: usize| u16::from_be_bytes([hello[i], hello[i + 1]]);
        let list = |body: &[u8]| (1..body.len() / 2).map(|i| u16::from_be_bytes([body[2 * i], body[2 * i + 1]])).collect::<Vec<_>>();
        // Record header 5, handshake header 4, version 2, random 32, session id.
        let mut at = 5 + 4 + 2 + 32;
        at += 1 + hello[at] as usize;
        let ciphers_len = u16_at(at) as usize;
        let ciphers = (0..ciphers_len / 2).map(|i| u16_at(at + 2 + 2 * i)).collect();
        at += 2 + ciphers_len;
        at += 1 + hello[at] as usize;
        let end = at + 2 + u16_at(at) as usize;
        at += 2;
        let mut parsed = Hello { ciphers, extensions: Vec::new(), alpn: Vec::new(), groups: Vec::new(), sigalgs: Vec::new() };
        while at < end {
            let (kind, length) = (u16_at(at), u16_at(at + 2) as usize);
            let body = &hello[at + 4..at + 4 + length];
            match kind {
                16 => {
                    let mut i = 2;
                    while i < body.len() {
                        let n = body[i] as usize;
                        parsed.alpn.push(String::from_utf8_lossy(&body[i + 1..i + 1 + n]).into_owned());
                        i += 1 + n;
                    }
                }
                10 => parsed.groups = list(body),
                13 => parsed.sigalgs = list(body),
                _ => {}
            }
            parsed.extensions.push(kind);
            at += 4 + length;
        }
        parsed
    }

    fn hash12(text: &str) -> String {
        Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>()[..12].to_owned()
    }
    fn hex(values: &[u16]) -> String { values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",") }

    #[test]
    fn hello_has_chromes_ja4() {
        let hello = parse(&captured_hello());
        // GREASE in the cipher suites, extensions and groups, as Chrome sends.
        assert!(grease(hello.ciphers[0]) && grease(hello.groups[0]));
        assert_eq!(hello.extensions.iter().filter(|e| grease(**e)).count(), 2);
        let ciphers: Vec<u16> = hello.ciphers.iter().copied().filter(|c| !grease(*c)).collect();
        let extensions: Vec<u16> = hello.extensions.iter().copied().filter(|e| !grease(*e)).collect();
        let sigalgs: Vec<u16> = hello.sigalgs.iter().copied().filter(|s| !grease(*s)).collect();
        // JA4 a: TLS 1.3, a server name, 15 ciphers, 16 extensions, ALPN h2.
        assert_eq!(format!("t13d{:02}{:02}{}", ciphers.len(), extensions.len(), hello.alpn[0]), "t13d1516h2");
        // JA4 b: the sorted cipher suites.
        let mut sorted = ciphers;
        sorted.sort_unstable();
        assert_eq!(hash12(&hex(&sorted)), "8daaf6152771");
        // JA4 c: the sorted extensions without SNI and ALPN, then the
        // signature algorithms in order.
        let mut rest: Vec<u16> = extensions.iter().copied().filter(|e| *e != 0 && *e != 16).collect();
        rest.sort_unstable();
        assert_eq!(hash12(&format!("{}_{}", hex(&rest), hex(&sigalgs))), "d8a2da3f94cd");
        // X25519MLKEM768 first, then X25519, P-256 and P-384.
        assert_eq!(&hello.groups[1..], &[0x11ec, 0x001d, 0x0017, 0x0018]);
        // ALPS under its new code point, Brotli certificate compression, ECH GREASE.
        for kind in [17613, 27, 65037] { assert!(extensions.contains(&kind), "missing extension {kind}"); }
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
        // Chrome shuffles its extensions, so hellos differ in order.
        let orders: std::collections::HashSet<Vec<u16>> = (0..4).map(|_| parse(&captured_hello()).extensions).collect();
        assert!(orders.len() > 1);
    }

    /// Chrome offers only HTTP/1.1, so no ALPS either, when it opens a WebSocket.
    #[test]
    fn websocket_hello_is_chromes_without_http2() {
        let (chrome, socket) = (parse(&captured_hello()), parse(&captured(Profile::WebSocket)));
        let sorted = |hello: &Hello| {
            let mut kinds: Vec<u16> = hello.extensions.iter().copied().filter(|kind| !grease(*kind) && *kind != 17613).collect();
            kinds.sort_unstable();
            kinds
        };
        assert_eq!(socket.alpn, ["http/1.1"]);
        assert!(!socket.extensions.contains(&17613));
        assert_eq!(sorted(&socket), sorted(&chrome));
        assert_eq!((&socket.ciphers[1..], &socket.groups[1..], &socket.sigalgs), (&chrome.ciphers[1..], &chrome.groups[1..], &chrome.sigalgs));
    }

    #[test]
    fn curl_hello_follows_windscribes_client() {
        let hello = parse(&captured(Profile::Curl));
        // No GREASE anywhere, as OpenSSL sends none.
        assert!(!hello.ciphers.iter().chain(&hello.extensions).chain(&hello.groups).any(|v| grease(*v)));
        // OpenSSL's TLS 1.3 order first, then its TLS 1.2 order.
        assert_eq!(&hello.ciphers[..5], &[0x1302, 0x1303, 0x1301, 0xc02c, 0xc030]);
        assert!(hello.ciphers.iter().all(|c| *c != 0x009e && *c != 0x009f), "no DHE suites");
        // wsnet's groups as far as AWS-LC has them: X25519MLKEM768, P-384, P-521.
        assert_eq!(hello.groups, [0x11ec, 0x0018, 0x0019]);
        // wsnet's signature algorithms, ML-DSA first.
        assert_eq!(hello.sigalgs, [0x0905, 0x0906, 0x0904, 0x0403, 0x0503, 0x0603, 0x0807,
            0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]);
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
        // None of Chrome's extras: OCSP, SCT, certificate compression, ALPS, ECH.
        for kind in [5, 18, 27, 17513, 17613, 65037] { assert!(!hello.extensions.contains(&kind), "has extension {kind}"); }
        // A fixed extension order, as OpenSSL's.
        let orders: std::collections::HashSet<Vec<u16>> = (0..3).map(|_| parse(&captured(Profile::Curl)).extensions).collect();
        assert_eq!(orders.len(), 1);
    }

    /// The JA3 of OkHttp on Android, as published for impersonation
    /// (curl_cffi's documentation), less its padding extension (21).
    #[test]
    fn android_hello_follows_okhttp() {
        let hello = parse(&captured(Profile::Android));
        assert_eq!(hello.ciphers, [4865, 4866, 4867, 49195, 49196, 52393, 49199, 49200, 52392, 49171, 49172, 156, 157, 47, 53]);
        let extensions: Vec<u16> = hello.extensions.iter().copied().filter(|kind| *kind != 21).collect();
        assert_eq!(extensions, [0, 23, 65281, 10, 11, 35, 16, 5, 13, 51, 45, 43]);
        assert_eq!(hello.groups, [29, 23, 24]);
        assert_eq!(hello.sigalgs, [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201]);
        assert_eq!(hello.alpn, ["h2", "http/1.1"]);
    }

    /// A local rustls server for `localhost` with a fresh self-signed
    /// certificate, and that certificate.
    fn local_server() -> (tokio_rustls::TlsAcceptor, rustls::pki_types::CertificateDer<'static>) {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = key.cert.der().clone();
        let private = rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
        let mut config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![cert.clone()], private).unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        (tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)), cert)
    }

    /// The curl profile completes against a server whose certificate chains
    /// to a trusted root and names the host, and refuses one that does not.
    #[test]
    fn curl_profile_checks_the_certificate() {
        let (acceptor, cert) = local_server();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let trusting = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider())).build().unwrap();
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                for _ in 0..3 {
                    let (socket, _) = listener.accept().await.unwrap();
                    if let Ok(mut tls) = acceptor.accept(socket).await {
                        let mut data = [0u8; 5];
                        if tls.read_exact(&mut data).await.is_ok() { tls.write_all(&data).await.unwrap(); tls.flush().await.unwrap(); }
                    }
                }
            });
            // Like a Tor stream, this one keeps small writes back until it is flushed.
            let stream = tokio::io::BufStream::new(TcpStream::connect(address).await.unwrap());
            let connecting = connect_verified(Profile::Curl, stream, "localhost", trusting.clone());
            let mut tls = tokio::time::timeout(std::time::Duration::from_secs(5), connecting).await.expect("the handshake stalled").unwrap();
            assert_eq!(tls.alpn().as_deref(), Some(&b"h2"[..]));
            tls.write_all(b"hello").await.unwrap();
            tls.flush().await.unwrap();
            let mut back = [0u8; 5];
            tls.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"hello");
            // Trusted root, wrong name.
            assert!(connect_verified(Profile::Curl, TcpStream::connect(address).await.unwrap(), "example.com", trusting).await.is_err());
            // The web roots do not trust a self-signed certificate.
            assert!(connect_as(Profile::Curl, TcpStream::connect(address).await.unwrap(), "localhost").await.is_err());
            server.await.unwrap();
        });
    }

    /// A full handshake and an echo through a local rustls server.
    #[test]
    fn talks_to_a_tls_server() {
        let (acceptor, _) = local_server();
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(socket).await.unwrap();
                let mut data = vec![0u8; 100_000];
                tls.read_exact(&mut data).await.unwrap();
                tls.write_all(&data).await.unwrap();
                tls.flush().await.unwrap();
            });
            let tls = connect(TcpStream::connect(address).await.unwrap(), "accounts.google.com").await.unwrap();
            assert_eq!(tls.alpn().as_deref(), Some(&b"h2"[..]));
            let sent: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            let (mut reader, mut writer) = tokio::io::split(tls);
            let writing = async { writer.write_all(&sent).await.unwrap(); writer.flush().await.unwrap(); };
            let mut back = vec![0u8; sent.len()];
            let reading = async { reader.read_exact(&mut back).await.unwrap(); };
            tokio::join!(writing, reading);
            assert_eq!(back, sent);
            server.await.unwrap();
        });
    }
}
