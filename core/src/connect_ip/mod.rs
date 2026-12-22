//! Cloudflare WARP's CONNECT-IP tunnel (RFC 9484) over HTTP/3 on quinn.
//!
//! The tunnel needs one extended CONNECT request and HTTP/3 datagrams
//! (RFC 9297) with context ID 0, so this is a small purpose-built HTTP/3
//! client rather than a general one. It sends what Cloudflare's own client
//! sends, including the draft `SETTINGS_H3_DATAGRAM_00` setting, and does not
//! require the server to announce extended CONNECT, which Cloudflare omits.
//! It replaces the Go transport built on usque and connect-ip-go.
// Unit tests replace the live transport, so only the tests use parts of this.
#![cfg_attr(test, allow(dead_code))]
pub(crate) mod h2;
pub(crate) mod open;
pub(crate) mod session;
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{crypto::rustls::QuicClientConfig, Connection, Endpoint, RecvStream, SendStream};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The identity `warp::prepare_masque` saves after enrolling.
pub(crate) const IDENTITY: &str = "/usr/local/mustela/state/masque.json";
pub(crate) const SNI: &str = "consumer-masque.cloudflareclient.com";
const AUTHORITY: &str = "cloudflareaccess.com";
const PROTOCOL: &str = "cf-connect-ip";
/// The smallest MTU an IPv6 link may have, and the tunnel's own MTU.
pub(crate) const MTU: u16 = 1280;
/// Room for a full 1280-byte packet in one QUIC datagram before path MTU
/// discovery has run: 1280 + 2 (quarter stream ID, context ID) + 1 (frame
/// type) + 25 (short header with a 20-byte connection ID) + 16 (AEAD tag).
const INITIAL_MTU: u16 = 1350;
/// The largest packet offered over HTTP/2, the usual WireGuard size. TCP
/// carries more, but WARP still has to send each packet on to the Internet.
const STREAM_PACKET: usize = 1420;
/// A keep-alive this often, and a connection silent for `IDLE` ends. With
/// QUIC's default 30 s a dead path (a lost network the service did not see
/// change) held the tunnel for half a minute before it reconnected.
/// On Android every keep-alive wakes the radio, and the system reports a lost
/// network itself, so it waits longer (25 s also keeps mobile NAT entries open).
const KEEP_ALIVE: Duration = Duration::from_secs(if cfg!(target_os = "android") { 25 } else { 5 });
const IDLE: Duration = Duration::from_secs(if cfg!(target_os = "android") { 75 } else { 15 });
/// Sockets tried when moving a QUIC tunnel, and how long each waits for
/// WARP to validate the path (it does within about 100 ms when it can).
const MIGRATE_ATTEMPTS: usize = 2;
const MIGRATE_WAIT: Duration = Duration::from_millis(1000);

pub(crate) struct Identity {
    /// SEC1 DER of the enrolled P-256 key.
    key: Vec<u8>,
    /// SubjectPublicKeyInfo DER of the key Cloudflare's server must present.
    pin: Vec<u8>,
    pub endpoint: Ipv4Addr,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

impl Identity {
    pub(crate) fn load() -> Result<Self, String> {
        let stored = std::fs::read_to_string(crate::sys::path(IDENTITY))
            .map_err(|error| format!("Could not read the saved MASQUE identity: {error}"))?;
        Self::parse(&stored)
    }

    pub(crate) fn parse(stored: &str) -> Result<Self, String> {
        const INVALID: &str = "The saved MASQUE identity is invalid";
        let json = crate::json::parse(stored)?;
        let field = |name: &str| json.get(name).and_then(crate::json::Json::text).ok_or(INVALID);
        let key = STANDARD.decode(field("Secret")?).map_err(|_| INVALID)?;
        p256::SecretKey::from_sec1_der(&key).map_err(|error| format!("MASQUE client private key: {error}"))?;
        let pin = spki_from_pem(field("Pin")?).ok_or("invalid Cloudflare key pin")?;
        Ok(Self {
            key, pin,
            endpoint: field("Endpoint")?.parse().map_err(|_| "invalid transport address")?,
            ipv4: field("IPv4")?.parse().map_err(|_| INVALID)?,
            ipv6: field("IPv6")?.parse().map_err(|_| INVALID)?,
        })
    }

    pub(crate) fn peer(&self) -> SocketAddr { SocketAddr::new(self.endpoint.into(), 443) }

    /// WARP's HTTP/2 endpoint for this account. The `.1` hosts serve only
    /// HTTP/3; their `.2` neighbours take HTTP/2 on TCP 443 (as usque found).
    pub(crate) fn tcp_peer(&self) -> SocketAddr { tcp_peer(self.endpoint) }
}

pub(crate) fn tcp_peer(endpoint: Ipv4Addr) -> SocketAddr {
    let [a, b, c, d] = endpoint.octets();
    SocketAddr::new(Ipv4Addr::new(a, b, c, if d == 1 { 2 } else { d }).into(), 443)
}

/// The DER inside a PEM "PUBLIC KEY" block, checked to be a P-256 key.
fn spki_from_pem(pem: &str) -> Option<Vec<u8>> {
    use p256::pkcs8::DecodePublicKey;
    let body: String = pem.lines().map(str::trim).filter(|line| !line.starts_with("-----")).collect();
    let der = STANDARD.decode(body).ok()?;
    p256::PublicKey::from_public_key_der(&der).ok()?;
    Some(der)
}

// --- DER ---------------------------------------------------------------

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 { out.push(length as u8); }
    else {
        let bytes: Vec<u8> = length.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// One DER element split off the front of the input: (tag, whole element,
/// contents, rest of the input).
type DerElement<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn der_next(input: &[u8]) -> Option<DerElement<'_>> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 { (first as usize, rest) } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count { return None; }
        (rest[..count].iter().fold(0usize, |n, b| n << 8 | *b as usize), &rest[count..])
    };
    if rest.len() < length { return None; }
    let header = input.len() - rest.len();
    Some((tag, &input[..header + length], &rest[..length], &rest[length..]))
}

/// The SubjectPublicKeyInfo element of an X.509 certificate.
fn certificate_spki(certificate: &[u8]) -> Option<&[u8]> {
    let (_, _, body, _) = der_next(certificate).filter(|e| e.0 == 0x30)?;
    let (_, _, mut tbs, _) = der_next(body).filter(|e| e.0 == 0x30)?;
    // [0] version (optional), serial, signature, issuer, validity, subject.
    let mut skipped = 0;
    while skipped < 5 {
        let (tag, _, _, rest) = der_next(tbs)?;
        tbs = rest;
        if tag != 0xa0 { skipped += 1; }
    }
    let (tag, element, _, _) = der_next(tbs)?;
    (tag == 0x30).then_some(element)
}

fn utc_time(seconds: i64) -> Vec<u8> {
    let text = crate::warp::format_utc(seconds);
    // "YYYY-MM-DDTHH:MM:SS.000Z" to UTCTime "YYMMDDHHMMSSZ".
    let digits: String = text[2..19].chars().filter(char::is_ascii_digit).collect();
    der(0x17, format!("{digits}Z").as_bytes())
}

/// A self-signed client certificate for the enrolled key, as usque makes
/// one: no names or extensions, valid from a minute ago for a day.
fn client_certificate(identity: &Identity, provider: &CryptoProvider) -> Result<Vec<u8>, String> {
    use p256::pkcs8::EncodePublicKey;
    const ECDSA_SHA256: [u8; 12] = [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let secret = p256::SecretKey::from_sec1_der(&identity.key).map_err(|error| error.to_string())?;
    let spki = secret.public_key().to_public_key_der().map_err(|error| error.to_string())?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?;
    let serial: Vec<u8> = (now.as_nanos() as u64).to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
    let serial = if serial.first().is_some_and(|b| b & 0x80 != 0) { [&[0][..], &serial].concat() } else { serial };
    let seconds = now.as_secs() as i64;
    let tbs = der(0x30, &[
        der(0xa0, &der(0x02, &[2])), der(0x02, &serial), ECDSA_SHA256.to_vec(), der(0x30, &[]),
        der(0x30, &[utc_time(seconds - 60), utc_time(seconds + 86_400)].concat()), der(0x30, &[]),
        spki.as_bytes().to_vec(),
    ].concat());
    let key = provider.key_provider.load_private_key(sec1_key(identity))
        .map_err(|error| format!("MASQUE client private key: {error}"))?;
    let signer = key.choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256]).ok_or("MASQUE key is not P-256")?;
    let signature = signer.sign(&tbs).map_err(|error| error.to_string())?;
    let mut bits = vec![0];
    bits.extend(signature);
    Ok(der(0x30, &[tbs, ECDSA_SHA256.to_vec(), der(0x03, &bits)].concat()))
}

fn sec1_key(identity: &Identity) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(identity.key.clone()))
}

/// Trusts the server by its public key alone: the name Cloudflare's
/// certificate carries is not the SNI the client sends.
#[derive(Debug)]
struct Pinned { spki: Vec<u8>, provider: Arc<CryptoProvider> }

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>,
        _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        use p256::pkcs8::DecodePublicKey;
        let presented = certificate_spki(end_entity)
            .ok_or(rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let same = matches!((p256::PublicKey::from_public_key_der(presented), p256::PublicKey::from_public_key_der(&self.spki)),
            (Ok(a), Ok(b)) if a == b);
        if same { Ok(ServerCertVerified::assertion()) } else {
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))
        }
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOffered))
    }
    fn verify_tls13_signature(&self, message: &[u8], certificate: &CertificateDer<'_>, signature: &DigitallySignedStruct)
        -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

pub(crate) fn tls(identity: &Identity) -> Result<rustls::ClientConfig, String> {
    // Key exchange on P-256 only, as Cloudflare's client does: WARP's
    // MASQUE servers refuse an X25519-only handshake, so offering X25519
    // first (rustls' default) costs a HelloRetryRequest at best.
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::SECP256R1],
        ..aws_lc_rs::default_provider()
    });
    let certificate = client_certificate(identity, &provider)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13]).map_err(|error| error.to_string())?
        .dangerous().with_custom_certificate_verifier(Arc::new(Pinned { spki: identity.pin.clone(), provider }))
        .with_client_auth_cert(vec![CertificateDer::from(certificate)], sec1_key(identity))
        .map_err(|error| error.to_string())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Ok(tls)
}

// --- HTTP/3 --------------------------------------------------------------

pub(crate) fn put_varint(out: &mut BytesMut, value: u64) {
    match value {
        0..=0x3f => out.put_u8(value as u8),
        0x40..=0x3fff => out.put_u16(0x4000 | value as u16),
        0x4000..=0x3fff_ffff => out.put_u32(0x8000_0000 | value as u32),
        _ => out.put_u64(0xc000_0000_0000_0000 | value),
    }
}

/// Parses a QUIC variable-length integer: (value, bytes used).
fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let length = 1usize << (first >> 6);
    let bytes = input.get(..length)?;
    Some((bytes[1..].iter().fold(u64::from(first & 0x3f), |n, b| n << 8 | u64::from(*b)), length))
}

async fn read_varint(stream: &mut RecvStream) -> Result<u64, String> {
    let mut bytes = [0u8; 8];
    stream.read_exact(&mut bytes[..1]).await.map_err(|error| error.to_string())?;
    let length = 1usize << (bytes[0] >> 6);
    stream.read_exact(&mut bytes[1..length]).await.map_err(|error| error.to_string())?;
    Ok(varint(&bytes[..length]).expect("complete varint").0)
}

/// Reads one HTTP/3 frame: (type, payload).
async fn read_frame(stream: &mut RecvStream) -> Result<(u64, Vec<u8>), String> {
    let kind = read_varint(stream).await?;
    let length = read_varint(stream).await?;
    if length > 64 * 1024 { return Err("Oversized HTTP/3 frame from WARP".into()); }
    let mut payload = vec![0; length as usize];
    stream.read_exact(&mut payload).await.map_err(|error| error.to_string())?;
    Ok((kind, payload))
}

const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const SETTING_H3_DATAGRAM: u64 = 0x33;
/// SETTINGS_H3_DATAGRAM_00 from draft-ietf-masque-h3-datagram-00, which
/// Cloudflare's client still sends.
const SETTING_H3_DATAGRAM_00: u64 = 0x276;

fn frame(kind: u64, payload: &[u8]) -> BytesMut {
    let mut out = BytesMut::new();
    put_varint(&mut out, kind);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

/// The control stream's opening: stream type 0, then SETTINGS.
fn control_preface() -> BytesMut {
    let mut settings = BytesMut::new();
    for (id, value) in [(SETTING_H3_DATAGRAM, 1), (SETTING_H3_DATAGRAM_00, 1)] {
        put_varint(&mut settings, id);
        put_varint(&mut settings, value);
    }
    let mut out = BytesMut::from(&[0u8][..]);
    out.extend(frame(FRAME_SETTINGS, &settings));
    out
}

fn settings(payload: &[u8]) -> Result<Vec<(u64, u64)>, String> {
    let mut rest = payload;
    let mut pairs = Vec::new();
    while !rest.is_empty() {
        let (id, used) = varint(rest).ok_or("Malformed HTTP/3 settings from WARP")?;
        rest = &rest[used..];
        let (value, used) = varint(rest).ok_or("Malformed HTTP/3 settings from WARP")?;
        rest = &rest[used..];
        pairs.push((id, value));
    }
    Ok(pairs)
}

/// QPACK integer with an n-bit prefix whose high bits are `flags`.
fn put_qpack_int(out: &mut Vec<u8>, flags: u8, bits: u32, value: usize) {
    let limit = (1usize << bits) - 1;
    if value < limit { out.push(flags | value as u8); return; }
    out.push(flags | limit as u8);
    let mut rest = value - limit;
    while rest >= 0x80 { out.push(0x80 | (rest & 0x7f) as u8); rest >>= 7; }
    out.push(rest as u8);
}

fn qpack_int(input: &[u8], bits: u32) -> Option<(usize, usize)> {
    let limit = (1usize << bits) - 1;
    let value = (*input.first()? as usize) & limit;
    if value < limit { return Some((value, 1)); }
    let mut value = limit;
    for (i, byte) in input[1..].iter().enumerate().take(4) {
        value += ((byte & 0x7f) as usize) << (7 * i);
        if byte & 0x80 == 0 { return Some((value, i + 2)); }
    }
    None
}

/// The CONNECT-IP request as a QPACK field section that uses only the static
/// table and literals, so neither side needs a dynamic table.
fn request_headers() -> Vec<u8> {
    let mut out = vec![0, 0]; // Required Insert Count 0, Base 0.
    let literal = |out: &mut Vec<u8>, name: &str, value: &str| {
        put_qpack_int(out, 0x20, 3, name.len());
        out.extend_from_slice(name.as_bytes());
        put_qpack_int(out, 0, 7, value.len());
        out.extend_from_slice(value.as_bytes());
    };
    out.push(0xc0 | 15); // :method CONNECT
    literal(&mut out, ":protocol", PROTOCOL);
    out.push(0xc0 | 23); // :scheme https
    out.push(0x50); // :authority, value follows
    put_qpack_int(&mut out, 0, 7, AUTHORITY.len());
    out.extend_from_slice(AUTHORITY.as_bytes());
    out.push(0xc0 | 1); // :path /
    literal(&mut out, "capsule-protocol", "?1");
    out
}

/// Huffman codes of the digits (RFC 7541 Appendix B): (code, bits).
const HUFFMAN_DIGITS: [(u32, u32); 10] =
    [(0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6)];

fn huffman_digits(input: &[u8]) -> Option<String> {
    let (mut bits, mut count, mut out) = (0u32, 0u32, String::new());
    for byte in input {
        bits = bits << 8 | u32::from(*byte);
        count += 8;
        'next: loop {
            for (digit, (code, length)) in HUFFMAN_DIGITS.iter().enumerate() {
                if count >= *length && (bits >> (count - length)) & ((1 << length) - 1) == *code {
                    count -= length;
                    out.push(char::from(b'0' + digit as u8));
                    continue 'next;
                }
            }
            break;
        }
        if count > 7 { return None; }
        bits &= (1 << count) - 1;
    }
    // What is left must be padding: the most significant bits of EOS, all ones.
    (bits == (1 << count) - 1).then_some(out)
}

/// Static table entries for :status (RFC 9204 Appendix A).
fn static_status(index: usize) -> Option<u16> {
    Some(match index {
        24 => 103, 25 => 200, 26 => 304, 27 => 404, 28 => 503, 63 => 100, 64 => 204, 65 => 206,
        66 => 302, 67 => 400, 68 => 403, 69 => 421, 70 => 425, 71 => 500, _ => return None,
    })
}

/// The :status of a response field section, which comes first.
fn response_status(section: &[u8]) -> Result<u16, String> {
    const MALFORMED: &str = "Malformed HTTP/3 response from WARP";
    let (insert_count, used) = qpack_int(section, 8).ok_or(MALFORMED)?;
    if insert_count != 0 { return Err("WARP used a QPACK dynamic table that was not offered".into()); }
    let (_, base) = qpack_int(&section[used..], 7).ok_or(MALFORMED)?;
    let line = &section[used + base..];
    let first = *line.first().ok_or(MALFORMED)?;
    if first & 0xc0 == 0xc0 {
        let (index, _) = qpack_int(line, 6).ok_or(MALFORMED)?;
        return static_status(index).ok_or_else(|| MALFORMED.into());
    }
    if first & 0xd0 == 0x50 {
        // Literal with a static name reference.
        let (index, used) = qpack_int(line, 4).ok_or(MALFORMED)?;
        if static_status(index).is_none() { return Err(MALFORMED.into()); }
        let value = &line[used..];
        let huffman = value.first().ok_or(MALFORMED)? & 0x80 != 0;
        let (length, used) = qpack_int(value, 7).ok_or(MALFORMED)?;
        let value = value.get(used..used + length).ok_or(MALFORMED)?;
        let text = if huffman { huffman_digits(value).ok_or(MALFORMED)? }
            else { String::from_utf8(value.to_vec()).map_err(|_| MALFORMED)? };
        return text.parse().map_err(|_| MALFORMED.into());
    }
    Err(MALFORMED.into())
}

// --- Tunnel --------------------------------------------------------------

/// An established CONNECT-IP tunnel, over HTTP/3 (QUIC) or, where UDP does
/// not get through, over HTTP/2 on TCP 443. Dropping it closes the connection.
pub(crate) enum Tunnel {
    Quic(QuicTunnel),
    Http2(crate::connect_ip::h2::Http2Tunnel),
}

/// CONNECT-IP over HTTP/3.
pub(crate) struct QuicTunnel {
    pub endpoint: Endpoint,
    pub connection: Connection,
    /// The request stream stays open for the life of the tunnel.
    _request: SendStream,
    _control: SendStream,
    /// The datagram prefix: quarter stream ID, then context ID 0.
    prefix: Bytes,
}

impl Drop for QuicTunnel {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        self.endpoint.close(0u32.into(), b"");
    }
}

pub(crate) enum Sent { Ok, TooLarge, Closed(String) }

/// How large a packet the tunnel carries, readable from another task.
#[derive(Clone)]
pub(crate) enum Room {
    /// One QUIC datagram, less its prefix. Path MTU discovery changes it.
    Datagram(Connection, usize),
    /// A TCP stream carries any packet the device sends.
    Stream,
}

impl Room {
    /// The largest IP packet the tunnel carries now, or `None` while the
    /// transport has not settled on it.
    pub(crate) fn current(&self) -> Option<usize> {
        match self {
            Self::Datagram(connection, prefix) => connection.max_datagram_size().map(|size| size.saturating_sub(*prefix)),
            Self::Stream => Some(STREAM_PACKET),
        }
    }
}

impl Tunnel {
    pub(crate) fn transport(&self) -> &'static str {
        match self { Self::Quic(_) => "HTTP/3", Self::Http2(_) => "HTTP/2" }
    }

    pub(crate) fn room(&self) -> Room {
        match self {
            Self::Quic(quic) => Room::Datagram(quic.connection.clone(), quic.prefix.len()),
            Self::Http2(_) => Room::Stream,
        }
    }

    /// The largest IP packet the tunnel carries now, never below 1280.
    pub(crate) fn largest_packet(&self) -> u16 {
        self.room().current().unwrap_or(0).clamp(usize::from(MTU), usize::from(u16::MAX)) as u16
    }

    /// Moves a QUIC tunnel onto `socket`, for a new network. The connection,
    /// its keys and the CONNECT-IP session stay; QUIC validates the new path.
    /// A TCP tunnel cannot move and has to reconnect.
    pub(crate) fn rebind(&self, socket: std::net::UdpSocket) -> Result<(), String> {
        match self {
            Self::Quic(quic) => quic.endpoint.rebind(socket).map_err(|error| error.to_string()),
            Self::Http2(_) => Err("an HTTP/2 tunnel cannot move to another network".into()),
        }
    }

    /// Moves a QUIC tunnel onto a new socket from `socket` and waits until
    /// WARP validates the new path. A migrated path reaches a server that
    /// knows the connection only about half the time (Cloudflare balances
    /// the new address afresh); the others never answer, so after
    /// [`MIGRATE_WAIT`] the next socket is tried, then the caller reconnects.
    /// Returns the attempt that worked.
    pub(crate) async fn migrate(&self, mut socket: impl FnMut() -> Result<std::net::UdpSocket, String>) -> Result<usize, String> {
        let Self::Quic(quic) = self else { return Err("an HTTP/2 tunnel cannot move to another network".into()) };
        let challenges = || quic.connection.stats().frame_rx.path_challenge;
        for attempt in 1..=MIGRATE_ATTEMPTS {
            let before = challenges();
            self.rebind(socket()?)?;
            let deadline = tokio::time::Instant::now() + MIGRATE_WAIT;
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if let Some(reason) = quic.connection.close_reason() { return Err(reason.to_string()); }
                // WARP checks the new address with PATH_CHALLENGE, and only
                // the server holding the connection can.
                if challenges() > before { return Ok(attempt); }
            }
        }
        Err("WARP did not answer on the new network".into())
    }

    /// Sends one IP packet. The packet's TTL or hop limit is decremented,
    /// as a router would; packets that cannot be forwarded are dropped.
    pub(crate) fn send(&self, packet: &mut [u8]) -> Sent {
        if forward(packet).is_err() { return Sent::Ok; }
        match self {
            Self::Quic(quic) => {
                let mut datagram = BytesMut::with_capacity(quic.prefix.len() + packet.len());
                datagram.extend_from_slice(&quic.prefix);
                datagram.extend_from_slice(packet);
                match quic.connection.send_datagram(datagram.freeze()) {
                    Ok(()) => Sent::Ok,
                    Err(quinn::SendDatagramError::TooLarge) => Sent::TooLarge,
                    Err(error) => Sent::Closed(error.to_string()),
                }
            }
            Self::Http2(stream) => stream.send(packet),
        }
    }

    /// The next IP packet from WARP.
    pub(crate) async fn receive(&self) -> Result<Bytes, String> {
        match self {
            Self::Quic(quic) => loop {
                let datagram = quic.connection.read_datagram().await.map_err(|error| error.to_string())?;
                if let Some(packet) = datagram.strip_prefix(&quic.prefix[..]) {
                    if valid_packet(packet) { return Ok(datagram.slice(quic.prefix.len()..)); }
                }
            },
            Self::Http2(stream) => loop {
                let packet = stream.receive().await?;
                if valid_packet(&packet) { return Ok(packet); }
            },
        }
    }
}

/// Random 20-byte connection IDs.
struct LongConnectionIds;

impl quinn::ConnectionIdGenerator for LongConnectionIds {
    fn generate_cid(&mut self) -> quinn::ConnectionId {
        let mut bytes = [0u8; 20];
        crate::sys::random(&mut bytes).expect("system random number generator");
        quinn::ConnectionId::new(&bytes)
    }
    fn cid_len(&self) -> usize { 20 }
    fn cid_lifetime(&self) -> Option<Duration> { None }
}

/// Connects to WARP over `socket` and opens the CONNECT-IP tunnel.
pub(crate) async fn connect(identity: &Identity, socket: std::net::UdpSocket) -> Result<Tunnel, String> {
    let mut config = quinn::EndpointConfig::default();
    // Without 20-byte connection IDs Cloudflare occasionally closes the
    // connection with PROTOCOL_VIOLATION (as usque found).
    config.cid_generator(|| Box::new(LongConnectionIds));
    let endpoint = Endpoint::new(config, None, socket, Arc::new(quinn::TokioRuntime)).map_err(|error| error.to_string())?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(KEEP_ALIVE))
        .max_idle_timeout(Some(IDLE.try_into().expect("idle timeout fits")))
        .initial_mtu(INITIAL_MTU)
        .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls(identity)?).map_err(|error| error.to_string())?));
    client.transport_config(Arc::new(transport));
    let connection = endpoint.connect_with(client, identity.peer(), SNI).map_err(|error| error.to_string())?
        .await.map_err(|error| match error.to_string() {
            text if text.contains("access denied") || text.contains("AccessDenied") =>
                "WARP refused the MASQUE key. Enroll again.".to_owned(),
            text => text,
        })?;
    let mut control = connection.open_uni().await.map_err(|error| error.to_string())?;
    control.write_all(&control_preface()).await.map_err(|error| error.to_string())?;
    // Like connect-ip-go, wait for the server's settings before the request.
    let (settings_tx, settings_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(serve_peer_streams(connection.clone(), settings_tx));
    let settings = settings_rx.await.map_err(|_| "WARP closed HTTP/3 before its settings".to_owned())??;
    if !settings.iter().any(|&(id, value)| id == SETTING_H3_DATAGRAM && value == 1) {
        return Err("WARP did not enable HTTP/3 datagrams".into());
    }
    let (mut request, mut response) = connection.open_bi().await.map_err(|error| error.to_string())?;
    request.write_all(&frame(FRAME_HEADERS, &request_headers())).await.map_err(|error| error.to_string())?;
    let status = loop {
        let (kind, payload) = read_frame(&mut response).await
            .map_err(|error| format!("WARP did not answer CONNECT-IP: {error}"))?;
        match kind {
            FRAME_HEADERS => break response_status(&payload)?,
            // DATA, CANCEL_PUSH and the like cannot come before the response.
            0x00 | 0x03 | 0x04 | 0x05 | 0x07 | 0x0d => return Err("Malformed HTTP/3 response from WARP".into()),
            _ => {}
        }
    };
    if !(200..300).contains(&status) { return Err(format!("WARP rejected CONNECT-IP ({status})")); }
    // Address and route capsules follow on the stream. The service already
    // knows the addresses from enrollment, so they are read and dropped.
    tokio::spawn(async move { while let Ok(Some(_)) = response.read_chunk(64 * 1024, true).await {} });
    let mut prefix = BytesMut::new();
    put_varint(&mut prefix, u64::from(request.id()) / 4);
    put_varint(&mut prefix, 0);
    Ok(Tunnel::Quic(QuicTunnel { endpoint, connection, _request: request, _control: control, prefix: prefix.freeze() }))
}

/// Reads the server's unidirectional streams: its control stream reports
/// SETTINGS once; QPACK and unknown streams are drained.
async fn serve_peer_streams(connection: Connection, settings: tokio::sync::oneshot::Sender<Result<Vec<(u64, u64)>, String>>) {
    let mut settings = Some(settings);
    while let Ok(mut stream) = connection.accept_uni().await {
        let kind = read_varint(&mut stream).await;
        if kind == Ok(0x00) {
            if let Some(reply) = settings.take() {
                let first = read_frame(&mut stream).await.and_then(|(kind, payload)| match kind {
                    FRAME_SETTINGS => self::settings(&payload),
                    _ => Err("WARP's HTTP/3 control stream did not start with SETTINGS".into()),
                });
                let _ = reply.send(first);
            }
        }
        tokio::spawn(async move { while let Ok(Some(_)) = stream.read_chunk(64 * 1024, true).await {} });
    }
}

// --- IP packets ----------------------------------------------------------

fn valid_packet(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet.len() >= 20,
        Some(6) => packet.len() >= 40,
        _ => false,
    }
}

fn checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = data.chunks(2).fold(initial, |sum, pair| {
        sum + (u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0)))
    });
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// Decrements an outgoing packet's TTL or hop limit. Fails for packets
/// that would expire or are not IP.
fn forward(packet: &mut [u8]) -> Result<(), ()> {
    if !valid_packet(packet) { return Err(()); }
    if packet[0] >> 4 == 4 {
        let header = usize::from(packet[0] & 0x0f) * 4;
        if header < 20 || packet.len() < header || packet[8] <= 1 { return Err(()); }
        packet[8] -= 1;
        packet[10..12].fill(0);
        let sum = checksum(&packet[..header], 0);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        if packet[7] <= 1 { return Err(()); }
        packet[7] -= 1;
    }
    Ok(())
}

/// An ICMP "packet too big" reply to `packet` for the tunnel to deliver
/// back to its sender, as connect-ip-go composes one.
pub(crate) fn too_big(packet: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if !valid_packet(packet) { return None; }
    if packet[0] >> 4 == 4 {
        let mut icmp = vec![3, 4, 0, 0, 0, 0];
        icmp.extend_from_slice(&mtu.to_be_bytes());
        icmp.extend_from_slice(&packet[..packet.len().min(28)]);
        let sum = checksum(&icmp, 0);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut header = vec![0x45, 0];
        header.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        header.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
        header.extend_from_slice(&packet[16..20]);
        header.extend_from_slice(&packet[12..16]);
        let sum = checksum(&header, 0);
        header[10..12].copy_from_slice(&sum.to_be_bytes());
        header.extend(icmp);
        return Some(header);
    }
    let mut icmp = vec![2, 0, 0, 0];
    icmp.extend_from_slice(&u32::from(mtu).to_be_bytes());
    icmp.extend_from_slice(&packet[..packet.len().min(1232)]);
    let (source, destination) = (&packet[24..40], &packet[8..24]);
    let pseudo = [source, destination].concat().chunks(2)
        .fold(0u32, |sum, pair| sum + (u32::from(pair[0]) << 8 | u32::from(pair[1])))
        + icmp.len() as u32 + 58;
    let sum = checksum(&icmp, pseudo);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut header = vec![0x60, 0, 0, 0];
    header.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    header.extend_from_slice(&[58, 64]);
    header.extend_from_slice(source);
    header.extend_from_slice(destination);
    header.extend(icmp);
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Identity {
        use p256::pkcs8::{EncodePublicKey, LineEnding};
        let key = p256::SecretKey::from_slice(&[7; 32]).unwrap();
        let secret = STANDARD.encode(key.to_sec1_der().unwrap());
        let pin = p256::SecretKey::from_slice(&[9; 32]).unwrap().public_key().to_public_key_pem(LineEnding::LF).unwrap();
        Identity::parse(&format!(r#"{{"Secret":"{secret}","Pin":{},"Endpoint":"162.159.198.1","IPv4":"172.16.0.2","IPv6":"2606:4700:110:8a36::1"}}"#,
            crate::quote(&pin))).unwrap()
    }

    #[test]
    fn varints_round_trip() {
        for value in [0, 63, 64, 16383, 16384, 1 << 30, (1 << 62) - 1] {
            let mut out = BytesMut::new();
            put_varint(&mut out, value);
            assert_eq!(varint(&out), Some((value, out.len())));
        }
        assert_eq!(varint(&[0x40]), None);
    }

    #[test]
    fn control_stream_offers_both_datagram_settings() {
        let preface = control_preface();
        assert_eq!(preface[0], 0);
        assert_eq!(preface[1], FRAME_SETTINGS as u8);
        assert_eq!(settings(&preface[3..]).unwrap(), vec![(0x33, 1), (0x276, 1)]);
    }

    #[test]
    fn request_is_an_extended_connect_for_cf_connect_ip() {
        let headers = request_headers();
        assert_eq!(&headers[..3], &[0, 0, 0xcf]);
        let text = String::from_utf8_lossy(&headers);
        for part in [":protocol", "cf-connect-ip", "cloudflareaccess.com", "capsule-protocol", "?1"] {
            assert!(text.contains(part), "{part}");
        }
        // :protocol's 9-byte name overflows the 3-bit prefix.
        assert_eq!(&headers[3..5], &[0x27, 2]);
    }

    #[test]
    fn reads_status_in_each_encoding() {
        assert_eq!(response_status(&[0, 0, 0xd9]).unwrap(), 200);
        assert_eq!(response_status(&[0, 0, 0xff, 5]).unwrap(), 403);
        assert_eq!(response_status(&[0, 0, 0x5f, 0x09, 3, b'4', b'2', b'9']).unwrap(), 429);
        // "200" Huffman coded: 00010 00000 00000 + one bit of padding.
        assert_eq!(response_status(&[0, 0, 0x5f, 0x0a, 0x82, 0x10, 0x01]).unwrap(), 200);
        assert!(response_status(&[1, 0, 0xd9]).is_err());
        assert!(response_status(&[0, 0, 0xc1]).is_err());
    }

    #[test]
    fn huffman_rejects_bad_padding() {
        assert_eq!(huffman_digits(&[0x10, 0x01]).as_deref(), Some("200"));
        assert_eq!(huffman_digits(&[0x10, 0x00]), None);
    }

    #[test]
    fn identity_and_pin_parse() {
        let identity = identity();
        assert_eq!(identity.peer().to_string(), "162.159.198.1:443");
        assert_eq!(identity.pin.len(), 91);
        assert!(Identity::parse(r#"{"Secret":"AA==","Pin":"x","Endpoint":"1.1.1.1","IPv4":"1.1.1.1","IPv6":"::1"}"#).is_err());
    }

    #[test]
    fn client_certificate_is_self_signed_by_the_enrolled_key() {
        use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePublicKey};
        let identity = identity();
        let certificate = client_certificate(&identity, &aws_lc_rs::default_provider()).unwrap();
        let spki = certificate_spki(&certificate).unwrap();
        let key = p256::SecretKey::from_sec1_der(&identity.key).unwrap().public_key();
        assert_eq!(p256::PublicKey::from_public_key_der(spki).unwrap(), key);
        let (_, _, body, _) = der_next(&certificate).unwrap();
        let (_, tbs, _, rest) = der_next(body).unwrap();
        let (_, _, _, rest) = der_next(rest).unwrap();
        let (_, _, bits, _) = der_next(rest).unwrap();
        let provider = aws_lc_rs::default_provider();
        let algorithms = provider.signature_verification_algorithms.mapping.iter()
            .find(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP256_SHA256).unwrap().1;
        let point = key.to_sec1_point(false);
        assert!(algorithms.iter().any(|algorithm| algorithm.verify_signature(point.as_bytes(), tbs, &bits[1..]).is_ok()));
        assert!(tls(&identity).is_ok());
    }

    #[test]
    fn forwarding_decrements_ttl_and_fixes_the_checksum() {
        let mut packet = vec![0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 8, 0, 0];
        let sum = checksum(&packet[..20], 0);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        forward(&mut packet).unwrap();
        assert_eq!(packet[8], 63);
        assert_eq!(checksum(&packet[..20], 0), 0);
        packet[8] = 1;
        assert!(forward(&mut packet).is_err());
        let mut v6 = vec![0x60; 40];
        v6[7] = 2;
        forward(&mut v6).unwrap();
        assert_eq!(v6[7], 1);
        assert!(forward(&mut v6).is_err());
        assert!(forward(&mut [0x10; 40]).is_err());
    }

    #[test]
    fn too_big_replies_swap_addresses_and_checksum() {
        let mut packet = vec![0x45, 0, 5, 220, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 1, 1, 1, 1];
        packet.resize(1500, 0);
        let reply = too_big(&packet, MTU).unwrap();
        assert_eq!(reply.len(), 20 + 8 + 28);
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply[16..20], &[10, 0, 0, 1]);
        assert_eq!((reply[20], reply[21]), (3, 4));
        assert_eq!(&reply[26..28], &1280u16.to_be_bytes());
        assert_eq!(checksum(&reply[..20], 0), 0);
        assert_eq!(checksum(&reply[20..], 0), 0);
        let mut v6 = vec![0u8; 1400];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&[0xfd; 16]);
        v6[24..40].copy_from_slice(&[0x26; 16]);
        let reply = too_big(&v6, MTU).unwrap();
        assert_eq!(reply.len(), 40 + 8 + 1232);
        assert_eq!(&reply[8..24], &[0x26; 16]);
        assert_eq!(reply[40], 2);
    }

    #[test]
    fn finds_the_public_key_of_a_certificate() {
        let identity = identity();
        let certificate = client_certificate(&identity, &aws_lc_rs::default_provider()).unwrap();
        let verifier = Pinned { spki: certificate_spki(&certificate).unwrap().to_vec(), provider: Arc::new(aws_lc_rs::default_provider()) };
        let name = ServerName::try_from(SNI).unwrap();
        assert!(verifier.verify_server_cert(&CertificateDer::from(certificate.clone()), &[], &name, &[], UnixTime::now()).is_ok());
        let other = Pinned { spki: identity.pin.clone(), provider: verifier.provider.clone() };
        assert!(other.verify_server_cert(&CertificateDer::from(certificate), &[], &name, &[], UnixTime::now()).is_err());
    }
}
