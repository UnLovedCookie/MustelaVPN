//! DNSCrypt version 2 client (https://dnscrypt.info/protocol): the resolver
//! signs a short-lived certificate with its long-term Ed25519 key, and each
//! query is sealed in an X25519 box with a key pair made for this connection.
use chacha20::{cipher::{KeyIvInit, StreamCipher}, XChaCha20};
use gotatun::x25519::{PublicKey, StaticSecret};
use poly1305::{universal_hash::KeyInit, Poly1305};
use salsa20::XSalsa20;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{net::SocketAddr, time::{SystemTime, UNIX_EPOCH}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpSocket, UdpSocket}};

/// What a resolver's DNSCrypt stamp says: where its certificate is published
/// and the key that must have signed it.
#[derive(Clone, Copy)]
pub(crate) struct Provider {
    pub(crate) name: &'static str,
    pub(crate) port: u16,
    pub(crate) key: [u8; 32],
}

const CERT_MAGIC: &[u8; 4] = b"DNSC";
const RESOLVER_MAGIC: &[u8; 8] = b"r6fnvWj8";
const CERT_LENGTH: usize = 124;
/// UDP queries are padded to at least this, because a resolver never answers
/// with more than the query's size over UDP. 1 KB covers nearly every answer
/// and still fits a 1280-byte tunnel MTU with the box and headers.
const UDP_PADDING: usize = 1024;
const TCP: u8 = 0x02; // the DNS header's TC (truncated) bit, in byte 2

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cipher { XSalsa20Poly1305, XChaCha20Poly1305 }

/// A verified certificate and the box key for this connection.
pub(crate) struct Session {
    peer: SocketAddr,
    device: &'static str,
    cipher: Cipher,
    shared: [u8; 32],
    public: [u8; 32],
    magic: [u8; 8],
    expires: u64,
}

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs()) }

fn udp_socket(peer: SocketAddr, device: &'static str) -> Result<UdpSocket, String> {
    let domain = if peer.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let address = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    crate::sys::bind_device(SockRef::from(&socket), device, peer.is_ipv6()).map_err(|e| e.to_string())?;
    socket.bind(&address.parse::<SocketAddr>().expect("fixed bind address").into()).map_err(|e| e.to_string())?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    let socket = UdpSocket::from_std(socket.into()).map_err(|e| e.to_string())?;
    Ok(socket)
}

async fn exchange_udp(peer: SocketAddr, device: &'static str, packet: &[u8]) -> Result<Vec<u8>, String> {
    let socket = udp_socket(peer, device)?;
    socket.connect(peer).await.map_err(|e| e.to_string())?;
    socket.send(packet).await.map_err(|e| e.to_string())?;
    let mut buffer = vec![0; 65535];
    let length = socket.recv(&mut buffer).await.map_err(|e| e.to_string())?;
    buffer.truncate(length);
    Ok(buffer)
}

impl Session {
    /// Asks the resolver for its certificates (a TXT lookup of the provider
    /// name) and keeps the newest valid one signed by the provider's key.
    pub(crate) async fn open(peer: SocketAddr, device: &'static str, provider: &Provider) -> Result<Self, String> {
        let mut id = [0; 2];
        crate::sys::random(&mut id).map_err(|e| e.to_string())?;
        let query = txt_query(provider.name, id);
        let reply = exchange_udp(peer, device, &query).await?;
        let (cipher, resolver_key, magic, expires) = best_certificate(&reply, &query, &provider.key, now())?;
        let mut secret = [0; 32];
        crate::sys::random(&mut secret).map_err(|e| e.to_string())?;
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret).to_bytes();
        let shared = box_key(cipher, secret.diffie_hellman(&PublicKey::from(resolver_key)).to_bytes());
        Ok(Self { peer, device, cipher, shared, public, magic, expires })
    }

    /// False once the certificate has expired, so the next query fetches a new one.
    pub(crate) fn alive(&self) -> bool { now() < self.expires }

    /// One query over UDP, then over TCP if the answer did not fit.
    pub(crate) async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, String> {
        let (packet, nonce) = self.seal(wire, UDP_PADDING)?;
        let reply = self.open_reply(&exchange_udp(self.peer, self.device, &packet).await?, &nonce)?;
        if reply.len() < 3 || reply[2] & TCP == 0 { return Ok(reply); }
        let (packet, nonce) = self.seal(wire, 0)?;
        self.open_reply(&self.exchange_tcp(&packet).await?, &nonce)
    }

    async fn exchange_tcp(&self, packet: &[u8]) -> Result<Vec<u8>, String> {
        let socket = if self.peer.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.map_err(|e| e.to_string())?;
        crate::sys::bind_device(SockRef::from(&socket), self.device, self.peer.is_ipv6()).map_err(|e| e.to_string())?;
        let mut stream = socket.connect(self.peer).await.map_err(|e| e.to_string())?;
        let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(packet);
        stream.write_all(&framed).await.map_err(|e| e.to_string())?;
        let length = stream.read_u16().await.map_err(|e| e.to_string())? as usize;
        let mut reply = vec![0; length];
        stream.read_exact(&mut reply).await.map_err(|e| e.to_string())?;
        Ok(reply)
    }

    fn seal(&self, wire: &[u8], minimum: usize) -> Result<(Vec<u8>, [u8; 12]), String> {
        let mut client_nonce = [0; 12];
        crate::sys::random(&mut client_nonce).map_err(|e| e.to_string())?;
        let mut nonce = [0; 24];
        nonce[..12].copy_from_slice(&client_nonce);
        let mut packet = Vec::with_capacity(52 + 16 + wire.len().max(minimum) + 64);
        packet.extend_from_slice(&self.magic);
        packet.extend_from_slice(&self.public);
        packet.extend_from_slice(&client_nonce);
        packet.extend_from_slice(&seal(self.cipher, &self.shared, &nonce, &pad(wire, minimum)));
        Ok((packet, client_nonce))
    }

    fn open_reply(&self, reply: &[u8], client_nonce: &[u8; 12]) -> Result<Vec<u8>, String> {
        if reply.len() < 8 + 24 + 16 || &reply[..8] != RESOLVER_MAGIC || &reply[8..20] != client_nonce {
            return Err("Invalid DNSCrypt reply.".into());
        }
        let nonce: [u8; 24] = reply[8..32].try_into().expect("fixed nonce length");
        let padded = open(self.cipher, &self.shared, &nonce, &reply[32..]).ok_or("DNSCrypt reply failed authentication.")?;
        unpad(padded).ok_or_else(|| "Invalid DNSCrypt reply padding.".into())
    }
}

fn txt_query(name: &str, id: [u8; 2]) -> Vec<u8> {
    let mut query = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 16, 0, 1]);
    query
}

fn skip_name(data: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *data.get(at)? as usize;
        if length == 0 { return Some(at + 1); }
        if length & 0xc0 == 0xc0 { return (at + 2 <= data.len()).then_some(at + 2); }
        at += length + 1;
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]) as usize)
}

/// The TXT answers of a reply, with their character strings joined.
fn txt_records(reply: &[u8], query: &[u8]) -> Option<Vec<Vec<u8>>> {
    if reply.len() < 12 || reply[..2] != query[..2] || reply[2] & 0x80 == 0 { return None; }
    let (questions, answers) = (u16_at(reply, 4)?, u16_at(reply, 6)?);
    let mut at = 12;
    for _ in 0..questions { at = skip_name(reply, at)? + 4; }
    let mut records = Vec::new();
    for _ in 0..answers {
        at = skip_name(reply, at)?;
        let (kind, length) = (u16_at(reply, at)?, u16_at(reply, at + 8)?);
        let data = reply.get(at + 10..at + 10 + length)?;
        at += 10 + length;
        if kind != 16 { continue; }
        let (mut joined, mut p) = (Vec::new(), 0);
        while p < data.len() {
            let part = *data.get(p)? as usize;
            joined.extend_from_slice(data.get(p + 1..p + 1 + part)?);
            p += 1 + part;
        }
        records.push(joined);
    }
    Some(records)
}

type Certificate = (Cipher, [u8; 32], [u8; 8], u64);

/// The certificate to use: valid now, signed by `key`, XChaCha20 before
/// XSalsa20, then the highest serial.
fn best_certificate(reply: &[u8], query: &[u8], key: &[u8; 32], now: u64) -> Result<Certificate, String> {
    let records = txt_records(reply, query).ok_or("Invalid DNSCrypt certificate reply.")?;
    let verifier = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, key);
    let mut best: Option<(u8, u32, Certificate)> = None;
    for cert in records {
        if cert.len() < CERT_LENGTH || &cert[..4] != CERT_MAGIC { continue; }
        let cipher = match u16::from_be_bytes([cert[4], cert[5]]) {
            1 => Cipher::XSalsa20Poly1305,
            2 => Cipher::XChaCha20Poly1305,
            _ => continue,
        };
        if verifier.verify(&cert[72..], &cert[8..72]).is_err() { continue; }
        let number = |at: usize| u32::from_be_bytes(cert[at..at + 4].try_into().expect("fixed field"));
        let (serial, start, end) = (number(112), number(116) as u64, number(120) as u64);
        if now < start || now >= end { continue; }
        let rank = (cipher == Cipher::XChaCha20Poly1305) as u8;
        if best.as_ref().is_some_and(|(r, s, _)| (*r, *s) >= (rank, serial)) { continue; }
        let resolver: [u8; 32] = cert[72..104].try_into().expect("fixed key");
        let magic: [u8; 8] = cert[104..112].try_into().expect("fixed magic");
        best = Some((rank, serial, (cipher, resolver, magic, end)));
    }
    best.map(|(_, _, cert)| cert).ok_or_else(|| "No valid DNSCrypt certificate.".into())
}

/// The box key for a shared X25519 secret, as libsodium's `_beforenm`.
fn box_key(cipher: Cipher, shared: [u8; 32]) -> [u8; 32] {
    let zero = Default::default();
    match cipher {
        Cipher::XSalsa20Poly1305 => salsa20::hsalsa::<salsa20::cipher::consts::U10>(&shared.into(), &zero).into(),
        Cipher::XChaCha20Poly1305 => chacha20::hchacha::<chacha20::R20>(&shared.into(), &zero).into(),
    }
}

fn keystream(cipher: Cipher, key: &[u8; 32], nonce: &[u8; 24], data: &mut [u8]) {
    match cipher {
        Cipher::XSalsa20Poly1305 => XSalsa20::new(key.into(), nonce.into()).apply_keystream(data),
        Cipher::XChaCha20Poly1305 => XChaCha20::new(key.into(), nonce.into()).apply_keystream(data),
    }
}

/// NaCl secretbox: the first 32 keystream bytes key Poly1305, the message is
/// encrypted with the rest, and the tag comes first.
fn seal(cipher: Cipher, key: &[u8; 32], nonce: &[u8; 24], message: &[u8]) -> Vec<u8> {
    let mut buffer = vec![0; 32 + message.len()];
    buffer[32..].copy_from_slice(message);
    keystream(cipher, key, nonce, &mut buffer);
    let mac_key: [u8; 32] = buffer[..32].try_into().expect("fixed key");
    let tag = Poly1305::new(&mac_key.into()).compute_unpadded(&buffer[32..]);
    let mut sealed = tag.to_vec();
    sealed.extend_from_slice(&buffer[32..]);
    sealed
}

fn open(cipher: Cipher, key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < 16 { return None; }
    let mut buffer = vec![0; 32 + sealed.len() - 16];
    buffer[32..].copy_from_slice(&sealed[16..]);
    let mut mac_key = [0; 32];
    keystream(cipher, key, nonce, &mut mac_key);
    let tag = Poly1305::new(&mac_key.into()).compute_unpadded(&sealed[16..]);
    // Constant time: the difference of every byte is folded together.
    if tag.iter().zip(&sealed[..16]).fold(0, |difference, (a, b)| difference | (a ^ b)) != 0 { return None; }
    keystream(cipher, key, nonce, &mut buffer);
    Some(buffer.split_off(32))
}

/// ISO/IEC 7816-4 padding to a multiple of 64 bytes, at least `minimum`.
fn pad(wire: &[u8], minimum: usize) -> Vec<u8> {
    let length = (wire.len() + 1).max(minimum).div_ceil(64) * 64;
    let mut padded = wire.to_vec();
    padded.push(0x80);
    padded.resize(length, 0);
    padded
}

fn unpad(mut padded: Vec<u8>) -> Option<Vec<u8>> {
    let end = padded.iter().rposition(|byte| *byte != 0)?;
    if padded[end] != 0x80 { return None; }
    padded.truncate(end);
    Some(padded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> { (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect() }

    /// Generated with libsodium's crypto_box_*_beforenm and *_easy_afternm.
    #[test]
    fn boxes_match_libsodium() {
        let secret: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let peer: [u8; 32] = hex("5714769d116bf76436ae74bc793d2c30ad1903c59ac5273805c7e2698b410c36").try_into().unwrap();
        let nonce: [u8; 24] = std::array::from_fn(|i| 200 + i as u8);
        let message = b"Mustela DNSCrypt known answer test, long enough to cross the first 64 byte chacha block boundary!";
        let shared = StaticSecret::from(secret).diffie_hellman(&PublicKey::from(peer)).to_bytes();
        for (cipher, key, sealed) in [
            (Cipher::XSalsa20Poly1305, "72da8bbbf5a0760cea2a1d1f2c5f19d54f292f8e7a1dd292b7a86a567ceabc69",
             "749dbd21b270d4a835912c8f5d822c058bcf41218bd57af277f7716091770d675297c9c5d05cf69c00d6cca8bf41c7555bb6e3dc88589ab6bed5fe5cec1e7475339a2d0723bed66499e05d6391278c49ca6f25fb6c50105a7e8d10aadade7a5b9909d6342d5c37c7f4bfed7a3464249dd0"),
            (Cipher::XChaCha20Poly1305, "9a4117e68709c989276b31ae77887e707625253a3b97b002b4836ab3b7311864",
             "b937c4cdb01178b2e1cbaa00088d0100cf5872acfbdd810c9777c1329f0cc65261129aac9a126a991a66b383166f91abcdc919958e00cb7e90c95c7c820a3a0ebddcdea11bcffd3baae1bfe55cd6c3cb53b50346497b000127091c4e0083ee3aee43ec12bda271897b824f344a33600094"),
        ] {
            let derived = box_key(cipher, shared);
            assert_eq!(derived.to_vec(), hex(key), "{cipher:?} key");
            assert_eq!(seal(cipher, &derived, &nonce, message), hex(sealed), "{cipher:?} box");
            assert_eq!(open(cipher, &derived, &nonce, &hex(sealed)).unwrap(), message);
            let mut forged = hex(sealed);
            forged[20] ^= 1;
            assert!(open(cipher, &derived, &nonce, &forged).is_none());
        }
    }

    #[test]
    fn padding_round_trips() {
        let wire = [7u8; 29];
        let padded = pad(&wire, 0);
        assert_eq!(padded.len(), 64);
        assert_eq!(unpad(padded).unwrap(), wire);
        assert_eq!(pad(&wire, UDP_PADDING).len(), UDP_PADDING);
        assert_eq!(pad(&[1; 64], 0).len(), 128);
        assert!(unpad(vec![1, 2, 0, 0]).is_none());
    }

    fn certificate(signing: &aws_lc_rs::signature::Ed25519KeyPair, version: u16, serial: u32, start: u32, end: u32) -> Vec<u8> {
        let mut signed = vec![9; 32];
        signed.extend_from_slice(&[version as u8; 8]);
        for number in [serial, start, end] { signed.extend_from_slice(&number.to_be_bytes()); }
        let mut cert = CERT_MAGIC.to_vec();
        cert.extend_from_slice(&version.to_be_bytes());
        cert.extend_from_slice(&[0, 0]);
        cert.extend_from_slice(signing.sign(&signed).as_ref());
        cert.extend_from_slice(&signed);
        cert
    }

    fn reply(query: &[u8], certs: &[Vec<u8>]) -> Vec<u8> {
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[7] = certs.len() as u8;
        for cert in certs {
            reply.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
            reply.extend_from_slice(&((cert.len() + 1) as u16).to_be_bytes());
            reply.push(cert.len() as u8);
            reply.extend_from_slice(cert);
        }
        reply
    }

    #[test]
    fn picks_a_valid_signed_certificate() {
        let seed = [3u8; 32];
        let signing = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let key: [u8; 32] = aws_lc_rs::signature::KeyPair::public_key(&signing).as_ref().try_into().unwrap();
        let other = aws_lc_rs::signature::Ed25519KeyPair::from_seed_unchecked(&[4u8; 32]).unwrap();
        let query = txt_query("2.dnscrypt-cert.example", [1, 2]);
        let certs = [
            certificate(&signing, 1, 9, 100, 200),
            certificate(&signing, 2, 5, 100, 200),
            certificate(&signing, 2, 7, 300, 400), // not valid yet
            certificate(&other, 2, 8, 100, 200),   // wrong signer
        ];
        let (cipher, resolver, magic, expires) = best_certificate(&reply(&query, &certs), &query, &key, 150).unwrap();
        assert_eq!((cipher, resolver, magic, expires), (Cipher::XChaCha20Poly1305, [9; 32], [2; 8], 200));
        assert!(best_certificate(&reply(&query, &certs), &query, &key, 250).is_err());
        assert!(best_certificate(&reply(&query, &certs[3..]), &query, &key, 150).is_err());
    }
}
