//! Some free Proton servers carry traffic but drop most lookups sent to their
//! own resolver, so names load slowly or not at all. A burst of lookups right
//! after connecting finds such a server while another can still be chosen.
use crate::dns::{check_probe, example_query};
use std::{net::{Ipv4Addr, SocketAddr, UdpSocket}, sync::Mutex, time::{Duration, Instant}};

const RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
const LOOKUPS: u8 = 12;
/// Enough to tell a server that drops half from a line that loses a few packets.
const NEEDED: usize = 9;
const BUDGET: Duration = Duration::from_secs(1);

/// Fails when Proton's resolver drops most lookups through `device`. Refuses
/// one server per `FAILED_FOR`: when the next one drops lookups too, the
/// network is the likelier cause and a slow connection beats none.
pub(crate) fn check_dns(device: &str) -> Result<(), String> {
    static REFUSED: Mutex<Option<Instant>> = Mutex::new(None);
    let start = Instant::now();
    let answered = answers(device, (RESOLVER, 53).into()).unwrap_or(0);
    crate::timing("Proton DNS check", start);
    if answered >= NEEDED { return Ok(()); }
    let error = format!("{} ({answered} of {LOOKUPS} lookups answered).", crate::fallback::PROTON_DNS);
    let mut refused = REFUSED.lock().map_err(|_| "Proton DNS check state is unavailable.")?;
    if refused.is_some_and(|at| at.elapsed() < super::FAILED_FOR) {
        crate::diagnostic("WARN", &format!("{error} Keeping it, because the last server did the same."));
        return Ok(());
    }
    *refused = Some(Instant::now());
    super::servers::skip_last_pick();
    Err(error)
}

/// How many of `LOOKUPS` queries sent at once are answered within `BUDGET`,
/// returning as soon as `NEEDED` are.
fn answers(device: &str, resolver: SocketAddr) -> std::io::Result<usize> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    if !resolver.ip().is_loopback() { crate::sys::bind_device(socket2::SockRef::from(&socket), device, false)?; }
    socket.connect(resolver)?;
    let queries: Vec<Vec<u8>> = (0..LOOKUPS).map(|id| { let mut query = example_query(); query[1] = id; query }).collect();
    for query in &queries { socket.send(query)?; }
    let (start, mut seen, mut buffer) = (Instant::now(), [false; LOOKUPS as usize], [0; 1500]);
    loop {
        let answered = seen.iter().filter(|seen| **seen).count();
        let left = BUDGET.saturating_sub(start.elapsed());
        if answered >= NEEDED || left.is_zero() { return Ok(answered); }
        socket.set_read_timeout(Some(left))?;
        let Ok(size) = socket.recv(&mut buffer) else { return Ok(answered) };
        for (seen, query) in seen.iter_mut().zip(&queries) {
            *seen |= check_probe(&buffer[..size], query).is_ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A resolver on localhost that answers the lookups whose id `keeps` accepts.
    fn resolver(keeps: fn(u8) -> bool) -> SocketAddr {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0; 512];
            while let Ok((size, peer)) = socket.recv_from(&mut buffer) {
                if !keeps(buffer[1]) { continue; }
                let mut reply = buffer[..size].to_vec();
                (reply[2], reply[3], reply[7]) = (0x81, 0x80, 1);
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
                let _ = socket.send_to(&reply, peer);
            }
        });
        address
    }

    #[test]
    fn tells_a_resolver_that_drops_lookups_from_one_that_answers() {
        assert_eq!(answers("", resolver(|_| true)).unwrap(), NEEDED);
        assert_eq!(answers("", resolver(|id| id % 3 == 0)).unwrap(), 4);
    }
}
