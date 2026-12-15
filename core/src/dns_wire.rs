//! DNS wire-format checks and encrypted DNS mode names, shared by every platform.

#[derive(Clone, Copy)]
pub(crate) struct Transport { pub(crate) provider: i32, pub(crate) protocol: i32, pub(crate) fallback: bool }
pub(crate) fn transport(mode: &str) -> Option<Transport> {
    let (provider, protocol) = mode.split_once('-').unwrap_or(("quad9",mode));
    let provider = match provider {"quad9"=>0,"adguard"=>1,_=>return None};
    let (protocol, fallback) = match protocol {
        "h3"=>(0,false), "auto"|"h3-fallback"=>(0,true), "h2"=>(2,false),
        "doq"=>(3,false), "doq-fallback"=>(3,true), _=>return None,
    };
    Some(Transport {provider,protocol,fallback})
}
pub fn valid_mode(mode: &str) -> bool { transport(mode).is_some() }

/// Why Mustela VPN disconnected after encrypted DNS failed, and what to do.
/// A resolver that answers REFUSED blocks the exit's address, so trying
/// again on the same region rarely helps; another provider does.
pub(crate) fn dns_advice(error: &str) -> &'static str {
    if error.contains("rcode 5") {
        "Mustela VPN disconnected so your DNS lookups stay private. The encrypted DNS provider refuses this exit's address: choose another DNS provider, or another region."
    } else {
        "Mustela VPN disconnected so your DNS lookups stay private. Try again, or choose another region."
    }
}

pub(crate) fn example_query() -> Vec<u8> {
    vec![0x54,0x51,1,0,0,1,0,0,0,0,0,0,7,b'e',b'x',b'a',b'm',b'p',b'l',b'e',
         3,b'c',b'o',b'm',0,0,1,0,1]
}
pub(crate) fn u16_at(data: &[u8], p: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*data.get(p)?, *data.get(p+1)?]) as usize)
}
pub(crate) fn skip_name(data: &[u8], mut p: usize) -> Option<usize> {
    let start = p;
    loop {
        let n = *data.get(p)? as usize;
        p += 1;
        if n == 0 { return Some(p); }
        if n & 0xc0 == 0xc0 {
            data.get(p)?;
            return Some(p+1);
        }
        if n > 63 || p + n > data.len() || p + n - start > 255 { return None; }
        p += n;
    }
}
pub(crate) fn question_end(query: &[u8]) -> Option<usize> {
    if query.len() < 12 || query.len() > 4096 || query[2] & 0xf8 != 0 ||
        u16_at(query, 4)? != 1 || u16_at(query, 6)? != 0 || u16_at(query, 8)? != 0 ||
        u16_at(query, 10)? > 1 { return None; }
    let end = skip_name(query, 12)?.checked_add(4)?;
    if end > query.len() { None } else { Some(end) }
}
pub(crate) fn udp_limit(query: &[u8], end: usize) -> usize {
    if u16_at(query, 10) == Some(1) {
        if let Some(rr) = skip_name(query, end) {
            if u16_at(query, rr) == Some(41) {
                return u16_at(query, rr+2).unwrap_or(512).clamp(512, 4096);
            }
        }
    }
    512
}
pub(crate) fn error_reply(query: &[u8], truncated: bool) -> Vec<u8> {
    let Some(end) = question_end(query) else { return Vec::new(); };
    let mut reply = query[..end].to_vec();
    reply[2] = 0x80 | (query[2] & 1) | if truncated { 2 } else { 0 };
    reply[3] = 0x80 | (query[3] & 0x10) | if truncated { 0 } else { 2 };
    reply[6..12].fill(0);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn wire_header_and_servfail_are_validated() {
        let q = example_query();
        assert_eq!(question_end(&q), Some(q.len()));
        let r = error_reply(&q, false);
        assert_eq!(&r[..2], &q[..2]); assert_eq!(r[3] & 15, 2);
        assert_eq!(&r[6..12], &[0;6]);
        let t = error_reply(&q, true); assert_ne!(t[2] & 2, 0); assert_eq!(t[3] & 15, 0);
        let mut bad = q.clone(); bad[2] |= 0x80; assert!(question_end(&bad).is_none());
        assert!(question_end(&q[..15]).is_none());
        assert!(question_end(&vec![0;4097]).is_none());
    }
    #[test] fn fallback_is_explicit_and_provider_scoped() {
        let doq=transport("adguard-doq").unwrap();
        assert_eq!((doq.provider,doq.protocol,doq.fallback),(1,3,false));
        assert!(transport("adguard-doq-fallback").unwrap().fallback);
        assert!(transport("quad9-h3-fallback").unwrap().fallback);
        assert!(!valid_mode("quad9-udp"));
    }
    #[test] fn edns_udp_budget_is_bounded() {
        let mut q = example_query();
        assert_eq!(udp_limit(&q, q.len()), 512);
        let end = q.len(); q[11] = 1;
        q.extend_from_slice(&[0,0,41,4,208,0,0,0,0,0,0]);
        assert_eq!(udp_limit(&q, end), 1232);
        q[end+3] = 255; q[end+4] = 255;
        assert_eq!(udp_limit(&q, end), 4096);
    }
}
