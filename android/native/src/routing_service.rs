//! The desktop's routing service wakes its loop when Automatic DNS should
//! compare resolvers again (dns.rs). On Android the tunnel's resolver
//! (tunnel_dns.rs) runs that check.
pub(crate) fn notify_change() { crate::tunnel_dns::notify_change(); }
