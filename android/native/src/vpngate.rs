//! The VPN Gate names the shared setup code refers to. Android does not
//! offer VPN Gate yet, so its list is never fetched.
pub(crate) const LIST_LIMIT: usize = 4 * 1024 * 1024;
pub(crate) const RESOURCE: &str = "vpngate-servers";
