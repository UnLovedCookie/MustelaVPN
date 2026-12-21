//! What the shared DNS code asks of the desktop's WireGuard layer. Android
//! has no Proton Stealth entry layer.
/// Android has no socket marks: `sys::mark_socket` excludes a socket from the VPN instead,
/// whatever mark the shared code names.
pub(crate) const MARK: &str = "0";
pub(crate) fn over_stealth() -> bool { false }
/// The shared code asks whether the desktop's WireGuard layer is up; the
/// app's own tunnel check is `masque::active`.
pub(crate) fn active() -> Option<(crate::wireguard_profile::Provider, (), ())> {
    crate::controller::wireguard_provider().map(|provider| (provider, (), ()))
}
