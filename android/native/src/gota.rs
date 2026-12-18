//! What the shared DNS code asks of the desktop's WireGuard layer. Android
//! has no Proton Stealth entry layer.
pub(crate) fn over_stealth() -> bool { false }
