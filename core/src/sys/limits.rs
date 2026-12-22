//! Sizes both apps use. The Android app includes this file by path.
/// Receive and send buffer for each tunnel UDP socket (MASQUE and
/// WireGuard): about 30 ms of traffic at 1 Gbit/s. usque measured a speed
/// ceiling with the defaults and settled on 2 MiB.
pub(crate) const UDP_BUFFER: usize = 4 * 1024 * 1024;
