//! A network monitor that sees nothing.
//!
//! The original lists the computer's network interfaces, and ts_runtime reports their
//! addresses (the local network's and the public IPv6 ones) to the control server and to
//! other devices, as places to reach this one. Tailscale runs inside the VPN here, so
//! those addresses must not leave: the client knows only the address that the VPN gives it.
//! This crate has the items ts_runtime uses (its netmon.rs), and [`platform_mon`] has none.
use std::{io, net::IpAddr};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonType(&'static str);
impl AsRef<str> for MonType { fn as_ref(&self) -> &str { self.0 } }

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InterfaceId(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family { Ipv4, Ipv6 }

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface { pub id: InterfaceId, pub up: bool, pub metric_v4: usize, pub metric_v6: usize }

pub type RouteUnique = (ipnet::IpNet, smallvec::SmallVec<[IpAddr; 1]>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route { pub dst: ipnet::IpNet, pub gateway: smallvec::SmallVec<[IpAddr; 1]>, pub metric: usize }
impl Route { pub fn unique(&self) -> RouteUnique { (self.dst, self.gateway.clone()) } }

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    AddrUpsert(InterfaceId, ipnet::IpNet),
    AddrRemoved(InterfaceId, ipnet::IpNet),
    InterfaceUpsert(Interface),
    InterfaceRemoved(InterfaceId),
    RouteUpsert(InterfaceId, Route),
    RouteRemoved(InterfaceId, Route),
    DefaultRouteInterface(Option<InterfaceId>, Family),
}

pub trait Netmon: Send + Sync {
    fn ty(&self) -> MonType;
    fn strong_delete_consistency(&self) -> bool { true }
    fn interface_unique_addrs(&self) -> bool { false }
}

impl dyn Netmon {
    pub fn with_default_route_events(&self) -> io::Result<futures_util::stream::Empty<io::Result<Event>>> { Ok(futures_util::stream::empty()) }
}

/// There is never one of these.
enum NoMonitor {}
impl Netmon for NoMonitor { fn ty(&self) -> MonType { match *self {} } }

pub fn platform_mon() -> Option<impl Netmon + 'static> { None::<NoMonitor> }
