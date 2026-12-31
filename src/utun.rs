//! An ephemeral macOS point-to-point interface with explicit IPv4 split routes.
use crate::{frame, handshake::TunnelConfig};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use tun::AbstractDevice;

pub const MTU: usize = 1400;

/// Owns the only handle to a newly allocated utun. Closing that handle detaches
/// the interface. Darwin removes its routes by interface identity (if_rtdel),
/// including on partial setup failure. Never delete a prefix by name on exit.
pub struct Tunnel(tun::Device);

impl Tunnel {
    pub fn interface_index(&self) -> Option<u16> {
        u16::try_from(self.0.tun_index().ok()?)
            .ok()
            .filter(|i| *i != 0)
    }

    /// Adopt only descriptors received from the authenticated device helper.
    pub(crate) fn adopt(fd: OwnedFd) -> io::Result<Self> {
        let mut options = tun::Configuration::default();
        options.mtu(MTU as u16).platform_config(|p| {
            p.packet_information(true).enable_routing(false);
        });
        // With a raw FD, tun takes ownership without configuring the interface.
        options.raw_fd(fd.into_raw_fd());
        Ok(Self(tun::create(&options)?))
    }
}

impl AsRawFd for Tunnel {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}

fn validate_packet(packet: &[u8]) -> io::Result<()> {
    if packet.len() > MTU {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "IPv4 packet exceeds tunnel MTU",
        ));
    }
    frame::validate(packet).map(|_| ())
}

impl Read for Tunnel {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.0.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        // An IPv6 link-local packet should neither reach TLS nor stall poll.
        if buf[0] >> 4 == 6 {
            return Err(ErrorKind::WouldBlock.into());
        }
        validate_packet(&buf[..n])?;
        Ok(n)
    }
}

impl Write for Tunnel {
    fn write(&mut self, packet: &[u8]) -> io::Result<usize> {
        validate_packet(packet)?;
        if self.0.write(packet)? != packet.len() {
            return Err(ErrorKind::WriteZero.into());
        }
        Ok(packet.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Network {
    base: u32,
    mask: u32,
}

impl Network {
    fn prefix(ip: Ipv4Addr, bits: u8) -> Self {
        let mask = u32::MAX << (32 - bits);
        Self {
            base: u32::from(ip) & mask,
            mask,
        }
    }

    fn host(ip: Ipv4Addr) -> Self {
        Self::prefix(ip, 32)
    }

    fn overlaps(self, other: Self) -> bool {
        (self.base ^ other.base) & self.mask & other.mask == 0
    }
}

pub(crate) fn check_request(config: &TunnelConfig, gateway: IpAddr) -> io::Result<()> {
    plan(config, gateway).map(|_| ())
}

fn plan(config: &TunnelConfig, gateway: IpAddr) -> io::Result<Vec<Network>> {
    let local = Network::host(config.address);
    let mut routes = Vec::with_capacity(config.routes.len());
    for &(ip, prefix) in &config.routes {
        if !(1..=32).contains(&prefix) {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "default or invalid tunnel route",
            ));
        }
        let net = Network::prefix(ip, prefix);
        if net != local {
            routes.push(net);
        }
    }
    // Sorted CIDRs that overlap are necessarily nested, with the larger first.
    routes.sort_unstable();
    routes.dedup_by(|a, b| a.overlaps(*b));
    let covered: u64 = routes.iter().map(|r| u64::from(!r.mask) + 1).sum();
    if covered == 1_u64 << 32 {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "combined default tunnel route",
        ));
    }
    let special = [
        Network::prefix(Ipv4Addr::UNSPECIFIED, 8),
        Network::prefix(Ipv4Addr::LOCALHOST, 8),
        Network::prefix(Ipv4Addr::new(169, 254, 0, 0), 16),
        Network::prefix(Ipv4Addr::new(224, 0, 0, 0), 3), // multicast and reserved
    ];
    for net in routes.iter().chain([&local]) {
        if special.iter().any(|r| net.overlaps(*r))
            || matches!(gateway.to_canonical(), IpAddr::V4(ip) if net.overlaps(Network::host(ip)))
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "tunnel would cover gateway or special address",
            ));
        }
    }
    Ok(routes)
}

const HEADER: usize = size_of::<libc::rt_msghdr>();
// Darwin <net/route.h> flags for ephemeral cloned cache entries or defunct routes.
const RTF_WASCLONED: i32 = 0x20000;
const RTF_CONDEMNED: i32 = 0x2000000;
const RTF_DEAD: i32 = 0x20000000;

fn bad_route() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid macOS IPv4 route snapshot")
}

// Darwin rounds each sockaddr up to a 32-bit word, even a zero-length mask.
fn next_addr<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = usize::from(*data.first().ok_or_else(bad_route)?);
    let (addr, rest) = data
        .split_at_checked(len.max(1).next_multiple_of(4))
        .ok_or_else(bad_route)?;
    *data = rest;
    Ok(&addr[..len])
}

#[cfg(test)]
fn parse_table(data: &[u8]) -> io::Result<Vec<(Network, u16)>> {
    parse_routes(data, &mut Vec::new())
}
fn parse_routes(
    mut data: &[u8],
    defaults: &mut Vec<(u16, Option<Ipv4Addr>)>,
) -> io::Result<Vec<(Network, u16)>> {
    let mut routes = Vec::new();
    while !data.is_empty() {
        let bytes = data.get(..HEADER).ok_or_else(bad_route)?;
        // SAFETY: the slice covers an entire header of integer fields. Kernel
        // messages in a byte buffer may start at an unaligned address.
        let hdr = unsafe { bytes.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
        if hdr.rtm_version as i32 != libc::RTM_VERSION || hdr.rtm_addrs & libc::RTA_DST == 0 {
            return Err(bad_route());
        }
        let len = usize::from(hdr.rtm_msglen);
        let mut fields = data.get(HEADER..len).ok_or_else(bad_route)?;
        data = &data[len..];
        let dst = next_addr(&mut fields)?;
        if dst.len() < 8 || dst[1] != libc::AF_INET as u8 {
            return Err(bad_route());
        }
        let ip = u32::from_be_bytes([dst[4], dst[5], dst[6], dst[7]]);
        let gateway = if hdr.rtm_addrs & libc::RTA_GATEWAY != 0 {
            let sa = next_addr(&mut fields)?;
            (sa.len() >= 8 && i32::from(sa[1]) == libc::AF_INET)
                .then(|| Ipv4Addr::new(sa[4], sa[5], sa[6], sa[7]))
        } else {
            None
        };
        let mask = if hdr.rtm_flags & libc::RTF_HOST != 0 {
            u32::MAX
        } else if hdr.rtm_addrs & libc::RTA_NETMASK != 0 {
            let addr = next_addr(&mut fields)?;
            // A compact mask may omit all trailing zero octets.
            let mut bytes = [0; 4];
            for (out, byte) in bytes.iter_mut().zip(addr.iter().skip(4)) {
                *out = *byte;
            }
            u32::from_be_bytes(bytes)
        } else if ip == 0 {
            0
        } else {
            return Err(bad_route());
        };
        if mask.leading_ones() != mask.count_ones() || (mask == 0 && ip != 0) {
            return Err(bad_route());
        }
        // Ignore default routes, down/defunct entries, and ephemeral Darwin
        // route-cache entries cloned from default/ARP (RTF_WASCLONED).
        let active = hdr.rtm_flags & libc::RTF_UP != 0
            && hdr.rtm_flags & (RTF_WASCLONED | RTF_CONDEMNED | RTF_DEAD) == 0;
        if active && mask == 0 && hdr.rtm_flags & libc::RTF_IFSCOPE == 0 {
            defaults.push((hdr.rtm_index, gateway));
        }
        if active && mask != 0 {
            routes.push((
                Network {
                    base: ip & mask,
                    mask,
                },
                hdr.rtm_index,
            ));
        }
    }
    Ok(routes)
}

// Read-only verification. Do not remove routes by prefix: another VPN
// or network may already own them after a disconnect.
pub fn has_interface_routes(index: u16) -> io::Result<bool> {
    Ok(table()?.iter().any(|(_, owner)| *owner == index))
}

fn table() -> io::Result<Vec<(Network, u16)>> {
    route_snapshot(&mut Vec::new())
}
fn route_snapshot(defaults: &mut Vec<(u16, Option<Ipv4Addr>)>) -> io::Result<Vec<(Network, u16)>> {
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_DUMP,
        0,
    ];
    let mut len = 0;
    let mut data = Vec::<u8>::new();
    for _ in 0..2 {
        let out = if data.is_empty() {
            std::ptr::null_mut()
        } else {
            data.as_mut_ptr().cast()
        };
        // SAFETY: the first read asks for the size. On the second, len matches
        // the writable allocation. A growing table causes sysctl to fail closed.
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as _,
                out,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len == 0 {
            return Err(bad_route());
        }
        data.resize(len, 0);
    }
    parse_routes(&data, defaults)
}

fn inet(addr: u32) -> [u8; size_of::<libc::sockaddr_in>()] {
    let mut bytes = [0; size_of::<libc::sockaddr_in>()];
    bytes[0] = bytes.len() as u8;
    bytes[1] = libc::AF_INET as u8;
    bytes[4..8].copy_from_slice(&addr.to_be_bytes());
    bytes
}

// Direct interface route. Send only RTM_ADD, never RTM_CHANGE or RTM_DELETE.
fn add_message(net: Network, index: u16, local: Ipv4Addr) -> Vec<u8> {
    let mut msg = vec![0; HEADER];
    let mut link = [0; size_of::<libc::sockaddr_dl>()];
    link[0] = link.len() as u8;
    link[1] = libc::AF_LINK as u8;
    link[2..4].copy_from_slice(&index.to_ne_bytes());
    let mut flags = libc::RTF_UP | libc::RTF_STATIC;
    let mut addrs = libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_IFP | libc::RTA_IFA;
    msg.extend(inet(net.base));
    msg.extend(link);
    if net.mask == u32::MAX {
        flags |= libc::RTF_HOST;
    } else {
        addrs |= libc::RTA_NETMASK;
        msg.extend(inet(net.mask));
    }
    msg.extend(link);
    msg.extend(inet(local.into()));
    let len = msg.len() as u16;
    msg[..2].copy_from_slice(&len.to_ne_bytes());
    msg[2] = libc::RTM_VERSION as u8;
    msg[3] = libc::RTM_ADD as u8;
    msg[4..6].copy_from_slice(&index.to_ne_bytes());
    let f = offset_of!(libc::rt_msghdr, rtm_flags);
    let a = offset_of!(libc::rt_msghdr, rtm_addrs);
    msg[f..f + 4].copy_from_slice(&flags.to_ne_bytes());
    msg[a..a + 4].copy_from_slice(&addrs.to_ne_bytes());
    msg
}

// Match only members of a complete split default on the proxy link.
// A second VPN's routes, even on the same interface, stay protected.
fn proxy_defaults(existing: &[(Network, u16)]) -> RouteTable {
    let link = Network::prefix(Ipv4Addr::new(198, 18, 0, 0), 30);
    let halves = [
        Network::prefix(Ipv4Addr::UNSPECIFIED, 1),
        Network::prefix(Ipv4Addr::from(1u32 << 31), 1),
    ];
    let segments = (1..=8)
        .map(|bits| Network::prefix(Ipv4Addr::from(1u32 << (32 - bits)), bits))
        .collect::<Vec<_>>();
    let mut result = Vec::new();
    for &(net, owner) in existing {
        if net != link || owner == 0 {
            continue;
        }
        for group in [&halves[..], &segments[..]] {
            if group.iter().all(|&n| existing.contains(&(n, owner))) {
                result.extend(group.iter().map(|&n| (n, owner)));
            }
        }
    }
    result
}

fn check_conflicts(
    local: Network,
    routes: &[Network],
    existing: &[(Network, u16)],
) -> io::Result<()> {
    let proxies = proxy_defaults(existing);
    for &(net, owner) in existing {
        let proxy_default = proxies.contains(&(net, owner));
        let conflicts = |candidate: &Network| {
            // Permit only narrow private destinations under the aggregate.
            // More specific LAN, peer VPN and proxy link entries still win
            // conflict checks, both before and after device creation.
            candidate.overlaps(net)
                && !(proxy_default
                    && candidate.mask.leading_ones() >= 24
                    && Ipv4Addr::from(candidate.base).is_private())
        };
        if conflicts(&local) || routes.iter().any(conflicts) {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                "tunnel conflicts with an existing non-default IPv4 route",
            ));
        }
    }
    Ok(())
}

// Legacy profiles only share the original company network on this directly connected
// LAN. Keep the original /24 and host routes; add more specific utun routes
// only for requested destinations. The same checks run after RTM_ADD.
const COMPANY: Ipv4Addr = Ipv4Addr::new(58, 34, 180, 146);
const LAN: Network = Network {
    base: 0xc0a80100,
    mask: 0xffffff00,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Uplink {
    owner: u16,
    router: Ipv4Addr,
    addresses: Vec<Ipv4Addr>,
}
type RouteTable = Vec<(Network, u16)>;

fn snapshot_with_uplink() -> io::Result<(RouteTable, Option<Uplink>)> {
    let mut defaults = Vec::new();
    let entries = route_snapshot(&mut defaults)?;
    let uplink = match defaults.as_slice() {
        [(owner, Some(router))] if !router.is_unspecified() => {
            crate::network::physical_addresses(*owner).map(|addresses| Uplink {
                owner: *owner,
                router: *router,
                addresses,
            })
        }
        _ => None,
    };
    Ok((entries, uplink))
}

pub(crate) fn current_uplink() -> Option<Uplink> {
    snapshot_with_uplink().ok()?.1
}

// The GUI starts one engine process per connection or certificate check.
// Restrict all TLS, MAC discovery and reconnect calls to that exact endpoint.
static ENDPOINT: std::sync::OnceLock<Option<std::net::SocketAddr>> = std::sync::OnceLock::new();
pub fn configure_endpoint(addr: Option<std::net::SocketAddr>) -> io::Result<()> {
    ENDPOINT
        .set(addr)
        .map_err(|_| ErrorKind::AlreadyExists.into())
}

// A socket-scoped route only for the selected endpoint. Never replace
// an explicit gateway route or the default provided by another VPN.
fn proxy_scope(
    addr: std::net::SocketAddr,
    entries: &[(Network, u16)],
    physical: u16,
) -> Option<std::num::NonZeroU32> {
    let IpAddr::V4(ip) = addr.ip() else {
        return None;
    };
    // Never send Clash fake IPs or Tailscale addresses to the physical router.
    if physical == 0
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || Network::prefix(ip, 15) == Network::prefix(Ipv4Addr::new(198, 18, 0, 0), 15)
        || Network::prefix(ip, 10) == Network::prefix(Ipv4Addr::new(100, 64, 0, 0), 10)
    {
        return None;
    }
    let default = Network { base: 0, mask: 0 };
    let defaults: Vec<_> = entries.iter().filter(|(net, _)| *net == default).collect();
    if defaults.len() != 1 || defaults[0].1 != physical {
        return None;
    }
    let best = entries
        .iter()
        .filter(|(net, _)| net.overlaps(Network::host(ip)))
        .max_by_key(|(net, _)| net.mask)?;
    if !proxy_defaults(entries).contains(best)
        || entries
            .iter()
            .any(|(net, idx)| *net == best.0 && *idx != best.1)
    {
        return None;
    }
    std::num::NonZeroU32::new(physical.into())
}

pub(crate) fn gateway_scope(addr: std::net::SocketAddr) -> Option<std::num::NonZeroU32> {
    if ENDPOINT.get() != Some(&Some(addr)) {
        return None;
    }
    let (mut entries, uplink) = snapshot_with_uplink().ok()?;
    let owner = uplink?.owner;
    entries.push((Network { base: 0, mask: 0 }, owner));
    proxy_scope(addr, &entries, owner)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum LanPolicy {
    #[default]
    Stop = 0,
    Legacy = 1,
    Split = 2,
}

fn share_lan(
    policy: LanPolicy,
    gateway: IpAddr,
    local: Network,
    routes: &mut Vec<Network>,
    existing: &mut Vec<(Network, u16)>,
    physical: Option<&Uplink>,
) -> Option<u16> {
    let link = physical?;
    let owner = link.owner;
    let lan = match policy {
        LanPolicy::Stop => return None,
        LanPolicy::Legacy => {
            if gateway.to_canonical() != IpAddr::V4(COMPANY)
                || !routes.contains(&Network::prefix(Ipv4Addr::new(10, 0, 0, 0), 24))
            {
                return None;
            }
            LAN
        }
        LanPolicy::Split => {
            let subnet = Network::prefix(link.router, 24);
            if !link.router.is_private()
                || !link
                    .addresses
                    .iter()
                    .any(|&ip| subnet.overlaps(Network::host(ip)))
            {
                return None;
            }
            subnet
        }
    };
    if local.overlaps(lan)
        || !existing.contains(&(lan, owner))
        || !routes.iter().any(|n| n.overlaps(lan))
        || routes.iter().any(|n| n.overlaps(lan) && n.mask < lan.mask)
    {
        return None;
    }
    let mut keep = [false; 256];
    keep[0] = true;
    keep[255] = true;
    // NET_EXTEND exclusions were subtracted by handshake::subtract_routes.
    // Only further narrow the allowed ranges. A router need not have a /32.
    for ip in link.addresses.iter().chain([&link.router]) {
        if Network::host(*ip).overlaps(lan) {
            keep[usize::from(ip.octets()[3])] = true;
        }
    }
    // Preserve the physical interface address, router and any explicit host
    // routes. Never choose another VPN as the overlapping physical network.
    for &(net, idx) in existing.iter() {
        if net.mask == u32::MAX && net.overlaps(lan) && idx == owner {
            keep[(net.base & 255) as usize] = true;
        }
    }
    let mut split = Vec::new();
    fn emit(n: Network, keep: &[bool; 256], out: &mut Vec<Network>) {
        let start = (n.base & 255) as usize;
        let end = start + (!n.mask as usize) + 1;
        if !keep[start..end].contains(&true) {
            out.push(n);
        } else if n.mask != u32::MAX {
            let mask = (n.mask >> 1) | 0x80000000;
            emit(Network { base: n.base, mask }, keep, out);
            emit(
                Network {
                    base: n.base | (!mask + 1),
                    mask,
                },
                keep,
                out,
            );
        }
    }
    for &net in routes.iter() {
        if net.overlaps(lan) {
            emit(net, &keep, &mut split)
        } else {
            split.push(net)
        }
    }
    *routes = split;
    existing.retain(|entry| *entry != (lan, owner));
    Some(owner)
}

/// Create a fresh device only after checking the complete proposed split.
pub fn open(config: &TunnelConfig, gateway: IpAddr, policy: LanPolicy) -> io::Result<Tunnel> {
    let mut routes = plan(config, gateway)?;
    let local = Network::host(config.address);
    let (mut before, uplink) = snapshot_with_uplink()?;
    let shared = share_lan(
        policy,
        gateway,
        local,
        &mut routes,
        &mut before,
        uplink.as_ref(),
    );
    check_conflicts(local, &routes, &before)?;
    let mut options = tun::Configuration::default();
    // No peer is supplied. Use our own address as the point-to-point endpoint
    // and /32 so a server subnet mask never implicitly adds a connected subnet.
    options
        .address(config.address)
        .destination(config.address)
        .netmask(Ipv4Addr::BROADCAST)
        .mtu(MTU as u16)
        .up()
        .platform_config(|p| {
            // tun strips/inserts the Darwin AF header for Read/Write.
            p.packet_information(true).enable_routing(false);
        });
    let device = tun::create(&options)?;
    if !routes.is_empty() {
        let index = u16::try_from(device.tun_index()?)
            .ok()
            .filter(|i| *i != 0)
            .ok_or_else(bad_route)?;
        // SAFETY: scalar arguments only. A successful socket returns a new fd.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is valid and owned solely by this File.
        let mut socket = unsafe { File::from_raw_fd(fd) };
        for &route in &routes {
            let msg = add_message(route, index, config.address);
            if socket.write(&msg)? != msg.len() {
                return Err(ErrorKind::WriteZero.into());
            }
        }
        let (mut installed, after) = snapshot_with_uplink()?;
        if !routes
            .iter()
            .all(|route| installed.contains(&(*route, index)))
        {
            return Err(io::Error::other(
                "could not verify tunnel routes on new interface",
            ));
        }
        // A different network or VPN may have come up after the initial check.
        let local = Network::host(config.address);
        installed.retain(|(net, owner)| *owner != index && *net != local);
        if let Some(owner) = shared {
            if uplink != after || !installed.contains(&(LAN, owner)) {
                return Err(ErrorKind::AddrInUse.into());
            }
            installed.retain(|entry| *entry != (LAN, owner));
        }
        check_conflicts(local, &routes, &installed)?;
    }
    Ok(Tunnel(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
    const GATEWAY: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const SUBNET: Network = Network {
        base: 0xc633_6400,
        mask: 0xffff_ff00,
    };

    fn config(routes: &[([u8; 4], u8)]) -> TunnelConfig {
        TunnelConfig {
            address: ADDRESS,
            prefix_len: Some(0),
            routes: routes
                .iter()
                .map(|(ip, bits)| ((*ip).into(), *bits))
                .collect(),
        }
    }

    #[test]
    fn only_requested_nonredundant_routes() {
        assert!(plan(&config(&[]), GATEWAY).unwrap().is_empty());
        let cfg = config(&[
            ([198, 51, 100, 14], 32),
            ([198, 51, 100, 7], 24),
            ([198, 51, 100, 0], 24),
            (ADDRESS.octets(), 32),
        ]);
        assert_eq!(plan(&cfg, GATEWAY).unwrap(), [SUBNET]);
    }

    #[test]
    fn blocks_default_special_networks_and_gateway_capture() {
        for routes in [
            vec![([0; 4], 0)],
            vec![([10; 4], 33)],
            vec![([0; 4], 1), ([128, 0, 0, 0], 1)],
            vec![([127, 0, 0, 1], 32)],
            vec![([169, 0, 0, 0], 8)],
            vec![([224, 0, 0, 0], 4)],
            vec![([255; 4], 32)],
            vec![([203, 0, 113, 0], 24)],
        ] {
            assert!(plan(&config(&routes), GATEWAY).is_err());
        }
        let mapped = IpAddr::V6(ADDRESS.to_ipv6_mapped());
        assert!(plan(&config(&[]), mapped).is_err());
        let mut cfg = config(&[]);
        cfg.address = Ipv4Addr::UNSPECIFIED;
        assert!(plan(&cfg, GATEWAY).is_err());
    }

    #[test]
    fn clash_halves_preserve_tailscale_routes() {
        let gateway = std::net::SocketAddr::new(COMPANY.into(), 10443);
        let local = Network::host(Ipv4Addr::new(10, 55, 0, 4));
        let subnet = Network::prefix(Ipv4Addr::new(10, 0, 0, 0), 24);
        let mut table = vec![
            (Network { base: 0, mask: 0 }, 14),
            (Network::prefix(Ipv4Addr::new(198, 18, 0, 0), 30), 21),
            (Network::prefix(Ipv4Addr::UNSPECIFIED, 1), 21),
            (Network::prefix(Ipv4Addr::new(128, 0, 0, 0), 1), 22),
            (Network::prefix(Ipv4Addr::new(100, 64, 0, 0), 10), 22),
        ];
        assert_eq!(proxy_scope(gateway, &table, 14), None);
        assert!(check_conflicts(local, &[subnet], &table[1..]).is_err());
        table[3].1 = 21;
        assert_eq!(proxy_scope(gateway, &table, 14).unwrap().get(), 14);
        check_conflicts(local, &[subnet], &table[1..]).unwrap();
        table.push((subnet, 22));
        assert!(check_conflicts(local, &[subnet], &table[1..]).is_err());
        table.push((Network::host(COMPANY), 22));
        assert_eq!(proxy_scope(gateway, &table, 14), None);
    }

    #[test]
    fn scope_for_selected_endpoint_behind_proxy() {
        let mut t: Vec<_> = (1u8..=8)
            .map(|bits| {
                (
                    Network::prefix(Ipv4Addr::from(1u32 << (32 - bits)), bits),
                    24u16,
                )
            })
            .collect();
        let gateway = std::net::SocketAddr::new(COMPANY.into(), 10443);
        t.push((Network::prefix(Ipv4Addr::new(198, 18, 0, 0), 30), 24));
        assert_eq!(proxy_scope(gateway, &t, 14), None);
        t.push((Network { base: 0, mask: 0 }, 14));
        assert_eq!(proxy_scope(gateway, &t, 14).unwrap().get(), 14);
        assert_eq!(proxy_scope(gateway, &t, 21), None);
        assert_eq!(
            proxy_scope(std::net::SocketAddr::new(COMPANY.into(), 443), &t, 14),
            std::num::NonZeroU32::new(14)
        );
        assert_eq!(
            proxy_scope(std::net::SocketAddr::new(GATEWAY, 10443), &t, 14),
            std::num::NonZeroU32::new(14)
        );
        for endpoint in ["100.100.100.100:443", "198.18.0.88:443", "127.0.0.1:443"] {
            assert_eq!(proxy_scope(endpoint.parse().unwrap(), &t, 14), None);
        }
        t.push((Network::host(COMPANY), 20));
        assert_eq!(proxy_scope(gateway, &t, 14), None);
    }

    #[test]
    #[ignore = "read-only check on matching network"]
    fn gateway_snapshot() {
        let gateway = std::net::SocketAddr::new(COMPANY.into(), 10443);
        configure_endpoint(Some(gateway)).unwrap();
        let idx = gateway_scope(gateway).expect("proxy over physical default");
        println!("selected interface index {idx}");
        assert_eq!(
            Some(idx.get()),
            current_uplink().map(|l| u32::from(l.owner))
        );
    }

    fn test_uplink(owner: u16, router: u8, host: u8) -> Uplink {
        Uplink {
            owner,
            router: Ipv4Addr::new(192, 168, 1, router),
            addresses: vec![Ipv4Addr::new(192, 168, 1, host)],
        }
    }

    #[test]
    fn custom_private_lan_needs_opt_in_and_preserves_peers() {
        let ip = |v| Ipv4Addr::new(192, 168, 66, v);
        let lan = Network::prefix(ip(0), 24);
        let link = Uplink {
            owner: 14,
            router: ip(254),
            addresses: vec![ip(42)],
        };
        let local = Network::host(Ipv4Addr::new(172, 16, 0, 3));
        let mut entries = vec![
            (lan, 14),
            (Network::host(ip(9)), 14),
            (Network::prefix(Ipv4Addr::new(100, 64, 0, 0), 10), 32),
        ];
        let mut routes = vec![lan];
        for policy in [LanPolicy::Stop, LanPolicy::Legacy] {
            assert_eq!(
                share_lan(
                    policy,
                    GATEWAY,
                    local,
                    &mut routes,
                    &mut entries,
                    Some(&link)
                ),
                None
            );
            assert!(check_conflicts(local, &routes, &entries).is_err());
        }
        assert_eq!(
            share_lan(
                LanPolicy::Split,
                GATEWAY,
                local,
                &mut routes,
                &mut entries,
                Some(&link)
            ),
            Some(14)
        );
        check_conflicts(local, &routes, &entries).unwrap();
        for i in 0..=255 {
            assert_eq!(
                routes.iter().any(|n| n.overlaps(Network::host(ip(i)))),
                ![0, 9, 42, 254, 255].contains(&i)
            );
        }
        entries.push((Network::host(ip(80)), 32));
        assert!(check_conflicts(local, &routes, &entries).is_err());
    }

    #[test]
    fn alternate_gateway_and_lan_address_without_host_routes() {
        let local = Network::host(company_config().address);
        let link = test_uplink(29, 254, 97);
        let mut entries = vec![(LAN, 29)];
        let mut routes = vec![Network::prefix(Ipv4Addr::new(10, 0, 0, 0), 24), LAN];
        assert_eq!(
            share_lan(
                LanPolicy::Legacy,
                COMPANY.into(),
                local,
                &mut routes,
                &mut entries,
                Some(&link)
            ),
            Some(29)
        );
        for i in 0..=255 {
            let dest = Network::host(Ipv4Addr::new(192, 168, 1, i));
            assert_eq!(
                routes.iter().any(|n| n.overlaps(dest)),
                ![0, 97, 254, 255].contains(&i)
            );
        }
    }

    fn company_config() -> TunnelConfig {
        let mut raw=&b"HTTP/1.1 200 OK\r\nIPADDRESS: 172.16.0.15\r\nSUBNETMASK: 24\r\nROUTES: 10.0.0.0/24;192.168.1.0/24\r\nEXCLUDE ROUTES: 192.168.1.235/32\r\n\r\n"[..];
        crate::handshake::read_response(&mut raw).unwrap()
    }

    #[test]
    fn company_overlap_only_on_physical_lan() {
        let cfg = company_config();
        let local = Network::host(cfg.address);
        let mut routes = plan(&cfg, COMPANY.into()).unwrap();
        let mut entries = vec![
            (LAN, 14),
            (Network::host(Ipv4Addr::new(192, 168, 1, 14)), 14),
        ];
        assert!(check_conflicts(local, &routes, &entries).is_err());
        assert_eq!(
            share_lan(
                LanPolicy::Legacy,
                GATEWAY,
                local,
                &mut routes,
                &mut entries,
                Some(&test_uplink(14, 1, 14))
            ),
            None
        );
        assert_eq!(
            share_lan(
                LanPolicy::Legacy,
                COMPANY.into(),
                local,
                &mut routes,
                &mut entries,
                Some(&test_uplink(22, 1, 14))
            ),
            None
        );
        assert_eq!(
            share_lan(
                LanPolicy::Legacy,
                COMPANY.into(),
                local,
                &mut routes,
                &mut entries,
                Some(&test_uplink(14, 1, 14))
            ),
            Some(14)
        );
        check_conflicts(local, &routes, &entries).unwrap();
        for i in 0..=255 {
            let host = Network::host(Ipv4Addr::new(192, 168, 1, i));
            assert_eq!(
                routes.iter().filter(|n| n.overlaps(host)).count(),
                usize::from(![0, 1, 14, 235, 255].contains(&i))
            );
        }
        assert!(routes.contains(&Network::prefix(Ipv4Addr::new(10, 0, 0, 0), 24)));
        entries.push((LAN, 20));
        assert!(check_conflicts(local, &routes, &entries).is_err());
    }

    #[test]
    #[ignore = "read-only check on the matching Mac network"]
    fn company_snapshot() {
        let cfg = company_config();
        let local = Network::host(cfg.address);
        let mut routes = plan(&cfg, COMPANY.into()).unwrap();
        let mut entries = table().unwrap();
        assert!(check_conflicts(local, &routes, &entries).is_err());
        let owner = share_lan(
            LanPolicy::Legacy,
            COMPANY.into(),
            local,
            &mut routes,
            &mut entries,
            current_uplink().as_ref(),
        )
        .unwrap();
        for &(net, idx) in &entries {
            if idx == owner && net.overlaps(LAN) {
                println!(
                    "preserved {} /{}",
                    Ipv4Addr::from(net.base),
                    net.mask.leading_ones()
                );
            }
        }
        println!("{} tunnel routes", routes.len());
        check_conflicts(local, &routes, &entries).unwrap();
    }

    #[test]
    fn private_split_routes_coexist_only_with_complete_proxy_default() {
        let mut table: Vec<_> = (1u8..=8)
            .map(|bits| {
                (
                    Network::prefix(Ipv4Addr::from(1u32 << (32 - bits)), bits),
                    24u16,
                )
            })
            .collect();
        let local = Network::host(Ipv4Addr::new(10, 55, 0, 4));
        let ip = Ipv4Addr::new(172, 20, 30, 0);
        let company = Network::prefix(ip, 24);
        let exception_split = Network::prefix(Ipv4Addr::new(192, 168, 51, 128), 25);
        let proposed = [company, exception_split];
        assert!(check_conflicts(local, &proposed, &table).is_err());
        table.push((Network::prefix(Ipv4Addr::new(198, 18, 0, 0), 30), 24));
        table.push((Network::prefix(Ipv4Addr::new(192, 168, 1, 0), 24), 14));
        table.push((Network::prefix(Ipv4Addr::new(10, 10, 10, 0), 24), 20));
        check_conflicts(local, &proposed, &table).unwrap();
        table[7].1 = 22;
        assert!(check_conflicts(local, &proposed, &table).is_err());
        table[7].1 = 24;
        for conflict in [local, company, Network::prefix(ip, 16), Network::host(ip)] {
            table.push((conflict, 24));
            assert!(check_conflicts(local, &proposed, &table).is_err());
            table.pop();
        }
        for blocked in [
            SUBNET,
            Network::prefix(ip, 23),
            table[8].0,
            table[9].0,
            table[10].0,
        ] {
            assert!(check_conflicts(local, &[blocked], &table).is_err());
        }
    }

    #[test]
    fn rejects_exact_wider_narrower_and_local_conflicts() {
        let local = Network::host(ADDRESS);
        for existing in [
            local,
            SUBNET,
            Network {
                base: 0xc633_0000,
                mask: 0xffff_0000,
            },
            Network {
                base: SUBNET.base + 1,
                mask: u32::MAX,
            },
        ] {
            let err = check_conflicts(local, &[SUBNET], &[(existing, 7)]).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::AddrInUse);
        }
        let other = Network::host(Ipv4Addr::new(198, 51, 101, 1));
        check_conflicts(local, &[SUBNET], &[(other, 7)]).unwrap();
    }

    #[test]
    fn messages_bind_to_new_interface_and_handle_darwin_masks() {
        let mut msg = add_message(SUBNET, 7, ADDRESS);
        assert_eq!(msg[3], libc::RTM_ADD as u8);
        let link = HEADER + size_of::<libc::sockaddr_in>();
        assert_eq!(msg[link + 1], libc::AF_LINK as u8);
        assert_eq!(&msg[link + 2..link + 4], &7_u16.to_ne_bytes());
        assert!(msg.ends_with(&inet(ADDRESS.into())));
        let mask = link + size_of::<libc::sockaddr_dl>();
        msg[mask] = 7;
        msg.drain(mask + 8..mask + 16);
        let len = msg.len() as u16;
        msg[..2].copy_from_slice(&len.to_ne_bytes());
        let host = Network::host(ADDRESS);
        msg.extend(add_message(host, 8, ADDRESS));
        assert_eq!(parse_table(&msg).unwrap(), [(SUBNET, 7), (host, 8)]);
        msg.pop();
        assert!(parse_table(&msg).is_err());
        msg[..2].fill(0);
        assert!(parse_table(&msg).is_err());
        let default = Network { base: 0, mask: 0 };
        let mut msg = add_message(default, 1, ADDRESS);
        msg[mask] = 0;
        assert!(parse_table(&msg).unwrap().is_empty());

        // Ephemeral Darwin cloned cache entries (e.g. default-cloned /32 routes),
        // condemned/dead entries, and routes without RTF_UP must not cause false conflicts.
        for skip_flags in [
            libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_HOST | RTF_WASCLONED,
            libc::RTF_UP | libc::RTF_HOST | libc::RTF_STATIC | RTF_CONDEMNED,
            libc::RTF_UP | libc::RTF_HOST | libc::RTF_STATIC | RTF_DEAD,
            libc::RTF_HOST | libc::RTF_STATIC,
        ] {
            let mut cached = add_message(host, 14, ADDRESS);
            let f = offset_of!(libc::rt_msghdr, rtm_flags);
            cached[f..f + 4].copy_from_slice(&skip_flags.to_ne_bytes());
            assert!(parse_table(&cached).unwrap().is_empty());
        }
    }

    #[test]
    fn macos_snapshot_parses_without_installing_routes() -> io::Result<()> {
        table().map(|_| ())
    }

    #[test]
    fn adopted_descriptor_preserves_darwin_packet_headers() -> io::Result<()> {
        use std::os::unix::net::UnixDatagram;
        use std::time::Duration;
        let (peer, device) = UnixDatagram::pair()?;
        peer.set_read_timeout(Some(Duration::from_secs(1)))?;
        device.set_read_timeout(Some(Duration::from_secs(1)))?;
        let mut tunnel = Tunnel::adopt(device.into())?;
        let mut ip = [0; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20_u16.to_be_bytes());
        let mut wire = libc::AF_INET.to_be_bytes().to_vec();
        wire.extend_from_slice(&ip);
        tunnel.write_all(&ip)?;
        let mut buf = [0; 64];
        let n = peer.recv(&mut buf)?;
        assert_eq!(&buf[..n], wire);
        peer.send(&wire)?;
        let n = tunnel.read(&mut buf)?;
        assert_eq!(&buf[..n], ip);
        Ok(())
    }

    #[test]
    fn only_bare_ipv4_datagrams_within_mtu() {
        let mut packet = [0; MTU];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(MTU as u16).to_be_bytes());
        validate_packet(&packet).unwrap();
        assert!(validate_packet(&packet[..MTU - 1]).is_err());
        assert!(validate_packet(&[0; MTU + 1]).is_err());
        packet[0] = 0x60;
        assert!(validate_packet(&packet).is_err());
    }
}
