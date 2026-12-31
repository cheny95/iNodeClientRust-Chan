//! Parse a NET_EXTEND response without consuming the first tunnel packet.

use std::io::{self, BufRead, Read};
use std::net::Ipv4Addr;

const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct TunnelConfig {
    pub address: Ipv4Addr,
    pub prefix_len: Option<u8>,
    pub routes: Vec<(Ipv4Addr, u8)>,
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid NET_EXTEND response")
}

fn prefix(value: &str) -> io::Result<u8> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    value
        .parse::<u8>()
        .ok()
        .filter(|n| *n <= 32)
        .ok_or_else(invalid)
}

fn route(value: &str) -> io::Result<(Ipv4Addr, u8)> {
    let (addr, bits) = value.trim().split_once('/').ok_or_else(invalid)?;
    let addr = addr.parse::<Ipv4Addr>().map_err(|_| invalid())?;
    let bits = prefix(bits)?;
    if bits == 0 {
        return Err(invalid());
    }
    let network = u32::from(addr) & (u32::MAX << (32 - bits));
    Ok((Ipv4Addr::from(network), bits))
}

type Route = (Ipv4Addr, u8);

// H3C gateways can supply exceptions inside a broader split route. Keep
// those destinations on their original paths without touching local routes.
fn subtract_routes(included: &str, excluded: &str) -> io::Result<Vec<Route>> {
    fn parse(s: &str) -> io::Result<Vec<Route>> {
        s.split_terminator(';').map(route).collect()
    }
    let mut result = parse(included)?;
    let mut next = Vec::new();
    for (hole, bits) in parse(excluded)? {
        next.clear();
        let h = u32::from(hole);
        for &(ip, len) in &result {
            let a = u32::from(ip);
            if (a ^ h).leading_zeros() < u32::from(bits.min(len)) {
                next.push((ip, len));
            } else if bits > len {
                // Keep the sibling at each level on the way to the excluded CIDR.
                for depth in len + 1..=bits {
                    let bit = 1u32 << (32 - depth);
                    let sibling = (h ^ bit) & !(bit - 1);
                    next.push((Ipv4Addr::from(sibling), depth));
                }
            }
            if next.len() > 8192 {
                return Err(invalid());
            }
        }
        std::mem::swap(&mut result, &mut next);
    }
    Ok(result)
}

/// The caller must keep reading from the same buffered reader after the handshake.
pub fn read_response(reader: &mut impl BufRead) -> io::Result<TunnelConfig> {
    read_options(reader).map(|(config, _)| config)
}

pub(crate) fn read_options(
    reader: &mut impl BufRead,
) -> io::Result<(TunnelConfig, Option<std::time::Duration>)> {
    let mut input = reader.take(MAX_HEADER_BYTES as u64);
    let mut raw = Vec::new();
    loop {
        let start = raw.len();
        input.read_until(b'\n', &mut raw).map_err(|e| {
            e.raw_os_error()
                .map(io::Error::from_raw_os_error)
                .unwrap_or_else(|| io::Error::from(e.kind()))
        })?;
        let line = raw[start..].strip_suffix(b"\r\n").ok_or_else(invalid)?;
        if line.is_empty() {
            break;
        }
        if line.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
            return Err(invalid());
        }
    }

    let text = std::str::from_utf8(&raw).map_err(|_| invalid())?;
    let mut lines = text.split("\r\n");
    let mut status = lines.next().ok_or_else(invalid)?.splitn(3, ' ');
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(invalid());
    }
    match status.next() {
        Some("200") => {}
        Some("401") => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "resume-unauthorized",
            ));
        }
        _ => return Err(invalid()),
    }
    let mut heartbeat = None;

    let (mut address, mut mask, mut routes, mut excluded) = (None, None, None, None);
    for line in lines.take_while(|s| !s.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        // This specific legacy extension has a space in its field name.
        if name.eq_ignore_ascii_case("EXCLUDE ROUTES") {
            if excluded.replace(value.trim_matches([' ', '\t'])).is_some() {
                return Err(invalid());
            }
            continue;
        }
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(invalid());
        }
        if name.eq_ignore_ascii_case("KEEPALIVETIME") {
            if heartbeat.replace(value.trim()).is_some() {
                return Err(invalid());
            }
            continue;
        }
        let slot = if name.eq_ignore_ascii_case("IPADDRESS") {
            &mut address
        } else if name.eq_ignore_ascii_case("SUBNETMASK") {
            &mut mask
        } else if name.eq_ignore_ascii_case("ROUTES") {
            &mut routes
        } else {
            continue;
        };
        if slot.replace(value.trim_matches([' ', '\t'])).is_some() {
            return Err(invalid());
        }
    }

    let interval = heartbeat
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| (5..=3600).contains(s))
        .map(std::time::Duration::from_secs);
    Ok((
        TunnelConfig {
            address: address
                .ok_or_else(invalid)?
                .parse()
                .map_err(|_| invalid())?,
            prefix_len: mask.map(prefix).transpose()?,
            routes: subtract_routes(routes.unwrap_or(""), excluded.unwrap_or(""))?,
        },
        interval,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

    #[test]
    fn negotiated_heartbeat_and_status() {
        for (raw, expected) in [("30", Some(30)), ("0", None), ("broken", None), ("1", None)] {
            let msg =
                format!("HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nKeepAliveTime: {raw}\r\n\r\n");
            assert_eq!(
                read_options(&mut msg.as_bytes())
                    .unwrap()
                    .1
                    .map(|d| d.as_secs()),
                expected
            );
        }
        assert_eq!(
            read_options(&mut &b"HTTP/1.1 401 Unauthorized\r\n\r\n"[..])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn h3c_exclusions_preserve_every_other_host_and_payload() {
        let mut data=&b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nSUBNETMASK: 24\r\nROUTES: 198.51.100.0/24;203.0.113.0/24\r\nExclude Routes: 203.0.113.52/32\r\nGATEWAY: 192.0.2.254\r\nRESTRICT: 0\r\n\r\nabc"[..];
        let r = read_response(&mut data).unwrap().routes;
        assert_eq!(data, b"abc");
        assert_eq!(r.len(), 9);
        for i in 0..=255 {
            let ip = Ipv4Addr::new(203, 0, 113, i);
            assert_eq!(
                r.iter().any(
                    |&(net, bits)| (u32::from(net) ^ u32::from(ip)).leading_zeros()
                        >= u32::from(bits)
                ),
                i != 52
            );
        }
        assert!(r.contains(&(Ipv4Addr::new(198, 51, 100, 0), 24)));
    }

    #[test]
    fn exclusion_edges() {
        let block = "255.255.255.0/24";
        assert!(
            subtract_routes(block, "255.255.255.0/25;255.255.255.128/25")
                .unwrap()
                .is_empty()
        );
        assert!(subtract_routes(block, "255.255.0.0/16").unwrap().is_empty());
        assert_eq!(
            subtract_routes(block, "192.0.2.0/24;255.255.255.255/32;255.255.255.255/32")
                .unwrap()
                .len(),
            8
        );
        assert!(subtract_routes(block, "bad").is_err());
        assert!(subtract_routes(block, "0.0.0.0/0").is_err());
        assert!(read_response(&mut &b"HTTP/1.1 200 OK\r\nIPADDRESS:192.0.2.5\r\nEXCLUDE ROUTES:\r\nexclude routes:\r\n\r\n"[..]).is_err());
    }

    #[test]
    fn reads_fragmented_headers_and_preserves_buffered_payload() {
        let data = b"HTTP/1.1 200 OK\r\nIpAddress: 192.0.2.7\r\nSUBNETMASK:\t24\r\n\
                     X-Extra: a:b\r\nroutes: 198.51.100.7/24; 203.0.113.4/32;\r\n\r\n\xff\0\r\n";
        for capacity in [1, 7, data.len()] {
            let mut reader = BufReader::with_capacity(capacity, data.as_slice());
            let config = read_response(&mut reader).unwrap();
            assert_eq!(config.address, Ipv4Addr::new(192, 0, 2, 7));
            assert_eq!(config.prefix_len, Some(24));
            assert_eq!(
                config.routes,
                [
                    (Ipv4Addr::new(198, 51, 100, 0), 24),
                    (Ipv4Addr::new(203, 0, 113, 4), 32),
                ]
            );
            let mut rest = Vec::new();
            reader.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, b"\xff\0\r\n");
        }
    }

    #[test]
    fn absent_or_empty_routes_do_not_imply_a_default_route() {
        for fields in [
            "",
            "ROUTES: \r\n",
            "SUBNETMASK: 0\r\n",
            "SUBNETMASK: 32\r\n",
        ] {
            let data = format!("HTTP/1.0 200 OK\r\nIPADDRESS:192.0.2.1\r\n{fields}\r\n");
            let config = read_response(&mut data.as_bytes()).unwrap();
            assert!(config.routes.is_empty());
            assert_eq!(
                config.prefix_len.is_some(),
                fields.starts_with("SUBNETMASK")
            );
        }
    }

    #[test]
    fn rejects_invalid_or_ambiguous_fields_without_echoing_input() {
        for field in [
            "ipaddress: 192.0.2.7",
            "SUBNETMASK: +1",
            "SUBNETMASK: 33",
            "SUBNETMASK: 255.255.255.0",
            "ROUTES: 192.0.2.1/0",
            "ROUTES: 0.0.0.0/0",
            "ROUTES: 192.0.2.1/33",
            "ROUTES: 192.0.2.1/24;;",
            "ROUTES: ::1/64",
            "ROUTES: 192.0.2.1",
            "ROUTES: 192.0.2.1/24\r\nroutes:",
            "X: one\rtwo",
            " missing: name",
            "Bad Header: value",
            "X: \0",
        ] {
            let data =
                format!("HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nX: secret\r\n{field}\r\n\r\n");
            let err = read_response(&mut data.as_bytes()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(!err.to_string().contains("secret"));
        }
    }

    #[test]
    fn requires_complete_success_response_and_ipv4() {
        for data in [
            "HTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\n",
            "HTTP/1.1 200 OK\nIPADDRESS: 192.0.2.1\n\n",
            "HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.256\r\n\r\n",
            "HTTP/1.1 200 OK\r\nIPADDRESS: ::1\r\n\r\n",
            "HTTP/1.1 2000\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
            "HTTP/2 200 OK\r\nIPADDRESS: 192.0.2.1\r\n\r\n",
        ] {
            assert!(read_response(&mut data.as_bytes()).is_err());
        }
    }

    #[test]
    fn bounds_the_entire_header_including_the_terminator() {
        let mut data = b"HTTP/1.1 200 OK\r\nIPADDRESS: 192.0.2.1\r\nX: ".to_vec();
        data.resize(MAX_HEADER_BYTES - 4, b'x');
        data.extend_from_slice(b"\r\n\r\n");
        read_response(&mut data.as_slice()).unwrap();
        data.insert(MAX_HEADER_BYTES - 4, b'x');
        let mut reader = data.as_slice();
        assert!(read_response(&mut reader).is_err());
        assert_eq!(reader.len(), 1);
    }
}
