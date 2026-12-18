//! DNS resolution checks over extracted domains.
//!
//! Online, so not in the offline pipeline: `check dns` runs it over domains
//! in the graph. Flags domains resolving to private, loopback, or other
//! reserved addresses (DNS rebinding, internal exposure, sinkholed/parked).
//!
//! Uses blocking `ToSocketAddrs`; the caller runs it off the async thread.

use std::net::{IpAddr, ToSocketAddrs};

use exfil_core::{Match, Severity};

/// Resolve a domain via the system resolver. Empty on failure.
pub fn resolve(domain: &str) -> Vec<IpAddr> {
    // ToSocketAddrs needs a port; any works for a name lookup.
    match (domain, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs.map(|s| s.ip()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Whether an address is private, loopback, link-local, or otherwise not
/// public.
pub fn is_reserved(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                // 100.64.0.0/10, shared address space (carrier-grade NAT).
                || (v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(v6) => {
            // `::ffff:10.0.0.1` is an IPv4 address and is judged as one.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_reserved(&IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fc00::/7, unique local (private).
                || first & 0xfe00 == 0xfc00
                // fe80::/10, link-local.
                || first & 0xffc0 == 0xfe80
        }
    }
}

/// Check one domain: if it resolves to any reserved address, return a finding.
/// `path` attributes the finding (e.g. the file the domain came from).
pub fn check_domain(domain: &str, path: &str) -> Option<Match> {
    let reserved: Vec<String> = resolve(domain)
        .into_iter()
        .filter(is_reserved)
        .map(|ip| ip.to_string())
        .collect();
    if reserved.is_empty() {
        return None;
    }
    Some(Match {
        rule: "dns-private-resolution".into(),
        path: path.to_string(),
        line: 0,
        col: 1,
        snippet: exfil_core::Snippet::describe(format!(
            "{domain} resolves to reserved address(es): {}",
            reserved.join(", ")
        )),
        severity: Some(Severity::Medium),
        cwe: Some("CWE-918".into()),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn private_and_link_local_v6_and_shared_v4_are_reserved() {
        for ip in [
            "fd12::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
        ] {
            assert!(is_reserved(&ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "2606:4700::1111",
            "100.128.0.1",
            "8.8.8.8",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_reserved(&ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn classifies_reserved_addresses() {
        assert!(is_reserved(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_reserved(&IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(is_reserved(&IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1))));
        assert!(is_reserved(&IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // A public address is not reserved.
        assert!(!is_reserved(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[test]
    fn localhost_resolves_to_loopback_and_flags() {
        // `localhost` is defined to resolve to a loopback address on any host.
        let ips = resolve("localhost");
        assert!(
            ips.iter().any(|ip| ip.is_loopback()),
            "localhost should resolve to loopback: {ips:?}"
        );
        let finding = check_domain("localhost", "f").expect("loopback is reserved");
        assert_eq!(finding.rule, "dns-private-resolution");
        assert!(finding.snippet.contains("reserved"), "{}", finding.snippet);
    }

    #[test]
    fn unresolvable_domain_yields_nothing() {
        // An invalid TLD does not resolve, so there is nothing to flag.
        assert!(check_domain("no-such-host.invalid", "f").is_none());
    }
}
