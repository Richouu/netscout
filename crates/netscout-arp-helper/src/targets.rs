//! Adresses à interroger, vérifiées : uniquement sur les réseaux de l'interface choisie.

use std::net::Ipv4Addr;

/// Au-delà, ce n'est plus un réseau local.
pub const MAX_TARGETS: usize = 65_536;

/// Réseau IPv4 de l'interface : son adresse et son préfixe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalNet {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl LocalNet {
    fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.prefix.min(32)))
        }
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = self.mask();
        u32::from(ip) & mask == u32::from(self.address) & mask
    }
}

/// Lit `a.b.c.d` ou `a.b.c.d-e.f.g.h`.
pub fn parse_range(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    let (start, end) = text.split_once('-').unwrap_or((text, text));
    let parse = |part: &str| {
        part.trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("adresse invalide : {part}"))
    };
    let (start, end) = (parse(start)?, parse(end)?);
    if u32::from(start) > u32::from(end) {
        return Err(format!("plage inversée : {text}"));
    }
    Ok((start, end))
}

/// Adresses de toutes les plages, chacune associée à l'adresse source à utiliser.
/// Refuse une adresse hors des réseaux de l'interface, la sienne ou trop d'adresses.
pub fn expand(
    ranges: &[(Ipv4Addr, Ipv4Addr)],
    networks: &[LocalNet],
) -> Result<Vec<(Ipv4Addr, Ipv4Addr)>, String> {
    let mut targets = Vec::new();
    for &(start, end) in ranges {
        for value in u32::from(start)..=u32::from(end) {
            let ip = Ipv4Addr::from(value);
            if targets.len() >= MAX_TARGETS {
                return Err(format!("plus de {MAX_TARGETS} adresses"));
            }
            let network = networks
                .iter()
                .find(|network| network.prefix <= 30 && network.contains(ip))
                .ok_or_else(|| format!("{ip} n'est pas sur un réseau de l'interface"))?;
            if ip != network.address {
                targets.push((ip, network.address));
            }
        }
    }
    targets.sort_unstable();
    targets.dedup();
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> LocalNet {
        LocalNet {
            address: Ipv4Addr::new(192, 168, 1, 73),
            prefix: 24,
        }
    }

    #[test]
    fn parses_single_and_range() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(parse_range("10.0.0.1"), Ok((ip, ip)));
        assert_eq!(
            parse_range("10.0.0.1-10.0.0.9"),
            Ok((ip, Ipv4Addr::new(10, 0, 0, 9)))
        );
        assert!(parse_range("10.0.0.9-10.0.0.1").is_err());
        assert!(parse_range("-x").is_err());
    }

    #[test]
    fn expands_inside_the_network_without_our_address() {
        let ranges = [parse_range("192.168.1.72-192.168.1.74").unwrap()];
        let targets = expand(&ranges, &[net()]).unwrap();
        let source = Ipv4Addr::new(192, 168, 1, 73);
        assert_eq!(
            targets,
            [
                (Ipv4Addr::new(192, 168, 1, 72), source),
                (Ipv4Addr::new(192, 168, 1, 74), source)
            ]
        );
    }

    #[test]
    fn refuses_foreign_addresses_and_huge_ranges() {
        let foreign = [parse_range("8.8.8.8").unwrap()];
        assert!(expand(&foreign, &[net()]).is_err());
        let wide = LocalNet {
            address: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 8,
        };
        let huge = [parse_range("10.0.0.0-10.2.0.0").unwrap()];
        assert!(expand(&huge, &[wide]).is_err());
        // Un lien point à point (/31, /32) n'a pas d'ARP à faire.
        let point = LocalNet {
            address: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 31,
        };
        assert!(expand(&[parse_range("10.0.0.0").unwrap()], &[point]).is_err());
    }
}
