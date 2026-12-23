//! Plages d'adresses saisies par l'utilisateur.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use thiserror::Error;

use crate::i18n::{tr, trf};

/// Au-delà de ce nombre d'adresses, l'interface demande confirmation avant de lancer le scan.
pub const LARGE_SCAN_THRESHOLD: u64 = 65_536;

/// Au-delà de ce nombre d'adresses scannées, les adresses libres ne sont pas listées.
pub const FREE_LIST_MAX: u64 = 4096;

/// Ce que vaut une adresse « libre », à afficher avec la liste.
pub fn free_caveat() -> &'static str {
    tr(
        "« Libre » veut seulement dire : aucune réponse pendant ce scan. Un appareil éteint, en \
        veille ou qui ignore les sondes peut déjà utiliser l'adresse. Une adresse de la plage DHCP \
        de la box peut aussi être distribuée plus tard : pour une IP fixe, choisissez-la hors de \
        cette plage.",
    )
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RangeError {
    #[error("{}", tr("aucune adresse indiquée"))]
    Empty,
    #[error("{}", trf("« {} » n'est pas une adresse IPv4 valide", &[.0]))]
    InvalidAddress(String),
    #[error("{}", trf("« {} » n'est pas un réseau CIDR valide", &[.0]))]
    InvalidCidr(String),
    #[error("{}", trf("plage « {} » inversée : la fin précède le début", &[.0]))]
    Reversed(String),
    #[error("{}", trf("« {} » : IPv6 n'est pas pris en charge", &[.0]))]
    Ipv6(String),
}

/// Ensemble d'adresses IPv4 : intervalles triés, fusionnés, sans doublon.
/// Il n'énumère rien à l'avance, un /8 ne coûte donc pas plus cher qu'une IP isolée.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetSet {
    ranges: Vec<(u32, u32)>,
}

/// Taille maximale d'une liste importée : au-delà, ce n'est pas une liste d'adresses.
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;

/// Lit une liste d'adresses importée d'un fichier texte : une plage par ligne (ou séparées par
/// des virgules), commentaires `#` et lignes vides ignorés. Renvoie le texte à mettre dans la
/// barre de saisie, après avoir vérifié qu'il se lit.
pub fn import_list(text: &str) -> Result<String, RangeError> {
    let parts: Vec<&str> = text
        // Marque UTF-8 qu'ajoutent le Bloc-notes et Excel.
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(|line| line.split([',', ';', ' ', '\t']))
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let joined = parts.join(", ");
    TargetSet::parse(&joined)?;
    Ok(joined)
}

impl TargetSet {
    /// Accepte `192.168.1.1-254`, `192.168.1.1-192.168.2.5`, `192.168.1.0/24` et les IP isolées,
    /// séparées par des virgules ou des retours à la ligne.
    pub fn parse(input: &str) -> Result<Self, RangeError> {
        let ranges = input
            .split([',', '\n'])
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .map(parse_token)
            .collect::<Result<Vec<_>, _>>()?;
        if ranges.is_empty() {
            return Err(RangeError::Empty);
        }
        Ok(Self {
            ranges: merge(ranges),
        })
    }

    pub fn from_network(network: Ipv4Net) -> Self {
        Self {
            ranges: vec![host_bounds(network)],
        }
    }

    /// Nombre d'adresses (`u64` : l'espace IPv4 complet ne tient pas dans un `u32`).
    pub fn len(&self) -> u64 {
        self.ranges
            .iter()
            .map(|(start, end)| u64::from(*end) - u64::from(*start) + 1)
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        self.ranges
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&ip))
    }

    /// Parties de l'ensemble comprises entre `first` et `last` inclus.
    pub fn intersect(&self, first: Ipv4Addr, last: Ipv4Addr) -> Vec<(Ipv4Addr, Ipv4Addr)> {
        let (first, last) = (u32::from(first), u32::from(last));
        self.ranges
            .iter()
            .filter_map(|&(start, end)| {
                let (start, end) = (start.max(first), end.min(last));
                (start <= end).then(|| (Ipv4Addr::from(start), Ipv4Addr::from(end)))
            })
            .collect()
    }

    /// L'ensemble sans les adresses `taken`.
    pub fn without(&self, taken: impl IntoIterator<Item = Ipv4Addr>) -> Self {
        let mut taken: Vec<u32> = taken.into_iter().map(u32::from).collect();
        taken.sort_unstable();
        taken.dedup();
        let mut ranges = Vec::new();
        for &(start, end) in &self.ranges {
            let mut next = Some(start);
            for &ip in taken.iter().filter(|ip| (start..=end).contains(*ip)) {
                if let Some(from) = next.filter(|from| *from < ip) {
                    ranges.push((from, ip - 1));
                }
                next = ip.checked_add(1).filter(|after| *after <= end);
            }
            if let Some(from) = next {
                ranges.push((from, end));
            }
        }
        Self { ranges }
    }

    /// Texte relu par [`TargetSet::parse`] : « 192.168.1.2-19, 192.168.1.25 ».
    pub fn to_text(&self) -> String {
        let parts: Vec<String> = self
            .ranges
            .iter()
            .map(|&(start, end)| {
                let (first, last) = (Ipv4Addr::from(start), Ipv4Addr::from(end));
                if start == end {
                    first.to_string()
                } else if start >> 8 == end >> 8 {
                    format!("{first}-{}", last.octets()[3])
                } else {
                    format!("{first}-{last}")
                }
            })
            .collect();
        parts.join(", ")
    }

    /// Adresses dans l'ordre numérique.
    pub fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + Send + use<> {
        self.ranges
            .clone()
            .into_iter()
            .flat_map(|(start, end)| (start..=end).map(Ipv4Addr::from))
    }
}

fn parse_token(token: &str) -> Result<(u32, u32), RangeError> {
    if token.contains(':') {
        return Err(RangeError::Ipv6(token.to_owned()));
    }
    if token.contains('/') {
        let network: Ipv4Net = token
            .parse()
            .map_err(|_| RangeError::InvalidCidr(token.to_owned()))?;
        return Ok(host_bounds(network));
    }
    let Some((start, end)) = token.split_once('-') else {
        let ip = u32::from(parse_address(token)?);
        return Ok((ip, ip));
    };
    let start = parse_address(start.trim())?;
    let end = end.trim();
    let end = if end.contains('.') {
        parse_address(end)?
    } else {
        let last: u8 = end
            .parse()
            .map_err(|_| RangeError::InvalidAddress(token.to_owned()))?;
        let [a, b, c, _] = start.octets();
        Ipv4Addr::new(a, b, c, last)
    };
    if end < start {
        return Err(RangeError::Reversed(token.to_owned()));
    }
    Ok((u32::from(start), u32::from(end)))
}

fn parse_address(text: &str) -> Result<Ipv4Addr, RangeError> {
    text.parse()
        .map_err(|_| RangeError::InvalidAddress(text.to_owned()))
}

/// Adresses utilisables d'un réseau : sans réseau ni diffusion, sauf en /31 et /32 qui n'en ont pas.
fn host_bounds(network: Ipv4Net) -> (u32, u32) {
    let (first, last) = (u32::from(network.network()), u32::from(network.broadcast()));
    if network.prefix_len() >= 31 {
        (first, last)
    } else {
        (first + 1, last - 1)
    }
}

fn merge(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some((_, last)) if u64::from(start) <= u64::from(*last) + 1 => *last = (*last).max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(input: &str) -> Vec<String> {
        TargetSet::parse(input)
            .unwrap()
            .iter()
            .map(|ip| ip.to_string())
            .collect()
    }

    #[test]
    fn free_addresses_skip_taken_ones() {
        let set = TargetSet::parse("192.0.2.0/24").unwrap();
        let taken = [
            "192.0.2.1",
            "192.0.2.20",
            "192.0.2.21",
            "192.0.2.254",
            "10.0.0.1",
        ]
        .map(|ip| ip.parse::<Ipv4Addr>().unwrap());
        let free = set.without(taken);
        assert_eq!(free.len(), 254 - 4);
        assert_eq!(free.to_text(), "192.0.2.2-19, 192.0.2.22-253");
        assert_eq!(TargetSet::parse(&free.to_text()).unwrap(), free);
        let crossing = TargetSet::parse("10.0.0.250-10.0.1.5").unwrap();
        let free = crossing.without([Ipv4Addr::new(10, 0, 0, 252)]);
        assert_eq!(free.to_text(), "10.0.0.250-251, 10.0.0.253-10.0.1.5");
        let single = TargetSet::parse("10.0.0.7").unwrap();
        assert!(single.without([Ipv4Addr::new(10, 0, 0, 7)]).is_empty());
        let edge = TargetSet::parse("255.255.255.254-255.255.255.255").unwrap();
        assert_eq!(
            edge.without([Ipv4Addr::BROADCAST]).to_text(),
            "255.255.255.254"
        );
    }

    #[test]
    fn single_address() {
        assert_eq!(ips("10.0.0.1"), ["10.0.0.1"]);
    }

    #[test]
    fn short_range() {
        let set = TargetSet::parse("192.168.1.1-254").unwrap();
        assert_eq!(set.len(), 254);
        assert!(set.contains(Ipv4Addr::new(192, 168, 1, 254)));
        assert!(!set.contains(Ipv4Addr::new(192, 168, 1, 255)));
    }

    #[test]
    fn full_range_crosses_octets() {
        assert_eq!(
            ips("10.0.0.254 - 10.0.1.1"),
            ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]
        );
    }

    #[test]
    fn cidr_excludes_network_and_broadcast() {
        let set = TargetSet::parse("192.168.1.0/24").unwrap();
        assert_eq!(set.len(), 254);
        assert!(!set.contains(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!set.contains(Ipv4Addr::new(192, 168, 1, 255)));
    }

    #[test]
    fn cidr_with_host_bits_is_truncated() {
        assert_eq!(ips("192.168.1.77/30"), ["192.168.1.77", "192.168.1.78"]);
    }

    #[test]
    fn small_prefixes_keep_all_addresses() {
        assert_eq!(ips("10.0.0.4/31"), ["10.0.0.4", "10.0.0.5"]);
        assert_eq!(ips("10.0.0.4/32"), ["10.0.0.4"]);
    }

    #[test]
    fn whole_address_space_does_not_overflow() {
        let set = TargetSet::parse("0.0.0.0/0").unwrap();
        assert_eq!(set.len(), (1u64 << 32) - 2);
        assert_eq!(TargetSet::parse("255.255.255.255").unwrap().len(), 1);
        assert_eq!(
            TargetSet::parse("255.255.255.254-255, 255.255.255.255")
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn several_tokens_are_sorted_and_deduplicated() {
        assert_eq!(
            ips("10.0.0.9, 10.0.0.1-2,\n10.0.0.2 , 10.0.0.3,"),
            ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.9"]
        );
    }

    #[test]
    fn order_is_numeric_not_alphabetic() {
        assert_eq!(ips("10.0.0.10, 10.0.0.9"), ["10.0.0.9", "10.0.0.10"]);
    }

    #[test]
    fn errors_are_specific() {
        use RangeError::*;
        assert_eq!(TargetSet::parse(" , "), Err(Empty));
        assert_eq!(
            TargetSet::parse("10.0.0.256"),
            Err(InvalidAddress("10.0.0.256".into()))
        );
        assert_eq!(
            TargetSet::parse("10.0.0.1-300"),
            Err(InvalidAddress("10.0.0.1-300".into()))
        );
        assert_eq!(
            TargetSet::parse("10.0.0.0/33"),
            Err(InvalidCidr("10.0.0.0/33".into()))
        );
        assert_eq!(
            TargetSet::parse("10.0.0.9-1"),
            Err(Reversed("10.0.0.9-1".into()))
        );
        assert_eq!(TargetSet::parse("fe80::1"), Err(Ipv6("fe80::1".into())));
    }

    #[test]
    fn imports_list_with_comments() {
        let text = "# bureau\n192.0.2.10\n\n10.0.0.0/30  # labo\n192.0.2.20-25, 172.16.0.1\n";
        assert_eq!(
            import_list(text).unwrap(),
            "192.0.2.10, 10.0.0.0/30, 192.0.2.20-25, 172.16.0.1"
        );
        assert_eq!(
            import_list("\u{feff}192.0.2.10\r\n192.0.2.11\r\n").unwrap(),
            "192.0.2.10, 192.0.2.11"
        );
        assert_eq!(import_list("# rien\n"), Err(RangeError::Empty));
        assert!(import_list("bonjour").is_err());
    }

    #[test]
    fn intersects_with_a_network() {
        let set = TargetSet::parse("10.0.0.1-10.0.0.20, 10.0.1.5, 192.168.0.1").unwrap();
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            set.intersect(ip("10.0.0.10"), ip("10.0.1.255")),
            [
                (ip("10.0.0.10"), ip("10.0.0.20")),
                (ip("10.0.1.5"), ip("10.0.1.5"))
            ]
        );
        assert!(
            set.intersect(ip("172.16.0.0"), ip("172.16.0.255"))
                .is_empty()
        );
    }
}
