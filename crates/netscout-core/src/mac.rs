//! Adresse MAC.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::i18n::trf;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{}", trf("« {} » n'est pas une adresse MAC valide", &[.0]))]
pub struct InvalidMac(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct MacAddr([u8; 6]);

impl MacAddr {
    pub const fn new(octets: [u8; 6]) -> Self {
        Self(octets)
    }

    /// Construit l'adresse depuis des octets bruts ; `None` si la longueur n'est pas 6.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; 6]>::try_from(bytes).ok().map(Self)
    }

    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    pub fn as_u64(&self) -> u64 {
        self.0.iter().fold(0, |acc, b| acc << 8 | u64::from(*b))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    /// Bit « administré localement » : typique des adresses aléatoires des téléphones.
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{g:02X}")
    }
}

impl FromStr for MacAddr {
    type Err = InvalidMac;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidMac(s.to_owned());
        let mut octets = [0u8; 6];
        let mut parts = s.split([':', '-']);
        for octet in &mut octets {
            let part = parts.next().ok_or_else(invalid)?;
            if part.len() != 2 {
                return Err(invalid());
            }
            *octet = u8::from_str_radix(part, 16).map_err(|_| invalid())?;
        }
        if parts.next().is_some() {
            return Err(invalid());
        }
        Ok(Self(octets))
    }
}

impl From<MacAddr> for String {
    fn from(mac: MacAddr) -> Self {
        mac.to_string()
    }
}

impl TryFrom<String> for MacAddr {
    type Error = InvalidMac;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats() {
        let mac: MacAddr = "aa-bb-cc-01:02:03".parse().unwrap();
        assert_eq!(mac.to_string(), "AA:BB:CC:01:02:03");
        assert_eq!(mac.as_u64(), 0xAABB_CC01_0203);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "aa:bb",
            "aa:bb:cc:dd:ee:ff:00",
            "zz:bb:cc:dd:ee:ff",
            "a:b:c:d:e:f",
        ] {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn detects_locally_administered() {
        assert!(MacAddr::new([0xDA, 0, 0, 0, 0, 1]).is_locally_administered());
        assert!(!MacAddr::new([0xD8, 0, 0, 0, 0, 1]).is_locally_administered());
    }

    #[test]
    fn from_slice_checks_length() {
        assert!(MacAddr::from_slice(&[1, 2, 3]).is_none());
        assert!(MacAddr::from_slice(&[1, 2, 3, 4, 5, 6]).is_some());
    }
}
