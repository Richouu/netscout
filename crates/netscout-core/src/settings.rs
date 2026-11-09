//! Réglages persistants, en TOML dans `~/.config/netscout/settings.toml`.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::scanner::{self, DEFAULT_TCP_PORTS, ScanConfig};
use crate::services::DEFAULT_SERVICE_PORTS;
use crate::store::{self, StoreError};
use crate::wol::DEFAULT_WOL_PORT;

pub const TIMEOUT_RANGE_MS: (u64, u64) = (100, 10_000);
pub const CONCURRENCY_RANGE: (usize, usize) = (1, 4096);
pub const MAX_ICMP_ATTEMPTS: u8 = 5;

/// Colonnes masquables du tableau (le statut et l'IP restent toujours visibles).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Column {
    Name,
    Mac,
    Vendor,
    Rtt,
    Detection,
    Services,
    Os,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub timeout_ms: u64,
    pub concurrency: usize,
    pub icmp_attempts: u8,
    /// Ports du repli TCP de détection de présence.
    pub tcp_ports: Vec<u16>,
    /// Ports testés pour les services ; vide pour ne pas les chercher.
    pub service_ports: Vec<u16>,
    pub resolve_names: bool,
    /// Devine le système des hôtes (connexions SSH, SMB, RDP et web vers chacun).
    pub detect_os: bool,
    /// Balayage ARP par le helper privilégié quand il est disponible.
    pub arp: bool,
    pub wol_port: u16,
    /// Adresse de diffusion du Wake-on-LAN ; absente : celle du réseau de l'hôte.
    pub wol_broadcast: Option<Ipv4Addr>,
    pub online_only: bool,
    pub hidden_columns: Vec<Column>,
    pub last_range: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            timeout_ms: u64::try_from(scanner::DEFAULT_TIMEOUT.as_millis()).unwrap_or(1000),
            concurrency: scanner::DEFAULT_CONCURRENCY,
            icmp_attempts: 2,
            tcp_ports: DEFAULT_TCP_PORTS.to_vec(),
            service_ports: DEFAULT_SERVICE_PORTS.to_vec(),
            resolve_names: true,
            detect_os: true,
            arp: true,
            wol_port: DEFAULT_WOL_PORT,
            wol_broadcast: None,
            online_only: true,
            hidden_columns: Vec::new(),
            last_range: None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SettingsError {
    #[error("le délai doit être compris entre {} et {} ms", TIMEOUT_RANGE_MS.0, TIMEOUT_RANGE_MS.1)]
    Timeout,
    #[error("la concurrence doit être comprise entre {} et {}", CONCURRENCY_RANGE.0, CONCURRENCY_RANGE.1)]
    Concurrency,
    #[error("le nombre de pings doit être compris entre 0 et {MAX_ICMP_ATTEMPTS}")]
    IcmpAttempts,
    #[error("« {0} » n'est pas un port valide")]
    Port(String),
    #[error("le port Wake-on-LAN ne peut pas être 0")]
    WolPort,
    #[error("« {0} » n'est pas une adresse IPv4")]
    Broadcast(String),
    #[error("il faut au moins un port pour le repli TCP ou des pings ICMP")]
    NoProbe,
}

impl Settings {
    /// Réglages enregistrés ; les valeurs par défaut si le fichier n'existe pas.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        match store::read_optional(path)? {
            Some(text) => toml::from_str(&text).map_err(|error| StoreError::format(path, error)),
            None => Ok(Self::default()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let text = toml::to_string(self).map_err(|error| StoreError::format(path, error))?;
        store::write_atomic(path, text.as_bytes())
    }

    pub fn validate(&self) -> Result<(), SettingsError> {
        if !(TIMEOUT_RANGE_MS.0..=TIMEOUT_RANGE_MS.1).contains(&self.timeout_ms) {
            return Err(SettingsError::Timeout);
        }
        if !(CONCURRENCY_RANGE.0..=CONCURRENCY_RANGE.1).contains(&self.concurrency) {
            return Err(SettingsError::Concurrency);
        }
        if self.icmp_attempts > MAX_ICMP_ATTEMPTS {
            return Err(SettingsError::IcmpAttempts);
        }
        if self.wol_port == 0 {
            return Err(SettingsError::WolPort);
        }
        if self.icmp_attempts == 0 && self.tcp_ports.is_empty() {
            return Err(SettingsError::NoProbe);
        }
        Ok(())
    }

    pub fn apply(&self, config: &mut ScanConfig) {
        config.timeout = Duration::from_millis(self.timeout_ms);
        config.concurrency = self.concurrency;
        config.icmp_attempts = self.icmp_attempts;
        config.tcp_ports.clone_from(&self.tcp_ports);
        config.service_ports.clone_from(&self.service_ports);
        config.resolve_names = self.resolve_names;
        config.detect_os = self.detect_os;
    }
}

/// Liste de ports saisie par l'utilisateur : « 22, 80 443 ». Doublons retirés, ordre conservé.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, SettingsError> {
    let mut ports = Vec::new();
    for part in text
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        let port: u16 = part
            .parse()
            .ok()
            .filter(|&port| port != 0)
            .ok_or_else(|| SettingsError::Port(part.to_owned()))?;
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    Ok(ports)
}

pub fn format_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Adresse de diffusion saisie ; vide pour l'automatique.
pub fn parse_broadcast(text: &str) -> Result<Option<Ipv4Addr>, SettingsError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| SettingsError::Broadcast(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::range::TargetSet;
    use crate::store::testing::TempDir;

    #[test]
    fn defaults_are_valid_and_round_trip() {
        let dir = TempDir::new("settings");
        let path = dir.0.join("settings.toml");
        assert_eq!(Settings::load(&path).unwrap(), Settings::default());
        let settings = Settings {
            timeout_ms: 500,
            hidden_columns: vec![Column::Detection],
            wol_broadcast: Some(Ipv4Addr::new(192, 168, 1, 255)),
            ..Settings::default()
        };
        settings.validate().unwrap();
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), settings);
    }

    #[test]
    fn partial_file_keeps_defaults() {
        let dir = TempDir::new("partial");
        let path = dir.0.join("settings.toml");
        std::fs::write(&path, "timeout_ms = 300\n").unwrap();
        let settings = Settings::load(&path).unwrap();
        assert_eq!(settings.timeout_ms, 300);
        assert_eq!(settings.concurrency, scanner::DEFAULT_CONCURRENCY);
    }

    #[test]
    fn broken_file_is_reported() {
        let dir = TempDir::new("broken");
        let path = dir.0.join("settings.toml");
        std::fs::write(&path, "timeout_ms = \"vite\"\n").unwrap();
        assert!(matches!(
            Settings::load(&path),
            Err(StoreError::Format { .. })
        ));
    }

    #[test]
    fn validation_rejects_out_of_range() {
        let settings = Settings {
            timeout_ms: 50,
            ..Settings::default()
        };
        assert_eq!(settings.validate(), Err(SettingsError::Timeout));
        let settings = Settings {
            icmp_attempts: 0,
            tcp_ports: Vec::new(),
            ..Settings::default()
        };
        assert_eq!(settings.validate(), Err(SettingsError::NoProbe));
    }

    #[test]
    fn ports_parse_flexibly() {
        assert_eq!(parse_ports("22, 80 443;80").unwrap(), [22, 80, 443]);
        assert_eq!(parse_ports("").unwrap(), Vec::<u16>::new());
        assert_eq!(
            parse_ports("22, http"),
            Err(SettingsError::Port("http".into()))
        );
        assert_eq!(parse_ports("0"), Err(SettingsError::Port("0".into())));
        assert_eq!(format_ports(&[22, 80]), "22, 80");
    }

    #[test]
    fn broadcast_is_optional() {
        assert_eq!(parse_broadcast(" "), Ok(None));
        assert_eq!(
            parse_broadcast("10.0.0.255"),
            Ok(Some(Ipv4Addr::new(10, 0, 0, 255)))
        );
        assert!(parse_broadcast("x").is_err());
    }

    #[test]
    fn apply_sets_scan_config() {
        let settings = Settings {
            timeout_ms: 400,
            service_ports: Vec::new(),
            ..Settings::default()
        };
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1").unwrap());
        settings.apply(&mut config);
        assert_eq!(config.timeout, Duration::from_millis(400));
        assert!(config.service_ports.is_empty());
    }
}
