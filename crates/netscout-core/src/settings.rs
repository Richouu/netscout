//! Réglages persistants, en TOML dans `~/.config/netscout/settings.toml`.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::i18n::{self, Lang, tr, trf};
use crate::scanner::{self, DEFAULT_TCP_PORTS, ScanConfig};
use crate::services::{DEFAULT_SERVICE_PORTS, PREVIOUS_DEFAULT_SERVICE_PORTS};
use crate::store::{self, StoreError};
use crate::watch::{WatchError, WatchSettings};
use crate::wol::DEFAULT_WOL_PORT;

/// Communauté SNMP en lecture des imprimantes, sauf réglage contraire.
pub const DEFAULT_SNMP_COMMUNITY: &str = "public";

pub const TIMEOUT_RANGE_MS: (u64, u64) = (100, 10_000);
pub const CONCURRENCY_RANGE: (usize, usize) = (1, 4096);
pub const MAX_ICMP_ATTEMPTS: u8 = 5;
/// Niveaux de zoom de l'interface, en pourcentage.
pub const ZOOM_STEPS: [u16; 11] = [50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200];
/// Plages gardées dans « Scans récents ».
pub const RECENT_RANGES: usize = 10;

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

/// Langue choisie dans Réglages : celle du système, ou une langue imposée.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageChoice {
    System,
    Fr,
    En,
}

impl LanguageChoice {
    /// Dans l'ordre du choix proposé par la fenêtre.
    pub const ALL: [LanguageChoice; 3] = [Self::System, Self::Fr, Self::En];

    pub fn lang(self) -> Lang {
        match self {
            Self::System => i18n::system(),
            Self::Fr => Lang::Fr,
            Self::En => Lang::En,
        }
    }
}

/// Langue des réglages : une valeur inconnue (fichier retouché, version future) est ignorée
/// sans faire perdre les autres réglages.
fn lenient_language<'de, D>(deserializer: D) -> Result<Option<LanguageChoice>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<toml::Value>::deserialize(deserializer)?;
    Ok(value.and_then(|value| LanguageChoice::deserialize(value).ok()))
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
    /// IP publique dans la fiche du réseau : une requête DNS à OpenDNS, sur internet.
    pub public_ip: bool,
    /// Titre de la page des appareils web : une requête GET, sans identifiant.
    pub web_titles: bool,
    /// Communauté SNMP pour lire l'encre et le compteur des imprimantes, en lecture seule.
    pub snmp_community: String,
    pub wol_port: u16,
    /// Adresse de diffusion du Wake-on-LAN ; absente : celle du réseau de l'hôte.
    pub wol_broadcast: Option<Ipv4Addr>,
    pub online_only: bool,
    pub hidden_columns: Vec<Column>,
    pub last_range: Option<String>,
    /// Plages scannées, la plus récente en premier, sans doublon.
    pub recent_ranges: Vec<String>,
    /// Zoom de l'interface en pourcentage (voir `ZOOM_STEPS`).
    pub zoom_percent: u16,
    /// Barre de progression bleue en bas de la fenêtre, au-dessus de la barre d'état, plutôt
    /// que sous l'en-tête.
    pub progress_at_bottom: bool,
    /// Barre de gauche réduite à ses icônes.
    pub sidebar_reduced: bool,
    /// Cherche une fois par jour si une version plus récente est annoncée, sur internet.
    pub update_check: bool,
    /// Dernière version dont l'utilisateur a vu les nouveautés.
    pub seen_version: Option<String>,
    /// Langue choisie dans Réglages ; absente tant que l'utilisateur n'a rien choisi.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lenient_language"
    )]
    pub language: Option<LanguageChoice>,
    /// Surveillance des arrivées et départs.
    pub watch: WatchSettings,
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
            public_ip: false,
            web_titles: true,
            snmp_community: DEFAULT_SNMP_COMMUNITY.to_owned(),
            wol_port: DEFAULT_WOL_PORT,
            wol_broadcast: None,
            online_only: true,
            hidden_columns: Vec::new(),
            last_range: None,
            recent_ranges: Vec::new(),
            zoom_percent: 100,
            progress_at_bottom: false,
            sidebar_reduced: false,
            update_check: true,
            seen_version: None,
            language: None,
            watch: WatchSettings::default(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SettingsError {
    #[error(
        "{}",
        trf(
            "le délai doit être compris entre {} et {} ms",
            &[&TIMEOUT_RANGE_MS.0, &TIMEOUT_RANGE_MS.1]
        )
    )]
    Timeout,
    #[error(
        "{}",
        trf(
            "la concurrence doit être comprise entre {} et {}",
            &[&CONCURRENCY_RANGE.0, &CONCURRENCY_RANGE.1]
        )
    )]
    Concurrency,
    #[error(
        "{}",
        trf("le nombre de pings doit être compris entre 0 et {}", &[&MAX_ICMP_ATTEMPTS])
    )]
    IcmpAttempts,
    #[error("{}", trf("« {} » n'est pas un port valide", &[.0]))]
    Port(String),
    #[error("{}", tr("le port Wake-on-LAN ne peut pas être 0"))]
    WolPort,
    #[error("{}", trf("« {} » n'est pas une adresse IPv4", &[.0]))]
    Broadcast(String),
    #[error(
        "{}",
        tr("la communauté SNMP doit faire 1 à 64 caractères ASCII visibles")
    )]
    Community,
    #[error(
        "{}",
        tr("il faut au moins un port pour le repli TCP ou des pings ICMP")
    )]
    NoProbe,
    #[error(transparent)]
    Watch(#[from] WatchError),
}

impl Settings {
    /// Langue de l'interface : celle choisie dans Réglages, sinon celle de l'installation,
    /// sinon celle du système.
    pub fn ui_language(&self) -> Lang {
        self.ui_language_with(i18n::installed())
    }

    /// Comme [`Settings::ui_language`], avec la langue de l'installation `installed`.
    pub fn ui_language_with(&self, installed: Option<Lang>) -> Lang {
        match self.language {
            Some(choice) => choice.lang(),
            None => installed.unwrap_or_else(i18n::system),
        }
    }

    /// Choix montré dans Réglages : celui de l'utilisateur, sinon la langue de l'installation.
    pub fn language_shown_with(&self, installed: Option<Lang>) -> LanguageChoice {
        self.language.unwrap_or(match installed {
            Some(Lang::Fr) => LanguageChoice::Fr,
            Some(Lang::En) => LanguageChoice::En,
            None => LanguageChoice::System,
        })
    }

    /// Réglages enregistrés ; les valeurs par défaut si le fichier n'existe pas.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        match store::read_optional(path)? {
            Some(text) => {
                let mut settings: Self =
                    toml::from_str(&text).map_err(|error| StoreError::format(path, error))?;
                if settings.service_ports == PREVIOUS_DEFAULT_SERVICE_PORTS {
                    settings.service_ports = DEFAULT_SERVICE_PORTS.to_vec();
                }
                settings.watch.upgrade();
                Ok(settings)
            }
            None => Ok(Self::default()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let text = toml::to_string(self).map_err(|error| StoreError::format(path, error))?;
        store::write_atomic(path, text.as_bytes())
    }

    /// Vérification automatique enregistrée ; `None` sans fichier, faux s'il est illisible.
    pub fn stored_update_check(path: &Path) -> Option<bool> {
        match store::read_optional(path) {
            Ok(None) => None,
            _ => Some(Self::load(path).is_ok_and(|settings| settings.update_check)),
        }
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
        self.watch.validate()?;
        Ok(())
    }

    /// Retient une plage scannée : en tête des récentes, et comme dernière plage saisie.
    /// Renvoie `false` si rien n'a changé.
    pub fn remember_range(&mut self, text: &str) -> bool {
        let text = text.trim();
        if text.is_empty() {
            return false;
        }
        let before = (self.last_range.clone(), self.recent_ranges.clone());
        self.recent_ranges.retain(|range| range != text);
        self.recent_ranges.insert(0, text.to_owned());
        self.recent_ranges.truncate(RECENT_RANGES);
        self.last_range = Some(text.to_owned());
        before != (self.last_range.clone(), self.recent_ranges.clone())
    }

    /// Zoom enregistré, ramené au niveau autorisé le plus proche (fichier modifié à la main).
    pub fn zoom(&self) -> u16 {
        nearest_zoom(self.zoom_percent)
    }

    pub fn apply(&self, config: &mut ScanConfig) {
        config.timeout = Duration::from_millis(self.timeout_ms);
        config.concurrency = self.concurrency;
        config.icmp_attempts = self.icmp_attempts;
        config.tcp_ports.clone_from(&self.tcp_ports);
        config.service_ports.clone_from(&self.service_ports);
        config.resolve_names = self.resolve_names;
        config.web_titles = self.web_titles;
        config.detect_os = self.detect_os;
    }
}

/// Niveau autorisé le plus proche de `percent`.
pub fn nearest_zoom(percent: u16) -> u16 {
    ZOOM_STEPS
        .iter()
        .copied()
        .min_by_key(|step| step.abs_diff(percent))
        .unwrap_or(100)
}

/// Niveau de zoom suivant (`bigger`) ou précédent ; reste au bout de l'échelle.
pub fn zoom_step(percent: u16, bigger: bool) -> u16 {
    let current = nearest_zoom(percent);
    let next = if bigger {
        ZOOM_STEPS.iter().copied().find(|&step| step > current)
    } else {
        ZOOM_STEPS
            .iter()
            .rev()
            .copied()
            .find(|&step| step < current)
    };
    next.unwrap_or(current)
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

/// Communauté SNMP saisie ; vide pour `public`.
pub fn parse_community(text: &str) -> Result<String, SettingsError> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(DEFAULT_SNMP_COMMUNITY.to_owned());
    }
    if text.len() > 64 || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(SettingsError::Community);
    }
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::range::TargetSet;
    use crate::store::testing::TempDir;

    #[test]
    fn community_is_checked() {
        assert_eq!(parse_community("  ").unwrap(), "public");
        assert_eq!(parse_community(" atelier ").unwrap(), "atelier");
        assert!(parse_community("avec espace").is_err());
        assert!(parse_community(&"x".repeat(65)).is_err());
        assert!(parse_community("é").is_err());
    }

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
        assert_eq!(settings.watch, WatchSettings::default());
        assert!(
            !settings.progress_at_bottom,
            "barre de progression en haut par défaut"
        );
    }

    #[test]
    fn language_choice_is_kept_and_an_unknown_one_is_ignored() {
        let dir = TempDir::new("language");
        let path = dir.0.join("settings.toml");
        assert_eq!(Settings::default().language, None);
        for choice in LanguageChoice::ALL {
            let settings = Settings {
                language: Some(choice),
                ..Settings::default()
            };
            settings.save(&path).unwrap();
            assert_eq!(Settings::load(&path).unwrap().language, Some(choice));
        }
        std::fs::write(&path, "language = \"en\"\nzoom_percent = 125\n").unwrap();
        let settings = Settings::load(&path).unwrap();
        assert_eq!(settings.language, Some(LanguageChoice::En));
        assert_eq!(settings.ui_language(), Lang::En);
        for unknown in ["\"de\"", "3", "[\"fr\"]"] {
            std::fs::write(&path, format!("language = {unknown}\nzoom_percent = 125\n")).unwrap();
            let settings = Settings::load(&path).unwrap();
            assert_eq!(settings.language, None, "{unknown}");
            assert_eq!(settings.zoom_percent, 125, "{unknown}");
        }
    }

    #[test]
    fn a_choice_in_settings_beats_the_installer_language() {
        let mut settings = Settings::default();
        assert_eq!(settings.ui_language_with(Some(Lang::En)), Lang::En);
        assert_eq!(settings.ui_language_with(Some(Lang::Fr)), Lang::Fr);
        assert_eq!(
            settings.language_shown_with(Some(Lang::En)),
            LanguageChoice::En
        );
        assert_eq!(settings.language_shown_with(None), LanguageChoice::System);
        settings.language = Some(LanguageChoice::Fr);
        assert_eq!(settings.ui_language_with(Some(Lang::En)), Lang::Fr);
        settings.language = Some(LanguageChoice::System);
        assert_eq!(
            settings.language_shown_with(Some(Lang::En)),
            LanguageChoice::System,
            "« langue du système » choisie dans Réglages l'emporte aussi"
        );
    }

    #[test]
    fn progress_bar_position_is_kept() {
        let dir = TempDir::new("progress");
        let path = dir.0.join("settings.toml");
        let settings = Settings {
            progress_at_bottom: true,
            ..Settings::default()
        };
        settings.save(&path).unwrap();
        assert!(Settings::load(&path).unwrap().progress_at_bottom);
    }

    #[test]
    fn watch_section_round_trips_and_is_validated() {
        use crate::watch::WatchMode;
        let dir = TempDir::new("watch");
        let path = dir.0.join("settings.toml");
        std::fs::write(&path, "[watch]\nmode = \"discreet\"\nsound = true\n").unwrap();
        let mut settings = Settings::load(&path).unwrap();
        assert_eq!(settings.watch.mode, WatchMode::Discreet);
        assert!(settings.watch.sound && settings.watch.notify);
        assert_eq!(settings.watch.grace_secs, 10);
        std::fs::write(&path, "[watch]\ngrace_secs = 300\n").unwrap();
        assert_eq!(Settings::load(&path).unwrap().watch.grace_secs, 10);
        settings.watch.grace_secs = 5;
        assert_eq!(
            settings.validate(),
            Err(SettingsError::Watch(WatchError::Grace))
        );
        settings.watch.grace_secs = 900;
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap(), settings);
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
    fn recent_ranges_are_deduplicated_and_bounded() {
        let mut settings = Settings::default();
        assert!(settings.remember_range(" 192.168.1.0/24 "));
        assert!(settings.remember_range("10.0.0.1-50"));
        assert!(settings.remember_range("192.168.1.0/24"));
        assert_eq!(settings.recent_ranges, ["192.168.1.0/24", "10.0.0.1-50"]);
        assert_eq!(settings.last_range.as_deref(), Some("192.168.1.0/24"));
        assert!(!settings.remember_range("192.168.1.0/24"));
        assert!(!settings.remember_range("   "));
        for i in 0..20 {
            settings.remember_range(&format!("10.0.{i}.0/24"));
        }
        assert_eq!(settings.recent_ranges.len(), RECENT_RANGES);
        assert_eq!(settings.recent_ranges[0], "10.0.19.0/24");
    }

    #[test]
    fn previous_default_ports_gain_the_nas_ports() {
        let dir = TempDir::new("ports");
        let path = dir.0.join("settings.toml");
        let old = Settings {
            service_ports: PREVIOUS_DEFAULT_SERVICE_PORTS.to_vec(),
            ..Settings::default()
        };
        old.save(&path).unwrap();
        assert_eq!(
            Settings::load(&path).unwrap().service_ports,
            DEFAULT_SERVICE_PORTS
        );
        // Liste choisie par l'utilisateur : gardée telle quelle.
        let custom = Settings {
            service_ports: vec![22, 80],
            ..Settings::default()
        };
        custom.save(&path).unwrap();
        assert_eq!(Settings::load(&path).unwrap().service_ports, [22, 80]);
    }

    #[test]
    fn zoom_moves_along_the_steps() {
        assert_eq!(zoom_step(100, true), 110);
        assert_eq!(zoom_step(100, false), 90);
        assert_eq!(zoom_step(200, true), 200);
        assert_eq!(zoom_step(50, false), 50);
        // Valeur hors échelle, écrite à la main : ramenée au plus proche avant d'avancer.
        assert_eq!(zoom_step(118, true), 150);
        let settings = Settings {
            zoom_percent: 999,
            ..Settings::default()
        };
        assert_eq!(settings.zoom(), 200);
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
