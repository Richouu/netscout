//! Surveillance du réseau : arrivées, départs et changements d'IP des appareils.

pub mod background;
pub mod files;
mod instability;
pub mod notify;
mod runner;
pub mod summary;
pub mod system;
mod tracker;

pub use files::{WatchFiles, is_running, journal_file, read_journal};
pub use instability::{Instability, MICRO_OUTAGE_MAX};
pub use runner::{Sources, WatchSetup, WatchUpdate, describe_slow_pass, run};
pub use tracker::{Answers, Change, ChangeKind, Sighting, Tracker};

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::host::{Detection, HostRecord, HostStatus};
use crate::i18n::{self, tr, trf};
use crate::iface::{NetInterface, is_local_address};
use crate::range::RangeError;
use crate::scanner::ScanError;
use crate::store::StoreError;

/// Intervalle autorisé pour le mode personnalisé, en secondes.
pub const CUSTOM_INTERVAL_RANGE_SECS: (u64, u64) = (5, 3600);
/// Délai autorisé avant de déclarer un appareil hors ligne, en secondes.
pub const GRACE_RANGE_SECS: (u64, u64) = (10, 86_400);
/// Un appareil doit manquer au moins ce nombre de relevés de suite (sondes de suivi, ou
/// passages sans elles) avant d'être déclaré parti : une seule réponse perdue ne suffit pas.
pub const MISSED_PASSES_BEFORE_LEAVING: u32 = 2;
/// Version des réglages de la surveillance : 0 avant la 0.7.0 (délai par défaut de 5 min,
/// sonde toutes les 10 s), 1 depuis (10 s, sonde toutes les 5 s).
pub const WATCH_SETTINGS_VERSION: u32 = 1;
/// Relecture de la table des voisins entre deux passages : passive, aucun paquet émis.
pub const NEIGHBOR_POLL: Duration = Duration::from_secs(5);
/// Intervalle autorisé pour la sonde de suivi des appareils présents, en secondes.
pub const FOLLOWUP_RANGE_SECS: (u64, u64) = (5, 60);
/// Nombre de micro-coupures qui rend un appareil instable, bornes comprises.
pub const UNSTABLE_OUTAGES_RANGE: (u32, u32) = (2, 20);
/// Fenêtre dans laquelle ces micro-coupures sont comptées, en minutes.
pub const UNSTABLE_WINDOW_RANGE_MINS: (u64, u64) = (5, 60);

/// Fréquence des passages de la surveillance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchMode {
    Fast,
    #[default]
    Normal,
    Discreet,
    Custom,
}

impl WatchMode {
    pub const ALL: [Self; 4] = [Self::Fast, Self::Normal, Self::Discreet, Self::Custom];

    /// Intervalle prédéfini du mode ; `None` pour le mode personnalisé.
    pub const fn preset(self) -> Option<Duration> {
        match self {
            Self::Fast => Some(Duration::from_secs(10)),
            Self::Normal => Some(Duration::from_secs(60)),
            Self::Discreet => Some(Duration::from_secs(300)),
            Self::Custom => None,
        }
    }

    /// Nom du mode, tel qu'il s'écrit dans la ligne de commande.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fast => "rapide",
            Self::Normal => "normal",
            Self::Discreet => "discret",
            Self::Custom => "personnalise",
        }
    }

    /// Nom anglais du mode, accepté aussi par la ligne de commande.
    pub const fn english_name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Normal => "normal",
            Self::Discreet => "low-traffic",
            Self::Custom => "custom",
        }
    }

    /// Nom du mode dans la langue de l'interface.
    pub fn local_name(self) -> &'static str {
        match i18n::current() {
            i18n::Lang::Fr => self.name(),
            i18n::Lang::En => self.english_name(),
        }
    }

    /// Explication en mots simples, pour la ligne de commande (la fenêtre a les siennes, traduites).
    pub fn explanation(self) -> &'static str {
        match self {
            Self::Fast => tr(
                "toutes les 10 s : les arrivées apparaissent presque tout de suite, \
                 un peu plus de trafic (254 petits paquets toutes les 10 s sur un réseau domestique)",
            ),
            Self::Normal => tr("toutes les minutes : bon équilibre pour un usage courant"),
            Self::Discreet => tr(
                "toutes les 5 min : très peu de trafic, une arrivée peut mettre \
                 jusqu'à 5 minutes à s'afficher",
            ),
            Self::Custom => tr("intervalle choisi, de 5 s à 1 h"),
        }
    }
}

impl FromStr for WatchMode {
    type Err = WatchError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_lowercase();
        Self::ALL
            .into_iter()
            .find(|mode| {
                mode.name() == text
                    || mode.english_name() == text
                    || (*mode == Self::Custom && text == "personnalisé")
            })
            .ok_or(WatchError::Mode(text))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WatchError {
    #[error(
        "{}",
        trf(
            "« {} » n'est pas un mode de surveillance (rapide, normal, discret ou personnalise)",
            &[.0]
        )
    )]
    Mode(String),
    #[error(
        "{}",
        trf(
            "l'intervalle doit être compris entre {} s et {} s",
            &[&CUSTOM_INTERVAL_RANGE_SECS.0, &CUSTOM_INTERVAL_RANGE_SECS.1]
        )
    )]
    Interval,
    #[error(
        "{}",
        trf(
            "le délai avant déconnexion doit être compris entre {} s et {} h",
            &[&GRACE_RANGE_SECS.0, &(GRACE_RANGE_SECS.1 / 3600)]
        )
    )]
    Grace,
    #[error(
        "{}",
        trf(
            "la sonde de suivi doit avoir lieu toutes les {} à {} s",
            &[&FOLLOWUP_RANGE_SECS.0, &FOLLOWUP_RANGE_SECS.1]
        )
    )]
    Followup,
    #[error(
        "{}",
        trf(
            "le seuil d'instabilité doit être de {} à {} micro-coupures",
            &[&UNSTABLE_OUTAGES_RANGE.0, &UNSTABLE_OUTAGES_RANGE.1]
        )
    )]
    UnstableOutages,
    #[error(
        "{}",
        trf(
            "la fenêtre d'instabilité doit être de {} à {} min",
            &[&UNSTABLE_WINDOW_RANGE_MINS.0, &UNSTABLE_WINDOW_RANGE_MINS.1]
        )
    )]
    UnstableWindow,
}

/// Erreur qui empêche la surveillance de démarrer ou de continuer.
#[derive(Debug, Error)]
pub enum RunError {
    #[error(
        "{}",
        tr("une surveillance est déjà en cours (fenêtre de NetScout ou tâche de fond)")
    )]
    AlreadyRunning,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Scan(#[from] ScanError),
    #[error(transparent)]
    Range(#[from] RangeError),
    #[error("{}", tr("aucune interface active : indiquez la plage à surveiller"))]
    NoNetwork,
    #[error(
        "{}",
        trf(
            "{} adresses : la surveillance est limitée à {} adresses (un réseau local en /20)",
            &[.0, &system::MAX_WATCHED_ADDRESSES]
        )
    )]
    TooLarge(u64),
}

/// Une ligne du journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Millisecondes depuis l'époque Unix.
    pub at_ms: u64,
    #[serde(flatten)]
    pub event: Event,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// Début de la surveillance : inventaire silencieux des appareils déjà là.
    Started {
        network: String,
        present: usize,
    },
    Stopped,
    /// `unknown` : jamais vu, ni par la surveillance, ni dans les favoris, ni dans l'historique.
    Arrived {
        device: Sighting,
        unknown: bool,
    },
    Left {
        device: Sighting,
        absent_secs: u64,
    },
    IpChanged {
        device: Sighting,
        previous: Ipv4Addr,
    },
    /// `outages` micro-coupures dans les `window_secs` dernières secondes. `quality` : sondes
    /// de suivi de la fenêtre (absente dans les journaux d'avant la 0.7.0).
    Unstable {
        device: Sighting,
        outages: u32,
        window_secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quality: Option<LinkQuality>,
    },
}

/// Pertes et latence d'un appareil, d'après les sondes de suivi d'une fenêtre.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkQuality {
    /// Sondes de suivi envoyées à l'appareil.
    pub probes: u32,
    /// Sondes restées sans réponse, ni au ping ni à l'ARP.
    pub lost: u32,
    /// Temps de réponse à la sonde (ping, sinon TCP), en microsecondes ; absent si l'appareil
    /// n'a répondu qu'à l'ARP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_avg_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_max_us: Option<u64>,
}

impl LinkQuality {
    /// « pertes 4/60 (7 %), réponse en 12,3 ms en moyenne, 80,1 ms au plus »
    pub fn describe(&self) -> String {
        let percent = if self.probes == 0 {
            0
        } else {
            (u64::from(self.lost) * 100 + u64::from(self.probes) / 2) / u64::from(self.probes)
        };
        let mut text = trf("pertes {}/{} ({} %)", &[&self.lost, &self.probes, &percent]);
        if let (Some(avg), Some(max)) = (self.rtt_avg_us, self.rtt_max_us) {
            let ms = |us: u64| {
                if us < 100 {
                    tr("moins de 0,1").to_owned()
                } else {
                    i18n::decimal(&format!("{:.1}", us as f64 / 1000.0))
                }
            };
            text.push_str(&trf(
                ", réponse en {} ms en moyenne, {} ms au plus",
                &[&ms(avg), &ms(max)],
            ));
        }
        text
    }
}

impl Event {
    /// Phrase du journal et des notifications.
    pub fn describe(&self) -> String {
        match self {
            Self::Started { network, present } => i18n::pluralf(
                *present as u64,
                "Surveillance de {1} démarrée : {0} appareil présent",
                "Surveillance de {1} démarrée : {0} appareils présents",
                &[network],
            ),
            Self::Stopped => tr("Surveillance arrêtée").to_owned(),
            Self::Arrived {
                device,
                unknown: true,
            } => trf("Arrivée d'un appareil jamais vu : {}", &[&device.label()]),
            Self::Arrived { device, .. } => trf("Arrivée : {}", &[&device.label()]),
            Self::Left {
                device,
                absent_secs,
            } => trf(
                "Hors-ligne : {}, plus de réponse depuis {}",
                &[
                    &device.label(),
                    &format_duration(Duration::from_secs(*absent_secs)),
                ],
            ),
            Self::IpChanged { device, previous } => trf(
                "Changement d'IP : {}, {} → {}",
                &[&device.label(), previous, &device.ip],
            ),
            Self::Unstable {
                device,
                outages,
                window_secs,
                quality,
            } => trf(
                "Appareil instable : {}, {} micro-coupures en {}{}",
                &[
                    &device.label(),
                    outages,
                    &format_duration(Duration::from_secs(*window_secs)),
                    &quality
                        .map(|quality| format!(" ; {}", quality.describe()))
                        .unwrap_or_default(),
                ],
            ),
        }
    }
}

/// Exemples de durées donnés dans les messages d'erreur.
pub const DURATION_EXAMPLES: &str = "90, 90 s, 2 min, 2 min 30, 1 h";

/// Durée saisie, partout la même règle : « 90 », « 90 s », « 2 min », « 2 min 30 », « 2m30s »,
/// « 1 h », « 1 h 05 ». Un nombre seul compte en secondes ; après une unité, il compte dans
/// l'unité suivante (« 2 min 30 » : 30 s ; « 1 h 05 » : 5 min). Après une unité plus grande,
/// un nombre dépasse au plus 59 (« 2 min 90 » est refusé). Relit aussi ce qu'affiche
/// [`format_duration`] pour une durée entière.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let invalid = || {
        trf(
            "« {} » n'est pas une durée (exemples : {})",
            &[&text, &DURATION_EXAMPLES],
        )
    };
    let lower = text.to_lowercase();
    let mut rest = lower.as_str();
    if rest.is_empty() {
        return Err(invalid());
    }
    let mut total: u64 = 0;
    let mut previous: Option<u64> = None;
    while !rest.is_empty() {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let number: u64 = rest[..digits].parse().map_err(|_| invalid())?;
        rest = rest[digits..].trim_start();
        let letters = rest
            .find(|c: char| !c.is_alphabetic())
            .unwrap_or(rest.len());
        let factor = match (&rest[..letters], previous) {
            ("", None) => 1,
            ("", Some(3600)) => 60,
            ("", Some(60)) => 1,
            ("s" | "sec" | "secs" | "seconde" | "secondes" | "second" | "seconds", _) => 1,
            ("m" | "mn" | "min" | "mins" | "minute" | "minutes", _) => 60,
            ("h" | "heure" | "heures" | "hour" | "hours", _) => 3600,
            _ => return Err(invalid()),
        };
        if previous.is_some_and(|previous| factor >= previous || number > 59) {
            return Err(invalid());
        }
        total = number
            .checked_mul(factor)
            .and_then(|part| total.checked_add(part))
            .ok_or_else(invalid)?;
        previous = Some(factor);
        rest = rest[letters..].trim_start();
    }
    Ok(Duration::from_secs(total))
}

/// Ce que coûte une sonde de suivi : un ping par appareil (cet ordinateur exclu), puis une
/// requête ARP pour chacun de ceux qui ignorent le ping, en mode ARP seulement ; sans lui, la
/// table des voisins est relue sans émettre de paquet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FollowupLoad {
    pub devices: usize,
    pub ping_silent: usize,
    pub arp: bool,
}

impl FollowupLoad {
    /// D'après un scan : les appareils en ligne sauf cet ordinateur ; ceux que le ping n'a pas
    /// trouvés l'ignorent.
    pub fn from_scan<'a>(
        hosts: impl IntoIterator<Item = &'a HostRecord>,
        interfaces: &[NetInterface],
        arp: bool,
    ) -> Self {
        let mut load = Self {
            arp,
            ..Self::default()
        };
        for host in hosts {
            if host.status != HostStatus::Online || is_local_address(interfaces, host.ip) {
                continue;
            }
            load.devices += 1;
            if host.detection != Some(Detection::Icmp) {
                load.ping_silent += 1;
            }
        }
        load
    }

    /// Paquets émis à chaque sonde.
    pub fn packets(&self) -> usize {
        let arp = if self.arp { self.ping_silent } else { 0 };
        self.devices + arp.min(self.devices)
    }
}

/// Trafic de la sonde de suivi : « environ 2 paquets par seconde pour 20 appareils », suivi de
/// « , dont 4 qui ignorent le ping (ping puis ARP) » quand des requêtes ARP s'y ajoutent.
pub fn describe_followup_traffic(load: FollowupLoad, every: Duration) -> String {
    let rate = load.packets() as f64 / every.as_secs_f64().max(1.0);
    let shown = if rate >= 1.0 || rate == 0.0 {
        format!("{rate:.0}")
    } else {
        i18n::decimal(&format!("{rate:.1}"))
    };
    let devices = load.devices;
    let packets = if rate >= 1.5 {
        trf("environ {} paquets par seconde", &[&shown])
    } else {
        trf("environ {} paquet par seconde", &[&shown])
    };
    let mut text = i18n::pluralf(
        devices as u64,
        "{1} pour {0} appareil",
        "{1} pour {0} appareils",
        &[&packets],
    );
    let silent = load.ping_silent.min(devices);
    if load.arp && silent > 0 {
        text.push_str(&i18n::plural(
            silent as u64,
            ", dont {} qui ignore le ping (ping puis ARP)",
            ", dont {} qui ignorent le ping (ping puis ARP)",
        ));
    }
    text
}

/// Durée lisible, arrondie : « 5,1 s » (une décimale sous 10 s), « 45 s », « 5 min », « 1 h »,
/// « 1 h 05 ».
pub fn format_duration(duration: Duration) -> String {
    let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    let tenths = millis.saturating_add(50) / 100;
    if tenths < 100 {
        return match tenths % 10 {
            0 => format!("{} s", tenths / 10),
            decimal => i18n::decimal(&format!("{}.{decimal} s", tenths / 10)),
        };
    }
    let secs = millis.saturating_add(500) / 1000;
    match secs {
        0..60 => format!("{secs} s"),
        60..3600 if secs.is_multiple_of(60) => format!("{} min", secs / 60),
        60..3600 => format!("{} min {:02} s", secs / 60, secs % 60),
        _ => match (secs + 30) / 60 {
            mins if mins.is_multiple_of(60) => format!("{} h", mins / 60),
            mins => format!("{} h {:02}", mins / 60, mins % 60),
        },
    }
}

/// Réglages de la surveillance, section `[watch]` de `settings.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchSettings {
    pub mode: WatchMode,
    /// Intervalle du mode personnalisé, en secondes.
    pub custom_interval_secs: u64,
    /// Absence au-delà de laquelle un appareil est déclaré hors ligne, en secondes.
    pub grace_secs: u64,
    /// Notification du bureau pour chaque événement ; le journal reçoit toujours sa ligne.
    pub notify: bool,
    /// Ne notifie que les appareils jamais vus (surveillance, favoris et historique).
    pub unknown_only: bool,
    /// Son avec la notification.
    pub sound: bool,
    /// Détection des appareils instables (micro-coupures), avec sa sonde de suivi.
    pub instability: bool,
    /// Sonde de suivi des appareils présents : un ping, puis une requête ARP s'il reste sans
    /// réponse, toutes les `followup_secs` secondes.
    pub followup_secs: u64,
    /// Micro-coupures qui rendent un appareil instable…
    pub unstable_outages: u32,
    /// … dans cette fenêtre, en minutes ; l'alerte n'est relancée qu'après autant de temps
    /// sans coupure.
    pub unstable_window_mins: u64,
    /// `WATCH_SETTINGS_VERSION` à l'enregistrement ; absent (0) dans un fichier d'avant la 0.7.0.
    #[serde(default)]
    pub version: u32,
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            mode: WatchMode::Normal,
            custom_interval_secs: 30,
            grace_secs: 10,
            notify: true,
            unknown_only: false,
            sound: false,
            instability: true,
            followup_secs: 5,
            unstable_outages: 3,
            unstable_window_mins: 10,
            version: WATCH_SETTINGS_VERSION,
        }
    }
}

impl WatchSettings {
    /// Réglages d'avant la 0.7.0 : les anciens défauts (5 min, sonde toutes les 10 s) deviennent
    /// les nouveaux (10 s, 5 s). Une valeur choisie autrement est gardée telle quelle.
    pub fn upgrade(&mut self) {
        if self.version >= WATCH_SETTINGS_VERSION {
            return;
        }
        if self.grace_secs == 300 {
            self.grace_secs = 10;
        }
        if self.followup_secs == 10 {
            self.followup_secs = 5;
        }
        self.version = WATCH_SETTINGS_VERSION;
    }

    pub fn validate(&self) -> Result<(), WatchError> {
        if !(CUSTOM_INTERVAL_RANGE_SECS.0..=CUSTOM_INTERVAL_RANGE_SECS.1)
            .contains(&self.custom_interval_secs)
        {
            return Err(WatchError::Interval);
        }
        if !(GRACE_RANGE_SECS.0..=GRACE_RANGE_SECS.1).contains(&self.grace_secs) {
            return Err(WatchError::Grace);
        }
        if !(FOLLOWUP_RANGE_SECS.0..=FOLLOWUP_RANGE_SECS.1).contains(&self.followup_secs) {
            return Err(WatchError::Followup);
        }
        if !(UNSTABLE_OUTAGES_RANGE.0..=UNSTABLE_OUTAGES_RANGE.1).contains(&self.unstable_outages) {
            return Err(WatchError::UnstableOutages);
        }
        if !(UNSTABLE_WINDOW_RANGE_MINS.0..=UNSTABLE_WINDOW_RANGE_MINS.1)
            .contains(&self.unstable_window_mins)
        {
            return Err(WatchError::UnstableWindow);
        }
        Ok(())
    }

    /// Intervalle de la sonde de suivi, ramené dans ses bornes ; `None` si la détection des
    /// appareils instables est coupée.
    pub fn followup(&self) -> Option<Duration> {
        self.instability.then(|| {
            Duration::from_secs(
                self.followup_secs
                    .clamp(FOLLOWUP_RANGE_SECS.0, FOLLOWUP_RANGE_SECS.1),
            )
        })
    }

    /// Seuil d'instabilité, ramené dans ses bornes.
    pub fn unstable_outages(&self) -> u32 {
        self.unstable_outages
            .clamp(UNSTABLE_OUTAGES_RANGE.0, UNSTABLE_OUTAGES_RANGE.1)
    }

    /// Fenêtre d'instabilité, ramenée dans ses bornes.
    pub fn unstable_window(&self) -> Duration {
        Duration::from_secs(
            self.unstable_window_mins
                .clamp(UNSTABLE_WINDOW_RANGE_MINS.0, UNSTABLE_WINDOW_RANGE_MINS.1)
                * 60,
        )
    }

    /// Temps entre deux passages ; un intervalle écrit à la main hors limites y est ramené.
    pub fn interval(&self) -> Duration {
        self.mode.preset().unwrap_or_else(|| {
            Duration::from_secs(
                self.custom_interval_secs
                    .clamp(CUSTOM_INTERVAL_RANGE_SECS.0, CUSTOM_INTERVAL_RANGE_SECS.1),
            )
        })
    }

    /// Temps entre deux relevés de présence : la sonde de suivi, ou les passages sans elle.
    pub fn presence_check(&self) -> Duration {
        self.followup().unwrap_or_else(|| self.interval())
    }

    /// Délai réellement appliqué : jamais moins de deux relevés de présence, sinon un appareil
    /// présent pourrait être déclaré parti pour une seule réponse perdue.
    pub fn grace(&self) -> Duration {
        let chosen = Duration::from_secs(
            self.grace_secs
                .clamp(GRACE_RANGE_SECS.0, GRACE_RANGE_SECS.1),
        );
        chosen.max(self.presence_check() * MISSED_PASSES_BEFORE_LEAVING)
    }

    /// Le délai choisi est plus court que deux relevés et a été allongé.
    pub fn grace_raised(&self) -> bool {
        self.grace() > Duration::from_secs(self.grace_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_normal_mode_and_ten_seconds() {
        let settings = WatchSettings::default();
        settings.validate().unwrap();
        assert_eq!(settings.interval(), Duration::from_secs(60));
        assert_eq!(settings.grace(), Duration::from_secs(10));
        assert!(!settings.grace_raised());
        assert!(settings.notify);
        assert!(!settings.unknown_only && !settings.sound);
    }

    #[test]
    fn instability_is_on_by_default_with_three_outages_in_ten_minutes() {
        let mut settings = WatchSettings::default();
        assert_eq!(settings.followup(), Some(Duration::from_secs(5)));
        assert_eq!(settings.unstable_outages(), 3);
        assert_eq!(settings.unstable_window(), Duration::from_secs(600));
        settings.instability = false;
        assert_eq!(settings.followup(), None);
        settings.followup_secs = 2;
        assert_eq!(settings.validate(), Err(WatchError::Followup));
        settings.followup_secs = 30;
        settings.unstable_outages = 1;
        assert_eq!(settings.validate(), Err(WatchError::UnstableOutages));
        settings.unstable_outages = 5;
        settings.unstable_window_mins = 120;
        assert_eq!(settings.validate(), Err(WatchError::UnstableWindow));
        assert_eq!(settings.unstable_window(), Duration::from_secs(3600));
        settings.unstable_window_mins = 15;
        settings.validate().unwrap();
    }

    #[test]
    fn grace_covers_at_least_two_presence_checks() {
        // Avec la sonde de suivi : deux sondes.
        let settings = WatchSettings {
            mode: WatchMode::Discreet,
            followup_secs: 30,
            ..WatchSettings::default()
        };
        assert_eq!(settings.grace(), Duration::from_secs(60));
        assert!(settings.grace_raised());
        // Sans elle : deux passages, comme avant la 0.7.0.
        let settings = WatchSettings {
            mode: WatchMode::Discreet,
            grace_secs: 120,
            instability: false,
            ..WatchSettings::default()
        };
        assert_eq!(settings.grace(), Duration::from_secs(600));
        assert!(settings.grace_raised());
        let settings = WatchSettings {
            mode: WatchMode::Fast,
            grace_secs: 120,
            instability: false,
            ..WatchSettings::default()
        };
        assert_eq!(settings.grace(), Duration::from_secs(120));
        assert!(!settings.grace_raised());
    }

    /// les réglages d'avant la 0.7.0 gardaient 5 min ; l'ancien défaut devient 10 s,
    /// une valeur choisie reste.
    #[test]
    fn old_defaults_become_ten_seconds() {
        let old: WatchSettings = toml::from_str("grace_secs = 300\nfollowup_secs = 10\n").unwrap();
        assert_eq!(old.version, 0);
        let mut upgraded = old.clone();
        upgraded.upgrade();
        assert_eq!((upgraded.grace_secs, upgraded.followup_secs), (10, 5));
        assert_eq!(upgraded.version, WATCH_SETTINGS_VERSION);
        let mut chosen: WatchSettings =
            toml::from_str("grace_secs = 900\nfollowup_secs = 20\n").unwrap();
        chosen.upgrade();
        assert_eq!((chosen.grace_secs, chosen.followup_secs), (900, 20));
        // Choisi après la mise à jour : 5 min reste 5 min.
        let mut kept = WatchSettings {
            grace_secs: 300,
            ..WatchSettings::default()
        };
        kept.upgrade();
        assert_eq!(kept.grace_secs, 300);
    }

    #[test]
    fn custom_interval_is_bounded() {
        let mut settings = WatchSettings {
            mode: WatchMode::Custom,
            custom_interval_secs: 2,
            ..WatchSettings::default()
        };
        assert_eq!(settings.validate(), Err(WatchError::Interval));
        assert_eq!(settings.interval(), Duration::from_secs(5));
        settings.custom_interval_secs = 45;
        settings.validate().unwrap();
        assert_eq!(settings.interval(), Duration::from_secs(45));
        settings.grace_secs = 9;
        assert_eq!(settings.validate(), Err(WatchError::Grace));
        settings.grace_secs = 10;
        settings.validate().unwrap();
    }

    #[test]
    fn events_read_as_sentences() {
        let phone = Sighting {
            ip: Ipv4Addr::new(192, 168, 1, 30),
            mac: Some("3A:00:00:00:00:01".parse().unwrap()),
            name: Some("iphone.lan".into()),
            vendor: None,
        };
        assert_eq!(
            Event::Arrived {
                device: phone.clone(),
                unknown: true
            }
            .describe(),
            "Arrivée d'un appareil jamais vu : iphone.lan (192.168.1.30, 3A:00:00:00:00:01)"
        );
        assert_eq!(
            Event::Left {
                device: Sighting {
                    name: None,
                    vendor: Some("Apple, Inc.".into()),
                    ..phone.clone()
                },
                absent_secs: 300
            }
            .describe(),
            "Hors-ligne : Apple, Inc. (192.168.1.30, 3A:00:00:00:00:01), plus de réponse depuis 5 min"
        );
        assert_eq!(
            Event::Started {
                network: "192.168.1.0/24".into(),
                present: 1
            }
            .describe(),
            "Surveillance de 192.168.1.0/24 démarrée : 1 appareil présent"
        );
        assert_eq!(
            Event::Unstable {
                device: phone.clone(),
                outages: 3,
                window_secs: 600,
                quality: None,
            }
            .describe(),
            "Appareil instable : iphone.lan (192.168.1.30, 3A:00:00:00:00:01), 3 micro-coupures \
             en 10 min"
        );
        assert_eq!(
            Event::Unstable {
                device: phone.clone(),
                outages: 3,
                window_secs: 600,
                quality: Some(LinkQuality {
                    probes: 60,
                    lost: 4,
                    rtt_avg_us: Some(12_340),
                    rtt_max_us: Some(80_060),
                }),
            }
            .describe(),
            "Appareil instable : iphone.lan (192.168.1.30, 3A:00:00:00:00:01), 3 micro-coupures \
             en 10 min ; pertes 4/60 (7 %), réponse en 12,3 ms en moyenne, 80,1 ms au plus"
        );
        assert_eq!(format_duration(Duration::from_secs(45)), "45 s");
        assert_eq!(format_duration(Duration::from_secs(90)), "1 min 30 s");
        assert_eq!(format_duration(Duration::from_secs(3900)), "1 h 05");
    }

    #[test]
    fn durations_are_rounded_with_a_decimal_under_ten_seconds() {
        assert_eq!(format_duration(Duration::from_millis(5050)), "5,1 s");
        assert_eq!(format_duration(Duration::from_millis(5000)), "5 s");
        assert_eq!(format_duration(Duration::from_millis(5049)), "5 s");
        assert_eq!(format_duration(Duration::from_millis(9960)), "10 s");
        assert_eq!(format_duration(Duration::from_millis(12_600)), "13 s");
        assert_eq!(format_duration(Duration::from_millis(59_600)), "1 min");
        assert_eq!(format_duration(Duration::from_millis(64_500)), "1 min 05 s");
        assert_eq!(format_duration(Duration::from_secs(3929)), "1 h 05");
        assert_eq!(format_duration(Duration::from_secs(3930)), "1 h 06");
        assert_eq!(format_duration(Duration::from_millis(3_599_600)), "1 h");
    }

    #[test]
    fn followup_traffic_reads_as_packets_per_second() {
        let every = Duration::from_secs(10);
        let pings = |devices| FollowupLoad {
            devices,
            ..FollowupLoad::default()
        };
        assert_eq!(
            describe_followup_traffic(pings(20), every),
            "environ 2 paquets par seconde pour 20 appareils"
        );
        assert_eq!(
            describe_followup_traffic(pings(3), every),
            "environ 0,3 paquet par seconde pour 3 appareils"
        );
        assert_eq!(
            describe_followup_traffic(pings(1), Duration::from_secs(5)),
            "environ 0,2 paquet par seconde pour 1 appareil"
        );
        assert_eq!(
            describe_followup_traffic(pings(254), Duration::from_secs(5)),
            "environ 51 paquets par seconde pour 254 appareils"
        );
        assert_eq!(
            describe_followup_traffic(pings(0), every),
            "environ 0 paquet par seconde pour 0 appareil"
        );
    }

    #[test]
    fn followup_traffic_counts_arp_for_devices_that_ignore_ping() {
        let every = Duration::from_secs(10);
        let load = FollowupLoad {
            devices: 20,
            ping_silent: 20,
            arp: true,
        };
        assert_eq!(load.packets(), 40);
        assert_eq!(
            describe_followup_traffic(load, every),
            "environ 4 paquets par seconde pour 20 appareils, dont 20 qui ignorent le ping \
             (ping puis ARP)"
        );
        let one = FollowupLoad {
            ping_silent: 1,
            ..load
        };
        assert_eq!(
            describe_followup_traffic(one, every),
            "environ 2 paquets par seconde pour 20 appareils, dont 1 qui ignore le ping (ping \
             puis ARP)"
        );
        let without_arp = FollowupLoad { arp: false, ..load };
        assert_eq!(without_arp.packets(), 20);
        assert_eq!(
            describe_followup_traffic(without_arp, every),
            "environ 2 paquets par seconde pour 20 appareils"
        );
    }

    #[test]
    fn followup_load_from_a_scan_skips_this_computer() {
        let interfaces = [crate::iface::NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: None,
            networks: vec!["192.168.1.73/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        let host = |last: u8, detection| HostRecord {
            status: HostStatus::Online,
            detection: Some(detection),
            ..HostRecord::offline(Ipv4Addr::new(192, 168, 1, last))
        };
        let hosts = [
            host(1, Detection::Icmp),
            host(30, Detection::Arp),
            host(
                31,
                Detection::Tcp {
                    port: 80,
                    open: true,
                },
            ),
            host(73, Detection::Icmp),
            HostRecord::offline(Ipv4Addr::new(192, 168, 1, 40)),
        ];
        assert_eq!(
            FollowupLoad::from_scan(&hosts, &interfaces, true),
            FollowupLoad {
                devices: 3,
                ping_silent: 2,
                arp: true,
            }
        );
    }

    #[test]
    fn durations_parse_with_units() {
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration(" 5 min"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("2M"), Ok(Duration::from_secs(120)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        assert!(parse_duration("5 jours").is_err());
        assert!(parse_duration("m").is_err());
        assert!(parse_duration("99999999999999999999h").is_err());
    }

    #[test]
    fn durations_accept_minutes_and_seconds_together() {
        let secs = |secs| Ok(Duration::from_secs(secs));
        assert_eq!(parse_duration("90"), secs(90));
        assert_eq!(parse_duration("90 s"), secs(90));
        assert_eq!(parse_duration("2 min"), secs(120));
        assert_eq!(parse_duration("2 min 30"), secs(150));
        assert_eq!(parse_duration("2 min 30 s"), secs(150));
        assert_eq!(parse_duration("2m30s"), secs(150));
        assert_eq!(parse_duration("1 h"), secs(3600));
        assert_eq!(parse_duration("1 h 05"), secs(3900));
        assert_eq!(parse_duration("1h30"), secs(5400));
        assert_eq!(parse_duration("10 secondes"), secs(10));
        assert_eq!(parse_duration("5 minutes"), secs(300));
        assert_eq!(parse_duration("2 min 59"), secs(179));
        assert_eq!(parse_duration("1 h 59 min 59 s"), secs(7199));
        assert_eq!(parse_duration("90 min"), secs(5400));
        for wrong in [
            "",
            "min",
            "30 s 2 min",
            "2 min 3 min",
            "30 20",
            "2 min 30 s 4",
            "1,5 min",
            "2 min 90",
            "2 min 60 s",
            "1 h 75",
            "1 h 90 s",
        ] {
            let error = parse_duration(wrong).unwrap_err();
            assert!(
                error.contains("exemples : 90, 90 s, 2 min"),
                "{wrong} : {error}"
            );
        }
        for secs in [5, 45, 90, 300, 330, 3600, 3900] {
            let shown = format_duration(Duration::from_secs(secs));
            assert_eq!(
                parse_duration(&shown),
                Ok(Duration::from_secs(secs)),
                "{shown}"
            );
        }
    }

    #[test]
    fn journal_lines_are_flat_json() {
        let entry = JournalEntry {
            at_ms: 7,
            event: Event::Started {
                network: "10.0.0.0/24".into(),
                present: 2,
            },
        };
        let line = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            line,
            r#"{"at_ms":7,"event":"started","network":"10.0.0.0/24","present":2}"#
        );
        assert_eq!(serde_json::from_str::<JournalEntry>(&line).unwrap(), entry);
    }

    #[test]
    fn modes_parse_from_their_names() {
        assert_eq!("Rapide".parse(), Ok(WatchMode::Fast));
        assert_eq!(" discret ".parse(), Ok(WatchMode::Discreet));
        assert_eq!("personnalisé".parse(), Ok(WatchMode::Custom));
        assert_eq!(
            "turbo".parse::<WatchMode>(),
            Err(WatchError::Mode("turbo".into()))
        );
        for mode in WatchMode::ALL {
            assert_eq!(mode.name().parse(), Ok(mode));
        }
    }
}
