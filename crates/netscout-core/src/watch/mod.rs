//! Surveillance du réseau : arrivées, départs et changements d'IP des appareils.

mod tracker;

pub use tracker::{Change, ChangeKind, Sighting, Tracker};

use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Intervalle autorisé pour le mode personnalisé, en secondes.
pub const CUSTOM_INTERVAL_RANGE_SECS: (u64, u64) = (5, 3600);
/// Délai autorisé avant de déclarer un appareil déconnecté, en secondes.
pub const GRACE_RANGE_SECS: (u64, u64) = (60, 86_400);
/// Un appareil doit manquer au moins ce nombre de passages avant d'être déclaré parti.
pub const MISSED_PASSES_BEFORE_LEAVING: u32 = 2;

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

    /// Explication en mots simples, pour la ligne de commande (la fenêtre a les siennes, traduites).
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::Fast => {
                "toutes les 10 s : les arrivées apparaissent presque tout de suite, \
                 un peu plus de trafic (254 petits paquets toutes les 10 s sur un réseau domestique)"
            }
            Self::Normal => "toutes les minutes : bon équilibre pour un usage courant",
            Self::Discreet => {
                "toutes les 5 min : très peu de trafic, une arrivée peut mettre \
                 jusqu'à 5 minutes à s'afficher"
            }
            Self::Custom => "intervalle choisi, de 5 s à 1 h",
        }
    }
}

impl FromStr for WatchMode {
    type Err = WatchError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim().to_lowercase();
        Self::ALL
            .into_iter()
            .find(|mode| mode.name() == text || (*mode == Self::Custom && text == "personnalisé"))
            .ok_or(WatchError::Mode(text))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WatchError {
    #[error("« {0} » n'est pas un mode de surveillance (rapide, normal, discret ou personnalise)")]
    Mode(String),
    #[error(
        "l'intervalle doit être compris entre {} s et {} s",
        CUSTOM_INTERVAL_RANGE_SECS.0,
        CUSTOM_INTERVAL_RANGE_SECS.1
    )]
    Interval,
    #[error(
        "le délai avant déconnexion doit être compris entre {} min et {} h",
        GRACE_RANGE_SECS.0 / 60,
        GRACE_RANGE_SECS.1 / 3600
    )]
    Grace,
}

/// Réglages de la surveillance, section `[watch]` de `settings.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchSettings {
    pub mode: WatchMode,
    /// Intervalle du mode personnalisé, en secondes.
    pub custom_interval_secs: u64,
    /// Absence au-delà de laquelle un appareil est déclaré déconnecté, en secondes.
    pub grace_secs: u64,
    /// Notification du bureau pour chaque événement ; le journal reçoit toujours sa ligne.
    pub notify: bool,
    /// Ne notifie que les appareils jamais vus (surveillance, favoris et historique).
    pub unknown_only: bool,
    /// Son avec la notification.
    pub sound: bool,
}

impl Default for WatchSettings {
    fn default() -> Self {
        Self {
            mode: WatchMode::Normal,
            custom_interval_secs: 30,
            grace_secs: 300,
            notify: true,
            unknown_only: false,
            sound: false,
        }
    }
}

impl WatchSettings {
    pub fn validate(&self) -> Result<(), WatchError> {
        if !(CUSTOM_INTERVAL_RANGE_SECS.0..=CUSTOM_INTERVAL_RANGE_SECS.1)
            .contains(&self.custom_interval_secs)
        {
            return Err(WatchError::Interval);
        }
        if !(GRACE_RANGE_SECS.0..=GRACE_RANGE_SECS.1).contains(&self.grace_secs) {
            return Err(WatchError::Grace);
        }
        Ok(())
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

    /// Délai réellement appliqué : jamais moins de deux passages, sinon un appareil présent
    /// pourrait être déclaré parti entre deux relevés.
    pub fn grace(&self) -> Duration {
        let chosen = Duration::from_secs(
            self.grace_secs
                .clamp(GRACE_RANGE_SECS.0, GRACE_RANGE_SECS.1),
        );
        chosen.max(self.interval() * MISSED_PASSES_BEFORE_LEAVING)
    }

    /// Le délai choisi est plus court que deux passages et a été allongé.
    pub fn grace_raised(&self) -> bool {
        self.grace() > Duration::from_secs(self.grace_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_normal_mode_and_five_minutes() {
        let settings = WatchSettings::default();
        settings.validate().unwrap();
        assert_eq!(settings.interval(), Duration::from_secs(60));
        assert_eq!(settings.grace(), Duration::from_secs(300));
        assert!(settings.notify);
        assert!(!settings.unknown_only && !settings.sound);
    }

    #[test]
    fn grace_covers_at_least_two_passes() {
        let settings = WatchSettings {
            mode: WatchMode::Discreet,
            grace_secs: 120,
            ..WatchSettings::default()
        };
        assert_eq!(settings.grace(), Duration::from_secs(600));
        assert!(settings.grace_raised());
        let settings = WatchSettings {
            mode: WatchMode::Fast,
            grace_secs: 120,
            ..WatchSettings::default()
        };
        assert_eq!(settings.grace(), Duration::from_secs(120));
        assert!(!settings.grace_raised());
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
        settings.grace_secs = 10;
        assert_eq!(settings.validate(), Err(WatchError::Grace));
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
