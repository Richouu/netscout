//! Bilan d'une surveillance d'après son journal, pour le rapport de réseau : période,
//! chronologie, nouveaux appareils, coupures et temps passé hors ligne de chaque appareil.

use std::collections::HashMap;
use std::time::Duration;

use super::{Event, JournalEntry, LinkQuality, Sighting, WatchSettings, format_duration};
use crate::host::DeviceKey;

/// Ce que la surveillance a vu d'un appareil.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceHistory {
    pub device: Sighting,
    /// Passages hors ligne (départs).
    pub departures: u32,
    /// Temps passé hors ligne dans la période, compté depuis sa dernière réponse.
    pub offline: Duration,
    /// Hors ligne à la fin de la période.
    pub offline_now: bool,
    /// Alertes « instable » (micro-coupures) et la qualité du lien de la dernière.
    pub alerts: u32,
    pub outages: u32,
    pub quality: Option<LinkQuality>,
}

impl DeviceHistory {
    /// Instable : une alerte de micro-coupures, ou au moins `UNSTABLE_DEPARTURES` passages
    /// hors ligne dans la période.
    pub fn is_unstable(&self) -> bool {
        self.alerts > 0 || self.departures >= UNSTABLE_DEPARTURES
    }

    /// Coupures comptées : micro-coupures de la dernière alerte ou départs, le plus grand.
    pub fn cuts(&self) -> u32 {
        self.outages.max(self.departures)
    }
}

/// Passages hors ligne qui suffisent à dire un appareil instable dans le rapport.
pub const UNSTABLE_DEPARTURES: u32 = 2;

/// Bilan de la dernière surveillance du journal (depuis son dernier démarrage).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WatchSummary {
    pub network: String,
    pub started_ms: u64,
    /// Fin de la période : arrêt de la surveillance, sinon l'instant du rapport.
    pub ended_ms: u64,
    pub running: bool,
    /// Appareils présents au démarrage.
    pub present_at_start: usize,
    /// Arrivées, départs, changements d'IP et alertes, dans l'ordre.
    pub timeline: Vec<JournalEntry>,
    /// Appareils jamais vus avant (ni surveillance, ni favoris, ni historique).
    pub new_devices: Vec<Sighting>,
    /// Appareils qui ont changé d'état, par IP.
    pub devices: Vec<DeviceHistory>,
}

impl WatchSummary {
    /// Bilan de la dernière surveillance du journal ; `None` si aucune n'a démarré.
    pub fn from_journal(entries: &[JournalEntry], now_ms: u64) -> Option<Self> {
        let start = entries
            .iter()
            .rposition(|entry| matches!(entry.event, Event::Started { .. }))?;
        let Event::Started { network, present } = &entries[start].event else {
            return None;
        };
        let session = &entries[start + 1..];
        let stopped = session
            .iter()
            .find(|entry| entry.event == Event::Stopped)
            .map(|entry| entry.at_ms);
        let ended_ms = stopped.unwrap_or(now_ms).max(entries[start].at_ms);
        let mut summary = Self {
            network: network.clone(),
            started_ms: entries[start].at_ms,
            ended_ms,
            running: stopped.is_none(),
            present_at_start: *present,
            timeline: Vec::new(),
            new_devices: Vec::new(),
            devices: Vec::new(),
        };
        let mut devices: HashMap<DeviceKey, DeviceHistory> = HashMap::new();
        let mut offline_since: HashMap<DeviceKey, u64> = HashMap::new();
        for entry in session {
            let history = |devices: &mut HashMap<DeviceKey, DeviceHistory>, device: &Sighting| {
                let history = devices
                    .entry(device.key())
                    .or_insert_with(|| DeviceHistory {
                        device: device.clone(),
                        departures: 0,
                        offline: Duration::ZERO,
                        offline_now: false,
                        alerts: 0,
                        outages: 0,
                        quality: None,
                    });
                history.device.merge(device);
            };
            match &entry.event {
                Event::Stopped => break,
                Event::Started { .. } => {}
                Event::Arrived { device, unknown } => {
                    history(&mut devices, device);
                    if *unknown {
                        summary.new_devices.push(device.clone());
                    }
                    if let Some(since) = offline_since.remove(&device.key())
                        && let Some(history) = devices.get_mut(&device.key())
                    {
                        history.offline += Duration::from_millis(entry.at_ms.saturating_sub(since));
                        history.offline_now = false;
                    }
                    summary.timeline.push(entry.clone());
                }
                Event::Left {
                    device,
                    absent_secs,
                } => {
                    history(&mut devices, device);
                    let since = entry
                        .at_ms
                        .saturating_sub(absent_secs.saturating_mul(1000))
                        .max(summary.started_ms);
                    offline_since.insert(device.key(), since);
                    if let Some(history) = devices.get_mut(&device.key()) {
                        history.departures += 1;
                        history.offline_now = true;
                    }
                    summary.timeline.push(entry.clone());
                }
                Event::IpChanged { device, .. } => {
                    history(&mut devices, device);
                    summary.timeline.push(entry.clone());
                }
                Event::Unstable {
                    device,
                    outages,
                    quality,
                    ..
                } => {
                    history(&mut devices, device);
                    if let Some(history) = devices.get_mut(&device.key()) {
                        history.alerts += 1;
                        history.outages = history.outages.max(*outages);
                        if quality.is_some() {
                            history.quality = *quality;
                        }
                    }
                    summary.timeline.push(entry.clone());
                }
            }
        }
        for (key, since) in offline_since {
            if let Some(history) = devices.get_mut(&key) {
                history.offline += Duration::from_millis(ended_ms.saturating_sub(since));
            }
        }
        summary.devices = devices.into_values().collect();
        summary.devices.sort_by_key(|history| history.device.ip);
        Some(summary)
    }

    pub fn duration(&self) -> Duration {
        Duration::from_millis(self.ended_ms.saturating_sub(self.started_ms))
    }

    pub fn unstable(&self) -> Vec<&DeviceHistory> {
        self.devices.iter().filter(|h| h.is_unstable()).collect()
    }

    pub fn offline_now(&self) -> Vec<&DeviceHistory> {
        self.devices.iter().filter(|h| h.offline_now).collect()
    }
}

/// Critère d'instabilité, écrit tel quel dans le rapport.
pub fn unstable_criterion(settings: &WatchSettings) -> String {
    crate::i18n::trf(
        "Un appareil est dit instable s'il a eu au moins {} micro-coupures en {} (plus de \
         réponse ni au ping ni à l'ARP, puis retour en moins de 2 min ; sonde toutes les {}), \
         ou s'il est passé au moins {} fois hors ligne pendant la période (plus de réponse \
         depuis {}).",
        &[
            &settings.unstable_outages(),
            &format_duration(settings.unstable_window()),
            &settings
                .followup()
                .map_or_else(|| crate::i18n::tr("désactivée").to_owned(), format_duration),
            &UNSTABLE_DEPARTURES,
            &format_duration(settings.grace()),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::MacAddr;
    use std::net::Ipv4Addr;

    fn device(last: u8) -> Sighting {
        Sighting {
            ip: Ipv4Addr::new(10, 0, 0, last),
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, last])),
            name: None,
            vendor: None,
        }
    }

    fn at(secs: u64, event: Event) -> JournalEntry {
        JournalEntry {
            at_ms: secs * 1000,
            event,
        }
    }

    #[test]
    fn last_session_counts_departures_and_time_offline() {
        let left = |last, secs, absent| {
            at(
                secs,
                Event::Left {
                    device: device(last),
                    absent_secs: absent,
                },
            )
        };
        let back = |last, secs, unknown| {
            at(
                secs,
                Event::Arrived {
                    device: device(last),
                    unknown,
                },
            )
        };
        let journal = [
            at(
                0,
                Event::Started {
                    network: "old".into(),
                    present: 1,
                },
            ),
            left(9, 10, 10),
            at(20, Event::Stopped),
            at(
                100,
                Event::Started {
                    network: "10.0.0.0/24".into(),
                    present: 3,
                },
            ),
            // .7 : hors ligne de 120 à 150 s, puis de 190 s jusqu'à la fin (300 s).
            left(7, 130, 10),
            back(7, 150, false),
            left(7, 200, 10),
            back(42, 210, true),
            at(
                220,
                Event::Unstable {
                    device: device(8),
                    outages: 3,
                    window_secs: 600,
                    quality: Some(LinkQuality {
                        probes: 20,
                        lost: 3,
                        rtt_avg_us: Some(2000),
                        rtt_max_us: Some(9000),
                    }),
                },
            ),
        ];
        let summary = WatchSummary::from_journal(&journal, 300_000).unwrap();
        assert_eq!(summary.network, "10.0.0.0/24");
        assert!(summary.running);
        assert_eq!(summary.duration(), Duration::from_secs(200));
        assert_eq!(summary.present_at_start, 3);
        assert_eq!(summary.timeline.len(), 5);
        assert_eq!(summary.new_devices, [device(42)]);
        let seven = summary
            .devices
            .iter()
            .find(|h| h.device.ip == device(7).ip)
            .unwrap();
        assert_eq!(seven.departures, 2);
        assert_eq!(seven.offline, Duration::from_secs(30 + 110));
        assert!(seven.offline_now && seven.is_unstable());
        let eight: Vec<u32> = summary.unstable().iter().map(|h| h.cuts()).collect();
        assert_eq!(eight, [2, 3]);
        assert_eq!(summary.offline_now().len(), 1);
        assert!(WatchSummary::from_journal(&journal[..0], 0).is_none());
    }

    #[test]
    fn a_stopped_watch_ends_at_its_stop() {
        let journal = [
            at(
                0,
                Event::Started {
                    network: "n".into(),
                    present: 0,
                },
            ),
            at(
                5,
                Event::Left {
                    device: device(3),
                    absent_secs: 10,
                },
            ),
            at(60, Event::Stopped),
        ];
        let summary = WatchSummary::from_journal(&journal, 999_000).unwrap();
        assert!(!summary.running);
        assert_eq!(summary.ended_ms, 60_000);
        assert_eq!(summary.devices[0].offline, Duration::from_secs(60));
    }

    #[test]
    fn criterion_names_the_thresholds() {
        let text = unstable_criterion(&WatchSettings::default());
        assert!(
            text.contains("au moins 3 micro-coupures en 10 min"),
            "{text}"
        );
        assert!(text.contains("sonde toutes les 5 s"), "{text}");
        assert!(text.contains("au moins 2 fois hors ligne"), "{text}");
        assert!(text.contains("depuis 10 s"), "{text}");
    }
}
