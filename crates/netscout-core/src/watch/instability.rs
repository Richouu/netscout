//! Appareils instables : micro-coupures relevées par la sonde de suivi.
//!
//! Une micro-coupure, c'est un appareil présent qui ne répond plus, ni au ping ni à l'ARP, puis
//! revient en moins de 2 minutes, qu'il ait été déclaré parti entre-temps ou non : avec un délai
//! de 10 s, une coupure de 30 s est un départ suivi d'un retour, et elle compte. Un silence plus
//! long est une absence ordinaire (téléphone en veille). Sans réseau ni horloge, comme
//! le suivi des présences : l'instant est passé à chaque appel.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::{Change, ChangeKind, LinkQuality, Sighting};
use crate::host::DeviceKey;

/// Silence au-delà duquel un retour n'est plus une micro-coupure.
pub const MICRO_OUTAGE_MAX: Duration = Duration::from_secs(120);

#[derive(Default)]
struct Follow {
    /// Première sonde de suivi restée sans réponse, pendant le silence en cours.
    silent_since: Option<Instant>,
    /// Retours des micro-coupures encore dans la fenêtre, du plus ancien au plus récent.
    outages: VecDeque<Instant>,
    /// Instabilité déjà signalée : pas de nouvelle alerte avant une fenêtre sans coupure.
    alerted: bool,
    /// Sondes de la fenêtre : instant, réponse (ping ou ARP), temps de réponse au ping.
    samples: VecDeque<(Instant, bool, Option<Duration>)>,
}

impl Follow {
    fn quality(&self) -> LinkQuality {
        let rtts: Vec<Duration> = self.samples.iter().filter_map(|(_, _, rtt)| *rtt).collect();
        let micros = |duration: Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        LinkQuality {
            probes: u32::try_from(self.samples.len()).unwrap_or(u32::MAX),
            lost: u32::try_from(
                self.samples
                    .iter()
                    .filter(|(_, answered, _)| !answered)
                    .count(),
            )
            .unwrap_or(u32::MAX),
            rtt_avg_us: (!rtts.is_empty()).then(|| {
                micros(rtts.iter().sum::<Duration>()) / u64::try_from(rtts.len()).unwrap_or(1)
            }),
            rtt_max_us: rtts.iter().max().map(|rtt| micros(*rtt)),
        }
    }
}

/// Micro-coupures récentes de chaque appareil présent.
pub struct Instability {
    threshold: u32,
    window: Duration,
    follows: HashMap<DeviceKey, Follow>,
    /// Temps de réponse au ping de la dernière sonde de suivi.
    rtts: HashMap<Ipv4Addr, Duration>,
}

impl Instability {
    pub fn new(threshold: u32, window: Duration) -> Self {
        Self {
            threshold,
            window,
            follows: HashMap::new(),
            rtts: HashMap::new(),
        }
    }

    /// Nouveau seuil, relu avec les réglages ; les compteurs sont gardés.
    pub fn configure(&mut self, threshold: u32, window: Duration) {
        self.threshold = threshold;
        self.window = window;
    }

    /// Détection coupée : tout est oublié.
    pub fn clear(&mut self) {
        self.follows.clear();
    }

    /// Temps de réponse au ping de la sonde de suivi qui va être observée : ils accompagnent
    /// l'alerte (latence et pertes de la fenêtre).
    pub fn note_rtts(&mut self, rtts: HashMap<Ipv4Addr, Duration>) {
        self.rtts = rtts;
    }

    /// Résultat d'une sonde de suivi des appareils `present` : `answered` contient ceux qui
    /// ont répondu au ping ou à l'ARP (`Tracker::answering`). Un appareil parti est gardé tant que son silence peut
    /// encore finir en micro-coupure, puis oublié.
    /// Renvoie les appareils qui atteignent le seuil, une seule fois tant qu'ils ne sont pas
    /// restés une fenêtre entière sans coupure.
    pub fn observe(
        &mut self,
        present: &[Sighting],
        answered: &HashSet<DeviceKey>,
        now: Instant,
    ) -> Vec<Change> {
        let keys: HashSet<DeviceKey> = present.iter().map(Sighting::key).collect();
        self.follows.retain(|key, follow| {
            keys.contains(key)
                || follow
                    .silent_since
                    .is_some_and(|since| now.saturating_duration_since(since) < MICRO_OUTAGE_MAX)
        });
        let mut changes = Vec::new();
        for device in present {
            let follow = self.follows.entry(device.key()).or_default();
            while follow
                .outages
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= self.window)
            {
                follow.outages.pop_front();
            }
            while follow
                .samples
                .front()
                .is_some_and(|(at, _, _)| now.saturating_duration_since(*at) >= self.window)
            {
                follow.samples.pop_front();
            }
            let replied = answered.contains(&device.key());
            follow.samples.push_back((
                now,
                replied,
                self.rtts.get(&device.ip).copied().filter(|_| replied),
            ));
            if !replied {
                follow.silent_since.get_or_insert(now);
                continue;
            }
            if let Some(since) = follow.silent_since.take()
                && now.saturating_duration_since(since) < MICRO_OUTAGE_MAX
            {
                follow.outages.push_back(now);
            }
            if follow.outages.is_empty() {
                follow.alerted = false;
            }
            let count = u32::try_from(follow.outages.len()).unwrap_or(u32::MAX);
            if !follow.alerted && count >= self.threshold {
                follow.alerted = true;
                changes.push(Change {
                    kind: ChangeKind::Unstable {
                        outages: count,
                        window: self.window,
                        quality: follow.quality(),
                    },
                    device: device.clone(),
                });
            }
        }
        self.rtts.clear();
        changes.sort_by_key(|change| change.device.ip);
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::MacAddr;

    const STEP: Duration = Duration::from_secs(10);
    const WINDOW: Duration = Duration::from_secs(600);

    fn device(last: u8) -> Sighting {
        Sighting {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: Some(MacAddr::new([0x02, 0, 0, 0, 0, last])),
            name: None,
            vendor: None,
        }
    }

    /// Sondes de suivi toutes les 10 s : `pattern` dit, sonde après sonde, si l'appareil .7
    /// répond (`o`) ou se tait (`.`). Renvoie les instants (en sondes) des alertes.
    fn run(instability: &mut Instability, start: Instant, pattern: &str) -> Vec<usize> {
        let present = [device(7)];
        let mut alerts = Vec::new();
        for (index, answer) in pattern.chars().enumerate() {
            let answered: HashSet<DeviceKey> = if answer == 'o' {
                [present[0].key()].into()
            } else {
                HashSet::new()
            };
            let now = start + STEP * u32::try_from(index).unwrap();
            for change in instability.observe(&present, &answered, now) {
                assert_eq!(change.device, present[0]);
                alerts.push(index);
            }
        }
        alerts
    }

    #[test]
    fn three_short_outages_in_ten_minutes_make_one_alert() {
        let mut instability = Instability::new(3, WINDOW);
        // Coupé 10 s toutes les 30 s : une sonde sur trois sans réponse.
        let alerts = run(&mut instability, Instant::now(), &"oo.".repeat(30));
        // Troisième retour à la sonde 9, puis plus rien tant que les coupures continuent.
        assert_eq!(alerts, [9]);
    }

    #[test]
    fn the_alert_comes_back_only_after_a_window_without_outage() {
        let start = Instant::now();
        // Alerte au troisième retour, sonde 6 ; trois nouvelles coupures ensuite.
        let (first, again) = ("o.o.o.o", ".o.o.o");
        // 9 min 40 s sans coupure : la dernière est encore dans la fenêtre, pas de nouvelle alerte.
        let mut instability = Instability::new(3, WINDOW);
        let pattern = format!("{first}{}{again}", "o".repeat(58));
        assert_eq!(run(&mut instability, start, &pattern), [6]);
        // 10 min sans coupure : l'alerte est réarmée.
        let mut instability = Instability::new(3, WINDOW);
        let pattern = format!("{first}{}{again}", "o".repeat(60));
        assert_eq!(run(&mut instability, start, &pattern), [6, 7 + 60 + 5]);
    }

    #[test]
    fn a_long_silence_is_an_ordinary_absence() {
        let mut instability = Instability::new(3, WINDOW);
        // Téléphone en veille : muet 3 min d'affilée, trois fois de suite.
        let asleep = format!("{}{}", "o".repeat(3), ".".repeat(18));
        assert!(run(&mut instability, Instant::now(), &asleep.repeat(3)).is_empty());
        // Silence de 1 min 50 s : micro-coupures ; de 2 min : absences ordinaires.
        let mut instability = Instability::new(3, WINDOW);
        let short = format!("o{}", ".".repeat(11));
        assert_eq!(
            run(
                &mut instability,
                Instant::now(),
                &format!("{}o", short.repeat(3))
            ),
            [36]
        );
        let mut instability = Instability::new(3, WINDOW);
        let long = format!("o{}", ".".repeat(12));
        assert!(
            run(
                &mut instability,
                Instant::now(),
                &format!("{}o", long.repeat(3))
            )
            .is_empty()
        );
    }

    #[test]
    fn outages_older_than_the_window_do_not_count() {
        let mut instability = Instability::new(3, WINDOW);
        // Une coupure toutes les 5 min 10 s : jamais 3 dans la même fenêtre de 10 min.
        let pattern = format!("{}.", "o".repeat(30)).repeat(6);
        assert!(run(&mut instability, Instant::now(), &pattern).is_empty());
    }

    #[test]
    fn devices_gone_from_the_present_list_are_forgotten() {
        let start = Instant::now();
        // Une coupure, puis l'appareil quitte la liste des présents : le compteur repart de zéro.
        let mut instability = Instability::new(2, WINDOW);
        assert!(run(&mut instability, start, "o.o").is_empty());
        let later = start + STEP * 4;
        assert!(instability.observe(&[], &HashSet::new(), later).is_empty());
        assert!(run(&mut instability, later, "o.o").is_empty());
        assert_eq!(run(&mut instability, later + STEP * 3, ".o"), [1]);
    }

    /// avec un délai de 10 s, une coupure de 30 s fait sortir l'appareil de la liste
    /// des présents (départ), puis il revient. Ce retour en moins de 2 min compte.
    #[test]
    fn a_short_departure_and_return_counts_as_an_outage() {
        let start = Instant::now();
        let mut instability = Instability::new(2, WINDOW);
        let mut alerts = Vec::new();
        for round in 0..2u32 {
            let base = start + STEP * (6 * round);
            assert!(run(&mut instability, base, "o.").is_empty());
            // Déclaré parti : deux sondes sans lui dans la liste des présents.
            for gone in 2..4 {
                let now = base + STEP * gone;
                assert!(instability.observe(&[], &HashSet::new(), now).is_empty());
            }
            alerts.extend(run(&mut instability, base + STEP * 4, "oo"));
        }
        assert_eq!(alerts, [0]);
    }

    #[test]
    fn a_device_that_never_answers_is_not_unstable() {
        let mut instability = Instability::new(1, WINDOW);
        assert!(run(&mut instability, Instant::now(), &".".repeat(40)).is_empty());
    }
}
