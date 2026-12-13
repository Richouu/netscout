//! Machine d'états de la surveillance : qui est présent, qui arrive, qui part.
//! Sans réseau ni horloge : l'instant est passé à chaque appel, ce qui rend les tests exacts.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::host::DeviceKey;
use crate::mac::MacAddr;

/// Un appareil vu lors d'un relevé.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sighting {
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<MacAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
}

impl Sighting {
    /// « nom (IP, MAC) » ; le fabricant à défaut de nom.
    pub fn label(&self) -> String {
        let who = self
            .name
            .as_deref()
            .or(self.vendor.as_deref())
            .unwrap_or("appareil sans nom");
        match self.mac {
            Some(mac) => format!("{who} ({}, {mac})", self.ip),
            None => format!("{who} ({})", self.ip),
        }
    }

    /// La MAC si elle est connue, sinon l'IP, comme pour l'historique.
    pub fn key(&self) -> DeviceKey {
        match self.mac {
            Some(mac) => DeviceKey::Mac(mac),
            None => DeviceKey::Ip(self.ip),
        }
    }

    /// Complète ce qui est connu de l'appareil par ce relevé, sans rien oublier.
    pub(crate) fn merge(&mut self, newer: &Sighting) {
        self.ip = newer.ip;
        self.mac = newer.mac.or(self.mac);
        if newer.name.is_some() {
            self.name.clone_from(&newer.name);
        }
        if newer.vendor.is_some() {
            self.vendor.clone_from(&newer.vendor);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Arrived,
    /// Absent depuis `absent_for`, au moins le délai de grâce.
    Left {
        absent_for: Duration,
    },
    /// Même MAC, nouvelle IP.
    IpChanged {
        previous: Ipv4Addr,
    },
    /// `outages` micro-coupures dans la fenêtre `window`, avec la qualité du lien relevée par
    /// la sonde de suivi pendant cette fenêtre.
    Unstable {
        outages: u32,
        window: Duration,
        quality: super::LinkQuality,
    },
}

/// Un événement, avec ce qui est connu de l'appareil à ce moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: ChangeKind,
    pub device: Sighting,
}

struct Present {
    device: Sighting,
    /// Dernier relevé, table des voisins comprise.
    last_seen: Instant,
    /// Dernière vraie réponse à une sonde : la table des voisins garde une entrée confirmée
    /// une trentaine de secondes après le départ de l'appareil.
    last_answer: Option<Instant>,
    /// Sondes de suivi restées sans réponse depuis la dernière réponse.
    missed: u32,
}

/// Après un départ, la table des voisins peut garder l'appareil « confirmé » jusqu'à 45 s
/// environ (Linux) : pendant ce temps, elle ne suffit pas à le dire revenu.
pub const NEIGHBOR_DOUBT: Duration = Duration::from_secs(60);

/// Appareils présents et dernière fois qu'ils ont été vus.
pub struct Tracker {
    grace: Duration,
    present: HashMap<DeviceKey, Present>,
    /// Départs récents, avec leur instant : la sonde de suivi les interroge encore.
    departed: HashMap<DeviceKey, (Sighting, Instant)>,
}

impl Tracker {
    pub fn new(grace: Duration) -> Self {
        Self {
            grace,
            present: HashMap::new(),
            departed: HashMap::new(),
        }
    }

    /// Appareils partis depuis moins de `NEIGHBOR_DOUBT` : leur retour se vérifie par la
    /// sonde de suivi, la table des voisins ne suffit pas.
    pub fn recently_departed(&mut self, now: Instant) -> Vec<Sighting> {
        self.departed
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < NEIGHBOR_DOUBT);
        let mut devices: Vec<Sighting> = self
            .departed
            .values()
            .map(|(device, _)| device.clone())
            .collect();
        devices.sort_by_key(|device| device.ip);
        devices
    }

    /// Comme `see`, pour des relevés tirés en partie de la table des voisins : un appareil
    /// parti depuis moins de `NEIGHBOR_DOUBT` y est ignoré, sauf si son IP est dans
    /// `confirmed` (réponse à une sonde).
    pub fn see_passive(
        &mut self,
        sightings: &[Sighting],
        confirmed: &[Ipv4Addr],
        now: Instant,
    ) -> Vec<Change> {
        let trusted: Vec<Sighting> = sightings
            .iter()
            .filter(|sighting| {
                confirmed.contains(&sighting.ip)
                    || !self.departed.iter().any(|(key, (device, at))| {
                        now.saturating_duration_since(*at) < NEIGHBOR_DOUBT
                            && (*key == sighting.key() || device.ip == sighting.ip)
                    })
            })
            .cloned()
            .collect();
        self.see(&trusted, now)
    }

    pub fn set_grace(&mut self, grace: Duration) {
        self.grace = grace;
    }

    /// Appareils présents, par IP croissante.
    pub fn present(&self) -> Vec<&Sighting> {
        let mut devices: Vec<_> = self.present.values().map(|p| &p.device).collect();
        devices.sort_by_key(|device| device.ip);
        devices
    }

    /// Premier relevé : les appareils déjà là deviennent présents, sans événement.
    /// Renvoie le nombre d'appareils présents.
    pub fn inventory(&mut self, sightings: &[Sighting], now: Instant) -> usize {
        for sighting in self.settle(sightings) {
            let _ = self.see_one(sighting, now);
        }
        self.present.len()
    }

    /// Relevé suivant : arrivées et changements d'IP, dans l'ordre des relevés.
    pub fn see(&mut self, sightings: &[Sighting], now: Instant) -> Vec<Change> {
        self.settle(sightings)
            .into_iter()
            .filter_map(|sighting| self.see_one(sighting, now))
            .collect()
    }

    /// Une seule IP par MAC dans un relevé. Après un changement d'IP, l'ancienne reste un
    /// moment confirmée dans la table des voisins : tant que l'IP connue figure parmi celles
    /// vues, elle est gardée, sinon la première vue. Sans cela l'appareil oscillerait.
    fn settle<'a>(&self, sightings: &'a [Sighting]) -> Vec<&'a Sighting> {
        let mut kept: Vec<&Sighting> = Vec::with_capacity(sightings.len());
        for sighting in sightings {
            let Some(mac) = sighting.mac else {
                kept.push(sighting);
                continue;
            };
            let current = self.present.get(&DeviceKey::Mac(mac)).map(|p| p.device.ip);
            match kept.iter().position(|other| other.mac == Some(mac)) {
                None => kept.push(sighting),
                Some(index) if current == Some(sighting.ip) => kept[index] = sighting,
                Some(_) => {}
            }
        }
        kept
    }

    /// Appareils qui ont répondu aux sondes à ces IP : l'absence se compte à partir d'ici.
    pub fn answered(&mut self, ips: &[Ipv4Addr], now: Instant) {
        for key in self.answering(ips.iter().copied()) {
            if let Some(present) = self.present.get_mut(&key) {
                present.last_answer = Some(present.last_answer.map_or(now, |at| at.max(now)));
            }
        }
    }

    /// Résultat d'une sonde de suivi des appareils aux IP `probed` : `answered` a répondu (ping
    /// ou ARP), les autres comptent une sonde manquée de plus.
    pub fn probed(&mut self, probed: &[Ipv4Addr], answered: &HashSet<Ipv4Addr>, now: Instant) {
        self.probed_between(probed, answered, now, now);
    }

    /// Comme `probed`, pour une sonde commencée à `started` et finie à `ended` : l'absence se
    /// compte depuis le début de la sonde, mais l'appareil qui a répondu a été vu à sa fin. Avec
    /// l'instant du début pour les deux, un passage plus long que le délai de grâce déclarait
    /// partis des appareils qui venaient de répondre.
    pub fn probed_between(
        &mut self,
        probed: &[Ipv4Addr],
        answered: &HashSet<Ipv4Addr>,
        started: Instant,
        ended: Instant,
    ) {
        let answering = self.answering(answered.iter().copied());
        for (key, present) in &mut self.present {
            if !probed.contains(&present.device.ip) {
                continue;
            }
            if answering.contains(key) {
                present.last_answer =
                    Some(present.last_answer.map_or(started, |at| at.max(started)));
                present.last_seen = present.last_seen.max(ended);
                present.missed = 0;
            } else {
                present.missed += 1;
            }
        }
    }

    /// Appareils qui ont répondu aux sondes à ces IP. Une réponse vaut pour un seul appareil :
    /// le plus récemment vu à cette IP. Après la réattribution d'une IP, l'ancien appareil
    /// restait sinon présent grâce aux réponses du nouveau.
    fn answering(&self, ips: impl Iterator<Item = Ipv4Addr>) -> HashSet<DeviceKey> {
        ips.filter_map(|ip| self.key_at(ip)).collect()
    }

    /// Départs décidés entre deux passages par la sonde de suivi : au moins `missed` sondes
    /// de suite sans réponse, et plus de réponse depuis le délai de grâce. La table des voisins
    /// n'y compte pas : elle garde l'appareil une trentaine de secondes après son départ.
    pub fn expire_silent(&mut self, now: Instant, missed: u32) -> Vec<Change> {
        let grace = self.grace;
        self.leave(
            |p| {
                p.missed >= missed
                    && now.saturating_duration_since(p.last_answer.unwrap_or(p.last_seen)) >= grace
            },
            now,
        )
    }

    /// Départs des appareils absents depuis au moins le délai de grâce, par IP croissante.
    /// À appeler après un passage complet seulement : après une mise en veille de
    /// l'ordinateur, ce passage revoit d'abord les appareils toujours là.
    pub fn expire(&mut self, now: Instant) -> Vec<Change> {
        let grace = self.grace;
        self.leave(|p| now.saturating_duration_since(p.last_seen) >= grace, now)
    }

    fn leave(&mut self, gone: impl Fn(&Present) -> bool, now: Instant) -> Vec<Change> {
        let gone: Vec<DeviceKey> = self
            .present
            .iter()
            .filter(|(_, p)| gone(p))
            .map(|(key, _)| *key)
            .collect();
        for key in &gone {
            if let Some(p) = self.present.get(key) {
                self.departed.insert(*key, (p.device.clone(), now));
            }
        }
        let mut changes: Vec<Change> = gone
            .into_iter()
            .filter_map(|key| self.present.remove(&key))
            .map(|p| Change {
                kind: ChangeKind::Left {
                    absent_for: now.saturating_duration_since(p.last_answer.unwrap_or(p.last_seen)),
                },
                device: p.device,
            })
            .collect();
        changes.sort_by_key(|change| change.device.ip);
        changes
    }

    fn see_one(&mut self, sighting: &Sighting, now: Instant) -> Option<Change> {
        let key = match sighting.key() {
            // Réponse à un ping sans MAC dans la table des voisins : l'appareil qui a cette IP.
            DeviceKey::Ip(ip) => self.key_at(ip).unwrap_or(DeviceKey::Ip(ip)),
            key => key,
        };
        self.departed.remove(&key);
        // MAC apprise pour un appareil connu jusque-là par sa seule IP : le même appareil.
        if !self.present.contains_key(&key)
            && let Some(mut known) = self.present.remove(&DeviceKey::Ip(sighting.ip))
        {
            known.device.merge(sighting);
            known.last_seen = now;
            self.present.insert(key, known);
            return None;
        }
        match self.present.get_mut(&key) {
            Some(known) => {
                let previous = known.device.ip;
                known.device.merge(sighting);
                known.last_seen = now;
                (previous != sighting.ip).then(|| Change {
                    kind: ChangeKind::IpChanged { previous },
                    device: known.device.clone(),
                })
            }
            None => {
                self.present.insert(
                    key,
                    Present {
                        device: sighting.clone(),
                        last_seen: now,
                        last_answer: None,
                        missed: 0,
                    },
                );
                Some(Change {
                    kind: ChangeKind::Arrived,
                    device: sighting.clone(),
                })
            }
        }
    }

    /// Un autre appareil présent occupe l'IP de `device` : une réponse à cette IP vient de lui,
    /// pas de `device`.
    pub fn taken_by_another(&self, device: &Sighting) -> bool {
        self.key_at(device.ip)
            .is_some_and(|key| key != device.key())
    }

    /// Appareil présent à cette IP, le plus récemment vu s'il y en a plusieurs.
    fn key_at(&self, ip: Ipv4Addr) -> Option<DeviceKey> {
        self.present
            .iter()
            .filter(|(_, p)| p.device.ip == ip)
            .max_by_key(|(_, p)| p.last_seen)
            .map(|(key, _)| *key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRACE: Duration = Duration::from_secs(300);

    fn device(last: u8, mac: Option<u8>) -> Sighting {
        Sighting {
            ip: Ipv4Addr::new(192, 168, 1, last),
            mac: mac.map(|m| MacAddr::new([0x02, 0, 0, 0, 0, m])),
            name: None,
            vendor: None,
        }
    }

    fn kinds(changes: &[Change]) -> Vec<(ChangeKind, Ipv4Addr)> {
        changes
            .iter()
            .map(|change| (change.kind.clone(), change.device.ip))
            .collect()
    }

    #[test]
    fn first_pass_is_a_silent_inventory() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        let all = [device(1, Some(1)), device(20, Some(20))];
        assert_eq!(tracker.inventory(&all, start), 2);
        assert!(
            tracker
                .see(&all, start + Duration::from_secs(60))
                .is_empty()
        );
        assert!(tracker.expire(start + Duration::from_secs(60)).is_empty());
        assert_eq!(tracker.present().len(), 2);
    }

    #[test]
    fn a_new_device_arrives_once() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[device(1, Some(1))], start);
        let phone = device(30, Some(30));
        let changes = tracker.see(&[device(1, Some(1)), phone.clone()], start);
        assert_eq!(kinds(&changes), [(ChangeKind::Arrived, phone.ip)]);
        assert!(tracker.see(&[phone], start).is_empty());
    }

    /// L'IP d'un appareil parti est donnée à un autre : les réponses à cette IP viennent du
    /// nouveau, et l'ancien part au bout du délai au lieu de rester présent grâce à elles.
    #[test]
    fn answers_at_a_reassigned_ip_keep_only_the_new_device() {
        let start = Instant::now();
        let mut tracker = Tracker::new(Duration::from_secs(10));
        let old = device(30, Some(0x30));
        let new = device(30, Some(0x31));
        tracker.inventory(std::slice::from_ref(&old), start);
        tracker.probed(&[old.ip], &[old.ip].into(), start);
        let step = Duration::from_secs(5);
        let arrived = tracker.see(std::slice::from_ref(&new), start + step);
        assert_eq!(kinds(&arrived), [(ChangeKind::Arrived, new.ip)]);
        let mut left = Vec::new();
        for n in 1..=4 {
            let now = start + step * n;
            tracker.probed_between(&[new.ip], &[new.ip].into(), now, now);
            left.extend(tracker.expire_silent(now, 2));
        }
        assert_eq!(
            kinds(&left),
            [(
                ChangeKind::Left {
                    absent_for: Duration::from_secs(10)
                },
                old.ip
            )]
        );
        assert_eq!(left[0].device.mac, old.mac);
        let present: Vec<Option<MacAddr>> = tracker.present().iter().map(|d| d.mac).collect();
        assert_eq!(present, [new.mac]);
    }

    /// entre deux passages, la sonde de suivi décide d'un départ en 10 s ; une seule
    /// sonde perdue ne suffit pas, et la table des voisins ne retient pas l'appareil.
    #[test]
    fn followup_decides_a_departure_after_two_missed_probes() {
        let start = Instant::now();
        let mut tracker = Tracker::new(Duration::from_secs(10));
        let phone = device(30, Some(0x30));
        let laptop = device(31, Some(0x31));
        tracker.inventory(&[phone.clone(), laptop.clone()], start);
        let probed = [phone.ip, laptop.ip];
        let step = Duration::from_secs(5);
        tracker.probed(&probed, &[phone.ip, laptop.ip].into(), start);
        // Le téléphone se tait ; l'entrée confirmée de la table des voisins le revoit encore.
        for n in 1..=2 {
            let now = start + step * n;
            tracker.probed(&probed, &[laptop.ip].into(), now);
            let _ = tracker.see(std::slice::from_ref(&phone), now);
            if n == 1 {
                assert!(
                    tracker.expire_silent(now, 2).is_empty(),
                    "une seule sonde manquée"
                );
            }
        }
        let changes = tracker.expire_silent(start + step * 2, 2);
        assert_eq!(
            kinds(&changes),
            [(
                ChangeKind::Left {
                    absent_for: Duration::from_secs(10)
                },
                phone.ip
            )]
        );
        assert_eq!(tracker.present().len(), 1);
    }

    #[test]
    fn stale_neighbor_entry_does_not_bring_a_departed_device_back() {
        let start = Instant::now();
        let mut tracker = Tracker::new(Duration::from_secs(10));
        let phone = device(30, Some(0x30));
        tracker.inventory(std::slice::from_ref(&phone), start);
        for n in 1..=2 {
            tracker.probed(
                &[phone.ip],
                &HashSet::new(),
                start + Duration::from_secs(5 * n),
            );
        }
        let left = start + Duration::from_secs(10);
        assert_eq!(tracker.expire_silent(left, 2).len(), 1);
        assert_eq!(
            tracker.recently_departed(left),
            std::slice::from_ref(&phone)
        );
        let later = left + Duration::from_secs(20);
        let seen = std::slice::from_ref(&phone);
        assert!(tracker.see_passive(seen, &[], later).is_empty());
        assert!(tracker.present().is_empty());
        let changes = tracker.see_passive(seen, &[phone.ip], later);
        assert_eq!(kinds(&changes), [(ChangeKind::Arrived, phone.ip)]);
        assert!(tracker.recently_departed(later).is_empty());
        let _ = tracker.expire(later + Duration::from_secs(10));
        let after_doubt = later + Duration::from_secs(10) + NEIGHBOR_DOUBT;
        assert!(tracker.recently_departed(after_doubt).is_empty());
        assert_eq!(
            kinds(&tracker.see_passive(seen, &[], after_doubt)),
            [(ChangeKind::Arrived, phone.ip)]
        );
    }

    #[test]
    fn sleeping_phone_does_not_leave_within_the_grace_delay() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        let phone = device(30, Some(30));
        tracker.inventory(std::slice::from_ref(&phone), start);
        // Veille : plus aucune réponse pendant 4 min 59 s, passage après passage.
        for minute in 1..5 {
            let now = start + Duration::from_secs(60 * minute);
            assert!(tracker.see(&[], now).is_empty());
            assert!(
                tracker.expire(now).is_empty(),
                "départ à tort à {minute} min"
            );
        }
        assert!(
            tracker
                .expire(start + GRACE - Duration::from_secs(1))
                .is_empty()
        );
        // Réveil : toujours là, aucune arrivée annoncée.
        assert!(
            tracker
                .see(&[phone], start + Duration::from_secs(299))
                .is_empty()
        );
        assert!(tracker.expire(start + Duration::from_secs(400)).is_empty());
    }

    #[test]
    fn device_leaves_after_the_grace_delay_and_can_come_back() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        let laptop = device(40, Some(40));
        tracker.inventory(std::slice::from_ref(&laptop), start);
        let changes = tracker.expire(start + GRACE);
        assert_eq!(
            kinds(&changes),
            [(ChangeKind::Left { absent_for: GRACE }, laptop.ip)]
        );
        assert!(tracker.present().is_empty());
        assert!(tracker.expire(start + GRACE * 2).is_empty());
        let back = tracker.see(std::slice::from_ref(&laptop), start + GRACE * 3);
        assert_eq!(kinds(&back), [(ChangeKind::Arrived, laptop.ip)]);
    }

    #[test]
    fn absence_counts_from_the_last_real_answer() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        let laptop = device(40, Some(40));
        tracker.inventory(std::slice::from_ref(&laptop), start);
        tracker.answered(&[laptop.ip], start);
        // Parti : la table des voisins le donne encore confirmé pendant 30 s.
        let table = start + Duration::from_secs(30);
        assert!(tracker.see(std::slice::from_ref(&laptop), table).is_empty());
        assert!(
            tracker
                .expire(table + GRACE - Duration::from_secs(1))
                .is_empty()
        );
        let changes = tracker.expire(table + GRACE);
        assert_eq!(
            kinds(&changes),
            [(
                ChangeKind::Left {
                    absent_for: GRACE + Duration::from_secs(30)
                },
                laptop.ip
            )]
        );
    }

    #[test]
    fn same_mac_on_a_new_ip_is_an_ip_change() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[device(50, Some(5))], start);
        let moved = device(51, Some(5));
        let changes = tracker.see(std::slice::from_ref(&moved), start);
        assert_eq!(
            kinds(&changes),
            [(
                ChangeKind::IpChanged {
                    previous: Ipv4Addr::new(192, 168, 1, 50)
                },
                moved.ip
            )]
        );
        assert_eq!(tracker.present()[0].ip, moved.ip);
    }

    #[test]
    fn stale_entry_of_the_old_ip_does_not_flap() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[device(50, Some(5))], start);
        // L'ancienne IP reste un moment confirmée dans la table des voisins.
        let both = [device(50, Some(5)), device(51, Some(5))];
        assert!(tracker.see(&both, start).is_empty());
        assert_eq!(tracker.present()[0].ip, device(50, None).ip);
        let changes = tracker.see(&[device(51, Some(5))], start);
        assert_eq!(changes.len(), 1);
        assert!(tracker.see(&both, start).is_empty());
        assert!(
            tracker
                .see(&[both[1].clone(), both[0].clone()], start)
                .is_empty()
        );
        assert_eq!(tracker.present()[0].ip, device(51, None).ip);
    }

    #[test]
    fn reply_without_mac_refreshes_the_device_at_that_ip() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[device(60, Some(6))], start);
        assert!(
            tracker
                .see(&[device(60, None)], start + Duration::from_secs(200))
                .is_empty()
        );
        assert!(tracker.expire(start + Duration::from_secs(400)).is_empty());
        assert_eq!(tracker.present()[0].mac, device(60, Some(6)).mac);
    }

    #[test]
    fn mac_learned_later_keeps_the_same_device() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[device(70, None)], start);
        let mut named = device(70, Some(7));
        named.name = Some("imprimante".into());
        assert!(tracker.see(&[named], start).is_empty());
        let present = tracker.present();
        assert_eq!(present.len(), 1);
        assert_eq!(present[0].name.as_deref(), Some("imprimante"));
        // Le nom reste connu quand un relevé suivant n'en apporte pas.
        assert!(tracker.see(&[device(70, Some(7))], start).is_empty());
        assert_eq!(tracker.present()[0].name.as_deref(), Some("imprimante"));
    }

    #[test]
    fn devices_without_mac_are_tracked_by_ip() {
        let start = Instant::now();
        let mut tracker = Tracker::new(GRACE);
        tracker.inventory(&[], start);
        let routed = device(80, None);
        assert_eq!(
            kinds(&tracker.see(std::slice::from_ref(&routed), start)),
            [(ChangeKind::Arrived, routed.ip)]
        );
        assert_eq!(kinds(&tracker.expire(start + GRACE)).len(), 1);
    }
}
