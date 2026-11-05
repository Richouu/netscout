//! Hôtes épinglés, avec un nom personnalisé et une note, en JSON dans les données XDG.

use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::host::HostRecord;
use crate::mac::MacAddr;
use crate::store::{self, StoreError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Favorite {
    pub ip: Ipv4Addr,
    /// Dernière MAC connue : retrouve l'appareil si son IP change, et permet de le réveiller.
    pub mac: Option<MacAddr>,
    /// Nom choisi par l'utilisateur ; vide pour garder le nom trouvé sur le réseau.
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub note: String,
    /// Derniers nom et fabricant vus, pour afficher l'hôte quand il est éteint.
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
}

impl Favorite {
    pub fn from_record(record: &HostRecord) -> Self {
        Self {
            ip: record.ip,
            mac: record.mac,
            label: String::new(),
            note: String::new(),
            hostname: record.hostname.clone(),
            vendor: record.vendor.clone(),
        }
    }

    /// Hôte hors ligne qui représente le favori quand le scan ne l'a pas vu.
    pub fn placeholder(&self) -> HostRecord {
        let mut record = HostRecord::offline(self.ip);
        record.mac = self.mac;
        record.vendor.clone_from(&self.vendor);
        record.hostname.clone_from(&self.hostname);
        record
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Favorites {
    items: Vec<Favorite>,
}

impl Favorites {
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        match store::read_optional(path)? {
            Some(text) => {
                serde_json::from_str(&text).map_err(|error| StoreError::format(path, error))
            }
            None => Ok(Self::default()),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), StoreError> {
        let text =
            serde_json::to_vec_pretty(self).map_err(|error| StoreError::format(path, error))?;
        store::write_atomic(path, &text)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Favorite> {
        self.items.iter()
    }

    pub fn get(&self, ip: Ipv4Addr) -> Option<&Favorite> {
        self.items.iter().find(|favorite| favorite.ip == ip)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.get(ip).is_some()
    }

    /// Ajoute l'hôte s'il n'est pas favori, le retire sinon. Renvoie `true` s'il l'est devenu.
    pub fn toggle(&mut self, record: &HostRecord) -> bool {
        if let Some(index) = self.items.iter().position(|f| f.ip == record.ip) {
            self.items.remove(index);
            false
        } else {
            self.items.push(Favorite::from_record(record));
            self.items.sort_by_key(|favorite| favorite.ip);
            true
        }
    }

    /// Modifie le nom et la note ; `false` si l'IP n'est pas un favori.
    pub fn edit(&mut self, ip: Ipv4Addr, label: &str, note: &str) -> bool {
        match self.items.iter_mut().find(|favorite| favorite.ip == ip) {
            Some(favorite) => {
                label.trim().clone_into(&mut favorite.label);
                note.trim().clone_into(&mut favorite.note);
                true
            }
            None => false,
        }
    }

    /// Met à jour un favori avec un hôte vu en ligne : derniers nom, fabricant et MAC, et
    /// nouvelle IP si sa MAC est apparue ailleurs. Renvoie `true` si quelque chose a changé.
    pub fn observe(&mut self, record: &HostRecord) -> bool {
        let by_mac = record.mac.and_then(|mac| {
            self.items
                .iter()
                .position(|favorite| favorite.mac == Some(mac))
        });
        let Some(index) = by_mac.or_else(|| self.items.iter().position(|f| f.ip == record.ip))
        else {
            return false;
        };
        // L'IP a été reprise par un autre favori : on ne déplace pas celui-ci dessus.
        if self.items[index].ip != record.ip && self.contains(record.ip) {
            return false;
        }
        let favorite = &mut self.items[index];
        let before = favorite.clone();
        favorite.ip = record.ip;
        if record.mac.is_some() {
            favorite.mac = record.mac;
        }
        if record.hostname.is_some() {
            favorite.hostname.clone_from(&record.hostname);
        }
        if record.vendor.is_some() {
            favorite.vendor.clone_from(&record.vendor);
        }
        let changed = *favorite != before;
        if changed {
            self.items.sort_by_key(|favorite| favorite.ip);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Detection;
    use crate::store::testing::TempDir;

    const MAC: MacAddr = MacAddr::new([0xAA, 0, 0, 0, 0, 1]);

    fn record(last: u8, mac: Option<MacAddr>) -> HostRecord {
        let mut record = HostRecord::online(Ipv4Addr::new(10, 0, 0, last), Detection::Icmp, None);
        record.mac = mac;
        record.hostname = Some(format!("hote{last}"));
        record
    }

    #[test]
    fn toggle_adds_then_removes() {
        let mut favorites = Favorites::default();
        assert!(favorites.toggle(&record(5, Some(MAC))));
        assert!(favorites.contains(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!favorites.toggle(&record(5, Some(MAC))));
        assert!(!favorites.contains(Ipv4Addr::new(10, 0, 0, 5)));
    }

    #[test]
    fn edit_trims_label_and_note() {
        let mut favorites = Favorites::default();
        favorites.toggle(&record(5, None));
        assert!(favorites.edit(Ipv4Addr::new(10, 0, 0, 5), "  NAS  ", " salon "));
        let favorite = favorites.get(Ipv4Addr::new(10, 0, 0, 5)).unwrap();
        assert_eq!(
            (favorite.label.as_str(), favorite.note.as_str()),
            ("NAS", "salon")
        );
        assert!(!favorites.edit(Ipv4Addr::new(10, 0, 0, 9), "x", ""));
    }

    #[test]
    fn favorite_follows_its_mac_to_a_new_ip() {
        let mut favorites = Favorites::default();
        favorites.toggle(&record(5, Some(MAC)));
        assert!(favorites.observe(&record(7, Some(MAC))));
        assert!(favorites.get(Ipv4Addr::new(10, 0, 0, 5)).is_none());
        assert_eq!(
            favorites
                .get(Ipv4Addr::new(10, 0, 0, 7))
                .unwrap()
                .hostname
                .as_deref(),
            Some("hote7")
        );
        assert!(!favorites.observe(&record(7, Some(MAC))));
        assert!(!favorites.observe(&record(9, None)));
    }

    #[test]
    fn placeholder_keeps_last_known_data() {
        let favorite = Favorite::from_record(&record(5, Some(MAC)));
        let placeholder = favorite.placeholder();
        assert_eq!(placeholder.mac, Some(MAC));
        assert_eq!(placeholder.hostname.as_deref(), Some("hote5"));
        assert_eq!(placeholder.status, crate::host::HostStatus::Offline);
    }

    #[test]
    fn round_trips_through_json_file() {
        let dir = TempDir::new("favorites");
        let path = dir.0.join("favorites.json");
        assert_eq!(Favorites::load(&path).unwrap(), Favorites::default());
        let mut favorites = Favorites::default();
        favorites.toggle(&record(5, Some(MAC)));
        favorites.edit(Ipv4Addr::new(10, 0, 0, 5), "NAS", "");
        favorites.save(&path).unwrap();
        assert_eq!(Favorites::load(&path).unwrap(), favorites);
    }
}
