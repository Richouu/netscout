//! Carnet des réseaux (R7) : chaque réseau de client est reconnu par la MAC de sa passerelle,
//! avec un nom, une note et la date des visites, en JSON dans les données (`networks.json`).
//! Les favoris épinglés sur un réseau nommé lui appartiennent ; les autres restent visibles
//! partout.

use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::mac::MacAddr;
use crate::store::{self, StoreError};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// MAC de la passerelle : la clé du réseau.
    pub gateway_mac: MacAddr,
    /// Nom du client ou du lieu : « Cabinet Dupont ».
    pub name: String,
    #[serde(default)]
    pub note: String,
    /// Dernières passerelle et plage vues.
    #[serde(default)]
    pub gateway: Option<Ipv4Addr>,
    #[serde(default)]
    pub range: Option<String>,
    /// Première et avant-dernière visite, puis dernière, en millisecondes Unix.
    pub first_seen: u64,
    #[serde(default)]
    pub previous_visit: Option<u64>,
    pub last_seen: u64,
}

/// Une visite commence quand on revient après plus de 8 heures.
const VISIT_GAP_MS: u64 = 8 * 3600 * 1000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Networks {
    items: Vec<Network>,
}

impl Networks {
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

    pub fn iter(&self) -> impl Iterator<Item = &Network> {
        self.items.iter()
    }

    pub fn get(&self, gateway_mac: MacAddr) -> Option<&Network> {
        self.items
            .iter()
            .find(|network| network.gateway_mac == gateway_mac)
    }

    /// Nomme le réseau de cette passerelle, ou le renomme ; un nom vide l'oublie. Renvoie
    /// `false` si rien n'a changé.
    pub fn name(
        &mut self,
        gateway_mac: MacAddr,
        name: &str,
        note: &str,
        gateway: Option<Ipv4Addr>,
        now: u64,
    ) -> bool {
        let (name, note) = (name.trim(), note.trim());
        let index = self.items.iter().position(|n| n.gateway_mac == gateway_mac);
        match (index, name.is_empty()) {
            (None, true) => false,
            (Some(index), true) => {
                self.items.remove(index);
                true
            }
            (Some(index), false) => {
                let network = &mut self.items[index];
                let changed = network.name != name || network.note != note;
                name.clone_into(&mut network.name);
                note.clone_into(&mut network.note);
                changed
            }
            (None, false) => {
                self.items.push(Network {
                    gateway_mac,
                    name: name.to_owned(),
                    note: note.to_owned(),
                    gateway,
                    range: None,
                    first_seen: now,
                    previous_visit: None,
                    last_seen: now,
                });
                self.items
                    .sort_by_key(|network| network.name.to_lowercase());
                true
            }
        }
    }

    /// Note le passage sur un réseau connu ; une absence de plus de 8 heures ouvre une
    /// nouvelle visite (la précédente sert aux « nouveautés depuis la dernière visite »).
    pub fn visit(
        &mut self,
        gateway_mac: MacAddr,
        gateway: Option<Ipv4Addr>,
        range: Option<&str>,
        now: u64,
    ) -> bool {
        let Some(network) = self.items.iter_mut().find(|n| n.gateway_mac == gateway_mac) else {
            return false;
        };
        if now.saturating_sub(network.last_seen) > VISIT_GAP_MS {
            network.previous_visit = Some(network.last_seen);
        }
        network.last_seen = now;
        if gateway.is_some() {
            network.gateway = gateway;
        }
        if let Some(range) = range {
            network.range = Some(range.to_owned());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testing::TempDir;

    const BOX: MacAddr = MacAddr::new([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    const HOUR: u64 = 3600 * 1000;

    #[test]
    fn naming_renaming_and_forgetting() {
        let mut networks = Networks::default();
        assert!(!networks.name(BOX, "  ", "", None, 1));
        assert!(networks.name(BOX, " Cabinet Dupont ", "box au 1er", None, 1));
        assert_eq!(networks.get(BOX).unwrap().name, "Cabinet Dupont");
        assert!(!networks.name(BOX, "Cabinet Dupont", "box au 1er", None, 2));
        assert!(networks.name(BOX, "Cabinet Durand", "", None, 2));
        assert_eq!(networks.get(BOX).unwrap().first_seen, 1);
        assert!(networks.name(BOX, "", "", None, 3));
        assert!(networks.get(BOX).is_none());
    }

    #[test]
    fn a_long_absence_opens_a_new_visit() {
        let mut networks = Networks::default();
        assert!(!networks.visit(BOX, None, None, 0));
        networks.name(BOX, "Cabinet", "", None, 0);
        networks.visit(
            BOX,
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some("192.168.1.0/24"),
            HOUR,
        );
        assert_eq!(networks.get(BOX).unwrap().previous_visit, None);
        networks.visit(BOX, None, None, 20 * HOUR);
        let network = networks.get(BOX).unwrap();
        assert_eq!(
            (network.previous_visit, network.last_seen),
            (Some(HOUR), 20 * HOUR)
        );
        assert_eq!(network.gateway, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(network.range.as_deref(), Some("192.168.1.0/24"));
    }

    #[test]
    fn round_trip() {
        let dir = TempDir::new("networks");
        let path = dir.0.join("networks.json");
        assert_eq!(Networks::load(&path).unwrap(), Networks::default());
        let mut networks = Networks::default();
        networks.name(BOX, "Cabinet", "note", Some(Ipv4Addr::new(10, 0, 0, 1)), 5);
        networks.save(&path).unwrap();
        assert_eq!(Networks::load(&path).unwrap(), networks);
    }
}
