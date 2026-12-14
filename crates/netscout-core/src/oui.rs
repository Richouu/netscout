//! Base des fabricants (OUI IEEE) : table embarquée et fichier de mise à jour facultatif.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use thiserror::Error;

use crate::i18n::{tr, trf};
use crate::mac::MacAddr;
use crate::oui_record;

/// Longueurs de préfixe des registres IEEE (MA-S, MA-M, MA-L), du plus précis au moins précis.
const PREFIX_BITS: [u8; 3] = [36, 28, 24];

/// Préfixes de virtualisation courants, absents du registre IEEE car administrés localement.
type VendorName = fn() -> &'static str;

const VIRTUAL_PREFIXES: [([u8; 3], VendorName); 2] = [
    ([0x52, 0x54, 0x00], || tr("QEMU/KVM (machine virtuelle)")),
    ([0x02, 0x42, 0xAC], || tr("Docker (conteneur)")),
];

mod table {
    include!(concat!(env!("OUT_DIR"), "/oui_table.rs"));
}

#[derive(Debug, Error)]
pub enum OuiError {
    #[error("{}", trf("fichier OUI illisible : {}", &[.0]))]
    Csv(#[from] csv::Error),
    #[error("{}", tr("le fichier OUI ne contient aucune entrée exploitable"))]
    NoEntries,
}

/// Base OUI. La table embarquée est toujours présente ; un CSV IEEE plus récent peut la compléter.
#[derive(Debug, Default)]
pub struct OuiDb {
    overrides: BTreeMap<u64, String>,
}

impl OuiDb {
    /// Base limitée à la table embarquée.
    pub fn embedded() -> Self {
        Self::default()
    }

    /// Table embarquée plus, s'il existe, `oui.csv` dans le répertoire de données XDG.
    /// Un fichier corrompu est ignoré : l'application garde la table embarquée.
    pub fn load_default() -> Self {
        let mut db = Self::embedded();
        let Some(path) = Self::update_path() else {
            return db;
        };
        match fs::read_to_string(&path) {
            Ok(text) => {
                if let Err(error) = db.apply_update(&text) {
                    tracing::warn!(path = %path.display(), %error, "mise à jour OUI ignorée");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "mise à jour OUI illisible");
            }
        }
        db
    }

    /// Emplacement du fichier de mise à jour (`~/.local/share/netscout/oui.csv`, ou le
    /// dossier `donnees` d'une copie portable).
    pub fn update_path() -> Option<PathBuf> {
        crate::store::Paths::detect().map(|paths| paths.data.join("oui.csv"))
    }

    /// Ajoute les entrées d'un CSV IEEE, prioritaires sur la table embarquée.
    pub fn apply_update(&mut self, csv_text: &str) -> Result<usize, OuiError> {
        let entries = oui_record::parse_csv(csv_text)?;
        if entries.is_empty() {
            return Err(OuiError::NoEntries);
        }
        let count = entries.len();
        self.overrides.extend(entries);
        Ok(count)
    }

    /// Nombre d'entrées de la table embarquée.
    pub fn embedded_len(&self) -> usize {
        table::KEYS.len()
    }

    /// Fabricant de l'adresse, en retenant le préfixe le plus long (MA-S, puis MA-M, puis MA-L).
    pub fn lookup(&self, mac: MacAddr) -> Option<&str> {
        PREFIX_BITS
            .iter()
            .find_map(|bits| {
                let key = oui_record::key(mac.as_u64(), *bits);
                self.overrides
                    .get(&key)
                    .map(String::as_str)
                    .or_else(|| embedded_name(key))
            })
            .or_else(|| virtual_vendor(mac))
    }
}

fn virtual_vendor(mac: MacAddr) -> Option<&'static str> {
    let [a, b, c, ..] = mac.octets();
    VIRTUAL_PREFIXES
        .iter()
        .find(|(prefix, _)| *prefix == [a, b, c])
        .map(|(_, name)| name())
}

fn embedded_name(key: u64) -> Option<&'static str> {
    let index = table::KEYS.binary_search(&key).ok()?;
    let offset = usize::try_from(*table::NAME_OFFSETS.get(index)?).ok()?;
    table::NAMES.get(offset..)?.split('\n').next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddr {
        s.parse().unwrap()
    }

    #[test]
    fn embedded_table_is_loaded() {
        assert!(OuiDb::embedded().embedded_len() > 50_000);
    }

    #[test]
    fn finds_ma_l_vendor() {
        let db = OuiDb::embedded();
        assert_eq!(
            db.lookup(mac("28:6F:B9:12:34:56")),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
    }

    #[test]
    fn unknown_prefix_returns_none() {
        // Préfixe localement administré : jamais attribué en MA-L.
        assert_eq!(OuiDb::embedded().lookup(mac("FE:FF:FF:00:00:01")), None);
    }

    #[test]
    fn recognizes_virtual_machine_prefix() {
        assert_eq!(
            OuiDb::embedded().lookup(mac("52:54:00:12:34:56")),
            Some("QEMU/KVM (machine virtuelle)")
        );
    }

    #[test]
    fn longest_prefix_wins() {
        let mut db = OuiDb::embedded();
        let csv = "Registry,Assignment,Organization Name,Organization Address\n\
                   MA-L,AABBCC,Court,x\n\
                   MA-M,AABBCCD,Moyen,x\n\
                   MA-S,AABBCCDDE,Long,x\n";
        assert_eq!(db.apply_update(csv).unwrap(), 3);
        assert_eq!(db.lookup(mac("AA:BB:CC:DD:EF:00")), Some("Long"));
        assert_eq!(db.lookup(mac("AA:BB:CC:D0:00:00")), Some("Moyen"));
        assert_eq!(db.lookup(mac("AA:BB:CC:00:00:00")), Some("Court"));
    }

    #[test]
    fn update_overrides_embedded() {
        let mut db = OuiDb::embedded();
        db.apply_update("Registry,Assignment,Organization Name,Organization Address\nMA-L,286FB9,\"Nouveau, Nom\",x\n")
            .unwrap();
        assert_eq!(db.lookup(mac("28:6F:B9:00:00:00")), Some("Nouveau, Nom"));
    }

    #[test]
    fn update_without_entries_is_rejected() {
        let mut db = OuiDb::embedded();
        assert!(matches!(
            db.apply_update("Registry,Assignment\n"),
            Err(OuiError::NoEntries)
        ));
    }
}
