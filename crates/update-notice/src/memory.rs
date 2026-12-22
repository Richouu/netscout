//! Mémoire des avis, dans un petit fichier JSON. Absente ou illisible, elle est vide : la version
//! installée sert alors de plancher.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Memory {
    /// L'utilisateur a lu ce que fait la vérification.
    pub explained: bool,
    /// Dernière tentative qui a pu joindre GitHub, réussie ou non.
    pub last_attempt: Option<u64>,
    /// Par produit, canal et clé publique.
    slots: BTreeMap<String, Slot>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Slot {
    /// Texte exact du plus haut avis authentifié.
    pub notice: Option<String>,
    pub checked_at: Option<u64>,
    pub ignored: Option<String>,
}

impl Memory {
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    /// Écrit à côté puis renomme : une coupure ne laisse jamais un fichier à moitié écrit.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    pub fn slot(&self, name: &str) -> Option<&Slot> {
        self.slots.get(name)
    }

    pub fn slot_mut(&mut self, name: &str) -> &mut Slot {
        self.slots.entry(name.to_owned()).or_default()
    }
}
