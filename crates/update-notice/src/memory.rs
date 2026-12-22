//! Mémoire des avis, dans un petit fichier JSON. Absente ou illisible, elle est vide : la version
//! installée sert alors de plancher. Un verrou sur un fichier voisin sépare les processus.

use std::collections::BTreeMap;
use std::fs::File;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Memory {
    /// L'utilisateur a lu ce que fait la vérification.
    pub explained: bool,
    /// Tentatives du jour : en cours, ou finies après une réponse, réussie ou non. Celle qui n'a
    /// obtenu aucune réponse est retirée.
    pub attempts: Vec<Attempt>,
    /// Par produit, canal et clé publique.
    slots: BTreeMap<String, Slot>,
}

/// Réservation de la vérification du jour. Son numéro la distingue d'une autre de la même seconde.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Attempt {
    pub at: u64,
    /// Numéro du `Checker` qui l'a faite.
    pub by: u64,
    id: u64,
}

impl Attempt {
    pub fn new(at: u64, by: u64) -> Self {
        Self {
            at,
            by,
            id: random(),
        }
    }
}

/// La bibliothèque standard tire au hasard les clés de chaque RandomState.
pub(crate) fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Slot {
    /// Texte exact du plus haut avis authentifié.
    pub notice: Option<String>,
    /// Signature de cet avis, vérifiée à chaque lecture.
    pub signature: Option<String>,
    pub checked_at: Option<u64>,
    pub ignored: Option<String>,
}

/// Attend son tour entre les processus ; le verrou est rendu quand le fichier est fermé.
pub(crate) fn lock(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))?;
    file.lock()?;
    Ok(file)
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
