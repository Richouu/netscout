//! Annonce d'une version plus récente, sans rien télécharger d'autre ni rien installer.
//!
//! Chaque version publiée sur GitHub porte deux petits fichiers : `avis.json` (produit, canal,
//! version, date) et sa signature minisign. [`Checker::check`] les lit, vérifie la signature
//! **avant** le contenu, puis retient la plus haute version authentifiée avec la clé intégrée au
//! logiciel. L'avis ne fournit ni adresse, ni message, ni commande : le lien et les textes
//! viennent du logiciel.
//!
//! L'avis signé prouve qu'une version a été annoncée. Il ne garantit pas le fichier que
//! l'utilisateur téléchargera ensuite, et son absence ne prouve pas que le logiciel est à jour.

#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod fetch;
mod memory;
mod notice;
#[cfg(test)]
mod tests;

use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;

use minisign_verify::{PublicKey, Signature};

use fetch::Policy;
use memory::Memory;
pub use notice::{Date, Notice, Version};

/// Taille maximale de l'avis, et de sa signature.
const MAX_BYTES: usize = 4096;
/// Une vérification automatique par jour au plus.
const DAY_SECONDS: u64 = 24 * 60 * 60;
/// Clé publique des essais : elle n'est jamais acceptée par [`Checker::new`].
const TEST_KEY: &str = include_str!("../testdata/test-key.pub");
/// Début d'une clé publique minisign Ed25519 en base64.
const ED25519_PREFIX: &str = "RW";

/// Ce que le logiciel sait de lui-même.
#[derive(Clone, Copy, Debug)]
pub struct Program {
    /// Nom du produit dans l'avis, et seul nom envoyé avec la requête : « netscout ».
    pub product: &'static str,
    pub channel: &'static str,
    /// Dépôt GitHub : « propriétaire/nom ».
    pub repository: &'static str,
    /// Version installée : « 0.8.0 ».
    pub installed: &'static str,
    /// Contenu du fichier `.pub` de minisign ; sans clé, la fonction est inactive.
    pub public_key: &'static str,
}

/// Qui demande la vérification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    /// Le logiciel, de lui-même : une fois par jour au plus.
    Daily,
    /// L'utilisateur, par un bouton.
    Manual,
}

/// Ce que l'on sait à cet instant, sans aucune requête.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Version plus récente que celle installée, et que l'utilisateur n'a pas ignorée.
    pub announced: Option<Notice>,
    /// Dernier avis authentifié, quelle que soit sa version.
    pub latest: Option<Notice>,
    /// Dernière vérification réussie, en secondes depuis 1970.
    pub checked_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Pas de réseau : GitHub n'a pas été joint.
    Unreachable,
    /// Aucun moyen de faire la requête : `curl` est absent.
    NoClient,
    /// Réponse refusée ou incomplète : code HTTP, redirection, taille, délai.
    Fetch(String),
    /// La signature ne correspond pas à l'avis reçu ou à la clé du logiciel.
    Signature,
    /// Avis signé mais illisible, ou destiné à un autre produit ou canal.
    Content(&'static str),
    /// Version inférieure à la plus haute déjà vue, ou à celle installée.
    Older,
    /// Même version que l'avis déjà vu, avec un contenu différent.
    Changed,
    /// Mémoire impossible à écrire : la limite d'une fois par jour ne serait pas tenue.
    Memory,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable => f.write_str("GitHub injoignable"),
            Self::NoClient => f.write_str("curl introuvable"),
            Self::Fetch(reason) => write!(f, "réponse refusée : {reason}"),
            Self::Signature => f.write_str("signature refusée"),
            Self::Content(reason) => write!(f, "avis refusé : {reason}"),
            Self::Older => f.write_str("avis plus ancien que la version connue"),
            Self::Changed => f.write_str("avis différent pour la même version"),
            Self::Memory => f.write_str("mémoire des avis impossible à écrire"),
        }
    }
}

impl std::error::Error for Error {}

/// Vérifie les annonces d'un logiciel. Les appels qui font une requête bloquent : les lancer hors
/// du thread de l'interface.
#[derive(Debug)]
pub struct Checker {
    program: Program,
    installed: Version,
    key: PublicKey,
    /// Mémoire séparée par produit, canal et clé publique.
    slot: String,
    file: PathBuf,
    /// Lecture puis écriture de la mémoire, sans jamais couvrir une requête.
    access: Mutex<()>,
    policy: Policy,
    base: String,
}

impl Checker {
    /// `None` tant que le logiciel n'a pas de vraie clé publique : la fonction est inactive.
    /// `file` garde la mémoire des avis, à côté des autres données du logiciel.
    pub fn new(program: Program, file: PathBuf) -> Option<Self> {
        let key = usable_key(program.public_key)?;
        let base = format!("https://github.com/{}", program.repository);
        Self::with(program, file, key, Policy::github(), base)
    }

    fn with(
        program: Program,
        file: PathBuf,
        key: &str,
        policy: Policy,
        base: String,
    ) -> Option<Self> {
        Some(Self {
            program,
            installed: Version::parse(program.installed)?,
            key: PublicKey::from_base64(key).ok()?,
            slot: format!("{}/{}/{key}", program.product, program.channel),
            file,
            access: Mutex::new(()),
            policy,
            base,
        })
    }

    pub fn status(&self) -> Status {
        self.status_of(&Memory::load(&self.file))
    }

    /// L'utilisateur a lu ce que fait la vérification. Avant cela, rien ne part tout seul.
    pub fn explained(&self) -> bool {
        Memory::load(&self.file).explained
    }

    pub fn set_explained(&self) -> Result<(), Error> {
        self.update(|memory| memory.explained = true).map(|_| ())
    }

    /// N'annonce plus cette version ; la suivante sera annoncée.
    pub fn ignore(&self, version: Version) -> Result<Status, Error> {
        self.update(|memory| {
            memory.slot_mut(&self.slot).ignored = Some(version.to_string());
        })
        .map(|memory| self.status_of(&memory))
    }

    /// Vrai si la vérification automatique du jour reste à faire. Une date dans le futur (horloge
    /// remise à l'heure) ne bloque pas les vérifications.
    pub fn due(&self, now: u64) -> bool {
        let memory = Memory::load(&self.file);
        memory.explained && is_due(memory.last_attempt, now)
    }

    /// Page de la version exacte, construite ici : l'avis ne fournit aucune adresse.
    pub fn page(&self, version: Version) -> String {
        format!(
            "https://github.com/{}/releases/tag/v{version}",
            self.program.repository
        )
    }

    /// Lit l'avis et le retient s'il passe tous les contrôles. Une erreur ne change jamais la
    /// plus haute version vue. Une tentative qui n'a pas joint GitHub ne compte pas pour la
    /// limite d'une fois par jour.
    pub fn check(&self, now: u64, trigger: Trigger) -> Result<Status, Error> {
        let mut previous = None;
        let mut allowed = true;
        let recorded = self.update(|memory| {
            allowed = trigger == Trigger::Manual
                || (memory.explained && is_due(memory.last_attempt, now));
            if allowed {
                previous = memory.last_attempt.replace(now);
            }
        });
        if !allowed {
            return Ok(self.status());
        }
        if trigger == Trigger::Daily {
            recorded?;
        }
        let notice = match self.receive() {
            Ok(notice) => notice,
            Err(error) => {
                if error == Error::Unreachable {
                    let _ = self.update(|memory| memory.last_attempt = previous);
                }
                return Err(error);
            }
        };
        self.accept(notice, now)
    }

    /// Avis et signature, relus une seule fois s'ils ne vont pas ensemble : une publication a pu
    /// avoir lieu entre les deux lectures.
    fn receive(&self) -> Result<Notice, Error> {
        match self.receive_once() {
            Err(Error::Signature) => self.receive_once(),
            result => result,
        }
    }

    fn receive_once(&self) -> Result<Notice, Error> {
        let file = |name: &str| {
            let url = format!("{}/releases/latest/download/{name}", self.base);
            fetch::get(&url, &self.policy, self.program.product, MAX_BYTES)
        };
        let bytes = file("avis.json")?;
        let signature = file("avis.json.minisig")?;
        self.verify(&bytes, &signature)?;
        Notice::read(&bytes, self.program.product, self.program.channel).map_err(Error::Content)
    }

    fn verify(&self, bytes: &[u8], signature: &[u8]) -> Result<(), Error> {
        let signature = std::str::from_utf8(signature)
            .ok()
            .and_then(|text| Signature::decode(text).ok())
            .ok_or(Error::Signature)?;
        self.key
            .verify(bytes, &signature, false)
            .map_err(|_| Error::Signature)
    }

    fn accept(&self, notice: Notice, now: u64) -> Result<Status, Error> {
        let _guard = self.lock();
        let mut memory = Memory::load(&self.file);
        let seen = self.seen(&memory);
        let highest = seen.as_ref().map(|seen| seen.version);
        if notice.version < self.installed.max(highest.unwrap_or(self.installed)) {
            return Err(Error::Older);
        }
        if seen.is_some_and(|seen| seen.version == notice.version && seen != notice) {
            return Err(Error::Changed);
        }
        let slot = memory.slot_mut(&self.slot);
        slot.notice = Some(notice.text().to_owned());
        slot.checked_at = Some(now);
        // Sans mémoire inscriptible, le résultat demandé par l'utilisateur reste affiché.
        let _ = memory.save(&self.file);
        Ok(self.status_of(&memory))
    }

    /// Plus haute version authentifiée avec la clé actuelle.
    fn seen(&self, memory: &Memory) -> Option<Notice> {
        let text = memory.slot(&self.slot)?.notice.as_ref()?;
        Notice::read(text.as_bytes(), self.program.product, self.program.channel).ok()
    }

    fn status_of(&self, memory: &Memory) -> Status {
        let slot = memory.slot(&self.slot);
        let ignored = slot
            .and_then(|slot| slot.ignored.as_deref())
            .and_then(Version::parse);
        let latest = self.seen(memory);
        Status {
            announced: latest.clone().filter(|notice| {
                notice.version > self.installed && Some(notice.version) != ignored
            }),
            latest,
            checked_at: slot.and_then(|slot| slot.checked_at),
        }
    }

    fn update(&self, change: impl FnOnce(&mut Memory)) -> Result<Memory, Error> {
        let _guard = self.lock();
        let mut memory = Memory::load(&self.file);
        change(&mut memory);
        memory.save(&self.file).map_err(|_| Error::Memory)?;
        Ok(memory)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.access
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn is_due(last_attempt: Option<u64>, now: u64) -> bool {
    last_attempt.is_none_or(|last| last > now || now - last >= DAY_SECONDS)
}

/// Ligne de clé d'un fichier `.pub` de minisign : Ed25519 seulement, et jamais la clé d'essai.
fn usable_key(text: &str) -> Option<&str> {
    let key = key_line(text)?;
    let valid = key.starts_with(ED25519_PREFIX) && PublicKey::from_base64(key).is_ok();
    (valid && key_line(TEST_KEY) != Some(key)).then_some(key)
}

fn key_line(text: &str) -> Option<&str> {
    let mut lines = text.lines();
    lines
        .next()
        .filter(|line| line.starts_with("untrusted comment:"))?;
    lines.next().map(str::trim).filter(|line| !line.is_empty())
}
