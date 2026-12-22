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

mod config;
mod fetch;
mod memory;
mod notice;
#[cfg(test)]
mod tests;

use std::fmt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use minisign_verify::{PublicKey, Signature};

use config::Config;
use fetch::{Policy, Session};
use memory::{Attempt, Memory};
pub use notice::{Date, Notice, Version};

/// Taille maximale de l'avis, et de sa signature.
const MAX_BYTES: usize = 4096;
/// Une vérification automatique par jour au plus.
const DAY_SECONDS: u64 = 24 * 60 * 60;
/// Délai d'une vérification entière : deux fichiers, leurs redirections et un nouvel essai.
const TIME_LIMIT: Duration = Duration::from_secs(30);
/// Clé publique des essais : elle n'est jamais acceptée par [`Checker::new`].
const TEST_KEY: &str = include_str!("../testdata/test-key.pub");
/// Début d'une clé publique minisign Ed25519 en base64.
const ED25519_PREFIX: &str = "RW";

/// Ce que le logiciel sait de lui-même.
#[derive(Clone, Copy, Debug)]
pub struct Program {
    /// Contenu de `update-notice.conf` : produit, canal, dépôt et clé publique.
    pub config: &'static str,
    /// Version installée : « 0.8.0 ».
    pub installed: &'static str,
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
    /// Faux si la mémoire n'a pas pu être écrite : ce qui précède ne vaut que pour ce lancement.
    pub saved: bool,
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
    /// Tiré au hasard : distingue ses tentatives de celles des autres lancements.
    id: u64,
    config: Config,
    installed: Version,
    key: PublicKey,
    /// Mémoire séparée par produit, canal et clé publique.
    slot: String,
    file: PathBuf,
    /// Mémoire qui n'a pas pu être écrite : elle vaut jusqu'à la fin du lancement.
    unsaved: Mutex<Option<Memory>>,
    policy: Policy,
    base: String,
    time_limit: Duration,
}

impl Checker {
    /// `None` tant que le logiciel n'a pas de vraie clé publique : la fonction est inactive.
    /// `file` garde la mémoire des avis, à côté des autres données du logiciel.
    pub fn new(program: Program, file: PathBuf) -> Option<Self> {
        let config = Config::parse(program.config)?;
        if !is_real_key(config.key) {
            return None;
        }
        let base = format!("https://github.com/{}", config.repository);
        Self::with(config, program.installed, file, Policy::github(), base)
    }

    fn with(
        config: Config,
        installed: &str,
        file: PathBuf,
        policy: Policy,
        base: String,
    ) -> Option<Self> {
        Some(Self {
            id: memory::random(),
            config,
            installed: Version::parse(installed)?,
            key: PublicKey::from_base64(config.key).ok()?,
            slot: format!("{}/{}/{}", config.product, config.channel, config.key),
            file,
            unsaved: Mutex::new(None),
            policy,
            base,
            time_limit: TIME_LIMIT,
        })
    }

    pub fn status(&self) -> Status {
        let unsaved = self.lock();
        self.status_of(&self.current(&unsaved), unsaved.is_none())
    }

    /// L'utilisateur a lu ce que fait la vérification. Avant cela, rien ne part tout seul.
    pub fn explained(&self) -> bool {
        self.current(&self.lock()).explained
    }

    pub fn set_explained(&self) -> Result<(), Error> {
        let status = self.update(|memory| {
            memory.explained = true;
            Ok(())
        })?;
        if status.saved {
            Ok(())
        } else {
            Err(Error::Memory)
        }
    }

    /// N'annonce plus cette version ; la suivante sera annoncée.
    pub fn ignore(&self, version: Version) -> Result<Status, Error> {
        self.update(|memory| {
            memory.slot_mut(&self.slot).ignored = Some(version.to_string());
            Ok(())
        })
    }

    /// Vrai si la vérification automatique du jour reste à faire. Une date dans le futur (horloge
    /// remise à l'heure) ne bloque pas les vérifications.
    pub fn due(&self, now: u64) -> bool {
        is_due(&self.current(&self.lock()), now)
    }

    /// Page de la version exacte, construite ici : l'avis ne fournit aucune adresse.
    pub fn page(&self, version: Version) -> String {
        format!(
            "https://github.com/{}/releases/tag/v{version}",
            self.config.repository
        )
    }

    /// Lit l'avis et le retient s'il passe tous les contrôles. Une erreur ne change jamais la
    /// plus haute version vue. Une tentative qui n'a obtenu aucune réponse ne compte pas pour la
    /// limite d'une fois par jour.
    pub fn check(&self, now: u64, trigger: Trigger) -> Result<Status, Error> {
        let (reservation, status) = self.reserve(now, trigger)?;
        let Some(reservation) = reservation else {
            return Ok(status);
        };
        if trigger == Trigger::Daily && !status.saved {
            self.release(reservation)?;
            return Err(Error::Memory);
        }
        let mut session = Session::new(self.time_limit);
        let received = self.receive(&mut session);
        if !session.contacted {
            self.release(reservation)?;
        }
        self.accept(received?, now)
    }

    /// Note la tentative avant toute requête ; `None` si celle du jour est déjà faite.
    fn reserve(&self, now: u64, trigger: Trigger) -> Result<(Option<Attempt>, Status), Error> {
        let mut reservation = None;
        let status = self.update(|memory| {
            if trigger == Trigger::Manual || is_due(memory, now) {
                let attempt = Attempt::new(now, self.id);
                memory.attempts.retain(|other| is_recent(other, now));
                memory.attempts.push(attempt);
                reservation = Some(attempt);
            }
            Ok(())
        })?;
        Ok((reservation, status))
    }

    /// Rend cette réservation, sans toucher à celles des autres.
    fn release(&self, reservation: Attempt) -> Result<(), Error> {
        self.update(|memory| {
            memory.attempts.retain(|other| *other != reservation);
            Ok(())
        })
        .map(|_| ())
    }

    /// Avis et signature, relus une seule fois s'ils ne vont pas ensemble : une publication a pu
    /// avoir lieu entre les deux lectures.
    fn receive(&self, session: &mut Session) -> Result<Signed, Error> {
        match self.receive_once(session) {
            Err(Error::Signature) => self.receive_once(session),
            result => result,
        }
    }

    fn receive_once(&self, session: &mut Session) -> Result<Signed, Error> {
        let mut file = |name: &str| {
            let url = format!("{}/releases/latest/download/{name}", self.base);
            fetch::get(&url, &self.policy, self.config.product, MAX_BYTES, session)
        };
        let bytes = file("avis.json")?;
        let signature = file("avis.json.minisig")?;
        self.open(&bytes, &signature)
    }

    /// Vérifie la signature sur les octets, et seulement ensuite lit le contenu.
    fn open(&self, bytes: &[u8], signature: &[u8]) -> Result<Signed, Error> {
        let text = std::str::from_utf8(signature).map_err(|_| Error::Signature)?;
        let decoded = Signature::decode(text).map_err(|_| Error::Signature)?;
        self.key
            .verify(bytes, &decoded, false)
            .map_err(|_| Error::Signature)?;
        Ok(Signed {
            notice: Notice::read(bytes, self.config.product, self.config.channel)
                .map_err(Error::Content)?,
            signature: text.to_owned(),
        })
    }

    fn accept(&self, signed: Signed, now: u64) -> Result<Status, Error> {
        let Signed { notice, signature } = signed;
        self.update(|memory| {
            let seen = self.seen(memory);
            let highest = seen.as_ref().map(|seen| seen.version);
            if notice.version < self.installed.max(highest.unwrap_or(self.installed)) {
                return Err(Error::Older);
            }
            if seen.is_some_and(|seen| seen.version == notice.version && seen != notice) {
                return Err(Error::Changed);
            }
            let slot = memory.slot_mut(&self.slot);
            slot.notice = Some(notice.text().to_owned());
            slot.signature = Some(signature);
            slot.checked_at = Some(now);
            Ok(())
        })
    }

    /// Plus haute version authentifiée avec la clé actuelle. La signature est gardée avec l'avis et
    /// vérifiée à chaque lecture : un fichier abîmé ou retouché vaut une mémoire vide.
    fn seen(&self, memory: &Memory) -> Option<Notice> {
        let slot = memory.slot(&self.slot)?;
        let (notice, signature) = (slot.notice.as_ref()?, slot.signature.as_ref()?);
        self.open(notice.as_bytes(), signature.as_bytes())
            .ok()
            .map(|signed| signed.notice)
    }

    fn status_of(&self, memory: &Memory, saved: bool) -> Status {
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
            saved,
        }
    }

    /// Mémoire du disque, avec ce que ce lancement n'a pas pu y écrire. Rien de ce qu'un autre
    /// processus a écrit entre-temps ne recule : ni la limite du jour, ni la plus haute version.
    fn current(&self, unsaved: &Option<Memory>) -> Memory {
        let mut memory = Memory::load(&self.file);
        let Some(mine) = unsaved else {
            return memory;
        };
        memory.explained |= mine.explained;
        // Ses propres tentatives, faites ou rendues, sont ici ; celles des autres, sur le disque.
        let own = |attempt: &Attempt| attempt.by == self.id;
        memory.attempts.retain(|attempt| !own(attempt));
        memory
            .attempts
            .extend(mine.attempts.iter().copied().filter(own));
        // Seul ce compartiment a pu changer ici : les autres ne sont que des copies.
        if let Some(my_slot) = mine.slot(&self.slot) {
            let seen = |memory: &Memory| self.seen(memory).map(|notice| notice.version);
            let newer = seen(mine) > seen(&memory);
            let slot = memory.slot_mut(&self.slot);
            if newer {
                slot.notice.clone_from(&my_slot.notice);
                slot.signature.clone_from(&my_slot.signature);
            }
            slot.checked_at = slot.checked_at.max(my_slot.checked_at);
            let ignored = |text: &Option<String>| text.as_deref().and_then(Version::parse);
            if ignored(&my_slot.ignored) > ignored(&slot.ignored) {
                slot.ignored.clone_from(&my_slot.ignored);
            }
        }
        memory
    }

    /// Lit, change et écrit la mémoire, à l'abri des autres threads et des autres processus. Si
    /// `change` refuse, rien n'est écrit. Ne couvre jamais une requête.
    fn update(
        &self,
        change: impl FnOnce(&mut Memory) -> Result<(), Error>,
    ) -> Result<Status, Error> {
        let mut unsaved = self.lock();
        let file_lock = memory::lock(&self.file);
        let mut memory = self.current(&unsaved);
        change(&mut memory)?;
        let saved = file_lock.is_ok() && memory.save(&self.file).is_ok();
        let status = self.status_of(&memory, saved);
        *unsaved = (!saved).then_some(memory);
        Ok(status)
    }

    fn lock(&self) -> MutexGuard<'_, Option<Memory>> {
        self.unsaved.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Avis dont la signature a été vérifiée.
struct Signed {
    notice: Notice,
    signature: String,
}

fn is_due(memory: &Memory, now: u64) -> bool {
    memory.explained
        && !memory
            .attempts
            .iter()
            .any(|attempt| is_recent(attempt, now))
}

fn is_recent(attempt: &Attempt, now: u64) -> bool {
    now.checked_sub(attempt.at)
        .is_some_and(|age| age < DAY_SECONDS)
}

/// Clé Ed25519 lisible, et autre que la clé d'essai.
fn is_real_key(key: &str) -> bool {
    key.starts_with(ED25519_PREFIX)
        && PublicKey::from_base64(key).is_ok()
        && TEST_KEY.lines().nth(1).map(str::trim) != Some(key)
}
