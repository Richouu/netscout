//! Fichiers de la surveillance, dans `<données>/watch/` : journal des événements, appareils
//! déjà vus et verrou qui empêche deux surveillances en même temps (fenêtre et tâche de fond).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{Event, JournalEntry, RunError, Sighting};
use crate::favorites::Favorites;
use crate::history::History;
use crate::mac::MacAddr;
use crate::store::{self, Paths, StoreError};

/// Événements gardés dans le journal ; les plus anciens sont retirés au-delà.
pub const JOURNAL_MAX_ENTRIES: usize = 5000;
/// Lignes tolérées en plus avant de réécrire le journal, pour ne pas le réécrire à chaque ajout.
const JOURNAL_SLACK: usize = 500;

pub fn journal_file(paths: &Paths) -> PathBuf {
    paths.watch_dir().join("journal.jsonl")
}

fn known_file(paths: &Paths) -> PathBuf {
    paths.watch_dir().join("known.json")
}

fn lock_file(paths: &Paths) -> PathBuf {
    paths.watch_dir().join("watch.lock")
}

/// Événements du journal, du plus ancien au plus récent. Une ligne illisible (coupure pendant
/// une écriture) est ignorée.
pub fn read_journal(path: &Path) -> Result<Vec<JournalEntry>, StoreError> {
    Ok(store::read_optional(path)?
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect())
}

/// Une surveillance tourne déjà, dans ce processus ou un autre.
pub fn is_running(paths: &Paths) -> bool {
    matches!(WatchLock::acquire(paths), Err(RunError::AlreadyRunning))
}

/// Verrou de la surveillance, relâché à la fermeture du fichier (fin du processus comprise).
pub struct WatchLock {
    _file: File,
}

impl WatchLock {
    pub fn acquire(paths: &Paths) -> Result<Self, RunError> {
        let path = lock_file(paths);
        let dir = paths.watch_dir();
        fs::create_dir_all(&dir).map_err(|error| StoreError::io(&dir, error))?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|error| StoreError::io(&path, error))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => Err(RunError::AlreadyRunning),
            Err(TryLockError::Error(error)) => Err(StoreError::io(&path, error).into()),
        }
    }
}

/// Journal en JSON Lines : une ligne ajoutée par événement, sans réécrire le fichier.
struct Journal {
    path: PathBuf,
    lines: usize,
}

impl Journal {
    fn open(path: PathBuf) -> Result<Self, StoreError> {
        let lines = store::read_optional(&path)?.map_or(0, |text| text.lines().count());
        Ok(Self { path, lines })
    }

    fn append(&mut self, entry: &JournalEntry) -> Result<(), StoreError> {
        let mut line =
            serde_json::to_string(entry).map_err(|error| StoreError::format(&self.path, error))?;
        line.push('\n');
        OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| {
                // Une écriture coupée a laissé une ligne sans fin : sans ce retour à la ligne,
                // l'événement suivant lui serait collé et se perdrait avec elle.
                if file.seek(SeekFrom::End(0))? > 0 {
                    let mut last = [0u8];
                    file.seek(SeekFrom::End(-1))?;
                    file.read_exact(&mut last)?;
                    if last[0] != b'\n' {
                        line.insert(0, '\n');
                    }
                }
                file.write_all(line.as_bytes())
            })
            .map_err(|error| StoreError::io(&self.path, error))?;
        self.lines += 1;
        if self.lines > JOURNAL_MAX_ENTRIES + JOURNAL_SLACK {
            self.trim()?;
        }
        Ok(())
    }

    fn trim(&mut self) -> Result<(), StoreError> {
        let text = store::read_optional(&self.path)?.unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let kept = &lines[lines.len().saturating_sub(JOURNAL_MAX_ENTRIES)..];
        let mut out = kept.join("\n");
        out.push('\n');
        store::write_atomic(&self.path, out.as_bytes())?;
        self.lines = kept.len();
        Ok(())
    }
}

/// Appareils déjà vus : par MAC, ou par IP pour ceux dont la MAC n'est pas connue.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownDevices {
    macs: BTreeSet<MacAddr>,
    ips: BTreeSet<Ipv4Addr>,
}

impl KnownDevices {
    pub fn contains(&self, device: &Sighting) -> bool {
        match device.mac {
            Some(mac) => self.macs.contains(&mac),
            None => self.ips.contains(&device.ip),
        }
    }

    /// Renvoie `true` si l'appareil n'était pas encore connu.
    pub fn insert(&mut self, mac: Option<MacAddr>, ip: Ipv4Addr) -> bool {
        match mac {
            Some(mac) => self.macs.insert(mac),
            None => self.ips.insert(ip),
        }
    }
}

/// Fichiers ouverts par la surveillance en cours, verrou compris.
pub struct WatchFiles {
    journal: Journal,
    known: KnownDevices,
    known_path: PathBuf,
    _lock: WatchLock,
}

impl WatchFiles {
    /// Prend le verrou, puis charge le journal et les appareils déjà vus : ceux de la
    /// surveillance, des favoris et de l'historique des scans.
    pub fn open(paths: &Paths) -> Result<Self, RunError> {
        let lock = WatchLock::acquire(paths)?;
        let known_path = known_file(paths);
        let mut known: KnownDevices = match store::read_optional(&known_path)? {
            Some(text) => serde_json::from_str(&text).unwrap_or_else(|error| {
                tracing::warn!(%error, "appareils connus illisibles : liste repartie de zéro");
                KnownDevices::default()
            }),
            None => KnownDevices::default(),
        };
        match Favorites::load(&paths.favorites_file()) {
            Ok(favorites) => {
                for favorite in favorites.iter() {
                    known.insert(favorite.mac, favorite.ip);
                }
            }
            Err(error) => tracing::warn!(%error, "favoris illisibles"),
        }
        let history = History::new(paths.history_dir());
        for info in history.list().unwrap_or_default() {
            match history.load(info.started_ms) {
                Ok(snapshot) => {
                    for host in &snapshot.hosts {
                        known.insert(host.mac, host.ip);
                    }
                }
                Err(error) => tracing::warn!(%error, "scan de l'historique illisible"),
            }
        }
        Ok(Self {
            journal: Journal::open(journal_file(paths))?,
            known,
            known_path,
            _lock: lock,
        })
    }

    pub fn known(&self) -> &KnownDevices {
        &self.known
    }

    /// Ajoute les appareils à ceux déjà vus et enregistre la liste si elle a changé.
    pub fn remember<'a>(&mut self, devices: impl IntoIterator<Item = &'a Sighting>) {
        let mut changed = false;
        for device in devices {
            changed |= self.known.insert(device.mac, device.ip);
        }
        if !changed {
            return;
        }
        let saved = serde_json::to_vec(&self.known)
            .map_err(|error| StoreError::format(&self.known_path, error))
            .and_then(|text| store::write_atomic(&self.known_path, &text));
        if let Err(error) = saved {
            tracing::warn!(%error, "appareils connus non enregistrés");
        }
    }

    /// Ajoute l'événement au journal, daté de maintenant. Une erreur d'écriture ne coupe pas
    /// la surveillance : elle est signalée dans les journaux du programme.
    pub fn record(&mut self, event: Event) -> JournalEntry {
        let entry = JournalEntry {
            at_ms: crate::history::now_millis(),
            event,
        };
        if let Err(error) = self.journal.append(&entry) {
            tracing::warn!(%error, "journal de surveillance non écrit");
        }
        entry
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::favorites::Favorite;
    use crate::store::testing::TempDir;

    fn sighting(last: u8, mac: Option<u8>) -> Sighting {
        Sighting {
            ip: Ipv4Addr::new(10, 0, 0, last),
            mac: mac.map(|m| MacAddr::new([0x02, 0, 0, 0, 0, m])),
            name: None,
            vendor: None,
        }
    }

    /// Un autre test qui lance un programme (fork puis exec) peut garder une copie d'un
    /// descripteur, donc du verrou, pendant quelques millisecondes après sa fermeture ici.
    fn open_when_free(paths: &Paths) -> WatchFiles {
        for _ in 0..200 {
            match WatchFiles::open(paths) {
                Err(RunError::AlreadyRunning) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                opened => return opened.unwrap(),
            }
        }
        panic!("verrou jamais relâché");
    }

    #[test]
    fn lock_prevents_a_second_watch() {
        let dir = TempDir::new("watch-lock");
        let paths = Paths::under(&dir.0);
        assert!(!is_running(&paths));
        let first = WatchFiles::open(&paths).unwrap();
        assert!(is_running(&paths));
        assert!(matches!(
            WatchFiles::open(&paths),
            Err(RunError::AlreadyRunning)
        ));
        drop(first);
        open_when_free(&paths);
    }

    #[test]
    fn journal_appends_and_survives_a_torn_line() {
        let dir = TempDir::new("watch-journal");
        let paths = Paths::under(&dir.0);
        let mut files = WatchFiles::open(&paths).unwrap();
        files.record(Event::Started {
            network: "10.0.0.0/24".into(),
            present: 3,
        });
        let arrived = files.record(Event::Arrived {
            device: sighting(9, Some(9)),
            unknown: true,
        });
        // Coupure au milieu d'une écriture : la ligne incomplète est ignorée.
        OpenOptions::new()
            .append(true)
            .open(journal_file(&paths))
            .unwrap()
            .write_all(b"{\"at_ms\":1,\"ev")
            .unwrap();
        let entries = read_journal(&journal_file(&paths)).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1], arrived);
        // L'événement suivant n'est pas collé à la ligne coupée.
        let left = files.record(Event::Left {
            device: sighting(9, Some(9)),
            absent_secs: 300,
        });
        let entries = read_journal(&journal_file(&paths)).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2], left);
        assert!(
            read_journal(&dir.0.join("absent.jsonl"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn journal_keeps_the_latest_entries() {
        let dir = TempDir::new("watch-trim");
        let paths = Paths::under(&dir.0);
        let mut files = WatchFiles::open(&paths).unwrap();
        for present in 0..JOURNAL_MAX_ENTRIES + JOURNAL_SLACK + 1 {
            files.record(Event::Started {
                network: String::new(),
                present,
            });
        }
        let entries = read_journal(&journal_file(&paths)).unwrap();
        assert_eq!(entries.len(), JOURNAL_MAX_ENTRIES);
        assert_eq!(
            entries.last().map(|entry| &entry.event),
            Some(&Event::Started {
                network: String::new(),
                present: JOURNAL_MAX_ENTRIES + JOURNAL_SLACK,
            })
        );
    }

    #[test]
    fn favorites_history_and_past_watches_count_as_known() {
        use crate::history::Snapshot;
        use crate::host::{Detection, HostRecord};
        use crate::scanner::ScanSummary;

        let dir = TempDir::new("watch-known");
        let paths = Paths::under(&dir.0);
        let mut favorites = Favorites::default();
        let mut favorite = HostRecord::online(Ipv4Addr::new(10, 0, 0, 1), Detection::Icmp, None);
        favorite.mac = sighting(1, Some(1)).mac;
        favorites.toggle(&favorite);
        favorites.save(&paths.favorites_file()).unwrap();
        assert!(favorites.iter().any(|f: &Favorite| f.mac == favorite.mac));
        let scanned = HostRecord::online(Ipv4Addr::new(10, 0, 0, 2), Detection::Icmp, None);
        let summary = ScanSummary {
            total: 1,
            probed: 1,
            online: 1,
            cancelled: false,
            neighbors_available: true,
            duration_ms: 1,
        };
        History::new(paths.history_dir())
            .save(&Snapshot::new(1_000, "10.0.0.0/24", summary, vec![scanned]))
            .unwrap();

        let mut files = WatchFiles::open(&paths).unwrap();
        assert!(files.known().contains(&sighting(1, Some(1))));
        assert!(files.known().contains(&sighting(2, None)));
        assert!(!files.known().contains(&sighting(3, Some(3))));
        files.remember([&sighting(3, Some(3))]);
        drop(files);
        let files = open_when_free(&paths);
        assert!(files.known().contains(&sighting(3, Some(3))));
        // Une MAC connue reste connue sur une autre IP.
        assert!(files.known().contains(&sighting(40, Some(3))));
    }
}
