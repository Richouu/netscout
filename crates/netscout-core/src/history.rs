//! Historique des scans et comparaison avec le scan précédent de la même plage.
//!
//! Un scan terminé est enregistré en JSON dans `~/.local/share/netscout/history/`, un fichier
//! par scan, nommé par son instant de début. Seuls les hôtes en ligne sont gardés.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset, macros::format_description};

use crate::host::{DeviceKey, HostRecord, HostStatus};
use crate::i18n::{self, Lang};
use crate::scanner::ScanSummary;
use crate::store::{self, StoreError};

/// Scans gardés ; les plus anciens sont effacés au-delà.
pub const MAX_SNAPSHOTS: usize = 50;
const INFO_PREFIX: &[u8] = b"{\"info\":";
const MAX_INFO_LINE: u64 = 128 * 1024;

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// Lit le fuseau local. À appeler au tout début de `main` : la lecture n'est fiable que tant
/// que le programme n'a qu'un thread (limite de la crate `time`). Sinon l'heure reste en UTC.
pub fn init_local_offset() {
    if let Ok(offset) = UtcOffset::current_local_offset() {
        let _ = LOCAL_OFFSET.set(offset);
    }
}

/// Date lisible d'un instant en millisecondes Unix : « 05/11/2026 14:32 », « 5 Nov 2026 14:32 »
/// en anglais (le jour et le mois ne s'y confondent pas).
pub fn format_timestamp(millis: u64) -> String {
    match i18n::current() {
        Lang::Fr => format_with(
            millis,
            format_description!("[day]/[month]/[year] [hour]:[minute]"),
        ),
        Lang::En => format_with(
            millis,
            format_description!("[day padding:none] [month repr:short] [year] [hour]:[minute]"),
        ),
    }
}

/// Le jour seul, pour un nom de fichier : « 05-11-2026 », « 5-Nov-2026 » en anglais.
pub fn format_file_date(millis: u64) -> String {
    match i18n::current() {
        Lang::Fr => format_with(millis, format_description!("[day]-[month]-[year]")),
        Lang::En => format_with(
            millis,
            format_description!("[day padding:none]-[month repr:short]-[year]"),
        ),
    }
}

/// Date et heure à la seconde : « 05/11/2026 14:32:07 », « 5 Nov 2026 14:32:07 ».
pub fn format_timestamp_seconds(millis: u64) -> String {
    format_timestamp_seconds_in(i18n::current(), millis)
}

/// Comme [`format_timestamp_seconds`], dans la langue `lang` : les fichiers lus par des
/// scripts gardent le format français quelle que soit la langue de l'interface.
pub fn format_timestamp_seconds_in(lang: Lang, millis: u64) -> String {
    match lang {
        Lang::Fr => format_with(
            millis,
            format_description!("[day]/[month]/[year] [hour]:[minute]:[second]"),
        ),
        Lang::En => format_with(
            millis,
            format_description!(
                "[day padding:none] [month repr:short] [year] [hour]:[minute]:[second]"
            ),
        ),
    }
}

/// Heure à la seconde : « 14:32:07 ».
pub fn format_time_of_day(millis: u64) -> String {
    format_with(millis, format_description!("[hour]:[minute]:[second]"))
}

fn format_with(millis: u64, format: &[time::format_description::BorrowedFormatItem<'_>]) -> String {
    let seconds = i64::try_from(millis / 1000).unwrap_or(i64::MAX);
    let offset = LOCAL_OFFSET.get().copied().unwrap_or(UtcOffset::UTC);
    OffsetDateTime::from_unix_timestamp(seconds)
        .ok()
        .and_then(|date| date.to_offset(offset).format(format).ok())
        .unwrap_or_default()
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Début du scan, en millisecondes Unix : sert aussi d'identifiant.
    pub started_ms: u64,
    /// Plage telle que saisie.
    pub range: String,
    pub summary: ScanSummary,
    pub hosts: Vec<HostRecord>,
}

impl Snapshot {
    pub fn new(started_ms: u64, range: &str, summary: ScanSummary, hosts: Vec<HostRecord>) -> Self {
        let hosts = hosts
            .into_iter()
            .filter(|host| host.status == HostStatus::Online)
            .collect();
        Self {
            started_ms,
            range: normalize_range(range),
            summary,
            hosts,
        }
    }
}

/// Résumé d'un scan pour la liste de l'historique, sans ses hôtes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SnapshotInfo {
    pub started_ms: u64,
    pub range: String,
    pub online: usize,
    pub cancelled: bool,
}

impl From<&Snapshot> for SnapshotInfo {
    fn from(snapshot: &Snapshot) -> Self {
        Self {
            started_ms: snapshot.started_ms,
            range: snapshot.range.clone(),
            online: snapshot.hosts.len(),
            cancelled: snapshot.summary.cancelled,
        }
    }
}

/// Deux saisies de la même plage (« 10.0.0.0/24 » et « 10.0.0.0/24 ») se comparent.
pub fn normalize_range(range: &str) -> String {
    range
        .split([',', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

pub struct History {
    dir: PathBuf,
}

impl History {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn file(&self, started_ms: u64) -> PathBuf {
        self.dir.join(format!("{started_ms}.json"))
    }

    /// Enregistre un scan puis efface les plus anciens au-delà de `MAX_SNAPSHOTS`.
    pub fn save(&self, snapshot: &Snapshot) -> Result<(), StoreError> {
        let path = self.file(snapshot.started_ms);
        let snapshot_json =
            serde_json::to_vec(snapshot).map_err(|error| StoreError::format(&path, error))?;
        let mut json = INFO_PREFIX.to_vec();
        serde_json::to_writer(&mut json, &SnapshotInfo::from(snapshot))
            .map_err(|error| StoreError::format(&path, error))?;
        json.extend_from_slice(b",\n");
        json.extend_from_slice(&snapshot_json[1..]);
        store::write_atomic(&path, &json)?;
        let ids = self.ids()?;
        for &old in ids.iter().rev().skip(MAX_SNAPSHOTS) {
            let _ = fs::remove_file(self.file(old));
        }
        Ok(())
    }

    pub fn load(&self, started_ms: u64) -> Result<Snapshot, StoreError> {
        let path = self.file(started_ms);
        read_snapshot(history_reader(&path)?, &path)
    }

    /// Scans enregistrés, du plus récent au plus ancien. Un résumé illisible est ignoré.
    pub fn list(&self) -> Result<Vec<SnapshotInfo>, StoreError> {
        let mut infos: Vec<SnapshotInfo> = self
            .ids()?
            .into_iter()
            .rev()
            .filter_map(|id| match self.info(id) {
                Ok(info) => Some(info),
                Err(error) => {
                    tracing::warn!(%error, "scan de l'historique illisible");
                    None
                }
            })
            .collect();
        infos.sort_by_key(|info| std::cmp::Reverse(info.started_ms));
        Ok(infos)
    }

    fn info(&self, started_ms: u64) -> Result<SnapshotInfo, StoreError> {
        let path = self.file(started_ms);
        let mut reader = history_reader(&path)?;
        let mut line = Vec::new();
        reader
            .by_ref()
            .take(MAX_INFO_LINE)
            .read_until(b'\n', &mut line)
            .map_err(|error| StoreError::io(&path, error))?;
        if let Some(info) = line
            .strip_prefix(INFO_PREFIX)
            .and_then(|line| line.strip_suffix(b",\n"))
        {
            return serde_json::from_slice(info).map_err(|error| StoreError::format(&path, error));
        }
        reader
            .rewind()
            .map_err(|error| StoreError::io(&path, error))?;
        read_snapshot(reader, &path).map(|snapshot| SnapshotInfo::from(&snapshot))
    }

    /// Dernier scan complet de cette plage, pour la comparaison.
    pub fn previous(&self, range: &str) -> Result<Option<Snapshot>, StoreError> {
        self.before(range, u64::MAX)
    }

    /// Dernier scan complet de cette plage commencé avant `before_ms` : le scan précédent, ou
    /// celui de la dernière visite d'un réseau du carnet.
    pub fn before(&self, range: &str, before_ms: u64) -> Result<Option<Snapshot>, StoreError> {
        let range = normalize_range(range);
        for id in self.ids()?.into_iter().rev().filter(|&id| id < before_ms) {
            match self.load(id) {
                Ok(snapshot) if snapshot.range == range && !snapshot.summary.cancelled => {
                    return Ok(Some(snapshot));
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "scan de l'historique illisible"),
            }
        }
        Ok(None)
    }

    pub fn clear(&self) -> Result<(), StoreError> {
        for id in self.ids()? {
            let path = self.file(id);
            fs::remove_file(&path).map_err(|error| StoreError::io(&path, error))?;
        }
        Ok(())
    }

    /// Identifiants triés du plus ancien au plus récent.
    fn ids(&self) -> Result<Vec<u64>, StoreError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(StoreError::io(&self.dir, error)),
        };
        let mut ids: Vec<u64> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name();
                name.to_str()?.strip_suffix(".json")?.parse().ok()
            })
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }
}

fn history_reader(path: &Path) -> Result<BufReader<fs::File>, StoreError> {
    fs::File::open(path)
        .map(BufReader::new)
        .map_err(|error| StoreError::io(path, error))
}

fn read_snapshot(reader: impl Read, path: &Path) -> Result<Snapshot, StoreError> {
    let error = |error: serde_json::Error| StoreError::format(path, error);
    serde_json::from_reader(reader).map_err(error)
}

/// Appareils connus d'un scan précédent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Baseline {
    keys: HashSet<DeviceKey>,
}

impl Baseline {
    pub fn from_hosts<'a>(hosts: impl IntoIterator<Item = &'a HostRecord>) -> Self {
        Self {
            keys: hosts.into_iter().map(HostRecord::device_key).collect(),
        }
    }

    /// Appareil absent du scan précédent. Sans MAC, seule l'IP permet de le reconnaître.
    pub fn is_new(&self, record: &HostRecord) -> bool {
        record.status == HostStatus::Online && !self.keys.contains(&record.device_key())
    }

    /// Hôtes du scan précédent qui n'apparaissent plus dans `current`.
    pub fn missing<'a>(
        previous: &'a [HostRecord],
        current: impl IntoIterator<Item = &'a HostRecord>,
    ) -> Vec<&'a HostRecord> {
        let seen: HashSet<DeviceKey> = current
            .into_iter()
            .filter(|record| record.status == HostStatus::Online)
            .map(HostRecord::device_key)
            .collect();
        previous
            .iter()
            .filter(|record| !seen.contains(&record.device_key()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Detection;
    use crate::mac::MacAddr;
    use crate::store::testing::TempDir;
    use std::net::Ipv4Addr;

    fn host(last: u8, mac: Option<u8>) -> HostRecord {
        let mut record = HostRecord::online(Ipv4Addr::new(10, 0, 0, last), Detection::Icmp, None);
        record.mac = mac.map(|m| MacAddr::new([0xAA, 0, 0, 0, 0, m]));
        record
    }

    fn summary(cancelled: bool) -> ScanSummary {
        ScanSummary {
            total: 254,
            probed: 254,
            online: 2,
            cancelled,
            neighbors_available: true,
            duration_ms: 1000,
        }
    }

    #[test]
    fn saves_lists_and_finds_previous_scan() {
        let dir = TempDir::new("history");
        let history = History::new(dir.0.clone());
        assert!(history.list().unwrap().is_empty());
        let mut offline = HostRecord::offline(Ipv4Addr::new(10, 0, 0, 9));
        offline.inspected = true;
        let first = Snapshot::new(
            1000,
            "10.0.0.0/24",
            summary(false),
            vec![host(1, Some(1)), offline],
        );
        assert_eq!(first.hosts.len(), 1);
        history.save(&first).unwrap();
        history
            .save(&Snapshot::new(2000, "10.0.0.0/24", summary(true), vec![]))
            .unwrap();
        history
            .save(&Snapshot::new(
                3000,
                "192.168.0.0/24",
                summary(false),
                vec![],
            ))
            .unwrap();
        let list = history.list().unwrap();
        assert_eq!(
            list.iter().map(|info| info.started_ms).collect::<Vec<_>>(),
            [3000, 2000, 1000]
        );
        assert_eq!(history.list().unwrap().len(), 3);
        // Le scan interrompu ne sert pas de référence.
        let previous = history.previous(" 10.0.0.0/24 ").unwrap().unwrap();
        assert_eq!(previous.started_ms, 1000);
        history
            .save(&Snapshot::new(4000, "10.0.0.0/24", summary(false), vec![]))
            .unwrap();
        assert_eq!(
            history.previous("10.0.0.0/24").unwrap().unwrap().started_ms,
            4000
        );
        let visit = history.before("10.0.0.0/24", 4000).unwrap().unwrap();
        assert_eq!(visit.started_ms, 1000);
        assert!(history.before("10.0.0.0/24", 1000).unwrap().is_none());
        assert_eq!(history.load(1000).unwrap().hosts, first.hosts);
        history.clear().unwrap();
        assert!(history.list().unwrap().is_empty());
    }

    #[test]
    fn new_history_lists_summary_without_deserializing_hosts() {
        let dir = TempDir::new("history-summary");
        let history = History::new(dir.0.clone());
        let legacy = Snapshot::new(1000, "10.0.1.0/24", summary(false), vec![host(1, None)]);
        fs::write(history.file(1000), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let saved = Snapshot::new(2000, "10.0.2.0/24", summary(true), vec![host(2, None)]);
        history.save(&saved).unwrap();
        let path = history.file(2000);
        let body = fs::read_to_string(&path).unwrap();
        let broken = body.replacen("\"hosts\":[", "\"hosts\":null,\"ignored\":[", 1);
        assert_ne!(body, broken);
        fs::write(path, broken).unwrap();
        assert!(history.load(2000).is_err());

        let entries = history.list().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].range, saved.range);
        assert_eq!(entries[0].online, 1);
        assert!(entries[0].cancelled);
        assert_eq!(entries[1].range, legacy.range);
    }

    #[test]
    fn keeps_only_recent_snapshots() {
        let dir = TempDir::new("history-limit");
        let history = History::new(dir.0.clone());
        for id in 0..(MAX_SNAPSHOTS as u64 + 3) {
            history
                .save(&Snapshot::new(id, "10.0.0.1", summary(false), vec![]))
                .unwrap();
        }
        let list = history.list().unwrap();
        assert_eq!(list.len(), MAX_SNAPSHOTS);
        assert_eq!(list.last().unwrap().started_ms, 3);
    }

    #[test]
    fn baseline_spots_new_and_missing_devices() {
        let previous = vec![host(1, Some(1)), host(2, None)];
        let baseline = Baseline::from_hosts(&previous);
        // Même MAC à une autre IP : pas nouveau.
        assert!(!baseline.is_new(&host(5, Some(1))));
        assert!(!baseline.is_new(&host(2, None)));
        assert!(baseline.is_new(&host(3, Some(3))));
        assert!(!baseline.is_new(&HostRecord::offline(Ipv4Addr::new(10, 0, 0, 7))));
        let current = [host(5, Some(1))];
        let missing = Baseline::missing(&previous, &current);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].ip, Ipv4Addr::new(10, 0, 0, 2));
    }

    #[test]
    fn ranges_are_normalized() {
        assert_eq!(
            normalize_range(" 10.0.0.1 ,10.0.0.5\n"),
            "10.0.0.1, 10.0.0.5"
        );
    }

    #[test]
    fn timestamps_are_formatted() {
        // 2024-01-02 03:04 UTC ; sans `init_local_offset`, l'heure reste en UTC.
        assert_eq!(format_timestamp(1_704_164_640_000), "02/01/2024 03:04");
    }

    /// En anglais, le mois s'écrit en lettres : « 02/01 » se lirait 1er février.
    #[test]
    fn english_dates_name_the_month() {
        let _en = i18n::scoped(Lang::En);
        assert_eq!(format_timestamp(1_704_164_640_000), "2 Jan 2024 03:04");
        assert_eq!(
            format_timestamp_seconds(1_793_889_127_000),
            "5 Nov 2026 14:32:07"
        );
        let _fr = i18n::scoped(Lang::Fr);
        assert_eq!(
            format_timestamp_seconds(1_793_889_127_000),
            "05/11/2026 14:32:07"
        );
    }

    /// Les 10 premiers caractères de la date affichée donnaient « 23 Dec 202 » en anglais.
    #[test]
    fn file_dates_are_whole_in_both_languages() {
        let days = [1_704_164_640_000, 1_798_056_000_000];
        let _en = i18n::scoped(Lang::En);
        assert_eq!(days.map(format_file_date), ["2-Jan-2024", "23-Dec-2026"]);
        let _fr = i18n::scoped(Lang::Fr);
        assert_eq!(days.map(format_file_date), ["02-01-2024", "23-12-2026"]);
    }
}
