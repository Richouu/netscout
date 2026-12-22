//! Contenu du tableau, indépendant de Slint : l'état complet et les changements à appliquer au modèle.
//!
//! `visible` est la vue filtrée (en ligne, favoris, recherche) et triée ; une mise à jour ne
//! touche que les lignes concernées, pour qu'un grand scan reste fluide.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

use netscout_core::export::detection_label;
use netscout_core::favorites::Favorites;
use netscout_core::history::{self, Snapshot};
use netscout_core::host::{Detection, HostRecord, HostStatus, Presence};
use netscout_core::i18n::{tr, trf};
use netscout_core::iface::NetInterface;
use netscout_core::services;
use netscout_core::watch::{FollowupLoad, Sighting};

/// Changement à reporter sur le modèle affiché.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum RowChange {
    Insert(usize),
    Update(usize),
    Remove(usize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortColumn {
    Status,
    #[default]
    Ip,
    Name,
    Mac,
    Vendor,
    Rtt,
    Detection,
    Services,
    Os,
}

/// Filtres et tri du tableau.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct View {
    pub online_only: bool,
    /// Prime sur `online_only` : un favori éteint reste visible.
    pub favorites_only: bool,
    /// Recherche, déjà en minuscules.
    pub query: String,
    pub sort: SortColumn,
    pub descending: bool,
}

/// Ce que l'utilisateur a dit d'un favori.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Annotation {
    pub label: String,
    pub note: String,
}

#[derive(Debug)]
pub struct HostTable {
    hosts: BTreeMap<Ipv4Addr, HostRecord>,
    visible: Vec<Ipv4Addr>,
    view: View,
    favorites: HashMap<Ipv4Addr, Annotation>,
    /// Dernières données connues des favoris, pour les représenter quand le scan ne les voit pas.
    favorite_records: BTreeMap<Ipv4Addr, HostRecord>,
    /// Favoris absents du scan, affichés depuis `favorite_records`.
    placeholders: HashSet<Ipv4Addr>,
    /// Appareils partis pendant la surveillance : « Hors-ligne », pas « Libre ».
    departed: HashSet<Ipv4Addr>,
    scan_identity: Option<(u64, String)>,
}

impl HostTable {
    pub fn new(view: View) -> Self {
        Self {
            hosts: BTreeMap::new(),
            visible: Vec::new(),
            view,
            favorites: HashMap::new(),
            favorite_records: BTreeMap::new(),
            placeholders: HashSet::new(),
            departed: HashSet::new(),
            scan_identity: None,
        }
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    pub fn scan_identity(&self) -> Option<(u64, &str)> {
        self.scan_identity
            .as_ref()
            .map(|(started, range)| (*started, range.as_str()))
    }

    pub fn begin_scan(&mut self, started_ms: u64, range: String) {
        self.scan_identity = Some((started_ms, range));
        self.clear();
    }

    pub fn show_snapshot(&mut self, snapshot: Snapshot) {
        self.begin_scan(snapshot.started_ms, snapshot.range);
        for mut record in snapshot.hosts {
            record.inspected = true;
            self.upsert(record);
        }
    }

    pub fn export_title(&self) -> String {
        match self.scan_identity() {
            Some((started_ms, range)) => trf(
                "Scan du {} — {}",
                &[&history::format_timestamp(started_ms), &range],
            ),
            None => tr("Appareils affichés").to_owned(),
        }
    }

    /// Vide le tableau ; les favoris y restent, comme hôtes hors ligne.
    pub fn clear(&mut self) {
        self.hosts.clear();
        self.placeholders.clear();
        self.departed.clear();
        self.add_placeholders();
        self.rebuild();
    }

    /// Appareil connu à cette adresse (favori, départ pendant la surveillance) : éteint, il est
    /// « Hors-ligne » et reste affiché même avec « En ligne seulement ».
    pub fn is_known(&self, ip: Ipv4Addr) -> bool {
        self.favorites.contains_key(&ip) || self.departed.contains(&ip)
    }

    pub fn presence(&self, record: &HostRecord) -> Presence {
        record.presence(self.is_known(record.ip))
    }

    /// Départ annoncé par la surveillance : la ligne passe « Hors-ligne » et garde ses données.
    /// Sans scan affiché, le tableau n'est pas touché.
    pub fn watch_left(&mut self, device: &Sighting) -> Vec<RowChange> {
        if self.scan_identity.is_none() {
            return Vec::new();
        }
        self.departed.insert(device.ip);
        let mut record = self
            .hosts
            .get(&device.ip)
            .filter(|known| device.mac.is_none() || known.mac == device.mac)
            .cloned()
            .unwrap_or_else(|| watched_record(device));
        record.status = HostStatus::Offline;
        record.rtt_ms = None;
        self.replace(record)
    }

    /// Arrivée annoncée par la surveillance : la ligne repasse « En ligne », ou s'ajoute.
    pub fn watch_arrived(&mut self, device: &Sighting) -> Vec<RowChange> {
        if self.scan_identity.is_none() {
            return Vec::new();
        }
        self.departed.remove(&device.ip);
        let mut record = self
            .hosts
            .get(&device.ip)
            .filter(|known| device.mac.is_none() || known.mac == device.mac)
            .cloned()
            .unwrap_or_else(|| watched_record(device));
        record.status = HostStatus::Online;
        record.detection.get_or_insert(Detection::Neighbor);
        self.replace(record)
    }

    /// Ajoute ou remplace un hôte et indique ce qui change à l'écran.
    pub fn upsert(&mut self, record: HostRecord) -> Vec<RowChange> {
        let ip = record.ip;
        // Un favori éteint garde ses données connues (MAC pour le réveil) plutôt qu'un hôte vide.
        if record.status == HostStatus::Offline && self.placeholders.contains(&ip) {
            return Vec::new();
        }
        self.placeholders.remove(&ip);
        self.replace(record)
    }

    fn replace(&mut self, record: HostRecord) -> Vec<RowChange> {
        let ip = record.ip;
        let old_index = self.visible_index(ip);
        if let Some(index) = old_index {
            self.visible.remove(index);
        }
        self.hosts.insert(ip, record);
        let new_index = self.insert_visible(ip);
        match (old_index, new_index) {
            (Some(old), Some(new)) if old == new => vec![RowChange::Update(new)],
            (Some(old), Some(new)) => vec![RowChange::Remove(old), RowChange::Insert(new)],
            (Some(old), None) => vec![RowChange::Remove(old)],
            (None, Some(new)) => vec![RowChange::Insert(new)],
            (None, None) => Vec::new(),
        }
    }

    pub fn set_view(&mut self, view: View) {
        self.view = view;
        self.rebuild();
    }

    /// Reprend la liste des favoris : noms, notes et hôtes de remplacement.
    pub fn set_favorites(&mut self, favorites: &Favorites) {
        self.favorites = favorites
            .iter()
            .map(|favorite| {
                (
                    favorite.ip,
                    Annotation {
                        label: favorite.label.clone(),
                        note: favorite.note.clone(),
                    },
                )
            })
            .collect();
        self.favorite_records = favorites
            .iter()
            .map(|favorite| (favorite.ip, favorite.placeholder()))
            .collect();
        // Les anciennes lignes de remplacement sont refaites avec les données à jour.
        for ip in std::mem::take(&mut self.placeholders) {
            self.hosts.remove(&ip);
        }
        self.add_placeholders();
        self.rebuild();
    }

    pub fn annotation(&self, ip: Ipv4Addr) -> Option<&Annotation> {
        self.favorites.get(&ip)
    }

    #[cfg(test)]
    pub fn is_placeholder(&self, ip: Ipv4Addr) -> bool {
        self.placeholders.contains(&ip)
    }

    pub fn record(&self, ip: Ipv4Addr) -> Option<&HostRecord> {
        self.hosts.get(&ip)
    }

    /// Hôtes vus par le scan, sans les favoris de remplacement.
    pub fn scanned_records(&self) -> impl Iterator<Item = &HostRecord> {
        self.hosts
            .values()
            .filter(|record| !self.placeholders.contains(&record.ip))
    }

    pub fn visible_records(&self) -> impl Iterator<Item = &HostRecord> {
        self.visible.iter().filter_map(|ip| self.hosts.get(ip))
    }

    pub fn visible_record(&self, index: usize) -> Option<&HostRecord> {
        self.hosts.get(self.visible.get(index)?)
    }

    /// Hôte à `delta` lignes de `from`, sans sortir du tableau, avec son rang ; le premier si
    /// `from` n'est pas affiché.
    pub fn step(&self, from: Option<Ipv4Addr>, delta: i32) -> Option<(usize, Ipv4Addr)> {
        let last = self.visible.len().checked_sub(1)?;
        let index = from
            .and_then(|ip| self.visible_index(ip))
            .map_or(0, |index| {
                let step = usize::try_from(delta.unsigned_abs()).unwrap_or(usize::MAX);
                if delta < 0 {
                    index.saturating_sub(step)
                } else {
                    index.saturating_add(step).min(last)
                }
            });
        Some((index, self.visible[index]))
    }

    /// Charge de la sonde de suivi d'après le dernier scan.
    pub fn followup_load(&self, interfaces: &[NetInterface], arp: bool) -> FollowupLoad {
        FollowupLoad::from_scan(self.hosts.values(), interfaces, arp)
    }

    pub fn online_count(&self) -> usize {
        self.hosts
            .values()
            .filter(|record| record.status == HostStatus::Online)
            .count()
    }

    /// Nom affiché : celui choisi par l'utilisateur, sinon le meilleur nom trouvé, sinon le
    /// titre de la page web de l'appareil.
    pub fn display_name<'a>(&'a self, record: &'a HostRecord) -> Option<&'a str> {
        self.favorites
            .get(&record.ip)
            .map(|annotation| annotation.label.as_str())
            .filter(|label| !label.is_empty())
            .or(record.hostname.as_deref())
            .or(record.web_title.as_deref())
    }

    fn add_placeholders(&mut self) {
        for (ip, record) in &self.favorite_records {
            if !self.hosts.contains_key(ip) {
                self.hosts.insert(*ip, record.clone());
                self.placeholders.insert(*ip);
            }
        }
    }

    fn rebuild(&mut self) {
        let mut visible: Vec<Ipv4Addr> = self
            .hosts
            .values()
            .filter(|record| self.is_shown(record))
            .map(|record| record.ip)
            .collect();
        visible.sort_by(|a, b| self.compare(&self.hosts[a], &self.hosts[b]));
        self.visible = visible;
    }

    fn visible_index(&self, ip: Ipv4Addr) -> Option<usize> {
        let record = self.hosts.get(&ip)?;
        self.visible
            .binary_search_by(|probe| self.compare(&self.hosts[probe], record))
            .ok()
            .filter(|&index| self.visible[index] == ip)
            .or_else(|| self.visible.iter().position(|&shown| shown == ip))
    }

    fn insert_visible(&mut self, ip: Ipv4Addr) -> Option<usize> {
        let record = self.hosts.get(&ip)?;
        if !self.is_shown(record) {
            return None;
        }
        let index = self
            .visible
            .binary_search_by(|probe| self.compare(&self.hosts[probe], record))
            .unwrap_or_else(|index| index);
        self.visible.insert(index, ip);
        Some(index)
    }

    fn is_shown(&self, record: &HostRecord) -> bool {
        let status_ok = if self.view.favorites_only {
            self.favorites.contains_key(&record.ip)
        } else {
            !self.view.online_only
                || record.status == HostStatus::Online
                || self.is_known(record.ip)
        };
        status_ok && self.matches(record)
    }

    fn matches(&self, record: &HostRecord) -> bool {
        let query = self.view.query.as_str();
        if query.is_empty() {
            return true;
        }
        let contains = |text: &str| text.to_lowercase().contains(query);
        let annotation = self.favorites.get(&record.ip);
        contains(&record.ip.to_string())
            || record.mac.is_some_and(|mac| contains(&mac.to_string()))
            || record.vendor.as_deref().is_some_and(contains)
            || record.workgroup.as_deref().is_some_and(contains)
            || record.names.iter().any(|name| contains(&name.name))
            || record.hostname.as_deref().is_some_and(contains)
            || contains(&services::summary(&record.services))
            || record.os.as_ref().is_some_and(|os| contains(&os.name))
            || annotation.is_some_and(|a| contains(&a.label) || contains(&a.note))
    }

    /// Ordre du tableau : la colonne choisie, les valeurs vides en dernier quel que soit le
    /// sens, puis l'IP croissante pour départager.
    fn compare(&self, a: &HostRecord, b: &HostRecord) -> Ordering {
        let directed = |ordering: Ordering| {
            if self.view.descending {
                ordering.reverse()
            } else {
                ordering
            }
        };
        let text = |left: Option<String>, right: Option<String>| match (left, right) {
            (Some(left), Some(right)) => directed(left.cmp(&right)),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        let lower = |value: Option<&str>| {
            value
                .filter(|value| !value.is_empty())
                .map(str::to_lowercase)
        };
        let primary = match self.view.sort {
            SortColumn::Ip => directed(a.ip.cmp(&b.ip)),
            SortColumn::Status => {
                directed((b.status == HostStatus::Online).cmp(&(a.status == HostStatus::Online)))
            }
            SortColumn::Name => text(lower(self.display_name(a)), lower(self.display_name(b))),
            SortColumn::Mac => text(
                a.mac.map(|mac| mac.to_string()),
                b.mac.map(|mac| mac.to_string()),
            ),
            SortColumn::Vendor => text(lower(a.vendor.as_deref()), lower(b.vendor.as_deref())),
            SortColumn::Rtt => match (a.rtt_ms, b.rtt_ms) {
                (Some(left), Some(right)) => directed(left.total_cmp(&right)),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            },
            SortColumn::Detection => text(
                lower(Some(&detection_label(a.detection))),
                lower(Some(&detection_label(b.detection))),
            ),
            SortColumn::Os => text(
                lower(a.os.as_ref().map(|os| os.name.as_str())),
                lower(b.os.as_ref().map(|os| os.name.as_str())),
            ),
            SortColumn::Services => text(
                lower(Some(&services::summary(&a.services))),
                lower(Some(&services::summary(&b.services))),
            ),
        };
        primary.then_with(|| a.ip.cmp(&b.ip))
    }
}

/// Ligne d'un appareil que seule la surveillance a vu.
fn watched_record(device: &Sighting) -> HostRecord {
    let mut record = HostRecord::offline(device.ip);
    record.mac = device.mac;
    record.vendor.clone_from(&device.vendor);
    record.hostname.clone_from(&device.name);
    record.inspected = true;
    record
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::host::Detection;
    use netscout_core::mac::MacAddr;
    use netscout_core::osdetect::{OsCertainty, OsEvidence, OsGuess};
    use std::time::Duration;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn online(last: u8) -> HostRecord {
        HostRecord::online(ip(last), Detection::Icmp, None)
    }

    fn offline(last: u8) -> HostRecord {
        HostRecord::offline(ip(last))
    }

    fn table(online_only: bool) -> HostTable {
        HostTable::new(View {
            online_only,
            ..View::default()
        })
    }

    fn visible_ips(table: &HostTable) -> Vec<u8> {
        table
            .visible_records()
            .map(|record| record.ip.octets()[3])
            .collect()
    }

    #[test]
    fn inserts_in_numeric_order() {
        let mut table = table(false);
        assert_eq!(table.upsert(online(10)), [RowChange::Insert(0)]);
        assert_eq!(table.upsert(online(9)), [RowChange::Insert(0)]);
        assert_eq!(table.upsert(online(100)), [RowChange::Insert(2)]);
        assert_eq!(visible_ips(&table), [9, 10, 100]);
    }

    #[test]
    fn known_host_is_updated_in_place() {
        let mut table = table(false);
        table.upsert(online(1));
        table.upsert(online(2));
        assert_eq!(table.upsert(online(2)), [RowChange::Update(1)]);
    }

    #[test]
    fn online_only_hides_offline_hosts() {
        let mut table = table(true);
        assert!(table.upsert(offline(1)).is_empty());
        assert_eq!(table.upsert(online(2)), [RowChange::Insert(0)]);
        assert_eq!(visible_ips(&table), [2]);
        assert_eq!(table.online_count(), 1);
    }

    #[test]
    fn hidden_host_appears_when_it_comes_online() {
        let mut table = table(true);
        table.upsert(offline(1));
        assert_eq!(table.upsert(online(1)), [RowChange::Insert(0)]);
    }

    #[test]
    fn visible_host_going_offline_is_removed() {
        let mut table = table(true);
        table.upsert(online(1));
        assert_eq!(table.upsert(offline(1)), [RowChange::Remove(0)]);
        assert!(visible_ips(&table).is_empty());
    }

    #[test]
    fn filter_toggle_rebuilds_the_view() {
        let mut table = table(true);
        table.upsert(offline(1));
        table.upsert(online(2));
        table.set_view(View::default());
        assert_eq!(visible_ips(&table), [1, 2]);
        table.set_view(View {
            online_only: true,
            ..View::default()
        });
        assert_eq!(visible_ips(&table), [2]);
    }

    #[test]
    fn clear_empties_everything() {
        let mut table = table(false);
        table.upsert(online(1));
        table.clear();
        assert_eq!(table.visible_record(0), None);
        assert_eq!(table.online_count(), 0);
    }

    fn named(last: u8, name: Option<&str>, rtt: Option<u64>) -> HostRecord {
        let mut record =
            HostRecord::online(ip(last), Detection::Icmp, rtt.map(Duration::from_millis));
        record.hostname = name.map(str::to_owned);
        record
    }

    #[test]
    fn web_title_names_an_anonymous_device() {
        let table = HostTable::new(View::default());
        let mut router = named(1, None, None);
        router.web_title = Some("TP-Link Archer C6".into());
        assert_eq!(table.display_name(&router), Some("TP-Link Archer C6"));
        router.hostname = Some("box.lan".into());
        assert_eq!(table.display_name(&router), Some("box.lan"));
    }

    #[test]
    fn sorts_by_name_with_empty_values_last() {
        let mut table = HostTable::new(View {
            sort: SortColumn::Name,
            ..View::default()
        });
        table.upsert(named(1, Some("zeta"), None));
        table.upsert(named(2, None, None));
        table.upsert(named(3, Some("Alpha"), None));
        assert_eq!(visible_ips(&table), [3, 1, 2]);
        table.set_view(View {
            sort: SortColumn::Name,
            descending: true,
            ..View::default()
        });
        assert_eq!(visible_ips(&table), [1, 3, 2]);
    }

    #[test]
    fn update_that_changes_order_moves_the_row() {
        let mut table = HostTable::new(View {
            sort: SortColumn::Rtt,
            ..View::default()
        });
        table.upsert(named(1, None, Some(5)));
        table.upsert(named(2, None, Some(10)));
        assert_eq!(
            table.upsert(named(1, None, Some(20))),
            [RowChange::Remove(0), RowChange::Insert(1)]
        );
        assert_eq!(visible_ips(&table), [2, 1]);
    }

    #[test]
    fn search_matches_names_mac_and_services() {
        let mut table = HostTable::new(View {
            query: "nas".into(),
            ..View::default()
        });
        table.upsert(named(1, Some("NAS-Salon"), None));
        let mut other = named(2, Some("pc"), None);
        other.mac = Some(MacAddr::new([0xAB, 0xCD, 0, 0, 0, 1]));
        table.upsert(other);
        assert_eq!(visible_ips(&table), [1]);
        table.set_view(View {
            query: "ab:cd".into(),
            ..View::default()
        });
        assert_eq!(visible_ips(&table), [2]);
    }

    #[test]
    fn watch_departure_turns_the_row_offline_even_with_online_only() {
        let mut table = table(true);
        table.begin_scan(1, "10.0.0.0/24".into());
        let mut phone = online(7);
        phone.mac = Some(MacAddr::new([0xAA, 0, 0, 0, 0, 7]));
        table.upsert(phone.clone());
        table.upsert(online(8));
        assert!(table.upsert(offline(9)).is_empty());
        assert_eq!(table.presence(table.record(ip(9)).unwrap()), Presence::Free);
        let device = Sighting {
            ip: ip(7),
            mac: phone.mac,
            name: None,
            vendor: None,
        };
        assert_eq!(table.watch_left(&device), [RowChange::Update(0)]);
        let row = table.record(ip(7)).unwrap();
        assert_eq!(row.status, HostStatus::Offline);
        assert_eq!(table.presence(row), Presence::Offline);
        assert_eq!(visible_ips(&table), [7, 8]);
        assert_eq!(table.watch_arrived(&device), [RowChange::Update(0)]);
        assert_eq!(
            table.presence(table.record(ip(7)).unwrap()),
            Presence::Online
        );
        // Un appareil sans MAC, parti : hors ligne aussi, pas « libre ».
        table.watch_left(&Sighting {
            ip: ip(8),
            mac: None,
            name: None,
            vendor: None,
        });
        assert_eq!(
            table.presence(table.record(ip(8)).unwrap()),
            Presence::Offline
        );
        assert_eq!(visible_ips(&table), [7, 8]);
    }

    #[test]
    fn favorites_stay_visible_when_offline() {
        let mut favorites = Favorites::default();
        let mut known = named(5, Some("nas"), None);
        known.mac = Some(MacAddr::new([0xAA, 0, 0, 0, 0, 5]));
        favorites.toggle(&known);
        favorites.edit(ip(5), "Mon NAS", "");
        let mut table = HostTable::new(View {
            online_only: true,
            favorites_only: true,
            ..View::default()
        });
        table.set_favorites(&favorites);
        assert_eq!(visible_ips(&table), [5]);
        assert!(table.is_placeholder(ip(5)));
        // Le scan ne le trouve pas : la ligne garde la MAC connue.
        assert!(table.upsert(offline(5)).is_empty());
        assert!(table.record(ip(5)).unwrap().mac.is_some());
        assert_eq!(
            table.display_name(table.record(ip(5)).unwrap()),
            Some("Mon NAS")
        );
        assert_eq!(table.scanned_records().count(), 0);
        // Il répond : la vraie ligne remplace celle de remplacement.
        assert_eq!(table.upsert(online(5)), [RowChange::Update(0)]);
        assert!(!table.is_placeholder(ip(5)));
        // Retiré des favoris : il sort du filtre.
        favorites.toggle(&known);
        table.set_favorites(&favorites);
        assert!(visible_ips(&table).is_empty());
    }

    #[test]
    fn sorts_and_searches_by_system() {
        let with_os = |last: u8, name: &str| {
            let mut record = online(last);
            record.os = Some(OsGuess {
                name: name.into(),
                certainty: OsCertainty::Exact,
                evidence: OsEvidence::Smb,
            });
            record
        };
        let mut table = HostTable::new(View {
            sort: SortColumn::Os,
            ..View::default()
        });
        table.upsert(with_os(1, "Windows 11 23H2"));
        table.upsert(online(2));
        table.upsert(with_os(3, "Debian 13"));
        assert_eq!(visible_ips(&table), [3, 1, 2]);
        table.set_view(View {
            query: "windows".into(),
            ..View::default()
        });
        assert_eq!(visible_ips(&table), [1]);
    }
}
