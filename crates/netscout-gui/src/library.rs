//! Données gardées entre deux lancements : réglages, favoris, historique ; et exports.

use std::cell::Cell;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use netscout_core::arp::{self, ArpStatus};
use netscout_core::dhcp;
use netscout_core::history::{self, Baseline, History, Snapshot};
use netscout_core::host::{HostRecord, HostStatus};
use netscout_core::i18n::{plural, tr, trf};
use netscout_core::iface;
use netscout_core::networks::{Network, Networks};
use netscout_core::range::{FREE_LIST_MAX, TargetSet, free_caveat};
use netscout_core::scanner::ScanSummary;
use netscout_core::settings::{self, Column, LanguageChoice, Settings};
use netscout_core::store::StoreError;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use crate::app::{UiState, capitalize, rebuild_rows};
use crate::details;
use crate::engine::{self, ExportRow, HistoryResult};
use crate::table::{SortColumn, View};
use crate::ui::{
    AppWindow, ColumnVisibility, HistoryEntry, Phase, SettingsForm, SortColumn as UiSort,
};

/// IP des appareils disparus citées dans le bas de la fenêtre.
const GONE_LISTED: usize = 3;

/// Lit les filtres et la recherche de la fenêtre et refait le tableau.
pub fn view_changed(window: &AppWindow, state: &mut UiState) {
    let mut view = state.table.view().clone();
    view.online_only = window.get_online_only();
    view.favorites_only = window.get_favorites_only();
    view.query = window.get_search_text().trim().to_lowercase();
    state.table.set_view(view);
    rebuild_rows(state);
    if state.settings.online_only != window.get_online_only() {
        state.settings.online_only = window.get_online_only();
        save_settings_file(window, state);
    }
}

/// Trie par la colonne ; un second clic sur la même colonne inverse le sens.
pub fn sort_by(window: &AppWindow, state: &mut UiState, column: UiSort) {
    let column = sort_column(column);
    let current = state.table.view();
    let view = View {
        descending: current.sort == column && !current.descending,
        sort: column,
        ..current.clone()
    };
    window.set_sort_column(ui_sort(view.sort));
    window.set_sort_descending(view.descending);
    state.table.set_view(view);
    rebuild_rows(state);
}

/// Déplace l'appareil choisi au clavier de `delta` lignes ; renvoie son rang, -1 sans appareil.
pub fn move_current(window: &AppWindow, state: &UiState, delta: i32) -> i32 {
    let from = window.get_current_ip().parse().ok();
    let Some((index, ip)) = state.table.step(from, delta) else {
        return -1;
    };
    window.set_current_ip(ip.to_string().into());
    i32::try_from(index).unwrap_or(-1)
}

pub fn toggle_favorite(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr) {
    let Some(record) = state.table.record(ip).cloned() else {
        return;
    };
    state.favorites.toggle(&record);
    favorites_changed(window, state);
}

pub fn save_favorite(window: &AppWindow, state: &mut UiState) {
    let Some(ip) = state.details.selected else {
        return;
    };
    let label = window.get_favorite_label();
    let note = window.get_favorite_note();
    if state.favorites.edit(ip, &label, &note) {
        favorites_changed(window, state);
        window.set_action_status(tr("Nom et note enregistrés.").into());
    }
}

fn favorites_changed(window: &AppWindow, state: &mut UiState) {
    if let Some(paths) = &state.paths
        && let Err(error) = state.favorites.save(&paths.favorites_file())
    {
        window.set_notice(trf("Favoris non enregistrés : {}", &[&error]).into());
    }
    state.table.set_favorites(&state.favorites);
    rebuild_rows(state);
    details::refresh(window, state);
    details::load_favorite_fields(window, state);
}

/// Hôtes visibles, dans l'ordre affiché, avec leur nom et leur note de favori.
pub fn export(window: &AppWindow, state: &UiState) {
    let rows: Vec<ExportRow> = state
        .table
        .visible_records()
        .map(|record| {
            let annotation = state.table.annotation(record.ip);
            ExportRow {
                record: record.clone(),
                label: annotation
                    .map(|a| a.label.clone())
                    .filter(|label| !label.is_empty()),
                note: annotation
                    .map(|a| a.note.clone())
                    .filter(|note| !note.is_empty()),
                known: state.table.is_known(record.ip),
            }
        })
        .collect();
    if rows.is_empty() {
        window.set_notice(tr("Rien à exporter : le tableau est vide.").into());
        return;
    }
    engine::spawn_export(
        &state.handle,
        rows,
        state.table.export_title(),
        state.ui_tx.clone(),
    );
}

/// Rapport de réseau… (et bouton de la surveillance) : appareils en ligne du dernier
/// scan, au nom du réseau du carnet, comparés au scan de la dernière visite (sinon au scan
/// précédent de la plage), avec le bilan de la surveillance lu dans son journal. Sans scan
/// affiché, un scan de la plage est lancé d'abord et le rapport suit.
pub fn report(window: &AppWindow, state: &mut UiState) {
    let Some((scanned_ms, range)) = state.table.scan_identity() else {
        if window.get_phase() != Phase::Idle {
            window.set_notice(tr("Attendez la fin du scan pour faire le rapport.").into());
            return;
        }
        state.report_after_scan = true;
        window.set_notice(tr("Scan du réseau avant le rapport…").into());
        let weak = window.as_weak();
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            if let Some(window) = weak.upgrade() {
                window.invoke_start_scan(window.get_range_text());
            }
        });
        return;
    };
    let scanned = TargetSet::parse(range).ok();
    let network = state
        .networks
        .as_ref()
        .zip(state.sheet.as_ref().and_then(|sheet| sheet.gateway_mac))
        .and_then(|(networks, mac)| networks.get(mac));
    let rows = state
        .table
        .scanned_records()
        .filter(|record| record.status == HostStatus::Online)
        .map(|record| {
            let annotation = state.table.annotation(record.ip);
            ExportRow {
                record: record.clone(),
                label: annotation
                    .map(|a| a.label.clone())
                    .filter(|label| !label.is_empty()),
                note: annotation
                    .map(|a| a.note.clone())
                    .filter(|note| !note.is_empty()),
                known: state.table.is_known(record.ip),
            }
        })
        .collect();
    engine::spawn_report(
        &state.handle,
        engine::ReportJob {
            rows,
            client: network.map(|network| network.name.clone()),
            range: range.to_owned(),
            scanned_ms,
            sheet: state.sheet.clone(),
            history_dir: state.paths.as_ref().map(|paths| paths.history_dir()),
            compare_before: network
                .and_then(|network| network.previous_visit)
                .map_or(scanned_ms, |visit| visit + 1),
            paths: state.paths.clone(),
            interface: iface::pick_active(&state.details.interfaces).cloned(),
            helper: state.arp.helper().map(Path::to_path_buf),
            watch_settings: state.settings.watch.clone(),
            scanned,
            interfaces: state.details.interfaces.clone(),
        },
        state.ui_tx.clone(),
    );
}

pub fn imported(window: &AppWindow, result: Result<String, String>) {
    match result {
        Ok(range) => {
            window.set_range_text(range.into());
            window.set_error(SharedString::new());
        }
        Err(error) => window.set_error(error.into()),
    }
}

pub fn show_history(window: &AppWindow, state: &mut UiState) {
    let Some(paths) = &state.paths else {
        window.set_notice(tr("Pas de dossier personnel : l'historique est désactivé.").into());
        return;
    };
    window.set_history_entries(ModelRc::new(VecModel::<HistoryEntry>::default()));
    window.set_history_open(true);
    read_history(window, state, paths.history_dir(), None);
}

/// Affiche un scan de l'historique à la place du tableau courant.
pub fn open_history(window: &AppWindow, state: &mut UiState, id: &str) {
    let (Some(paths), Ok(id)) = (&state.paths, id.parse::<u64>()) else {
        return;
    };
    if window.get_phase() != crate::ui::Phase::Idle {
        window.set_notice(tr("Arrêtez le scan en cours avant d'ouvrir l'historique.").into());
        return;
    }
    if window.get_history_open() && !window.get_history_loading() {
        read_history(window, state, paths.history_dir(), Some(id));
    }
}

fn read_history(window: &AppWindow, state: &mut UiState, dir: PathBuf, id: Option<u64>) {
    state.history_request = state.history_request.wrapping_add(1);
    window.set_history_loading(true);
    engine::spawn_read_history(
        &state.handle,
        dir,
        state.history_request,
        id,
        state.ui_tx.clone(),
    );
}

pub fn history_loaded(
    window: &AppWindow,
    state: &mut UiState,
    request: u64,
    result: Result<HistoryResult, String>,
) {
    if request != state.history_request || !window.get_history_open() {
        return;
    }
    window.set_history_loading(false);
    match result {
        Ok(HistoryResult::List(entries)) => {
            let entries: Vec<HistoryEntry> = entries
                .into_iter()
                .map(|info| HistoryEntry {
                    id: info.started_ms.to_string().into(),
                    date: history::format_timestamp(info.started_ms).into(),
                    range: info.range.into(),
                    online: i32::try_from(info.online).unwrap_or(i32::MAX),
                    cancelled: info.cancelled,
                })
                .collect();
            window.set_history_entries(ModelRc::new(VecModel::from(entries)));
        }
        Ok(HistoryResult::Snapshot(snapshot)) => show_snapshot(window, state, snapshot),
        Err(error) => {
            window.set_notice(capitalize(&error).into());
        }
    }
}

fn show_snapshot(window: &AppWindow, state: &mut UiState, snapshot: Snapshot) {
    details::close(window, state);
    state.baseline = None;
    window.set_has_baseline(false);
    window.set_history_date(history::format_timestamp(snapshot.started_ms).into());
    window.set_history_range(snapshot.range.as_str().into());
    state.table.show_snapshot(snapshot);
    rebuild_rows(state);
    window.set_online(i32::try_from(state.table.online_count()).unwrap_or(i32::MAX));
    window.set_history_open(false);
}

pub fn clear_history(window: &AppWindow, state: &UiState) {
    if window.get_history_loading() {
        return;
    }
    if let Some(paths) = &state.paths
        && let Err(error) = History::new(paths.history_dir()).clear()
    {
        window.set_notice(capitalize(&error.to_string()).into());
    }
    window.set_history_entries(ModelRc::new(VecModel::<HistoryEntry>::default()));
}

/// Après un scan : comparaison avec le précédent, enregistrement, mise à jour des favoris.
pub fn after_scan(window: &AppWindow, state: &mut UiState, summary: &ScanSummary) {
    let current: Vec<HostRecord> = state
        .table
        .scanned_records()
        .filter(|record| record.status == HostStatus::Online)
        .cloned()
        .collect();

    if !summary.cancelled
        && let Some(baseline) = &state.baseline
    {
        let new_count = current
            .iter()
            .filter(|record| baseline.is_new(record))
            .count();
        let gone = Baseline::missing(&state.previous_hosts, &current);
        let mut listed: Vec<String> = gone
            .iter()
            .take(GONE_LISTED)
            .map(|record| record.ip.to_string())
            .collect();
        if gone.len() > GONE_LISTED {
            listed.push("…".to_owned());
        }
        window.set_new_count(i32::try_from(new_count).unwrap_or(i32::MAX));
        window.set_gone_count(i32::try_from(gone.len()).unwrap_or(i32::MAX));
        window.set_gone_list(listed.join(", ").into());
        window.set_has_baseline(true);
    }

    let mut favorites_updated = false;
    for record in &current {
        favorites_updated |= state.favorites.observe(record);
    }
    if favorites_updated {
        favorites_changed(window, state);
    }

    if let Some(paths) = &state.paths
        && let Some((started_ms, range)) = state.table.scan_identity()
        && (!summary.cancelled || !current.is_empty())
    {
        let snapshot = Snapshot::new(started_ms, range, summary.clone(), current);
        engine::spawn_save_snapshot(
            &state.handle,
            paths.history_dir(),
            snapshot,
            state.ui_tx.clone(),
        );
    }
}

pub fn baseline_loaded(window: &AppWindow, state: &mut UiState, previous: Option<Snapshot>) {
    match previous {
        Some(snapshot) => {
            state.baseline = Some(Baseline::from_hosts(&snapshot.hosts));
            state.previous_hosts = snapshot.hosts;
        }
        None => {
            state.baseline = None;
            state.previous_hosts.clear();
        }
    }
    window.set_has_baseline(false);
    rebuild_rows(state);
}

/// Mode ARP vérifié au démarrage : l'état va dans les réglages, et un helper sans privilège
/// est signalé une fois, avec la commande qui l'active.
pub fn arp_detected(window: &AppWindow, state: &mut UiState, status: ArpStatus) {
    window.set_arp_status(status.describe().into());
    let command = match &status {
        ArpStatus::NoPermission(path) => arp::setcap_command(path),
        _ => String::new(),
    };
    window.set_arp_command(command.into());
    if state.settings.arp && matches!(status, ArpStatus::NoPermission(_)) {
        crate::app::append_notice(window, &status.describe());
    }
    state.arp = status;
}

/// Adresses libres du dernier scan : ni en ligne, ni en favori, ni vues au scan précédent de
/// cette plage, ni à cet ordinateur.
pub fn show_free(window: &AppWindow, state: &UiState) {
    let Some(scanned) = &state.scanned else {
        return;
    };
    let (summary, ranges) =
        if scanned.len() > FREE_LIST_MAX {
            (
                trf(
                    "La plage compte {} adresses : la liste s'arrête à {}.",
                    &[&scanned.len(), &FREE_LIST_MAX],
                ),
                String::new(),
            )
        } else {
            let taken =
                state
                    .table
                    .scanned_records()
                    .filter(|record| record.status == HostStatus::Online)
                    .map(|record| record.ip)
                    .chain(state.favorites.iter().map(|favorite| favorite.ip))
                    .chain(state.previous_hosts.iter().map(|host| host.ip))
                    .chain(state.details.interfaces.iter().flat_map(|interface| {
                        interface.networks.iter().map(|network| network.addr())
                    }));
            let free = scanned.without(taken);
            (
                trf(
                    "{} sur {} dans {}.",
                    &[
                        &plural(free.len(), "{} adresse libre", "{} adresses libres"),
                        &scanned.len(),
                        &scanned.to_text(),
                    ],
                ),
                free.to_text(),
            )
        };
    window.set_free_summary(summary.into());
    window.set_free_ranges(ranges.into());
    window.set_free_note(
        trf(
            "{} Les adresses de vos favoris et des appareils vus au scan précédent de cette \
             plage sont exclues.",
            &[&free_caveat()],
        )
        .into(),
    );
    window.set_free_open(true);
}

/// Fiche du réseau reçue : reconnaît le réseau du carnet par la MAC de sa passerelle, note la
/// visite, montre ses favoris et refait la ligne sous l'en-tête.
pub fn network_seen(window: &AppWindow, state: &mut UiState) {
    let sheet = state.sheet.as_ref();
    let gateway_mac = sheet.and_then(|sheet| sheet.gateway_mac);
    let known = state
        .networks
        .as_ref()
        .zip(gateway_mac)
        .and_then(|(networks, mac)| networks.get(mac))
        .map(|network| (network.gateway_mac, network.name.clone()));
    if let (Some((mac, _)), Some(networks)) = (&known, state.networks.as_mut()) {
        let range = sheet
            .and_then(|sheet| sheet.address)
            .map(|address| address.trunc().to_string());
        networks.visit(
            *mac,
            sheet.and_then(|sheet| sheet.gateway),
            range.as_deref(),
            history::now_millis(),
        );
        save_networks(window, state);
    }
    state
        .favorites
        .set_network(known.as_ref().map(|(mac, _)| *mac));
    state.table.set_favorites(&state.favorites);
    rebuild_rows(state);
    show_network_line(window, state);
}

/// Ligne sous l'en-tête : la fiche du réseau, précédée de son nom s'il est dans le carnet.
fn show_network_line(window: &AppWindow, state: &UiState) {
    let name = state
        .networks
        .as_ref()
        .zip(state.sheet.as_ref().and_then(|sheet| sheet.gateway_mac))
        .and_then(|(networks, mac)| networks.get(mac))
        .map(|network| network.name.clone());
    let line = crate::app::network_line(state.sheet.as_ref(), state.public_ip.as_ref());
    let line = match name {
        Some(name) if !line.is_empty() => trf("Réseau « {} »   ·   {}", &[&name, &line]),
        _ => line,
    };
    window.set_network_line(unbroken_speeds(&line).into());
}

/// Un débit ne se coupe pas en fin de ligne : espace insécable après le nombre, espaces sans
/// largeur autour de la barre.
pub fn unbroken_speeds(line: &str) -> String {
    line.replace(" Gbit/s", "\u{a0}Gbit/s")
        .replace(" Mbit/s", "\u{a0}Mbit/s")
        .replace("bit/s", "bit\u{feff}/\u{feff}s")
}

/// Rang du choix de langue dans Réglages ; sans choix, la langue de l'installation, sinon celle
/// du système.
pub fn language_index(settings: &Settings) -> i32 {
    let choice = settings.language_shown_with(netscout_core::i18n::installed());
    LanguageChoice::ALL
        .iter()
        .position(|candidate| *candidate == choice)
        .and_then(|index| i32::try_from(index).ok())
        .unwrap_or(0)
}

/// Langue choisie dans Réglages : enregistrée, puis appliquée tout de suite à la fenêtre.
pub fn choose_language(window: &AppWindow, state: &mut UiState, index: i32) {
    let Some(choice) = usize::try_from(index)
        .ok()
        .and_then(|index| LanguageChoice::ALL.get(index).copied())
    else {
        return;
    };
    state.settings.language = Some(choice);
    save_settings_file(window, state);
    window.set_language_choice(index);
    crate::app::apply_language(choice.lang());
    refresh_language(window, state);
}

/// Refait dans la langue courante les textes que le programme compose (les textes de la
/// fenêtre suivent d'eux-mêmes).
fn refresh_language(window: &AppWindow, state: &mut UiState) {
    rebuild_rows(state);
    details::refresh(window, state);
    show_network_line(window, state);
    let duration = window.get_duration().replace(',', ".");
    window.set_duration(netscout_core::i18n::decimal(&duration).into());
    window.set_arp_status(state.arp.describe().into());
    crate::help::fill(window);
    crate::watch::refresh_language(window, state);
    crate::updates::refresh(window, state);
}

/// Réseau du carnet où l'on se trouve, reconnu par la MAC de sa passerelle.
pub fn current_network(state: &UiState) -> Option<&Network> {
    let mac = state.sheet.as_ref()?.gateway_mac?;
    state.networks.as_ref()?.get(mac)
}

fn save_networks(window: &AppWindow, state: &UiState) {
    if let (Some(paths), Some(networks)) = (&state.paths, &state.networks)
        && let Err(error) = networks.save(&paths.networks_file())
    {
        window.set_notice(trf("Carnet des réseaux non enregistré : {}", &[&error]).into());
    }
}

/// Réseau du client : nom et note du réseau de cette passerelle, et le carnet.
pub fn show_network(window: &AppWindow, state: &UiState) {
    let sheet = state.sheet.as_ref();
    let gateway_mac = sheet.and_then(|sheet| sheet.gateway_mac);
    let current = state
        .networks
        .as_ref()
        .zip(gateway_mac)
        .and_then(|(networks, mac)| networks.get(mac));
    let gateway = match (sheet.and_then(|sheet| sheet.gateway), gateway_mac) {
        _ if state.networks.is_none() => {
            tr("Carnet des réseaux illisible : rien ne sera enregistré.").to_owned()
        }
        (Some(ip), Some(mac)) => trf(
            "Passerelle {}, MAC {} : c'est elle qui reconnaît ce réseau.",
            &[&ip, &mac],
        ),
        _ => tr("Passerelle ou sa MAC inconnue : ce réseau ne peut pas être reconnu.").to_owned(),
    };
    window.set_network_gateway(gateway.into());
    window.set_network_error(SharedString::new());
    window.set_network_can_name(state.networks.is_some() && gateway_mac.is_some());
    window.set_network_name(current.map(|n| n.name.clone()).unwrap_or_default().into());
    window.set_network_note(current.map(|n| n.note.clone()).unwrap_or_default().into());
    let known: Vec<String> = state
        .networks
        .iter()
        .flat_map(Networks::iter)
        .map(|network| {
            let gateway = network
                .gateway
                .map(|ip| trf(", passerelle {}", &[&ip]))
                .unwrap_or_default();
            trf(
                "{}{}, dernière visite le {}",
                &[
                    &network.name,
                    &gateway,
                    &history::format_timestamp(network.last_seen),
                ],
            )
        })
        .collect();
    window.set_network_known(
        if known.is_empty() {
            tr("Aucun réseau dans le carnet.").to_owned()
        } else {
            known.join("\n")
        }
        .into(),
    );
    window.set_network_open(true);
}

/// Enregistre (`keep`) ou oublie le réseau de la passerelle actuelle. Ses favoris restent
/// dans favorites.json et réapparaissent si le réseau est de nouveau nommé.
pub fn save_network(window: &AppWindow, state: &mut UiState, keep: bool) {
    let Some(sheet) = &state.sheet else { return };
    let (Some(mac), Some(networks)) = (sheet.gateway_mac, state.networks.as_mut()) else {
        return;
    };
    let (name, note) = if keep {
        (window.get_network_name(), window.get_network_note())
    } else {
        (SharedString::new(), SharedString::new())
    };
    if networks.name(mac, &name, &note, sheet.gateway, history::now_millis()) {
        save_networks(window, state);
    }
    window.set_network_open(false);
    network_seen(window, state);
}

pub fn show_dhcp(window: &AppWindow) {
    window.set_dhcp_explanation(dhcp::explanation().into());
    window.set_dhcp_open(true);
}

/// Lance la recherche sur l'interface active ; le bilan arrive par `UiMessage::Dhcp`.
pub fn search_dhcp(window: &AppWindow, state: &UiState) {
    let Some(interface) = iface::pick_active(&state.details.interfaces).cloned() else {
        window.set_dhcp_result(tr("Aucune interface active.").into());
        return;
    };
    window.set_dhcp_alert(false);
    window.set_dhcp_searching(true);
    let helper = state.arp.helper().map(Path::to_path_buf);
    engine::spawn_dhcp(&state.handle, interface, helper, state.ui_tx.clone());
}

pub fn show_settings(window: &AppWindow, state: &UiState) {
    let mut form = settings_form(&state.settings);
    form.update_check = crate::updates::allowed(state);
    state.updates.shown.set(form.update_check);
    window.set_settings_form(form);
    window.set_settings_error(SharedString::new());
    window.set_settings_open(true);
}

pub fn save_settings(window: &AppWindow, state: &mut UiState) {
    match read_form(&window.get_settings_form(), &state.settings) {
        Ok(mut settings) => {
            if settings.public_ip != state.settings.public_ip {
                crate::engine::spawn_network(
                    &state.handle,
                    settings.public_ip,
                    state.ui_tx.clone(),
                );
            }
            let file = state.paths.as_ref().map(|paths| paths.settings_file());
            let updates = &state.updates;
            settings.update_check = form_update_check(
                settings.update_check,
                updates.shown.get(),
                &updates.choice,
                file.as_deref(),
            );
            state.settings = settings;
            window.set_columns(column_visibility(&state.settings.hidden_columns));
            window.set_progress_at_bottom(state.settings.progress_at_bottom);
            save_settings_file(window, state);
            crate::updates::daily(window, state);
            window.set_settings_open(false);
        }
        Err(error) => window.set_settings_error(capitalize(&error).into()),
    }
}

pub fn save_settings_file(window: &AppWindow, state: &UiState) {
    let Some(paths) = &state.paths else {
        return;
    };
    let choice = &state.updates.choice;
    match save_keeping_update_check(&state.settings, &paths.settings_file(), choice.get()) {
        Ok(()) => choice.set(false),
        Err(error) => {
            window.set_notice(trf("Réglages non enregistrés : {}", &[&error]).into());
        }
    }
}

/// Case « Vérifier automatiquement » du formulaire, comparée à ce qu'elle montrait à l'ouverture.
/// Inchangée, elle ne vaut pas un choix : celui du fichier est gardé, même si une autre fenêtre
/// l'a changé depuis.
fn form_update_check(form: bool, shown: bool, choice: &Cell<bool>, file: Option<&Path>) -> bool {
    if form != shown {
        choice.set(true);
    }
    if choice.get() {
        return form;
    }
    file.and_then(Settings::stored_update_check).unwrap_or(form)
}

/// Sans choix fait dans cette fenêtre (`choice`), la vérification automatique du fichier est
/// gardée : une autre fenêtre a pu la couper depuis le démarrage de celle-ci.
fn save_keeping_update_check(
    settings: &Settings,
    path: &Path,
    choice: bool,
) -> Result<(), StoreError> {
    let mut settings = settings.clone();
    if !choice && let Some(stored) = Settings::stored_update_check(path) {
        settings.update_check = stored;
    }
    settings.save(path)
}

pub fn column_visibility(hidden: &[Column]) -> ColumnVisibility {
    let shown = |column| !hidden.contains(&column);
    ColumnVisibility {
        name: shown(Column::Name),
        mac: shown(Column::Mac),
        vendor: shown(Column::Vendor),
        rtt: shown(Column::Rtt),
        detection: shown(Column::Detection),
        services: shown(Column::Services),
        os: shown(Column::Os),
    }
}

pub fn settings_form(settings: &Settings) -> SettingsForm {
    SettingsForm {
        timeout_ms: settings.timeout_ms.to_string().into(),
        concurrency: settings.concurrency.to_string().into(),
        icmp_attempts: settings.icmp_attempts.to_string().into(),
        tcp_ports: settings::format_ports(&settings.tcp_ports).into(),
        service_ports: settings::format_ports(&settings.service_ports).into(),
        resolve_names: settings.resolve_names,
        detect_os: settings.detect_os,
        arp: settings.arp,
        public_ip: settings.public_ip,
        web_titles: settings.web_titles,
        snmp_community: settings.snmp_community.as_str().into(),
        wol_port: settings.wol_port.to_string().into(),
        wol_broadcast: settings
            .wol_broadcast
            .map(|address| address.to_string())
            .unwrap_or_default()
            .into(),
        columns: column_visibility(&settings.hidden_columns),
        progress_at_bottom: settings.progress_at_bottom,
        update_check: settings.update_check,
    }
}

/// Réglages saisis, validés ; le reste (filtre, dernière plage) vient de `current`.
fn read_form(form: &SettingsForm, current: &Settings) -> Result<Settings, String> {
    fn number<T: std::str::FromStr>(text: &str, what: &str) -> Result<T, String> {
        text.trim().parse().map_err(|_| {
            trf(
                "{} : « {} » n'est pas un nombre valide",
                &[&what, &text.trim()],
            )
        })
    }
    let columns = &form.columns;
    let hidden = [
        (columns.name, Column::Name),
        (columns.mac, Column::Mac),
        (columns.vendor, Column::Vendor),
        (columns.rtt, Column::Rtt),
        (columns.detection, Column::Detection),
        (columns.services, Column::Services),
        (columns.os, Column::Os),
    ]
    .into_iter()
    .filter(|(shown, _)| !shown)
    .map(|(_, column)| column)
    .collect();
    let settings = Settings {
        timeout_ms: number(&form.timeout_ms, tr("Délai"))?,
        concurrency: number(&form.concurrency, tr("Sondes simultanées"))?,
        icmp_attempts: number(&form.icmp_attempts, tr("Pings par hôte"))?,
        tcp_ports: settings::parse_ports(&form.tcp_ports).map_err(|e| e.to_string())?,
        service_ports: settings::parse_ports(&form.service_ports).map_err(|e| e.to_string())?,
        resolve_names: form.resolve_names,
        detect_os: form.detect_os,
        arp: form.arp,
        public_ip: form.public_ip,
        web_titles: form.web_titles,
        snmp_community: settings::parse_community(&form.snmp_community)
            .map_err(|e| e.to_string())?,
        wol_port: number(&form.wol_port, tr("Port Wake-on-LAN"))?,
        wol_broadcast: settings::parse_broadcast(&form.wol_broadcast).map_err(|e| e.to_string())?,
        hidden_columns: hidden,
        progress_at_bottom: form.progress_at_bottom,
        update_check: form.update_check,
        ..current.clone()
    };
    settings.validate().map_err(|error| error.to_string())?;
    Ok(settings)
}

fn sort_column(column: UiSort) -> SortColumn {
    match column {
        UiSort::Status => SortColumn::Status,
        UiSort::Ip => SortColumn::Ip,
        UiSort::Name => SortColumn::Name,
        UiSort::Mac => SortColumn::Mac,
        UiSort::Vendor => SortColumn::Vendor,
        UiSort::Rtt => SortColumn::Rtt,
        UiSort::Detection => SortColumn::Detection,
        UiSort::Services => SortColumn::Services,
        UiSort::Os => SortColumn::Os,
    }
}

fn ui_sort(column: SortColumn) -> UiSort {
    match column {
        SortColumn::Status => UiSort::Status,
        SortColumn::Ip => UiSort::Ip,
        SortColumn::Name => UiSort::Name,
        SortColumn::Mac => UiSort::Mac,
        SortColumn::Vendor => UiSort::Vendor,
        SortColumn::Rtt => UiSort::Rtt,
        SortColumn::Detection => UiSort::Detection,
        SortColumn::Services => UiSort::Services,
        SortColumn::Os => UiSort::Os,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_speed_is_never_split_at_the_slash() {
        let line = unbroken_speeds("Link speed: 1 Gbit/s   ·   867 Mbit/s");
        assert!(!line.contains("t/") && !line.contains("/s"));
        assert_eq!(
            line.replace('\u{feff}', ""),
            "Link speed: 1\u{a0}Gbit/s   ·   867\u{a0}Mbit/s"
        );
    }

    #[test]
    fn html_export_uses_the_displayed_snapshot_instead_of_the_previous_scan() {
        use netscout_core::export::{self, ExportFormat, ExportHost};
        use netscout_core::host::Detection;

        let mut table = crate::table::HostTable::new(View::default());
        table.begin_scan(1_704_164_640_000, "192.0.2.0/24".to_owned());
        assert!(table.export_title().contains("192.0.2.0/24"));
        let started_ms = 1_707_112_800_000;
        table.show_snapshot(Snapshot::new(
            started_ms,
            "198.51.100.0/24",
            ScanSummary {
                total: 1,
                probed: 1,
                online: 1,
                cancelled: false,
                neighbors_available: false,
                duration_ms: 1,
            },
            vec![HostRecord::online(
                Ipv4Addr::new(198, 51, 100, 7),
                Detection::Icmp,
                None,
            )],
        ));
        let hosts: Vec<_> = table
            .visible_records()
            .map(|record| ExportHost {
                record,
                label: None,
                note: None,
                known: false,
            })
            .collect();
        let html = String::from_utf8(
            export::export(&hosts, ExportFormat::Html, &table.export_title()).unwrap(),
        )
        .unwrap();
        let expected = format!(
            "<p>Scan du {} — 198.51.100.0/24 — 1 hôte</p>",
            history::format_timestamp(started_ms)
        );
        assert!(html.contains(&expected), "{html}");
        assert!(html.contains("198.51.100.7"));
        assert!(!html.contains("192.0.2.0/24"));
    }

    #[test]
    fn form_round_trips_settings() {
        let settings = Settings {
            hidden_columns: vec![Column::Mac],
            ..Settings::default()
        };
        let form = settings_form(&settings);
        assert!(!form.columns.mac);
        assert_eq!(read_form(&form, &settings), Ok(settings));
    }

    #[test]
    fn progress_bar_position_is_read_from_the_form() {
        let settings = Settings::default();
        let mut form = settings_form(&settings);
        assert!(!form.progress_at_bottom, "en haut par défaut");
        form.progress_at_bottom = true;
        assert!(read_form(&form, &settings).unwrap().progress_at_bottom);
    }

    #[test]
    fn the_update_check_is_on_by_default_and_read_from_the_form() {
        let settings = Settings::default();
        let mut form = settings_form(&settings);
        assert!(form.update_check);
        form.update_check = false;
        assert!(!read_form(&form, &settings).unwrap().update_check);
    }

    /// Deux fenêtres ouvertes : la case décochée dans l'une n'est pas recochée par l'autre.
    #[test]
    fn a_second_window_never_restores_the_update_check() {
        let dir = std::env::temp_dir().join(format!("netscout-fenetres-{}", std::process::id()));
        let path = dir.join("settings.toml");
        assert_eq!(Settings::stored_update_check(&path), None);
        let second = Settings {
            timeout_ms: 900,
            ..Settings::default()
        };
        let first = Settings {
            update_check: false,
            ..Settings::default()
        };
        save_keeping_update_check(&first, &path, true).unwrap();
        save_keeping_update_check(&second, &path, false).unwrap();
        let stored = Settings::load(&path).unwrap();
        assert!(!stored.update_check);
        assert_eq!(stored.timeout_ms, 900);
        save_keeping_update_check(&second, &path, true).unwrap();
        assert_eq!(Settings::stored_update_check(&path), Some(true));
        std::fs::write(&path, "abîmé").unwrap();
        assert_eq!(Settings::stored_update_check(&path), Some(false));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Réglages ouverts ici, case cochée ; une autre fenêtre la décoche entre-temps.
    #[test]
    fn an_untouched_check_box_is_not_a_choice() {
        let dir = std::env::temp_dir().join(format!("netscout-formulaire-{}", std::process::id()));
        let path = dir.join("settings.toml");
        let off = Settings {
            update_check: false,
            ..Settings::default()
        };
        off.save(&path).unwrap();
        let choice = Cell::new(false);
        let mut here = Settings {
            timeout_ms: 900,
            ..Settings::default()
        };
        here.update_check = form_update_check(true, true, &choice, Some(&path));
        assert!(!here.update_check && !choice.get());
        save_keeping_update_check(&here, &path, choice.get()).unwrap();
        let stored = Settings::load(&path).unwrap();
        assert!(!stored.update_check);
        assert_eq!(stored.timeout_ms, 900);
        // Case vraiment recochée ici.
        here.update_check = form_update_check(true, false, &choice, Some(&path));
        assert!(here.update_check && choice.get());
        save_keeping_update_check(&here, &path, choice.get()).unwrap();
        assert!(Settings::load(&path).unwrap().update_check);
        // Choix d'ici pas encore enregistré : gardé, même si la case n'a plus bougé.
        off.save(&path).unwrap();
        assert!(form_update_check(true, true, &choice, Some(&path)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn form_errors_are_readable() {
        let mut form = settings_form(&Settings::default());
        form.timeout_ms = "vite".into();
        assert_eq!(
            read_form(&form, &Settings::default()),
            Err("Délai : « vite » n'est pas un nombre valide".to_owned())
        );
        let mut form = settings_form(&Settings::default());
        form.timeout_ms = "20".into();
        assert!(
            read_form(&form, &Settings::default())
                .unwrap_err()
                .contains("délai")
        );
        let mut form = settings_form(&Settings::default());
        form.service_ports = "22, ssh".into();
        assert!(read_form(&form, &Settings::default()).is_err());
    }

    #[test]
    fn sort_columns_map_both_ways() {
        for column in [
            SortColumn::Status,
            SortColumn::Ip,
            SortColumn::Name,
            SortColumn::Mac,
            SortColumn::Vendor,
            SortColumn::Rtt,
            SortColumn::Detection,
            SortColumn::Services,
            SortColumn::Os,
        ] {
            assert_eq!(sort_column(ui_sort(column)), column);
        }
    }
}
