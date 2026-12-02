//! Fenêtre « Surveillance » : réglages, surveillance dans la fenêtre, tâche de fond, journal.

use std::time::Duration;

use netscout_core::arp;
use netscout_core::history;
use netscout_core::store::Paths;
use netscout_core::watch::background::{self, Background};
use netscout_core::watch::notify::{DesktopNotifier, Notice, Notifier};
use netscout_core::watch::system::{SystemWatch, run_system};
use netscout_core::watch::{
    self, CUSTOM_INTERVAL_RANGE_SECS, Event, FOLLOWUP_RANGE_SECS, FollowupLoad, GRACE_RANGE_SECS,
    JournalEntry, RunError, UNSTABLE_OUTAGES_RANGE, UNSTABLE_WINDOW_RANGE_MINS, WatchMode,
    WatchSettings, WatchUpdate,
};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize};
use crate::engine::UiMessage;
use crate::library;
use crate::ui::{AppWindow, WatchEntry, WatchEntryKind, WatchForm, WatchStatus};

/// Lignes du journal affichées, les plus récentes.
const SHOWN_ENTRIES: usize = 500;
/// Relecture du journal quand une autre surveillance (la tâche de fond) l'écrit.
const JOURNAL_POLL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(crate) struct WatchState {
    /// Surveillance lancée par cette fenêtre.
    cancel: Option<CancellationToken>,
    task: Option<JoinHandle<()>>,
    entries: Vec<JournalEntry>,
    /// Tâche de fond activée (unité systemd ou valeur Run).
    background: bool,
    poll: Option<Timer>,
}

impl WatchState {
    fn running(&self) -> bool {
        self.cancel.is_some()
    }

    /// Arrête la surveillance de la fenêtre ; renvoie la tâche, pour attendre que l'arrêt soit
    /// noté dans le journal avant de quitter.
    pub(crate) fn stop_for_exit(&mut self) -> Option<JoinHandle<()>> {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
        self.task.take()
    }
}

pub(crate) fn form(settings: &WatchSettings, background: bool) -> WatchForm {
    WatchForm {
        mode: WatchMode::ALL
            .iter()
            .position(|mode| *mode == settings.mode)
            .and_then(|index| i32::try_from(index).ok())
            .unwrap_or(1),
        custom_interval: settings.custom_interval_secs.to_string().into(),
        grace_minutes: (settings.grace_secs / 60).to_string().into(),
        notify: settings.notify,
        unknown_only: settings.unknown_only,
        sound: settings.sound,
        background,
        instability: settings.instability,
        followup: settings.followup_secs.to_string().into(),
        unstable_outages: settings.unstable_outages.to_string().into(),
        unstable_window: settings.unstable_window_mins.to_string().into(),
    }
}

/// Trafic de la sonde de suivi pour l'intervalle saisi : sur les appareils suivis, dont
/// `ping_silent` reçoivent aussi une requête ARP, ou sur 20 appareils pour l'exemple tant
/// qu'aucun n'est connu.
pub(crate) fn followup_traffic(devices: i32, ping_silent: i32, followup: &str) -> String {
    let (low, high) = FOLLOWUP_RANGE_SECS;
    let Some(every) = followup
        .trim()
        .parse()
        .ok()
        .filter(|secs| (low..=high).contains(secs))
        .map(Duration::from_secs)
    else {
        return format!("indiquez un nombre de secondes, de {low} à {high}");
    };
    let example = FollowupLoad {
        devices: 20,
        ..FollowupLoad::default()
    };
    match usize::try_from(devices).ok().filter(|&devices| devices > 0) {
        Some(devices) => {
            let ping_silent = usize::try_from(ping_silent).unwrap_or(0);
            let load = FollowupLoad {
                devices,
                ping_silent,
                arp: ping_silent > 0,
            };
            watch::describe_followup_traffic(load, every)
        }
        None => format!(
            "{} (exemple : le nombre réel s'affiche après un scan)",
            watch::describe_followup_traffic(example, every)
        ),
    }
}

/// Réglages saisis, vérifiés ; le message d'erreur sinon.
pub(crate) fn read_form(
    form: &WatchForm,
    current: &WatchSettings,
) -> Result<WatchSettings, String> {
    let mode = usize::try_from(form.mode)
        .ok()
        .and_then(|index| WatchMode::ALL.get(index).copied())
        .unwrap_or_default();
    let custom_interval_secs = if mode == WatchMode::Custom {
        form.custom_interval.trim().parse().map_err(|_| {
            format!(
                "Intervalle : un nombre de secondes, de {} à {}.",
                CUSTOM_INTERVAL_RANGE_SECS.0, CUSTOM_INTERVAL_RANGE_SECS.1
            )
        })?
    } else {
        current.custom_interval_secs
    };
    let minutes: u64 = form.grace_minutes.trim().parse().map_err(|_| {
        format!(
            "Délai : un nombre de minutes, de {} à {}.",
            GRACE_RANGE_SECS.0 / 60,
            GRACE_RANGE_SECS.1 / 60
        )
    })?;
    let followup_secs: u64 = form.followup.trim().parse().map_err(|_| {
        format!(
            "Sonde de suivi : un nombre de secondes, de {} à {}.",
            FOLLOWUP_RANGE_SECS.0, FOLLOWUP_RANGE_SECS.1
        )
    })?;
    let unstable_outages: u32 = form.unstable_outages.trim().parse().map_err(|_| {
        format!(
            "Seuil : un nombre de micro-coupures, de {} à {}.",
            UNSTABLE_OUTAGES_RANGE.0, UNSTABLE_OUTAGES_RANGE.1
        )
    })?;
    let unstable_window_mins: u64 = form.unstable_window.trim().parse().map_err(|_| {
        format!(
            "Fenêtre : un nombre de minutes, de {} à {}.",
            UNSTABLE_WINDOW_RANGE_MINS.0, UNSTABLE_WINDOW_RANGE_MINS.1
        )
    })?;
    let settings = WatchSettings {
        mode,
        custom_interval_secs,
        grace_secs: minutes.saturating_mul(60),
        notify: form.notify,
        unknown_only: form.unknown_only,
        sound: form.sound,
        instability: form.instability,
        followup_secs,
        unstable_outages,
        unstable_window_mins,
    };
    settings
        .validate()
        .map_err(|error| capitalize(&error.to_string()))?;
    Ok(settings)
}

fn entry_row(entry: &JournalEntry) -> WatchEntry {
    let kind = match entry.event {
        Event::Arrived { .. } => WatchEntryKind::Arrived,
        Event::Left { .. } | Event::Unstable { .. } => WatchEntryKind::Left,
        Event::IpChanged { .. } => WatchEntryKind::Changed,
        Event::Started { .. } | Event::Stopped => WatchEntryKind::Info,
    };
    WatchEntry {
        date: history::format_timestamp(entry.at_ms).into(),
        text: entry.event.describe().into(),
        kind,
    }
}

fn show_entries(window: &AppWindow, entries: &[JournalEntry]) {
    let rows: Vec<WatchEntry> = entries
        .iter()
        .rev()
        .take(SHOWN_ENTRIES)
        .map(entry_row)
        .collect();
    window.set_watch_entries(ModelRc::new(VecModel::from(rows)));
}

/// État affiché : la surveillance de cette fenêtre, une autre (tâche de fond), ou aucune.
fn refresh_status(window: &AppWindow, state: &UiState) {
    let status = if state.watch.running() {
        WatchStatus::Running
    } else if state.paths.as_ref().is_some_and(watch::is_running) {
        WatchStatus::Elsewhere
    } else {
        WatchStatus::Stopped
    };
    window.set_watch_status(status);
}

pub fn show(window: &AppWindow, state: &mut UiState) {
    let Some(paths) = state.paths.clone() else {
        window.set_notice("Pas de dossier personnel : la surveillance est désactivée.".into());
        return;
    };
    state.watch.background = Background::new().is_ok_and(|tasks| tasks.is_enabled());
    window.set_watch_background_active(state.watch.background);
    window.set_watch_form(form(&state.settings.watch, state.watch.background));
    if !state.watch.running() {
        let arp = state.settings.arp && arp::system_sweeper(&state.arp).is_some();
        let load = state.table.followup_load(&state.details.interfaces, arp);
        show_followup_load(window, load);
    }
    window.set_watch_error(SharedString::new());
    window.set_watch_info(SharedString::new());
    refresh_status(window, state);
    show_entries(window, &state.watch.entries);
    window.set_watch_open(true);
    spawn_read_journal(state, &paths);
    // Tant que le dialogue est ouvert : état et journal d'une surveillance en tâche de fond.
    let timer = Timer::default();
    let weak = window.as_weak();
    let ui = state.ui_tx.clone();
    timer.start(TimerMode::Repeated, JOURNAL_POLL, move || {
        if let Some(window) = weak.upgrade()
            && window.get_watch_status() != WatchStatus::Running
        {
            let _ = ui.send(UiMessage::WatchPoll);
        }
    });
    state.watch.poll = Some(timer);
}

pub fn close(window: &AppWindow, state: &mut UiState) {
    state.watch.poll = None;
    window.set_watch_open(false);
}

/// Relecture périodique, quand une autre surveillance écrit le journal.
pub fn poll(window: &AppWindow, state: &mut UiState) {
    refresh_status(window, state);
    if let Some(paths) = state.paths.clone() {
        spawn_read_journal(state, &paths);
    }
}

fn spawn_read_journal(state: &UiState, paths: &Paths) {
    let path = watch::journal_file(paths);
    let ui = state.ui_tx.clone();
    state.handle.spawn_blocking(move || {
        let result = watch::read_journal(&path).map_err(|error| error.to_string());
        let _ = ui.send(UiMessage::WatchJournal(result));
    });
}

pub fn journal_loaded(
    window: &AppWindow,
    state: &mut UiState,
    result: Result<Vec<JournalEntry>, String>,
) {
    match result {
        Ok(entries) => {
            state.watch.entries = entries;
            show_entries(window, &state.watch.entries);
        }
        Err(error) => window.set_watch_error(capitalize(&error).into()),
    }
}

/// Enregistre les réglages, puis active ou retire la tâche de fond si la case a changé.
pub fn save(window: &AppWindow, state: &mut UiState) -> bool {
    let form = window.get_watch_form();
    let settings = match read_form(&form, &state.settings.watch) {
        Ok(settings) => settings,
        Err(error) => {
            window.set_watch_error(error.into());
            return false;
        }
    };
    window.set_watch_error(SharedString::new());
    state.settings.watch = settings;
    library::save_settings_file(window, state);
    window.set_watch_info(if state.settings.watch.grace_raised() {
        format!(
            "Réglages enregistrés. Délai porté à {} : jamais moins de deux passages.",
            watch::format_duration(state.settings.watch.grace())
        )
        .into()
    } else {
        "Réglages enregistrés.".into()
    });
    if form.background != state.watch.background {
        set_background(window, state, form.background);
    }
    true
}

fn set_background(window: &AppWindow, state: &UiState, enable: bool) {
    window.set_watch_busy(true);
    let ui = state.ui_tx.clone();
    state.handle.spawn_blocking(move || {
        let result = Background::new()
            .and_then(|tasks| {
                if enable {
                    let program = std::env::current_exe()
                        .ok()
                        .and_then(|exe| background::program_beside(&exe))
                        .ok_or_else(|| {
                            background::BackgroundError::Unsupported(
                                "programme de surveillance introuvable à côté de NetScout".into(),
                            )
                        })?;
                    tasks.enable(&program)?;
                } else {
                    tasks.disable()?;
                }
                Ok(tasks.is_enabled())
            })
            .map_err(|error| error.to_string());
        let _ = ui.send(UiMessage::WatchBackground(result));
    });
}

pub fn background_changed(window: &AppWindow, state: &mut UiState, result: Result<bool, String>) {
    window.set_watch_busy(false);
    match result {
        Ok(enabled) => {
            state.watch.background = enabled;
            window.set_watch_background_active(enabled);
            window.set_watch_info(
                if enabled {
                    "Tâche de fond activée : la surveillance continue fenêtre fermée."
                } else {
                    "Tâche de fond désactivée et retirée."
                }
                .into(),
            );
        }
        Err(error) => window.set_watch_error(capitalize(&error).into()),
    }
    let mut form = window.get_watch_form();
    form.background = state.watch.background;
    window.set_watch_form(form);
    refresh_status(window, state);
}

/// Démarre la surveillance dans la fenêtre, avec les réglages saisis.
pub fn start(window: &AppWindow, state: &mut UiState) {
    let Some(paths) = state.paths.clone() else {
        return;
    };
    if state.watch.running() || !save(window, state) {
        return;
    }
    if watch::is_running(&paths) {
        refresh_status(window, state);
        return;
    }
    let cancel = CancellationToken::new();
    let (updates_tx, mut updates) = mpsc::channel(64);
    let ui = state.ui_tx.clone();
    let setup = SystemWatch {
        paths,
        ranges: None,
        settings: state.settings.clone(),
        follow_settings: true,
    };
    let run = run_system(setup, updates_tx, cancel.clone());
    state.watch.task = Some(state.handle.spawn(async move {
        let forward = async {
            while let Some(update) = updates.recv().await {
                let _ = ui.send(UiMessage::Watch(update));
            }
        };
        let (result, ()) = tokio::join!(run, forward);
        let _ = ui.send(UiMessage::WatchEnded(result.map_err(|error| match error {
            RunError::AlreadyRunning => String::new(),
            error => error.to_string(),
        })));
    }));
    state.watch.cancel = Some(cancel);
    window.set_watch_present(0);
    refresh_status(window, state);
}

pub fn stop(state: &mut UiState) {
    if let Some(cancel) = &state.watch.cancel {
        cancel.cancel();
    }
}

/// Appareils visés par la sonde de suivi, et requêtes ARP en plus des pings.
fn show_followup_load(window: &AppWindow, load: FollowupLoad) {
    let arp = if load.arp { load.ping_silent } else { 0 };
    window.set_watch_devices(i32::try_from(load.devices).unwrap_or(i32::MAX));
    window.set_watch_ping_silent(i32::try_from(arp).unwrap_or(i32::MAX));
}

pub fn update(window: &AppWindow, state: &mut UiState, update: WatchUpdate) {
    match update {
        WatchUpdate::Entry(entry) => {
            state.watch.entries.push(entry);
            if window.get_watch_open() {
                show_entries(window, &state.watch.entries);
            }
        }
        WatchUpdate::Present(devices) => {
            window.set_watch_present(i32::try_from(devices.len()).unwrap_or(i32::MAX));
        }
        WatchUpdate::Followup(load) => show_followup_load(window, load),
        WatchUpdate::SlowPass {
            took,
            interval,
            pause,
        } => window.set_watch_info(watch::describe_slow_pass(took, interval, pause).into()),
    }
}

/// Fin de la surveillance de la fenêtre : arrêtée, ou impossible (message vide : une autre
/// surveillance a pris le verrou entre-temps).
pub fn ended(window: &AppWindow, state: &mut UiState, result: Result<(), String>) {
    state.watch.cancel = None;
    state.watch.task = None;
    if let Err(error) = result
        && !error.is_empty()
    {
        window.set_watch_error(capitalize(&error).into());
    }
    refresh_status(window, state);
}

pub fn test_notification(window: &AppWindow, state: &UiState) {
    let sound = window.get_watch_form().sound;
    let ui = state.ui_tx.clone();
    state.handle.spawn_blocking(move || {
        let result = DesktopNotifier::new()
            .notify(&Notice {
                title: "NetScout".into(),
                body: "Les notifications de la surveillance fonctionnent.".into(),
                sound,
            })
            .map_err(|error| error.to_string());
        let _ = ui.send(UiMessage::WatchNotified(result));
    });
}

pub fn notified(window: &AppWindow, result: Result<(), String>) {
    match result {
        Ok(()) => window.set_watch_info("Notification envoyée.".into()),
        Err(error) => window.set_watch_error(capitalize(&error).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_round_trips_the_settings() {
        let settings = WatchSettings {
            mode: WatchMode::Discreet,
            grace_secs: 600,
            sound: true,
            ..WatchSettings::default()
        };
        let shown = form(&settings, true);
        assert_eq!(shown.mode, 2);
        assert_eq!(shown.grace_minutes, "10");
        assert!(shown.background);
        assert_eq!(read_form(&shown, &settings), Ok(settings));
    }

    #[test]
    fn custom_interval_is_read_only_in_custom_mode() {
        let current = WatchSettings::default();
        let mut shown = form(&current, false);
        shown.custom_interval = "pas un nombre".into();
        assert!(read_form(&shown, &current).is_ok());
        shown.mode = 3;
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .starts_with("Intervalle")
        );
        shown.custom_interval = "2".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .contains("entre 5 s et 3600 s")
        );
        shown.custom_interval = " 45 ".into();
        let read = read_form(&shown, &current).unwrap();
        assert_eq!(
            (read.mode, read.interval()),
            (WatchMode::Custom, Duration::from_secs(45))
        );
    }

    #[test]
    fn grace_is_in_whole_minutes() {
        let current = WatchSettings::default();
        let mut shown = form(&current, false);
        shown.grace_minutes = "0".into();
        assert!(read_form(&shown, &current).unwrap_err().contains("délai"));
        shown.grace_minutes = "cinq".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .starts_with("Délai")
        );
        shown.grace_minutes = "15".into();
        assert_eq!(read_form(&shown, &current).unwrap().grace_secs, 900);
    }

    #[test]
    fn instability_fields_are_read_and_checked() {
        let current = WatchSettings::default();
        let mut shown = form(&current, false);
        assert!(shown.instability);
        assert_eq!(
            (
                shown.followup.as_str(),
                shown.unstable_outages.as_str(),
                shown.unstable_window.as_str()
            ),
            ("10", "3", "10")
        );
        shown.instability = false;
        shown.followup = " 20 ".into();
        shown.unstable_outages = "4".into();
        shown.unstable_window = "15".into();
        let read = read_form(&shown, &current).unwrap();
        assert!(!read.instability);
        assert_eq!(
            (
                read.followup_secs,
                read.unstable_outages,
                read.unstable_window_mins
            ),
            (20, 4, 15)
        );
        shown.followup = "vite".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .starts_with("Sonde de suivi")
        );
        shown.followup = "2".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .contains("5 à 60 s")
        );
        shown.followup = "10".into();
        shown.unstable_outages = "1".into();
        assert!(read_form(&shown, &current).unwrap_err().contains("2 à 20"));
    }

    #[test]
    fn followup_traffic_follows_the_typed_interval() {
        assert_eq!(
            followup_traffic(20, 0, "10"),
            "environ 2 paquets par seconde pour 20 appareils"
        );
        assert_eq!(
            followup_traffic(20, 10, "10"),
            "environ 3 paquets par seconde pour 20 appareils, dont 10 qui ignorent le ping \
             (ping puis ARP)"
        );
        assert_eq!(
            followup_traffic(0, 0, "10"),
            "environ 2 paquets par seconde pour 20 appareils (exemple : le nombre réel \
             s'affiche après un scan)"
        );
        assert_eq!(
            followup_traffic(20, 0, "3"),
            "indiquez un nombre de secondes, de 5 à 60"
        );
    }

    #[test]
    fn journal_rows_are_newest_first_with_their_kind() {
        let entry = JournalEntry {
            at_ms: 0,
            event: Event::Stopped,
        };
        assert_eq!(entry_row(&entry).kind, WatchEntryKind::Info);
        assert_eq!(entry_row(&entry).text, "Surveillance arrêtée");
    }
}
