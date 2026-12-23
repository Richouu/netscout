//! Fenêtre « Surveillance » : réglages, surveillance dans la fenêtre, tâche de fond, journal.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use netscout_core::arp;
use netscout_core::history;
use netscout_core::i18n::{tr, trf};
use netscout_core::store::Paths;
use netscout_core::watch::background::{self, Background};
use netscout_core::watch::notify::{DesktopNotifier, Notice, Notifier};
use netscout_core::watch::system::{SystemWatch, run_system};
use netscout_core::watch::{
    self, CUSTOM_INTERVAL_RANGE_SECS, DURATION_EXAMPLES, Event, FOLLOWUP_RANGE_SECS, FollowupLoad,
    GRACE_RANGE_SECS, JournalEntry, RunError, UNSTABLE_OUTAGES_RANGE, UNSTABLE_WINDOW_RANGE_MINS,
    WatchMode, WatchSettings, WatchUpdate, format_duration,
};
use slint::{ComponentHandle, SharedString, Timer, TimerMode};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize, replace_rows};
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

    pub(crate) fn background(&self) -> bool {
        self.background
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
        custom_interval: format_duration(Duration::from_secs(settings.custom_interval_secs)).into(),
        grace: format_duration(Duration::from_secs(settings.grace_secs)).into(),
        notify: settings.notify,
        unknown_only: settings.unknown_only,
        sound: settings.sound,
        background,
        instability: settings.instability,
        followup: format_duration(Duration::from_secs(settings.followup_secs)).into(),
        unstable_outages: settings.unstable_outages.to_string().into(),
        unstable_window: format_duration(Duration::from_secs(settings.unstable_window_mins * 60))
            .into(),
    }
}

/// Trafic de la sonde de suivi pour l'intervalle saisi : sur les appareils suivis, dont
/// `ping_silent` reçoivent aussi une requête ARP, ou sur 20 appareils pour l'exemple tant
/// qu'aucun n'est connu.
pub(crate) fn followup_traffic(devices: i32, ping_silent: i32, followup: &str) -> String {
    let Ok(every) = read_duration(FOLLOWUP, followup) else {
        return tr("durée de la sonde à corriger").to_owned();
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
        None => trf(
            "{} (exemple : le nombre réel s'affiche après un scan)",
            &[&watch::describe_followup_traffic(example, every)],
        ),
    }
}

/// Champs de durée du formulaire, dans l'ordre de `read-duration` : libellé et bornes en
/// secondes. La fenêtre des micro-coupures s'enregistre en minutes entières.
type Label = fn() -> &'static str;

const DURATION_FIELDS: [(Label, (u64, u64)); 4] = [
    (|| tr("Intervalle"), CUSTOM_INTERVAL_RANGE_SECS),
    (|| tr("Délai"), GRACE_RANGE_SECS),
    (|| tr("Sonde de suivi"), FOLLOWUP_RANGE_SECS),
    (
        || tr("Fenêtre"),
        (
            UNSTABLE_WINDOW_RANGE_MINS.0 * 60,
            UNSTABLE_WINDOW_RANGE_MINS.1 * 60,
        ),
    ),
];
const INTERVAL: usize = 0;
const GRACE: usize = 1;
const FOLLOWUP: usize = 2;
const WINDOW: usize = 3;

/// Durée d'un champ, dans ses bornes ; sinon le message d'erreur, avec des exemples.
fn read_duration(field: usize, text: &str) -> Result<Duration, String> {
    let (label, (low, high)) = DURATION_FIELDS[field];
    let label = label();
    let range = trf(
        "de {} à {}",
        &[
            &format_duration(Duration::from_secs(low)),
            &format_duration(Duration::from_secs(high)),
        ],
    );
    let duration = watch::parse_duration(text)
        .map_err(|error| trf("{} : {}, {}.", &[&label, &error, &range]))?;
    if !(low..=high).contains(&duration.as_secs()) {
        return Err(trf(
            "{} : {} hors limites, {} (exemples : {}).",
            &[
                &label,
                &format_duration(duration),
                &range,
                &DURATION_EXAMPLES,
            ],
        ));
    }
    if field == WINDOW && !duration.as_secs().is_multiple_of(60) {
        return Err(trf(
            "{} : un nombre entier de minutes, {} (exemple : 10 min).",
            &[&label, &range],
        ));
    }
    Ok(duration)
}

/// Durée saisie relue en clair, à côté du champ : « soit 2 min 30 s », ou l'erreur.
pub(crate) fn duration_reading(field: i32, text: &str) -> String {
    let Some(field) = usize::try_from(field)
        .ok()
        .filter(|&field| field < DURATION_FIELDS.len())
    else {
        return String::new();
    };
    match read_duration(field, text) {
        Ok(duration) => trf("soit {}", &[&format_duration(duration)]),
        Err(error) => error,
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
        read_duration(INTERVAL, &form.custom_interval)?.as_secs()
    } else {
        current.custom_interval_secs
    };
    let grace_secs = read_duration(GRACE, &form.grace)?.as_secs();
    let followup_secs = read_duration(FOLLOWUP, &form.followup)?.as_secs();
    let unstable_outages: u32 = form.unstable_outages.trim().parse().map_err(|_| {
        trf(
            "Seuil : un nombre de micro-coupures, de {} à {}.",
            &[&UNSTABLE_OUTAGES_RANGE.0, &UNSTABLE_OUTAGES_RANGE.1],
        )
    })?;
    let unstable_window_mins = read_duration(WINDOW, &form.unstable_window)?.as_secs() / 60;
    let settings = WatchSettings {
        mode,
        custom_interval_secs,
        grace_secs,
        notify: form.notify,
        unknown_only: form.unknown_only,
        sound: form.sound,
        instability: form.instability,
        followup_secs,
        unstable_outages,
        unstable_window_mins,
        version: watch::WATCH_SETTINGS_VERSION,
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

/// Journal refait dans la langue qui vient d'être choisie.
pub(crate) fn refresh_language(window: &AppWindow, state: &UiState) {
    show_entries(window, &state.watch.entries);
}

fn show_entries(window: &AppWindow, entries: &[JournalEntry]) {
    let rows: Vec<WatchEntry> = entries
        .iter()
        .rev()
        .take(SHOWN_ENTRIES)
        .map(entry_row)
        .collect();
    if let Some(list) = replace_rows(&window.get_watch_entries(), rows) {
        window.set_watch_entries(list);
    }
}

/// Tient à jour la pastille et le titre de la fenêtre principale : une surveillance en tâche
/// de fond se voit dès l'ouverture, et son arrêt quelques secondes après.
pub fn watch_status_timer(window: &AppWindow, state: &Rc<RefCell<UiState>>) -> Timer {
    refresh_status(window, &state.borrow());
    let timer = Timer::default();
    let weak = window.as_weak();
    let state = Rc::clone(state);
    timer.start(TimerMode::Repeated, JOURNAL_POLL, move || {
        if let Some(window) = weak.upgrade()
            && let Ok(state) = state.try_borrow()
        {
            refresh_status(&window, &state);
        }
    });
    timer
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
        window.set_notice(tr("Pas de dossier personnel : la surveillance est désactivée.").into());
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

/// Une explication restée ouverte se ferme avec la surveillance.
pub fn close(window: &AppWindow, state: &mut UiState) {
    state.watch.poll = None;
    window.set_watch_help(-1);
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
        trf(
            "Réglages enregistrés. Délai porté à {} : jamais moins de deux passages.",
            &[&watch::format_duration(state.settings.watch.grace())],
        )
        .into()
    } else {
        tr("Réglages enregistrés.").into()
    });
    // Case grisée pendant un changement : il est déjà demandé.
    if form.background != state.watch.background && !window.get_watch_busy() {
        set_background(window, state, form.background);
    }
    true
}

/// Fin d'une activation ou d'un retrait de la tâche de fond.
#[derive(Debug)]
pub struct BackgroundChange {
    /// Ce qui était demandé : `true` pour l'activer.
    requested: bool,
    /// État relu après coup, même en cas d'échec.
    active: bool,
    error: Option<String>,
}

fn set_background(window: &AppWindow, state: &UiState, enable: bool) {
    window.set_watch_busy(true);
    let ui = state.ui_tx.clone();
    state.handle.spawn_blocking(move || {
        let error = Background::new()
            .and_then(|tasks| {
                if enable {
                    let program = std::env::current_exe()
                        .ok()
                        .and_then(|exe| background::program_beside(&exe))
                        .ok_or_else(|| {
                            background::BackgroundError::Unsupported(
                                tr("programme de surveillance introuvable à côté de NetScout")
                                    .into(),
                            )
                        })?;
                    tasks.enable(&program)
                } else {
                    tasks.disable()
                }
            })
            .err()
            .map(|error| error.to_string());
        let _ = ui.send(UiMessage::WatchBackground(BackgroundChange {
            requested: enable,
            active: Background::new().is_ok_and(|tasks| tasks.is_enabled()),
            error,
        }));
    });
}

pub fn background_changed(window: &AppWindow, state: &mut UiState, change: &BackgroundChange) {
    window.set_watch_busy(false);
    state.watch.background = change.active;
    window.set_watch_background_active(change.active);
    match &change.error {
        None => {
            window.set_watch_info(
                if change.active {
                    tr("Tâche de fond activée : la surveillance continue fenêtre fermée.")
                } else {
                    tr("Tâche de fond désactivée et retirée.")
                }
                .into(),
            );
        }
        Some(error) => {
            window.set_watch_error(capitalize(error).into());
            if !window.get_watch_open() {
                let notice = if change.requested {
                    trf("Impossible d'activer la tâche de fond : {}", &[error])
                } else {
                    trf("Impossible de désactiver la tâche de fond : {}", &[error])
                };
                window.set_notice(notice.into());
            }
        }
    }
    let mut form = window.get_watch_form();
    form.background = change.active;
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
            crate::app::apply_watch_event(window, state, &entry.event);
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
                body: tr("Les notifications de la surveillance fonctionnent.").into(),
                sound,
            })
            .map_err(|error| error.to_string());
        let _ = ui.send(UiMessage::WatchNotified(result));
    });
}

pub fn notified(window: &AppWindow, result: Result<(), String>) {
    match result {
        Ok(()) => window.set_watch_info(tr("Notification envoyée.").into()),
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
        assert_eq!(shown.grace, "10 min");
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
        assert_eq!(
            read_form(&shown, &current).unwrap_err(),
            "Intervalle : 2 s hors limites, de 5 s à 1 h (exemples : 90, 90 s, 2 min, 2 min 30, \
             1 h)."
        );
        shown.custom_interval = " 45 ".into();
        let read = read_form(&shown, &current).unwrap();
        assert_eq!(
            (read.mode, read.interval()),
            (WatchMode::Custom, Duration::from_secs(45))
        );
    }

    /// Un utilisateur cherchait comment saisir des minutes : le champ n'acceptait qu'un nombre de
    /// secondes.
    #[test]
    fn duration_fields_accept_minutes_and_read_them_back() {
        let current = WatchSettings::default();
        let mut shown = form(&current, false);
        shown.mode = 3;
        for (typed, secs) in [
            ("90", 90),
            ("90 s", 90),
            ("2 min", 120),
            ("2 min 30", 150),
            ("1 h", 3600),
        ] {
            shown.custom_interval = typed.into();
            assert_eq!(
                read_form(&shown, &current).unwrap().custom_interval_secs,
                secs,
                "{typed}"
            );
        }
        assert_eq!(duration_reading(0, "2 min 30"), "soit 2 min 30 s");
        assert_eq!(duration_reading(0, "90"), "soit 1 min 30 s");
        assert_eq!(duration_reading(1, "15 min"), "soit 15 min");
        assert_eq!(duration_reading(2, "20"), "soit 20 s");
        assert_eq!(duration_reading(3, "10 min"), "soit 10 min");
        assert_eq!(
            duration_reading(0, "deux minutes"),
            "Intervalle : « deux minutes » n'est pas une durée (exemples : 90, 90 s, 2 min, 2 min \
             30, 1 h), de 5 s à 1 h."
        );
        assert_eq!(
            duration_reading(3, "7 min 30"),
            "Fenêtre : un nombre entier de minutes, de 5 min à 1 h (exemple : 10 min)."
        );
        assert_eq!(duration_reading(9, "10"), "");
    }

    #[test]
    fn grace_is_a_duration() {
        let current = WatchSettings::default();
        let mut shown = form(&current, false);
        shown.grace = "0".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .starts_with("Délai : 0 s hors limites")
        );
        shown.grace = "cinq".into();
        assert!(
            read_form(&shown, &current)
                .unwrap_err()
                .starts_with("Délai")
        );
        shown.grace = "15 min".into();
        assert_eq!(read_form(&shown, &current).unwrap().grace_secs, 900);
        shown.grace = "1 h 30".into();
        assert_eq!(read_form(&shown, &current).unwrap().grace_secs, 5400);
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
            ("5 s", "3", "10 min")
        );
        shown.instability = false;
        shown.followup = " 20 ".into();
        shown.unstable_outages = "4".into();
        shown.unstable_window = "15 min".into();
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
                .contains("2 s hors limites, de 5 s à 1 min")
        );
        shown.followup = "10".into();
        shown.unstable_outages = "1".into();
        assert!(read_form(&shown, &current).unwrap_err().contains("2 à 20"));
    }

    #[test]
    fn settings_keep_one_short_line_each() {
        // sous chaque réglage, une ligne courte ; l'explication complète s'ouvre avec
        // le « ? » de son titre (HelpPanel). La colonne des réglages tient 60 caractères.
        const UI: &str = include_str!("../ui/watch.slint");
        let settings = UI.split("Journal des arrivées et départs").next().unwrap();
        let lines: Vec<&str> = ["Note {", "explanation:"]
            .iter()
            .flat_map(|marker| settings.split(marker).skip(1))
            .filter_map(|rest| {
                let start = rest.find("@tr(\"")? + 5;
                let len = rest[start..].find("\")")?;
                Some(&rest[start..start + len])
            })
            .collect();
        assert!(lines.len() >= 7, "{lines:?}");
        for line in lines {
            assert!(
                line.chars().count() <= 60,
                "trop long sous un réglage : {line}"
            );
        }
        assert_eq!(UI.matches("SettingTitle {").count(), 4);
        assert_eq!(UI.matches("HelpPanel {").count(), 4);
    }

    #[test]
    fn help_buttons_answer_the_keyboard() {
        // Recette : Tab sautait les « ? », un Rectangle et un TouchArea sans FocusScope.
        const UI: &str = include_str!("../ui/watch.slint");
        let button = UI
            .split("component HelpButton")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .unwrap();
        for needed in [
            "FocusScope",
            "event.text == Key.Return || event.text == \" \"",
            "if focus.has-focus: Rectangle",
            "accessible-action-default",
        ] {
            assert!(button.contains(needed), "HelpButton sans {needed}");
        }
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
        assert_eq!(followup_traffic(20, 0, "3"), "durée de la sonde à corriger");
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
