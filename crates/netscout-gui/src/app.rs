//! Côté interface : relie la fenêtre Slint au moteur de scan.
//!
//! Le modèle Slint n'est pas `Send` : il reste sur le thread UI, où une tâche locale
//! (`slint::spawn_local`) reçoit les messages de tokio.

use std::cell::RefCell;
use std::net::Ipv4Addr;
use std::path::Path;
use std::rc::Rc;

use anyhow::{Context, Result};
use netscout_core::actions;
use netscout_core::arp::ArpStatus;
use netscout_core::favorites::Favorites;
use netscout_core::history::{self, Baseline};
use netscout_core::host::{Detection, HostRecord, HostStatus, Presence};
use netscout_core::i18n::{self, Lang, tr, trf};
use netscout_core::nas;
use netscout_core::netinfo::NetworkSheet;
use netscout_core::networks::Networks;
use netscout_core::osdetect::OsGuess;
use netscout_core::range::{LARGE_SCAN_THRESHOLD, TargetSet};
use netscout_core::scanner::ScanSummary;
use netscout_core::services;
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use netscout_core::tools::Toolbox;
use netscout_core::watch::Event;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::batch::Batch;
use crate::details::{self, DetailsState};
use crate::diagnose::{self, DiagnoseState};
use crate::display::{self, Zoom};
use crate::engine::{self, UiMessage, UiSender};
use crate::help;
use crate::library;
use crate::netshares;
use crate::ports::{self, PortsState};
use crate::question;
use crate::speed::{self, SpeedState};
use crate::table::{HostTable, RowChange, View};
use crate::ui::{AppWindow, DetectionKind, HostRow, Phase};
use crate::updates::{self, UpdateState};
use crate::watch::{self, WatchState};

const APP_ID: &str = "org.netscout.NetScout";

pub struct App {
    window: AppWindow,
    runtime: Runtime,
    cancel: Rc<RefCell<Option<CancellationToken>>>,
    state: Rc<RefCell<UiState>>,
    _watch_status: slint::Timer,
    _updates: Option<slint::Timer>,
}

/// État du thread UI.
pub(crate) struct UiState {
    pub(crate) table: HostTable,
    model: Rc<VecModel<HostRow>>,
    cancel: Rc<RefCell<Option<CancellationToken>>>,
    /// Grand scan en attente de confirmation, avec la plage saisie.
    pending: Option<(TargetSet, String)>,
    pub(crate) handle: Handle,
    pub(crate) ui_tx: UiSender,
    pub(crate) details: DetailsState,
    /// `None` sans répertoire personnel : rien n'est enregistré.
    pub(crate) paths: Option<Paths>,
    pub(crate) settings: Settings,
    pub(crate) favorites: Favorites,
    /// Carnet des réseaux ; `None` s'il est illisible (il n'est alors jamais réécrit).
    pub(crate) networks: Option<Networks>,
    /// Dernière fiche du réseau et IP publique, pour refaire la ligne sous l'en-tête.
    pub(crate) sheet: Option<NetworkSheet>,
    pub(crate) public_ip: Option<Result<Ipv4Addr, String>>,
    /// Appareils du scan précédent de la même plage.
    pub(crate) baseline: Option<Baseline>,
    pub(crate) previous_hosts: Vec<HostRecord>,
    /// Plage du dernier scan lancé, pour les adresses libres.
    pub(crate) scanned: Option<TargetSet>,
    pub(crate) history_request: u64,
    pub(crate) arp: ArpStatus,
    zoom: Zoom,
    pub(crate) watch: WatchState,
    /// Rapport demandé sans scan affiché : il suit la fin du scan lancé pour lui.
    pub(crate) report_after_scan: bool,
    /// Ce que la barre d'état dit du rapport : préparation, puis résultat.
    pub(crate) report_notice: String,
    pub(crate) diagnose: DiagnoseState,
    pub(crate) ports: PortsState,
    pub(crate) speed: SpeedState,
    pub(crate) updates: UpdateState,
}

/// Ce qu'il faut savoir, en plus de l'hôte, pour construire une ligne.
pub(crate) struct RowContext<'a> {
    pub(crate) tools: &'a Toolbox,
    pub(crate) table: &'a HostTable,
    pub(crate) baseline: Option<&'a Baseline>,
}

impl UiState {
    pub(crate) fn row_context(&self) -> RowContext<'_> {
        RowContext {
            tools: &self.details.tools,
            table: &self.table,
            baseline: self.baseline.as_ref(),
        }
    }
}

impl App {
    pub fn new() -> Result<Self> {
        select_renderer();
        let window = AppWindow::new().context(tr("impossible de créer la fenêtre"))?;
        apply_language(i18n::system());
        // Après la création de la fenêtre (Slint n'a pas de plateforme avant) mais avant son
        // affichage : KWin relie la fenêtre à son .desktop, donc à son icône, par cet identifiant.
        if let Err(error) = slint::set_xdg_app_id(APP_ID) {
            tracing::warn!(%error, "identifiant d'application non défini");
        }
        let runtime = Runtime::new().context(tr("impossible de démarrer le runtime tokio"))?;
        let (ui_tx, ui_rx) = mpsc::unbounded_channel();
        let cancel = Rc::new(RefCell::new(None));

        let (paths, mut settings, favorites, mut problems) = load_library();
        let networks = load_networks(paths.as_ref(), &mut problems);
        apply_language(settings.ui_language());
        window.set_language_choice(library::language_index(&settings));
        // Avant tout enregistrement : distingue un premier lancement d'une mise à jour.
        let existing_user = paths
            .as_ref()
            .is_some_and(|paths| paths.settings_file().exists());
        // Réglages d'avant les scans récents : la dernière plage ouvre la liste.
        if settings.recent_ranges.is_empty()
            && let Some(range) = settings.last_range.clone()
        {
            settings.recent_ranges.push(range);
        }
        let zoom = display::install(&window, settings.zoom());
        help::fill(&window);
        if let Some(paths) = &paths {
            window.set_data_location(paths.data.display().to_string().into());
        }
        window.set_portable(Paths::portable().is_some());
        window.set_recent_ranges(recent_model(&settings));
        let seen_changed = help::announce(&window, &mut settings, existing_user);
        window.set_online_only(settings.online_only);
        window.set_columns(library::column_visibility(&settings.hidden_columns));
        window.set_progress_at_bottom(settings.progress_at_bottom);
        window.set_sidebar_reduced(settings.sidebar_reduced);
        if let Some(range) = &settings.last_range {
            window.set_range_text(range.as_str().into());
        }
        if !problems.is_empty() {
            window.set_notice(problems.join(" ").into());
        }

        let model = Rc::new(VecModel::default());
        window.set_hosts(ModelRc::from(Rc::clone(&model)));
        let mut table = HostTable::new(View {
            online_only: settings.online_only,
            ..View::default()
        });
        table.set_favorites(&favorites);
        let state = Rc::new(RefCell::new(UiState {
            table,
            model,
            cancel: Rc::clone(&cancel),
            pending: None,
            handle: runtime.handle().clone(),
            ui_tx: ui_tx.clone(),
            details: DetailsState::new(&window),
            updates: UpdateState::new(paths.as_ref()),
            paths,
            settings,
            favorites,
            networks,
            sheet: None,
            public_ip: None,
            baseline: None,
            previous_hosts: Vec::new(),
            scanned: None,
            history_request: 0,
            arp: ArpStatus::Missing,
            zoom,
            watch: WatchState::default(),
            report_after_scan: false,
            report_notice: String::new(),
            diagnose: DiagnoseState::default(),
            ports: PortsState::default(),
            speed: SpeedState::default(),
        }));
        rebuild_rows(&state.borrow());
        if seen_changed {
            library::save_settings_file(&window, &state.borrow());
        }

        connect_callbacks(&window, &state);
        slint::spawn_local(receive_messages(ui_rx, window.as_weak(), Rc::clone(&state)))
            .context(tr("impossible de démarrer la réception des résultats"))?;
        let public_ip = state.borrow().settings.public_ip;
        engine::spawn_startup(runtime.handle(), public_ip, ui_tx);
        let watch_status = watch::watch_status_timer(&window, &state);
        let updates = updates::start(&window, &state);

        Ok(Self {
            window,
            runtime,
            cancel,
            state,
            _watch_status: watch_status,
            _updates: updates,
        })
    }

    pub fn window(&self) -> &AppWindow {
        &self.window
    }

    /// Affiche la fenêtre jusqu'à sa fermeture, puis abandonne le scan éventuel.
    pub fn run(self) -> Result<()> {
        self.window
            .run()
            .context(tr("erreur de la boucle d'affichage"))?;
        if let Some(cancel) = self.cancel.borrow().as_ref() {
            cancel.cancel();
        }
        // La surveillance de la fenêtre note son arrêt dans le journal avant de partir.
        let watch = self.state.borrow_mut().watch.stop_for_exit();
        if let Some(watch) = watch {
            wait_for_watch(&self.runtime, watch);
        }
        self.runtime.shutdown_background();
        Ok(())
    }
}

/// Laisse 2 s au plus à la surveillance pour noter son arrêt. Le délai se crée dans le
/// runtime : construit hors de lui, il paniquait (« no reactor running ») à la fermeture.
fn wait_for_watch(runtime: &Runtime, watch: tokio::task::JoinHandle<()>) {
    let _ = runtime
        .block_on(async { tokio::time::timeout(std::time::Duration::from_secs(2), watch).await });
}

/// Sous Windows, le rendu logiciel, seul compilé : OpenGL manque souvent (machine virtuelle,
/// bureau à distance). `SLINT_BACKEND` garde la main.
#[cfg(windows)]
fn select_renderer() {
    if std::env::var_os("SLINT_BACKEND").is_some() {
        return;
    }
    let selected = slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select();
    if let Err(error) = selected {
        tracing::warn!(%error, "rendu logiciel indisponible, choix par défaut de Slint");
    }
}

#[cfg(not(windows))]
fn select_renderer() {}

fn connect_callbacks(window: &AppWindow, state: &Rc<RefCell<UiState>>) {
    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_start_scan(move |text| {
        if let Some(window) = weak.upgrade() {
            request_scan(&window, &mut shared.borrow_mut(), &text);
        }
    });

    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_confirm_large_scan(move || {
        let Some(window) = weak.upgrade() else { return };
        let mut state = shared.borrow_mut();
        window.set_pending_large_count(SharedString::new());
        if let Some((targets, text)) = state.pending.take() {
            start_scan(&window, &mut state, targets, &text);
        }
    });

    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_dismiss_large_scan(move || {
        shared.borrow_mut().pending = None;
        if let Some(window) = weak.upgrade() {
            window.set_pending_large_count(SharedString::new());
        }
    });

    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_stop_scan(move || {
        if let Some(cancel) = shared.borrow().cancel.borrow().as_ref() {
            cancel.cancel();
        }
        if let Some(window) = weak.upgrade() {
            window.set_phase(Phase::Stopping);
        }
    });

    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_range_edited(move || {
        shared.borrow_mut().pending = None;
        if let Some(window) = weak.upgrade() {
            window.set_error(SharedString::new());
            window.set_pending_large_count(SharedString::new());
        }
    });

    connect_details(window, state);
    connect_library(window, state);
}

fn connect_library(window: &AppWindow, state: &Rc<RefCell<UiState>>) {
    let call = with_state(window, state);
    window.on_view_changed(move || call(&library::view_changed));

    let call = with_state(window, state);
    window.on_sort_by(move |column| call(&|window, state| library::sort_by(window, state, column)));

    let weak = window.as_weak();
    let shared = Rc::clone(state);
    window.on_move_current(move |delta| {
        let (Some(window), Ok(state)) = (weak.upgrade(), shared.try_borrow()) else {
            return -1;
        };
        library::move_current(&window, &state, delta)
    });

    let call = with_state(window, state);
    window.on_toggle_favorite(move |ip| {
        call(&|window, state| {
            if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                question::toggle_favorite(window, state, ip);
            }
        });
    });

    let call = with_state(window, state);
    window.on_save_favorite(move || call(&library::save_favorite));

    let call = with_state(window, state);
    window.on_export_hosts(move || call(&|window, state| library::export(window, state)));

    let call = with_state(window, state);
    window.on_export_report(move || call(&|window, state| library::report(window, state)));

    let call = with_state(window, state);
    window.on_import_list(move || {
        call(&|_, state| engine::spawn_import(&state.handle, state.ui_tx.clone()));
    });

    let call = with_state(window, state);
    window.on_show_history(move || call(&library::show_history));

    let call = with_state(window, state);
    window.on_close_history(move || call(&|window, _| window.set_history_open(false)));

    let call = with_state(window, state);
    window.on_open_history(move |id| {
        call(&|window, state| library::open_history(window, state, &id));
    });

    let call = with_state(window, state);
    window.on_clear_history(move || call(&|window, _| question::clear_history(window)));

    let call = with_state(window, state);
    window.on_show_settings(move || call(&|window, state| library::show_settings(window, state)));

    let call = with_state(window, state);
    window.on_show_free(move || call(&|window, state| library::show_free(window, state)));

    let call = with_state(window, state);
    window.on_show_network(move || call(&|window, state| library::show_network(window, state)));

    let call = with_state(window, state);
    window.on_save_network(move || call(&question::save_network));

    let call = with_state(window, state);
    window.on_forget_network(move || call(&question::forget_network));

    let call = with_state(window, state);
    window.on_show_speed(move || call(&|window, _| speed::show(window)));

    let call = with_state(window, state);
    window.on_speed_receive(move || call(&|window, state| speed::receive(window, state)));

    let call = with_state(window, state);
    window.on_speed_send(move || call(&|window, state| speed::send(window, state)));

    let call = with_state(window, state);
    window.on_speed_stop(move || call(&|window, state| speed::stop(window, state)));

    let call = with_state(window, state);
    window.on_close_speed(move || call(&|window, state| speed::close(window, state)));

    let call = with_state(window, state);
    window.on_show_net_shares(move || call(&|window, state| netshares::show(window, state)));

    let call = with_state(window, state);
    window.on_open_net_share(move |ip, share| {
        call(&|window, state| netshares::open(window, state, &ip, &share));
    });

    let call = with_state(window, state);
    window.on_analyse_share(move |ip, share| {
        call(&|window, state| netshares::analyse(window, state, &ip, &share));
    });

    let call = with_state(window, state);
    window.on_show_dhcp(move || call(&|window, _| library::show_dhcp(window)));

    let call = with_state(window, state);
    window.on_search_dhcp(move || call(&|window, state| library::search_dhcp(window, state)));

    let call = with_state(window, state);
    window.on_close_settings(move || call(&|window, _| window.set_settings_open(false)));

    let call = with_state(window, state);
    window.on_close_changelog(move || {
        call(&|window, state| {
            if help::changelog_closed(window, &mut state.settings) {
                library::save_settings_file(window, state);
            }
        });
    });

    let call = with_state(window, state);
    window.on_save_settings(move || call(&library::save_settings));

    let call = with_state(window, state);
    window.on_choose_language(move |index| {
        call(&|window, state| library::choose_language(window, state, index));
    });

    let call = with_state(window, state);
    window.on_show_watch(move || call(&watch::show));

    let call = with_state(window, state);
    window.on_close_watch(move || call(&watch::close));

    let call = with_state(window, state);
    window.on_start_watch(move || call(&watch::start));

    let call = with_state(window, state);
    window.on_stop_watch(move || call(&|_, state| watch::stop(state)));

    let call = with_state(window, state);
    window.on_save_watch(move || {
        call(&|window, state| {
            watch::save(window, state);
        });
    });

    window.on_followup_traffic(|devices, silent, followup| {
        watch::followup_traffic(devices, silent, &followup).into()
    });
    window.on_read_watch_duration(|field, text| watch::duration_reading(field, &text).into());

    let call = with_state(window, state);
    window.on_show_diagnose(move || call(&diagnose::show));

    let call = with_state(window, state);
    window.on_close_diagnose(move || call(&diagnose::close));

    let call = with_state(window, state);
    window.on_start_diagnose(move || call(&diagnose::start));

    let call = with_state(window, state);
    window.on_stop_diagnose(move || call(&diagnose::stop));

    let call = with_state(window, state);
    window.on_show_ports(move || call(&ports::show));

    let call = with_state(window, state);
    window.on_close_ports(move || call(&ports::close));

    let call = with_state(window, state);
    window.on_start_ports(move || call(&ports::start));

    let call = with_state(window, state);
    window.on_stop_ports(move || call(&ports::stop));

    let call = with_state(window, state);
    window.on_export_diagnose(move || call(&diagnose::export));

    let call = with_state(window, state);
    window.on_test_notification(move || {
        call(&|window, state| watch::test_notification(window, state))
    });

    let call = with_state(window, state);
    window.on_rescan(move |range| {
        call(&|window, state| {
            if window.get_phase() != Phase::Idle {
                return;
            }
            window.set_history_open(false);
            window.set_range_text(range.clone());
            request_scan(window, state, &range);
        });
    });

    let call = with_state(window, state);
    window.on_set_zoom(move |percent| {
        call(&|window, state| {
            let next = netscout_core::settings::nearest_zoom(u16::try_from(percent).unwrap_or(100));
            if next != state.zoom.percent() {
                state.zoom.set(window, next);
                state.settings.zoom_percent = next;
                library::save_settings_file(window, state);
            }
        });
    });

    let call = with_state(window, state);
    window.on_copy_host_info(move |ip| {
        call(&|window, state| {
            let Some(record) = ip
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|ip| state.table.record(ip))
            else {
                return;
            };
            let name = state.table.display_name(record);
            let text = details::host_info_text(record, name);
            window.invoke_copy_text(text.into());
        });
    });

    let call = with_state(window, state);
    window.on_clear_recent(move || {
        call(&|window, state| {
            state.settings.recent_ranges.clear();
            window.set_recent_ranges(recent_model(&state.settings));
            library::save_settings_file(window, state);
        });
    });

    let call = with_state(window, state);
    window.on_zoom(move |direction| {
        call(&|window, state| {
            let current = state.zoom.percent();
            let next = match direction {
                0 => 100,
                direction => netscout_core::settings::zoom_step(current, direction > 0),
            };
            if next != current {
                state.zoom.set(window, next);
                state.settings.zoom_percent = next;
                library::save_settings_file(window, state);
            }
        });
    });

    let call = with_state(window, state);
    window.on_toggle_sidebar(move || {
        call(&|window, state| {
            let reduced = !state.settings.sidebar_reduced;
            state.settings.sidebar_reduced = reduced;
            window.set_sidebar_reduced(reduced);
            library::save_settings_file(window, state);
        });
    });

    let call = with_state(window, state);
    window.on_check_update(move || call(&updates::check_now));

    let call = with_state(window, state);
    window.on_open_update(move || call(&|_, state| updates::open(state)));

    let call = with_state(window, state);
    window.on_ignore_update(move || call(&updates::ignore));

    window.on_quit(|| {
        if let Err(error) = slint::quit_event_loop() {
            tracing::warn!(%error, "fermeture de la fenêtre");
        }
    });
}

fn recent_model(settings: &Settings) -> ModelRc<SharedString> {
    let ranges: Vec<SharedString> = settings
        .recent_ranges
        .iter()
        .map(SharedString::from)
        .collect();
    ModelRc::new(VecModel::from(ranges))
}

/// Met une liste à jour ligne par ligne : la remplacer ferait sauter le défilement. Rend la liste à
/// afficher la première fois.
pub(crate) fn replace_rows<T: Clone + PartialEq + 'static>(
    shown: &ModelRc<T>,
    rows: Vec<T>,
) -> Option<ModelRc<T>> {
    let Some(list) = shown.as_any().downcast_ref::<VecModel<T>>() else {
        return Some(ModelRc::new(VecModel::from(rows)));
    };
    while list.row_count() > rows.len() {
        list.remove(list.row_count() - 1);
    }
    for (index, row) in rows.into_iter().enumerate() {
        match list.row_data(index) {
            None => list.push(row),
            Some(old) if old != row => list.set_row_data(index, row),
            Some(_) => {}
        }
    }
    None
}

/// Réglages et favoris enregistrés, avec les problèmes de lecture à signaler.
fn load_library() -> (Option<Paths>, Settings, Favorites, Vec<String>) {
    let mut problems = Vec::new();
    let Some(paths) = Paths::detect() else {
        problems.push(
            tr("Pas de dossier personnel : réglages et favoris ne seront pas gardés.").into(),
        );
        return (None, Settings::default(), Favorites::default(), problems);
    };
    let settings = load_settings(&paths.settings_file(), &mut problems);
    let favorites = Favorites::load(&paths.favorites_file()).unwrap_or_else(|error| {
        problems.push(trf("Favoris illisibles : {}.", &[&error]));
        Favorites::default()
    });
    (Some(paths), settings, favorites, problems)
}

/// Réglages illisibles : ceux par défaut, mais sans vérification automatique, car le choix de
/// l'utilisateur n'est plus connu.
fn load_settings(path: &Path, problems: &mut Vec<String>) -> Settings {
    Settings::load(path).unwrap_or_else(|error| {
        problems.push(trf("Réglages ignorés : {}.", &[&error]));
        Settings {
            update_check: false,
            ..Settings::default()
        }
    })
}

/// Carnet des réseaux ; `None` s'il est illisible, pour ne pas l'écraser.
fn load_networks(paths: Option<&Paths>, problems: &mut Vec<String>) -> Option<Networks> {
    let Some(paths) = paths else {
        return Some(Networks::default());
    };
    match Networks::load(&paths.networks_file()) {
        Ok(networks) => Some(networks),
        Err(error) => {
            problems.push(trf("Carnet des réseaux illisible : {}.", &[&error]));
            None
        }
    }
}

/// Traitement d'un rappel sur le thread UI.
type UiHandler<'a> = &'a dyn Fn(&AppWindow, &mut UiState);

/// Branche une fonction de `details` sur un rappel de la fenêtre.
fn with_state(
    window: &AppWindow,
    state: &Rc<RefCell<UiState>>,
) -> impl Fn(UiHandler<'_>) + 'static {
    let weak = window.as_weak();
    let shared = Rc::clone(state);
    move |run| {
        if let Some(window) = weak.upgrade() {
            run(&window, &mut shared.borrow_mut());
        }
    }
}

fn connect_details(window: &AppWindow, state: &Rc<RefCell<UiState>>) {
    let call = with_state(window, state);
    window.on_select_host(move |ip| {
        call(&|window, state| {
            if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                details::select(window, state, ip);
            }
        });
    });

    let call = with_state(window, state);
    window.on_close_details(move || call(&details::close));

    let call = with_state(window, state);
    window.on_row_action(move |ip, kind| {
        call(&|window, state| {
            if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                details::select(window, state, ip);
                details::run(window, state, kind);
            }
        });
    });

    let call = with_state(window, state);
    window.on_details_action(move |kind| call(&|window, state| details::run(window, state, kind)));

    let call = with_state(window, state);
    window.on_question_accepted(move || call(&question::accept));

    let call = with_state(window, state);
    window.on_question_discarded(move || call(&question::discard));

    let call = with_state(window, state);
    window.on_dismiss_settings(move || {
        call(&|window, state| question::dismiss_settings(window, state));
    });

    let call = with_state(window, state);
    window.on_dismiss_watch(move || call(&question::dismiss_watch));

    let call = with_state(window, state);
    window.on_dismiss_network(move || {
        call(&|window, state| question::dismiss_network(window, state));
    });

    let call = with_state(window, state);
    window.on_question_cancelled(move || call(&|window, _| question::cancel(window)));

    let call = with_state(window, state);
    window.on_stop_monitor(move || call(&details::stop_monitor));

    let call = with_state(window, state);
    window.on_open_share(move |name| {
        call(&|window, state| details::open_share(window, state, &name));
    });

    let call = with_state(window, state);
    window.on_smb_login(move |user, password| {
        call(&|window, state| details::smb_login(window, state, &user, &password));
    });
}

pub(crate) fn rebuild_rows(state: &UiState) {
    let context = state.row_context();
    let rows: Vec<HostRow> = state
        .table
        .visible_records()
        .map(|record| host_row(record, &context))
        .collect();
    state.model.set_vec(rows);
}

/// Valide la saisie ; un très grand scan attend une confirmation.
fn request_scan(window: &AppWindow, state: &mut UiState, text: &str) {
    if window.get_phase() != Phase::Idle {
        return;
    }
    let targets = match TargetSet::parse(text) {
        Ok(targets) => targets,
        Err(error) => {
            window.set_error(capitalize(&error.to_string()).into());
            return;
        }
    };
    window.set_error(SharedString::new());
    if targets.len() > LARGE_SCAN_THRESHOLD {
        window.set_pending_large_count(targets.len().to_string().into());
        state.pending = Some((targets, text.to_owned()));
    } else {
        start_scan(window, state, targets, text);
    }
}

fn start_scan(window: &AppWindow, state: &mut UiState, targets: TargetSet, text: &str) {
    details::close(window, state);
    state.history_request = state.history_request.wrapping_add(1);
    window.set_history_loading(false);
    window.set_history_open(false);
    state.baseline = None;
    state.previous_hosts.clear();
    let range = history::normalize_range(text);
    state.table.begin_scan(history::now_millis(), range.clone());
    if state.settings.remember_range(text) {
        window.set_recent_ranges(recent_model(&state.settings));
        library::save_settings_file(window, state);
    }
    window.set_history_date(SharedString::new());
    window.set_has_baseline(false);
    rebuild_rows(state);
    window.set_scan_ran(false);
    window.set_finished(false);
    window.set_interrupted(false);
    window.set_notice(SharedString::new());
    window.set_online(0);
    window.set_done("0".into());
    window.set_total(targets.len().to_string().into());
    window.set_progress(0.0);
    window.set_phase(Phase::Scanning);

    let cancel = CancellationToken::new();
    *state.cancel.borrow_mut() = Some(cancel.clone());
    let history = state
        .paths
        .as_ref()
        .map(|paths| (paths.history_dir(), range));
    let arp = state.settings.arp.then(|| state.arp.clone());
    state.scanned = Some(targets.clone());
    let request = engine::ScanRequest {
        targets,
        settings: state.settings.clone(),
        history,
        arp,
    };
    engine::spawn_scan(&state.handle, request, state.ui_tx.clone(), cancel);
}

async fn receive_messages(
    mut messages: mpsc::UnboundedReceiver<UiMessage>,
    window: Weak<AppWindow>,
    state: Rc<RefCell<UiState>>,
) {
    while let Some(message) = messages.recv().await {
        let Some(window) = window.upgrade() else {
            return;
        };
        let mut state = state.borrow_mut();
        match message {
            UiMessage::DefaultRange(Some(range)) => {
                if window.get_range_text().is_empty() {
                    window.set_range_text(range.into());
                }
            }
            UiMessage::DefaultRange(None) => {
                window.set_error(
                    tr("Aucune interface active : indiquez une plage à scanner.").into(),
                );
            }
            UiMessage::Network { sheet, public_ip } => {
                state.sheet = sheet;
                state.public_ip = public_ip;
                library::network_seen(&window, &mut state);
            }
            UiMessage::Environment { tools, interfaces } => {
                state.details.tools = tools;
                state.details.interfaces = interfaces;
                rebuild_rows(&state);
                details::refresh(&window, &state);
            }
            UiMessage::Monitor { session, line } => details::monitor_line(&state, session, &line),
            UiMessage::MonitorEnded { session } => {
                details::monitor_ended(&window, &mut state, session);
            }
            UiMessage::Shares { ip, result } => details::shares_listed(&window, &state, ip, result),
            UiMessage::ActionStatus(status) => window.set_action_status(status.into()),
            UiMessage::Baseline(previous) => {
                library::baseline_loaded(&window, &mut state, previous)
            }
            UiMessage::HistoryLoaded { request, result } => {
                library::history_loaded(&window, &mut state, request, result);
            }
            UiMessage::Notice(text) => append_notice(&window, &text),
            UiMessage::Report { text, done } => {
                window.set_notice_first(!done);
                let notice = lead_notice(&window.get_notice(), &state.report_notice, &text);
                window.set_notice(notice.into());
                state.report_notice = text;
            }
            UiMessage::Speed { session, update } => {
                speed::update(&window, &mut state, session, update);
            }
            UiMessage::Printer { ip, result } => details::printer_read(&window, &state, ip, result),
            UiMessage::NetShares(inventory) => netshares::listed(&window, &state, inventory),
            UiMessage::ScanDisk(status) => netshares::scandisk_status(&window, status),
            UiMessage::Dhcp { report, alert } => {
                window.set_dhcp_searching(false);
                window.set_dhcp_alert(alert);
                window.set_dhcp_result(report.into());
            }
            UiMessage::Imported(result) => library::imported(&window, result),
            UiMessage::Arp(status) => library::arp_detected(&window, &mut state, status),
            UiMessage::IcmpUnavailable => {
                append_notice(&window, tr("Ping indisponible : sondes TCP uniquement."));
            }
            UiMessage::Watch(update) => watch::update(&window, &mut state, update),
            UiMessage::WatchEnded(result) => watch::ended(&window, &mut state, result),
            UiMessage::WatchJournal(result) => watch::journal_loaded(&window, &mut state, result),
            UiMessage::WatchPoll => watch::poll(&window, &mut state),
            UiMessage::WatchBackground(change) => {
                watch::background_changed(&window, &mut state, &change);
            }
            UiMessage::WatchNotified(result) => watch::notified(&window, result),
            UiMessage::Diagnose { session, sample } => {
                diagnose::sample(&window, &mut state, session, sample);
            }
            UiMessage::DiagnoseEnded { session } => diagnose::ended(&window, &mut state, session),
            UiMessage::DiagnoseExported(text) => window.set_diagnose_info(text.into()),
            UiMessage::PortScan { session, event } => {
                ports::event(&window, &mut state, session, event);
            }
            UiMessage::PortScanEnded { session, complete } => {
                ports::ended(&window, &mut state, session, complete);
            }
            UiMessage::Update { trigger, result } => {
                updates::checked(&window, &mut state, trigger, result);
            }
            UiMessage::Batch(batch) => apply_batch(&window, &mut state, batch),
            UiMessage::Finished(result) => {
                finish_scan(&window, &mut state, result);
                // Le scan a rempli la table des voisins : la MAC de la passerelle y est.
                engine::spawn_network(&state.handle, state.settings.public_ip, state.ui_tx.clone());
            }
        }
    }
}

fn apply_batch(window: &AppWindow, state: &mut UiState, batch: Batch) {
    let mut selected_changed = false;
    for record in batch.hosts {
        selected_changed |= state.details.selected == Some(record.ip);
        for change in state.table.upsert(record) {
            apply_change(state, change);
        }
    }
    if selected_changed {
        details::refresh(window, state);
    }
    window.set_online(i32::try_from(state.table.online_count()).unwrap_or(i32::MAX));
    if let Some((done, total)) = batch.progress {
        window.set_done(done.to_string().into());
        window.set_progress(done as f32 / total.max(1) as f32);
    }
}

/// Départs et arrivées vus par la surveillance, reportés sur le scan affiché.
pub(crate) fn apply_watch_event(window: &AppWindow, state: &mut UiState, event: &Event) {
    let (device, changes) = match event {
        Event::Left { device, .. } => (device, state.table.watch_left(device)),
        Event::Arrived { device, .. } | Event::IpChanged { device, .. } => {
            (device, state.table.watch_arrived(device))
        }
        _ => return,
    };
    for change in changes {
        apply_change(state, change);
    }
    if state.details.selected == Some(device.ip) {
        details::refresh(window, state);
    }
    window.set_online(i32::try_from(state.table.online_count()).unwrap_or(i32::MAX));
}

fn apply_change(state: &UiState, change: RowChange) {
    match change {
        RowChange::Insert(index) => {
            if let Some(record) = state.table.visible_record(index) {
                state
                    .model
                    .insert(index, host_row(record, &state.row_context()));
            }
        }
        RowChange::Update(index) => {
            if let Some(record) = state.table.visible_record(index) {
                state
                    .model
                    .set_row_data(index, host_row(record, &state.row_context()));
            }
        }
        RowChange::Remove(index) => {
            state.model.remove(index);
        }
    }
}

fn finish_scan(window: &AppWindow, state: &mut UiState, result: Result<ScanSummary, String>) {
    *state.cancel.borrow_mut() = None;
    window.set_phase(Phase::Idle);
    window.set_scan_ran(true);
    match result {
        Ok(summary) => {
            window.set_online(i32::try_from(summary.online).unwrap_or(i32::MAX));
            window.set_done(summary.probed.to_string().into());
            window.set_duration(format_decimal(summary.duration_ms as f64 / 1000.0).into());
            window.set_interrupted(summary.cancelled);
            window.set_finished(!summary.cancelled);
            if !summary.cancelled {
                window.set_progress(1.0);
            }
            if !summary.neighbors_available {
                append_notice(
                    window,
                    tr("Table des voisins illisible : adresses MAC indisponibles."),
                );
            }
            library::after_scan(window, state, &summary);
            if std::mem::take(&mut state.report_after_scan) && !summary.cancelled {
                library::report(window, state);
            }
        }
        Err(error) => {
            state.report_after_scan = false;
            window.set_error(capitalize(&error).into());
        }
    }
}

pub(crate) fn append_notice(window: &AppWindow, text: &str) {
    let current = window.get_notice();
    if current.is_empty() {
        window.set_notice(text.into());
    } else if !current.contains(text) {
        window.set_notice(format!("{current} {text}").into());
    }
}

/// `text` à la place de `before` et devant le reste : une ligne trop longue ne montre que son début.
fn lead_notice(current: &str, before: &str, text: &str) -> String {
    let (head, tail) = current.split_once(before).unwrap_or(("", current));
    [text, head.trim(), tail.trim()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn host_row(record: &HostRecord, context: &RowContext<'_>) -> HostRow {
    let (detection, port) = match record.detection {
        Some(Detection::Icmp) => (DetectionKind::Icmp, 0),
        Some(Detection::Tcp { port, open: true }) => (DetectionKind::TcpOpen, i32::from(port)),
        Some(Detection::Tcp { port, open: false }) => (DetectionKind::TcpRefused, i32::from(port)),
        Some(Detection::Neighbor) => (DetectionKind::Neighbor, 0),
        Some(Detection::Arp) => (DetectionKind::Arp, 0),
        None => (DetectionKind::None, 0),
    };
    let nas = nas::link(record);
    let name = context.table.display_name(record).unwrap_or_default();
    let hint = match &nas {
        _ if !name.is_empty() => "",
        Some(link) => link.brand.label(),
        None if services::only_prints(&record.services) => tr("Imprimante"),
        None => "",
    };
    HostRow {
        ip: record.ip.to_string().into(),
        online: record.status == HostStatus::Online,
        known: context.table.presence(record) != Presence::Free,
        mac: record
            .mac
            .map(|mac| mac.to_string())
            .unwrap_or_default()
            .into(),
        vendor: record.vendor.clone().unwrap_or_default().into(),
        randomized_mac: record.randomized_mac,
        rtt: record
            .rtt_ms
            .map(|rtt| format!("{} ms", format_decimal(rtt)))
            .unwrap_or_default()
            .into(),
        detection,
        port,
        name: name.into(),
        hint: hint.into(),
        favorite: context.table.annotation(record.ip).is_some(),
        is_new: context
            .baseline
            .is_some_and(|baseline| baseline.is_new(record)),
        pending: record.status == HostStatus::Online && !record.inspected,
        services: services::summary(&record.services).into(),
        os: record
            .os
            .as_ref()
            .map(OsGuess::label)
            .unwrap_or_default()
            .into(),
        os_short: record
            .os
            .as_ref()
            .and_then(OsGuess::short_label)
            .unwrap_or_default()
            .into(),
        offers: details::offers(record, context.tools),
        nas: nas
            .as_ref()
            .map(|link| link.brand.label())
            .unwrap_or_default()
            .into(),
        nas_url: nas.map(|link| link.url).unwrap_or_default().into(),
        web_url: actions::web_url(record).unwrap_or_default().into(),
    }
}

/// Langue de l'interface, pour les textes du code comme pour ceux de la fenêtre. Après la
/// création de la fenêtre : Slint n'a pas de traductions avant.
pub fn apply_language(lang: Lang) {
    i18n::set(lang);
    let bundle = match lang {
        Lang::Fr => "",
        Lang::En => "en",
    };
    if let Err(error) = slint::select_bundled_translation(bundle) {
        tracing::warn!(?error, "traduction de la fenêtre non choisie");
    }
}

/// Une décimale, avec la virgule en français.
pub(crate) fn format_decimal(value: f64) -> String {
    i18n::decimal(&format!("{value:.1}"))
}

/// Fiche du réseau en une ligne, sous l'en-tête ; l'adresse est déjà dans la plage proposée.
pub(crate) fn network_line(
    sheet: Option<&NetworkSheet>,
    public_ip: Option<&Result<Ipv4Addr, String>>,
) -> String {
    let Some(sheet) = sheet else {
        return String::new();
    };
    let mut parts: Vec<String> = sheet
        .rows()
        .into_iter()
        .filter(|(label, _)| *label != tr("Adresse"))
        .map(|(label, value)| {
            if label == tr("Interface") {
                value
            } else {
                trf("{} : {}", &[&label, &value])
            }
        })
        .collect();
    match public_ip {
        Some(Ok(address)) => parts.push(trf("IP publique : {}", &[address])),
        Some(Err(error)) => parts.push(trf("IP publique : non disponible ({})", &[error])),
        None => {}
    }
    parts.join("   ·   ")
}

/// Les erreurs du core commencent par une minuscule, pour se composer dans une phrase.
pub(crate) fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::inspect::Inspection;
    use netscout_core::mac::MacAddr;
    use netscout_core::names::{HostName, NameLookup, NameSource};
    use std::time::Duration;

    #[test]
    fn unreadable_settings_never_turn_the_update_check_back_on() {
        let name = format!("netscout-reglages-{}.toml", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut problems = Vec::new();
        assert!(load_settings(&path, &mut problems).update_check);
        assert!(problems.is_empty());
        std::fs::write(&path, "update_check = false\ntimeout_ms = \"abîmé\"\n").unwrap();
        assert!(!load_settings(&path, &mut problems).update_check);
        assert_eq!(problems.len(), 1);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn the_report_result_replaces_its_preparation_and_comes_first() {
        let ping = "Ping indisponible : sondes TCP uniquement.";
        let preparing = "Rapport en cours…";
        let saved = "Rapport enregistré : C:\\Mes  rapports\\a.pdf";
        assert_eq!(lead_notice("", "", preparing), preparing);
        assert_eq!(lead_notice(preparing, preparing, saved), saved);

        let line = lead_notice(ping, "", preparing);
        assert_eq!(line, format!("{preparing} {ping}"));
        let line = lead_notice(&line, preparing, saved);
        assert_eq!(line, format!("{saved} {ping}"));
        // Second rapport : le résultat du premier ne reste pas derrière.
        let line = lead_notice(&line, saved, preparing);
        assert_eq!(line, format!("{preparing} {ping}"));
    }

    /// Fermeture pendant une surveillance : l'attente de son arrêt ne panique plus hors du
    /// runtime, et ne dure pas plus de 2 s.
    #[test]
    fn closing_while_watching_waits_without_panicking() {
        let runtime = Runtime::new().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let watch = runtime.spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            tx.send(()).unwrap();
        });
        wait_for_watch(&runtime, watch);
        assert!(rx.try_recv().is_ok(), "arrêt de la surveillance attendu");
        let stuck = runtime.spawn(std::future::pending::<()>());
        let started = std::time::Instant::now();
        wait_for_watch(&runtime, stuck);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn network_line_joins_the_sheet() {
        use netscout_core::iface::InterfaceKind;
        use netscout_core::netinfo::Dhcp;
        let sheet = NetworkSheet {
            interface: "eth0".to_owned(),
            kind: InterfaceKind::Ethernet,
            address: Some("192.168.1.73/24".parse().unwrap()),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            gateway_mac: None,
            dns: vec!["1.1.1.1".parse().unwrap()],
            dhcp: Dhcp::Static,
            link_bps: Some(1_000_000_000),
            wifi: None,
        };
        assert_eq!(
            network_line(Some(&sheet), None),
            "eth0 (Ethernet)   ·   Passerelle : 192.168.1.1   ·   DNS : 1.1.1.1   ·   \
             Serveur DHCP : aucun (adresse fixe)   ·   Débit du lien : 1 Gbit/s"
        );
        let public = Ok(Ipv4Addr::new(203, 0, 113, 7));
        assert!(
            network_line(Some(&sheet), Some(&public)).ends_with("   ·   IP publique : 203.0.113.7")
        );
        let failed = Err("pas de réponse d'internet".to_owned());
        assert!(
            network_line(Some(&sheet), Some(&failed))
                .ends_with("IP publique : non disponible (pas de réponse d'internet)")
        );
        assert_eq!(network_line(None, None), "");
    }

    fn row_of(record: &HostRecord) -> HostRow {
        let tools = Toolbox::default();
        let table = HostTable::new(View::default());
        host_row(
            record,
            &RowContext {
                tools: &tools,
                table: &table,
                baseline: None,
            },
        )
    }

    #[test]
    fn decimal_uses_french_comma() {
        assert_eq!(format_decimal(2.04), "2,0");
    }

    #[test]
    fn capitalizes_accented_first_letter() {
        assert_eq!(capitalize("« a »"), "« a »");
        assert_eq!(capitalize("écart"), "Écart");
        assert_eq!(capitalize(""), "");
    }

    #[test]
    fn row_shows_online_host_details() {
        let mut record = HostRecord::online(
            Ipv4Addr::new(10, 0, 0, 1),
            Detection::Tcp {
                port: 443,
                open: false,
            },
            Some(Duration::from_micros(2500)),
        );
        record.mac = Some(MacAddr::new([0xAA, 0, 0, 0, 0, 1]));
        let row = row_of(&record);
        assert_eq!(row.ip, "10.0.0.1");
        assert!(row.online);
        assert_eq!(row.mac, "AA:00:00:00:00:01");
        assert_eq!(row.rtt, "2,5 ms");
        assert_eq!(row.detection, DetectionKind::TcpRefused);
        assert_eq!(row.port, 443);
        assert!(row.pending);
        assert_eq!(row.name, "");
    }

    #[test]
    fn row_shows_names_and_services_once_inspected() {
        let mut record = HostRecord::online(Ipv4Addr::new(10, 0, 0, 1), Detection::Icmp, None);
        let names = NameLookup {
            names: vec![HostName {
                name: "NAS".into(),
                source: NameSource::Netbios,
            }],
            ..NameLookup::default()
        };
        let oui = netscout_core::oui::OuiDb::embedded();
        record.apply_inspection(
            Inspection {
                names,
                open_ports: vec![22, 139, 445],
                os: None,
                web_title: None,
            },
            &oui,
        );
        let row = row_of(&record);
        assert!(!row.pending);
        assert_eq!(row.name, "NAS");
        assert_eq!(row.services, "SSH, SMB");
    }

    #[test]
    fn row_of_offline_host_is_empty() {
        let row = row_of(&HostRecord::offline(Ipv4Addr::new(10, 0, 0, 2)));
        assert!(!row.online);
        assert_eq!(row.mac, "");
        assert_eq!(row.rtt, "");
        assert_eq!(row.detection, DetectionKind::None);
        assert!(!row.pending);
    }
}
