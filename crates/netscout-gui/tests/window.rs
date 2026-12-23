//! Vraie fenêtre, sans écran : chaque test lance l'application dans un processus à part, avec ses
//! propres réglages et données, puis clique et tape au clavier. En construction de développement
//! seulement : les paquets n'embarquent pas les noms qui servent à retrouver les éléments.

#![cfg(debug_assertions)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use i_slint_backend_testing::{AccessibleRole, ElementHandle, ElementQuery};
use i_slint_core::input::TouchPhase;
use i_slint_core::lengths::LogicalPoint;
use i_slint_core::platform::InternalEvent;
use netscout_core::favorites::Favorites;
use netscout_core::history::{History, Snapshot};
use netscout_core::host::{Detection, HostRecord, HostStatus};
use netscout_core::scanner::ScanSummary;
use netscout_core::services::Service;
use netscout_core::settings::{LanguageChoice, Settings};
use netscout_core::store::Paths;
use netscout_core::watch::journal_file;
use netscout_gui::app::App;
use netscout_gui::ui::{
    ActionKind, AppWindow, DiagnoseOutage, Phase, Pointer, Question, WatchStatus,
};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{
    ComponentHandle, LogicalPosition, LogicalSize, Model, ModelRc, SharedString, VecModel,
};

/// Dossier de l'application lancée pour le test ; absent dans le processus de départ.
const CHILD: &str = "NETSCOUT_WINDOW_TEST";
const PATIENCE: Duration = Duration::from_secs(20);

/// Commandes envoyées à la fenêtre depuis le fil du scénario.
struct Ui {
    window: slint::Weak<AppWindow>,
}

impl Ui {
    fn run<T: Send + 'static>(&self, action: impl FnOnce(&AppWindow) -> T + Send + 'static) -> T {
        let (result, wait) = mpsc::channel();
        self.window
            .upgrade_in_event_loop(move |window| {
                let _ = result.send(action(&window));
            })
            .unwrap();
        wait.recv_timeout(PATIENCE)
            .expect("la fenêtre ne répond plus")
    }

    fn wait(&self, what: &str, condition: impl Fn(&AppWindow) -> bool + Send + Clone + 'static) {
        let start = Instant::now();
        while !self.run(condition.clone()) {
            assert!(start.elapsed() < PATIENCE, "jamais vu : {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn key(&self, key: impl Into<SharedString>) {
        let text = key.into();
        self.run(move |window| {
            let window = window.window();
            window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            window.dispatch_event(WindowEvent::KeyReleased { text });
        });
        self.settle();
    }

    fn click_at(&self, position: LogicalPosition) {
        self.run(move |window| {
            let window = window.window();
            let button = PointerEventButton::Left;
            window.dispatch_event(WindowEvent::PointerMoved { position });
            window.dispatch_event(WindowEvent::PointerPressed { position, button });
            window.dispatch_event(WindowEvent::PointerReleased { position, button });
        });
        self.settle();
    }

    /// Laisse passer un tour de boucle : les fenêtres internes s'ouvrent et se ferment.
    fn settle(&self) {
        std::thread::sleep(Duration::from_millis(60));
        self.run(|_| ());
    }

    fn shown(&self, label: &str) -> bool {
        self.place(label).is_some()
    }

    /// Coin et taille du dernier élément affiché qui porte ce nom accessible.
    fn place(&self, label: &str) -> Option<(LogicalPosition, LogicalSize)> {
        let label = label.to_owned();
        self.run(move |window| {
            ElementHandle::find_by_accessible_label(window, &label)
                .last()
                .map(|element| (element.absolute_position(), element.size()))
        })
    }

    fn click(&self, label: &str) {
        let (corner, size) = self
            .place(label)
            .unwrap_or_else(|| panic!("introuvable : {label}"));
        self.click_at(LogicalPosition::new(
            corner.x + size.width / 2.0,
            corner.y + size.height / 2.0,
        ));
    }

    /// Choisit « Tous », « En ligne » ou « Favoris » ; « En ligne » s'affiche aussi dans le tableau.
    fn choose_view(&self, label: &'static str) {
        self.run(move |window| {
            ElementHandle::find_by_accessible_label(window, label)
                .find(|element| element.accessible_role() == Some(AccessibleRole::RadioButton))
                .expect(label)
                .invoke_accessible_default_action();
        });
        self.settle();
    }

    fn question(&self) -> Question {
        self.run(|window| window.get_question())
    }
}

/// Relance ce test seul, dans un dossier portable neuf, puis y joue le scénario.
fn play(test: &str, prepare: impl Fn(&Paths), scenario: impl FnOnce(Ui, Paths) + Send + 'static) {
    if let Some(dir) = std::env::var_os(CHILD) {
        return play_here(&Paths::portable_in(Path::new(&dir)).unwrap(), scenario);
    }
    let exe = std::env::current_exe().unwrap();
    let dir = Folder::beside(&exe, test);
    std::fs::write(dir.0.join("portable.txt"), "").unwrap();
    let copy = dir.0.join(exe.file_name().unwrap());
    std::fs::hard_link(&exe, &copy)
        .or_else(|_| std::fs::copy(&exe, &copy).map(drop))
        .unwrap();
    let paths = Paths::portable_in(&dir.0).unwrap();
    Settings {
        language: Some(LanguageChoice::Fr),
        update_check: false,
        seen_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        ..Settings::default()
    }
    .save(&paths.settings_file())
    .unwrap();
    let programs = program_folder(&dir.0);
    prepare(&paths);
    let output = Command::new(&copy)
        .args([test, "--exact", "--nocapture"])
        .env(CHILD, &dir.0)
        .env("XDG_CONFIG_HOME", dir.0.join("xdg"))
        .env("PATH", programs)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Seul programme trouvé par l'application, un `systemctl` qui échoue toujours : la tâche de fond
/// de la session n'est jamais touchée, et rien d'autre ne se lance.
fn program_folder(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir(&bin).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/bin/false", bin.join("systemctl")).unwrap();
    bin
}

fn play_here(paths: &Paths, scenario: impl FnOnce(Ui, Paths) + Send + 'static) {
    i_slint_backend_testing::init_integration_test_with_system_time();
    let app = App::new().unwrap();
    app.window()
        .window()
        .set_size(LogicalSize::new(1024.0, 700.0));
    app.window().show().unwrap();
    let ui = Ui {
        window: app.window().as_weak(),
    };
    let paths = paths.clone();
    let script = std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ui.settle();
            scenario(ui, paths);
        }));
        slint::quit_event_loop().unwrap();
        outcome
    });
    app.run().unwrap();
    if let Err(panic) = script.join().unwrap() {
        std::panic::resume_unwind(panic);
    }
}

/// Dossier supprimé à la fin du test.
struct Folder(PathBuf);

impl Folder {
    fn beside(exe: &Path, name: &str) -> Self {
        let dir = exe
            .parent()
            .unwrap()
            .join(format!("fenetre-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn host(last: u8) -> HostRecord {
    let mut record = HostRecord::offline(Ipv4Addr::new(192, 0, 2, last));
    record.status = HostStatus::Online;
    record.detection = Some(Detection::Icmp);
    record.services = vec![Service::new(22)];
    record.inspected = true;
    record
}

fn save_scan(paths: &Paths, started_ms: u64, hosts: Vec<HostRecord>) {
    let summary = ScanSummary {
        total: 254,
        probed: 254,
        online: hosts.len() as u64,
        cancelled: false,
        neighbors_available: true,
        duration_ms: 1000,
    };
    History::new(paths.history_dir())
        .save(&Snapshot::new(started_ms, "192.0.2.0/24", summary, hosts))
        .unwrap();
}

/// Ouvre le premier scan de l'historique dans le tableau.
fn open_scan(ui: &Ui) {
    ui.run(|window| window.invoke_show_history());
    ui.wait("historique lu", |window| !window.get_history_loading());
    ui.click("Afficher");
    ui.wait("scan affiché", |window| window.get_hosts().row_count() > 0);
}

const SCAN: u64 = 1_704_164_640_000;

#[test]
fn clearing_the_history_asks_first() {
    play(
        "clearing_the_history_asks_first",
        |paths| {
            save_scan(paths, SCAN, vec![host(5)]);
            save_scan(paths, SCAN + 1000, vec![host(6)]);
        },
        |ui, paths| {
            let count = move || History::new(paths.history_dir()).list().unwrap().len();
            ui.run(|window| window.invoke_show_history());
            ui.wait("historique lu", |window| !window.get_history_loading());

            ui.click("Effacer l'historique");
            assert_eq!(ui.question(), Question::ClearHistory);
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::None);
            assert_eq!(count(), 2, "Échap garde l'historique");
            assert!(!ui.shown("Effacer"));

            // Annuler a le focus : Entrée n'efface rien.
            ui.click("Effacer l'historique");
            ui.key(Key::Return);
            assert_eq!(ui.question(), Question::None);
            assert_eq!(count(), 2, "Entrée annule");

            // Tab reste dans la question, dans les deux sens.
            ui.click("Effacer l'historique");
            for _ in 0..5 {
                ui.key(Key::Tab);
            }
            for _ in 0..5 {
                ui.key(Key::Backtab);
            }
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::None);
            assert!(ui.run(|window| window.get_history_open()));

            ui.click("Effacer l'historique");
            ui.click("Effacer");
            assert_eq!(count(), 0, "seule la confirmation efface");

            // Le dialogue du dessous a repris le focus.
            ui.key(Key::Escape);
            assert!(!ui.run(|window| window.get_history_open()));
        },
    );
}

#[test]
fn shutting_down_asks_in_the_middle_of_the_window() {
    play(
        "shutting_down_asks_in_the_middle_of_the_window",
        |paths| save_scan(paths, SCAN, vec![host(20)]),
        |ui, _| {
            open_scan(&ui);
            ui.run(|window| window.invoke_row_action("192.0.2.20".into(), ActionKind::Shutdown));
            ui.settle();
            assert_eq!(ui.question(), Question::Shutdown);
            assert_eq!(ui.run(|window| window.get_question_target()), "192.0.2.20");
            for label in ["Éteindre 192.0.2.20 ?", "Annuler", "Éteindre"] {
                let (corner, size) = ui.place(label).expect(label);
                assert!(
                    corner.x >= 0.0 && corner.x + size.width <= 1024.0,
                    "{label}"
                );
                assert!(
                    corner.y >= 0.0 && corner.y + size.height <= 700.0,
                    "{label}"
                );
            }
            ui.key(Key::Return);
            assert_eq!(ui.question(), Question::None, "Annuler a le focus");
        },
    );
}

#[test]
fn removing_a_favorite_asks_only_when_a_name_would_be_lost() {
    play(
        "removing_a_favorite_asks_only_when_a_name_would_be_lost",
        |paths| {
            save_scan(paths, SCAN, vec![host(5), host(6)]);
            let mut favorites = Favorites::default();
            favorites.toggle(&host(5));
            favorites.toggle(&host(6));
            favorites.edit(Ipv4Addr::new(192, 0, 2, 5), "NAS du bureau", "");
            favorites.save(&paths.favorites_file()).unwrap();
        },
        |ui, paths| {
            let kept = move |last| {
                Favorites::load(&paths.favorites_file())
                    .unwrap()
                    .contains(Ipv4Addr::new(192, 0, 2, last))
            };
            ui.run(|window| window.invoke_toggle_favorite("192.0.2.6".into()));
            assert_eq!(ui.question(), Question::None);
            assert!(!kept(6), "sans nom ni note : retiré tout de suite");

            ui.run(|window| window.invoke_toggle_favorite("192.0.2.5".into()));
            ui.settle();
            assert_eq!(ui.question(), Question::RemoveFavorite);
            ui.key(Key::Escape);
            assert!(kept(5), "Échap garde le favori");

            ui.run(|window| window.invoke_toggle_favorite("192.0.2.5".into()));
            ui.settle();
            ui.click("Retirer");
            assert!(!kept(5));
        },
    );
}

/// Ouvre les réglages dans une fenêtre où tous tiennent, déplie « Avancé », dont le premier champ
/// prend le focus, puis tape ce texte.
fn open_settings_and_type(ui: &Ui, text: &str) {
    ui.run(|window| {
        window.window().set_size(LogicalSize::new(1024.0, 900.0));
        window.invoke_show_settings();
    });
    ui.settle();
    ui.click("Avancé");
    for key in text.chars() {
        ui.key(key);
    }
}

fn settings_open(ui: &Ui) -> bool {
    ui.run(|window| window.get_settings_open())
}

/// En fenêtre étroite, chaque titre reste au-dessus de sa colonne, aux deux bouts du défilement.
#[test]
fn headers_follow_the_horizontal_scroll() {
    play(
        "headers_follow_the_horizontal_scroll",
        |paths| {
            let mut device = host(5);
            device.mac = Some("02:00:5e:10:00:05".parse().unwrap());
            save_scan(paths, SCAN, vec![device]);
        },
        |ui, _| {
            open_scan(&ui);
            ui.run(|window| window.window().set_size(LogicalSize::new(640.0, 500.0)));
            ui.settle();
            let left = |ui: &Ui, label: &str| ui.place(label).expect(label).0.x;
            let aligned = |ui: &Ui| {
                let gap = left(ui, "Adresse MAC") - left(ui, "02:00:5E:10:00:05");
                assert!(gap.abs() < 1.0, "décalage de {gap} px");
            };
            aligned(&ui);
            let before = left(&ui, "Adresse MAC");
            ui.run(|window| {
                window
                    .window()
                    .dispatch_event(WindowEvent::PointerScrolled {
                        position: LogicalPosition::new(300.0, 350.0),
                        delta_x: -2000.0,
                        delta_y: 0.0,
                    });
            });
            ui.settle();
            assert!(left(&ui, "Adresse MAC") < before - 50.0, "rien n'a défilé");
            aligned(&ui);
            let system = ui.place("Système").unwrap();
            assert!(
                system.0.x + system.1.width <= 640.0,
                "dernière colonne hors de vue"
            );
        },
    );
}

#[test]
fn a_modified_form_is_never_closed_silently() {
    play(
        "a_modified_form_is_never_closed_silently",
        |_| {},
        |ui, paths| {
            let saved = move || Settings::load(&paths.settings_file()).unwrap().timeout_ms;
            let typed = |ui: &Ui| ui.run(|window| window.get_settings_form().timeout_ms);
            let before = saved();

            open_settings_and_type(&ui, "");
            ui.key(Key::Escape);
            assert!(!settings_open(&ui), "rien de changé : Échap ferme");

            open_settings_and_type(&ui, "777");
            assert_eq!(typed(&ui), "777");
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::SaveSettings);
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::None);
            assert!(settings_open(&ui));
            assert_eq!(typed(&ui), "777", "Continuer garde la saisie");

            // Clic à côté de la carte : même question.
            ui.click_at(LogicalPosition::new(20.0, 350.0));
            assert_eq!(ui.question(), Question::SaveSettings);
            ui.click("Revenir aux modifications");
            assert_eq!(typed(&ui), "777");
            ui.click_at(LogicalPosition::new(20.0, 350.0));
            ui.click("Ne pas enregistrer");
            assert!(!settings_open(&ui));
            assert_eq!(saved(), before);

            open_settings_and_type(&ui, "778");
            ui.click("Annuler");
            assert!(!settings_open(&ui), "Annuler ferme sans question");
            assert_eq!(saved(), before);

            // Enregistrer a le focus ; une saisie refusée laisse le formulaire ouvert.
            open_settings_and_type(&ui, "x");
            ui.key(Key::Escape);
            ui.key(Key::Return);
            assert!(settings_open(&ui));
            assert_ne!(ui.run(|window| window.get_settings_error()), "");
            ui.click("Annuler");

            open_settings_and_type(&ui, "779");
            ui.key(Key::Escape);
            ui.key(Key::Return);
            assert!(!settings_open(&ui));
            assert_eq!(saved(), 779);
        },
    );
}

/// Une autre fenêtre a changé la vérification des versions : la case montre son choix.
#[test]
fn the_update_box_is_compared_to_what_it_showed() {
    play(
        "the_update_box_is_compared_to_what_it_showed",
        |_| {},
        |ui, paths| {
            let mut stored = Settings::load(&paths.settings_file()).unwrap();
            assert!(!stored.update_check);
            stored.update_check = true;
            stored.save(&paths.settings_file()).unwrap();

            ui.run(|window| window.invoke_show_settings());
            ui.settle();
            assert!(ui.run(|window| window.get_settings_form().update_check));
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::None, "rien n'a été touché");
            assert!(!settings_open(&ui));

            ui.run(|window| window.invoke_show_settings());
            ui.settle();
            ui.run(|window| {
                let mut form = window.get_settings_form();
                form.update_check = false;
                window.set_settings_form(form);
            });
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::SaveSettings);
            ui.key(Key::Return);
            assert!(!settings_open(&ui));
            let stored = Settings::load(&paths.settings_file()).unwrap();
            assert!(!stored.update_check, "le choix est enregistré");
        },
    );
}

#[test]
fn the_watch_and_network_forms_ask_too() {
    play(
        "the_watch_and_network_forms_ask_too",
        |_| {},
        |ui, _| {
            ui.run(|window| window.invoke_show_watch());
            ui.settle();
            ui.key(Key::Escape);
            assert!(!ui.run(|window| window.get_watch_open()));

            ui.run(|window| {
                window.invoke_show_watch();
                let mut form = window.get_watch_form();
                form.mode = 2;
                window.set_watch_form(form);
            });
            ui.settle();
            ui.click("Fermer");
            assert_eq!(ui.question(), Question::SaveWatch);
            ui.click("Ne pas enregistrer");
            assert!(!ui.run(|window| window.get_watch_open()));

            ui.run(|window| {
                window.set_network_can_name(true);
                window.set_network_open(true);
            });
            ui.settle();
            ui.key("a");
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::SaveNetwork);
            ui.key(Key::Escape);
            assert_eq!(ui.run(|window| window.get_network_name()), "a");
            ui.key(Key::Escape);
            ui.click("Ne pas enregistrer");
            assert!(!ui.run(|window| window.get_network_open()));
        },
    );
}

/// Change la case de la tâche de fond, ferme et répond « Enregistrer ».
#[cfg(target_os = "linux")]
fn save_background_on_close(ui: &Ui, enable: bool) {
    ui.run(|window| window.invoke_show_watch());
    ui.settle();
    ui.run(move |window| {
        let mut form = window.get_watch_form();
        assert_eq!(form.background, !enable);
        form.background = enable;
        window.set_watch_form(form);
    });
    ui.click("Fermer");
    assert_eq!(ui.question(), Question::SaveWatch);
    ui.key(Key::Return);
    assert!(!ui.run(|window| window.get_watch_open()));
}

#[cfg(target_os = "linux")]
fn wait_for_background_failure(ui: &Ui, enable: bool) {
    let failure = if enable {
        "Impossible d'activer la tâche de fond : "
    } else {
        "Impossible de désactiver la tâche de fond : "
    };
    ui.wait("échec de la tâche de fond affiché", move |window| {
        window.get_notice().starts_with(failure)
    });
}

#[cfg(target_os = "linux")]
#[test]
fn a_background_task_refused_after_closing_is_reported() {
    play(
        "a_background_task_refused_after_closing_is_reported",
        |_| {},
        |ui, _| {
            save_background_on_close(&ui, true);
            wait_for_background_failure(&ui, true);
        },
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_background_task_that_will_not_stop_is_reported() {
    play(
        "a_background_task_that_will_not_stop_is_reported",
        |paths| {
            let units = paths.data.parent().unwrap().join("xdg/systemd/user");
            std::fs::create_dir_all(&units).unwrap();
            std::fs::write(units.join("netscout-watch.service"), "").unwrap();
        },
        |ui, _| {
            save_background_on_close(&ui, false);
            wait_for_background_failure(&ui, false);
        },
    );
}

/// Pendant l'activation, l'unité existe déjà : rouvrir la fenêtre ne doit pas faire croire
/// qu'elle a réussi, ni changer ce que dit l'échec.
#[cfg(target_os = "linux")]
#[test]
fn a_slow_background_failure_shows_the_real_state() {
    play(
        "a_slow_background_failure_shows_the_real_state",
        |paths| {
            let dir = paths.data.parent().unwrap();
            std::fs::write(dir.join("netscout-cli"), "").unwrap();
            // Écrit par un shell : ce processus ne garde pas le script ouvert en écriture.
            let written = Command::new("/bin/sh")
                .current_dir(dir.join("bin"))
                .args(["-c", "rm systemctl && printf '#!/bin/sh\\n/bin/sleep 3\\nexit 1\\n' > systemctl && chmod +x systemctl"])
                .status()
                .unwrap();
            assert!(written.success());
        },
        |ui, _| {
            for close_again in [false, true] {
                save_background_on_close(&ui, true);
                ui.run(|window| window.set_notice(SharedString::new()));
                std::thread::sleep(Duration::from_millis(300));
                ui.run(|window| window.invoke_show_watch());
                assert!(ui.run(|window| window.get_watch_busy()));
                assert!(ui.run(|window| window.get_watch_form().background));
                if close_again {
                    ui.settle();
                    ui.key(Key::Escape);
                    wait_for_background_failure(&ui, true);
                    ui.run(|window| window.invoke_show_watch());
                } else {
                    ui.wait("échec dans la fenêtre", |window| !window.get_watch_busy());
                    assert_ne!(ui.run(|window| window.get_watch_error()), "");
                }
                assert!(!ui.run(|window| window.get_watch_form().background));
                ui.settle();
                ui.key(Key::Escape);
                assert!(!ui.run(|window| window.get_watch_open()));
            }
        },
    );
}

#[test]
fn escape_closes_the_dialog_before_stopping_the_scan() {
    play(
        "escape_closes_the_dialog_before_stopping_the_scan",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            ui.run(|window| {
                window.set_phase(Phase::Scanning);
                window.invoke_show_history();
            });
            ui.wait("historique lu", |window| !window.get_history_loading());
            ui.click("Effacer l'historique");
            ui.key(Key::Escape);
            assert!(ui.run(|window| window.get_history_open()));
            assert_eq!(ui.question(), Question::None);
            ui.key(Key::Escape);
            assert!(!ui.run(|window| window.get_history_open()));
            assert_eq!(ui.run(|window| window.get_phase()), Phase::Scanning);
            ui.key(Key::Escape);
            assert_eq!(ui.run(|window| window.get_phase()), Phase::Stopping);
        },
    );
}

/// Sans souris : Tab jusqu'au tableau, flèches, Entrée ouvre la fiche, Échap revient à la ligne.
#[test]
fn the_table_works_from_the_keyboard() {
    play(
        "the_table_works_from_the_keyboard",
        |paths| save_scan(paths, SCAN, (1..=60).map(host).collect()),
        |ui, _| {
            open_scan(&ui);
            let current = |ui: &Ui| ui.run(|window| window.get_current_ip());
            let details = |ui: &Ui| ui.run(|window| window.get_details_open());
            for _ in 0..12 {
                if !current(&ui).is_empty() {
                    break;
                }
                ui.key(Key::Tab);
            }
            assert_eq!(current(&ui), "192.0.2.1", "Tab n'atteint pas le tableau");

            for _ in 0..39 {
                ui.key(Key::DownArrow);
            }
            assert_eq!(current(&ui), "192.0.2.40");
            let (corner, size) = ui.place("192.0.2.40").expect("ligne hors écran");
            assert!(
                corner.y > 150.0 && corner.y + size.height < 700.0,
                "{corner:?}"
            );

            ui.key(Key::Return);
            assert!(details(&ui));
            assert_eq!(ui.run(|window| window.get_details().row.ip), "192.0.2.40");
            ui.key(Key::Escape);
            assert!(!details(&ui));
            assert_eq!(current(&ui), "192.0.2.40");
            ui.key(Key::DownArrow);
            assert_eq!(current(&ui), "192.0.2.41", "le focus est revenu à la ligne");

            ui.key(Key::End);
            assert_eq!(current(&ui), "192.0.2.60");
            assert!(ui.shown("192.0.2.60"));
            ui.key(Key::PageUp);
            ui.key(Key::Home);
            assert_eq!(current(&ui), "192.0.2.1");
            assert!(ui.shown("192.0.2.1"));
        },
    );
}

/// La question du favori fermée, les flèches reviennent au tableau.
#[test]
fn a_closed_question_gives_the_keyboard_back_to_the_table() {
    play(
        "a_closed_question_gives_the_keyboard_back_to_the_table",
        |paths| {
            save_scan(paths, SCAN, (5..=9).map(host).collect());
            let mut favorites = Favorites::default();
            favorites.toggle(&host(5));
            favorites.edit(Ipv4Addr::new(192, 0, 2, 5), "NAS du bureau", "");
            favorites.save(&paths.favorites_file()).unwrap();
        },
        |ui, _| {
            open_scan(&ui);
            ui.click("192.0.2.5 NAS du bureau");
            ui.run(|window| window.invoke_toggle_favorite("192.0.2.5".into()));
            ui.settle();
            assert_eq!(ui.question(), Question::RemoveFavorite);
            ui.key(Key::Escape);
            assert_eq!(ui.question(), Question::None);
            ui.key(Key::DownArrow);
            assert_eq!(ui.run(|window| window.get_current_ip()), "192.0.2.6");
        },
    );
}

/// 1024 × 768 à 150 % : la fiche prend la place du tableau, et rien ne sort de la fenêtre.
#[test]
fn nothing_leaves_a_narrow_window() {
    play(
        "nothing_leaves_a_narrow_window",
        |paths| save_scan(paths, SCAN, (1..=60).map(host).collect()),
        |ui, _| {
            const SIZE: LogicalSize = LogicalSize::new(645.0, 425.0);
            open_scan(&ui);
            let inside = |label: &str| {
                let (corner, size) = ui.place(label).expect(label);
                assert!(
                    corner.x >= 0.0 && corner.x + size.width <= SIZE.width,
                    "{label} : {corner:?} {size:?}"
                );
                corner.y
            };
            ui.run(|window| {
                window.window().set_size(SIZE);
                window.set_online(254);
                window.set_watch_status(WatchStatus::Elsewhere);
            });
            ui.settle();
            assert!(inside("254 en ligne") > inside("Favoris"), "deux lignes");
            inside("Surveillance active (tâche de fond)");
            let row = ui.run(|window| {
                ElementHandle::find_by_accessible_label(window, "192.0.2.1")
                    .find(|element| element.accessible_role() == Some(AccessibleRole::ListItem))
                    .map(|element| element.size().width)
            });
            assert!(
                row.is_some_and(|width| width > SIZE.width),
                "la ligne va au bout des colonnes : {row:?}"
            );

            ui.click("192.0.2.1");
            for label in ["Autres actions", "Fermer"] {
                inside(label);
            }
            ui.key(Key::Escape);
            assert!(!ui.run(|window| window.get_details_open()));
            ui.key(Key::DownArrow);
            assert_eq!(ui.run(|window| window.get_current_ip()), "192.0.2.2");

            ui.run(|window| {
                window.window().set_size(LogicalSize::new(1300.0, 700.0));
            });
            ui.settle();
            let place = |label| ui.place(label).unwrap().0.y;
            assert!(
                (place("254 en ligne") - place("Favoris")).abs() < 20.0,
                "une seule ligne"
            );
        },
    );
}

/// À 1024 pixels, le résumé d'un second scan coupait l'alerte possible du pare-feu.
#[test]
fn the_report_warning_is_whole_in_a_narrow_window() {
    play(
        "the_report_warning_is_whole_in_a_narrow_window",
        |paths| save_scan(paths, SCAN, (1..=14).map(host).collect()),
        |ui, _| {
            const WARNING: &str = "Rapport en cours… Alerte possible du pare-feu Windows.";
            ui.run(|window| {
                window.set_finished(true);
                window.set_online(14);
                window.set_done("254".into());
                window.set_total("254".into());
                window.set_duration("3,8".into());
                window.set_has_baseline(true);
                window.set_new_count(2);
                window.set_gone_count(3);
                window.set_gone_list("192.0.2.20, 192.0.2.21, 192.0.2.22".into());
                window.set_notice(WARNING.into());
            });
            let width = |size: f32, first: bool| {
                ui.run(move |window| {
                    window.set_notice_first(first);
                    window.window().set_size(LogicalSize::new(size, 768.0));
                });
                ui.settle();
                let (corner, text) = ui.place(WARNING).expect(WARNING);
                assert!(
                    corner.x + text.width < size - 100.0,
                    "{size} : zoom couvert"
                );
                text.width
            };
            // Coupé, le texte suit la largeur de la fenêtre ; entier, il garde la sienne.
            assert!(width(1024.0, false) - width(940.0, false) > 1.0);
            let whole = width(1024.0, true);
            assert!((whole - width(940.0, true)).abs() < 0.5);
            assert!(whole > width(1024.0, false));
            width(645.0, true);
        },
    );
}

/// Un seul choix, avec les règles d'avant : un favori éteint se voit dans les trois vues.
#[test]
fn one_choice_replaces_the_two_filters() {
    play(
        "one_choice_replaces_the_two_filters",
        |paths| {
            save_scan(paths, SCAN, vec![host(5), host(6)]);
            let mut favorites = Favorites::default();
            favorites.toggle(&host(9));
            favorites.save(&paths.favorites_file()).unwrap();
        },
        |ui, paths| {
            open_scan(&ui);
            let rows = |ui: &Ui| ui.run(|window| window.get_hosts().row_count());
            let online_only = move || Settings::load(&paths.settings_file()).unwrap().online_only;
            assert_eq!(rows(&ui), 3);
            ui.click("Favoris");
            assert_eq!(rows(&ui), 1);
            assert!(online_only(), "Favoris ne change pas l'autre choix");
            ui.choose_view("Tous");
            assert_eq!(rows(&ui), 3);
            assert!(!online_only());
            ui.choose_view("En ligne");
            assert!(online_only());
        },
    );
}

#[test]
fn each_empty_table_says_why() {
    play(
        "each_empty_table_says_why",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            ui.run(|window| window.set_range_text("192.0.2.0/24".into()));
            ui.settle();
            assert!(ui.shown("Prêt à scanner"));
            assert!(ui.shown("Vérifiez la plage d'adresses, puis cliquez sur Scanner (Ctrl+R)."));
            ui.run(|window| window.set_range_text(SharedString::new()));
            ui.settle();
            assert!(ui.shown("Indiquez une plage en haut, puis lancez le scan (Ctrl+R)."));
            assert!(!ui.shown("0 en ligne"));

            open_scan(&ui);
            assert!(ui.shown("1 en ligne"));
            ui.click("Favoris");
            assert!(ui.shown("Aucun favori"));
            ui.choose_view("En ligne");
            ui.run(|window| {
                window.set_search_text("zzz".into());
                window.invoke_view_changed();
            });
            ui.settle();
            assert!(ui.shown("Aucun résultat pour « zzz »"));
            ui.click("Effacer la recherche");
            assert_eq!(ui.run(|window| window.get_hosts().row_count()), 1);

            ui.run(|window| window.invoke_start_scan("192.0.2.250".into()));
            ui.wait("scan fini", |window| window.get_scan_ran());
            ui.run(|window| {
                window.set_online_only(true);
                window.invoke_view_changed();
            });
            ui.settle();
            assert!(ui.shown("Aucun appareil n'a répondu"));
        },
    );
}

/// Aucune action ne se perd : trois boutons au plus, le reste sous « Autres », aussi au clavier.
#[test]
fn the_other_actions_open_under_the_buttons() {
    play(
        "the_other_actions_open_under_the_buttons",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            open_scan(&ui);
            ui.run(|window| window.invoke_select_host("192.0.2.5".into()));
            ui.settle();
            let (quick, others, all) = ui.run(|window| {
                let details = window.get_details();
                let kinds = |model: slint::ModelRc<netscout_gui::ui::ActionOffer>| {
                    model.iter().map(|offer| offer.action).collect::<Vec<_>>()
                };
                (
                    kinds(details.quick),
                    kinds(details.others),
                    kinds(details.row.offers),
                )
            });
            assert!((1..=3).contains(&quick.len()), "{quick:?}");
            assert_eq!(quick.len() + others.len(), all.len());
            assert!(
                all.iter()
                    .all(|kind| quick.contains(kind) || others.contains(kind))
            );

            assert!(!ui.shown("Scanner les ports…"));
            let (corner, size) = ui.place("Autres actions").unwrap();
            assert!(
                corner.x + size.width <= 1024.0 - 16.0,
                "{corner:?} {size:?}"
            );
            ui.click("Autres actions");
            assert!(ui.shown("Scanner les ports…"));
            ui.key(Key::Escape);
            assert!(!ui.shown("Scanner les ports…"));
            assert!(ui.run(|window| window.get_details_open()));

            ui.click("Autres actions");
            let rank = others
                .iter()
                .position(|kind| *kind == ActionKind::PortScan)
                .unwrap();
            for _ in 0..=rank {
                ui.key(Key::DownArrow);
            }
            ui.key(Key::Return);
            ui.wait("scan de ports ouvert", |window| window.get_ports_open());
        },
    );
}

/// Sur une petite fenêtre, la liste « Autres » défile : la dernière action reste accessible.
#[test]
fn every_other_action_can_be_reached_in_a_small_window() {
    const HEIGHT: f32 = 460.0;
    // Aucun programme installé : chaque ligne dit ce qui manque et la liste s'allonge.
    play(
        "every_other_action_can_be_reached_in_a_small_window",
        |paths| {
            let mut server = host(5);
            server.services = [21, 22, 80, 443, 445, 3389, 5900].map(Service::new).into();
            save_scan(paths, SCAN, vec![server]);
        },
        |ui, _| {
            open_scan(&ui);
            ui.run(|window| {
                window.window().set_size(LogicalSize::new(900.0, HEIGHT));
                window.invoke_select_host("192.0.2.5".into());
            });
            ui.settle();
            let count = ui.run(|window| window.get_details().others.row_count());
            let last = "Éteindre via SSH…";
            let visible = || {
                ui.place(last).is_some_and(|(corner, size)| {
                    corner.y >= 0.0 && corner.y + size.height <= HEIGHT
                })
            };

            ui.click("Autres actions");
            assert!(!visible());
            for _ in 0..count {
                ui.key(Key::DownArrow);
            }
            assert!(visible(), "au clavier");
            for _ in 0..count {
                ui.key(Key::UpArrow);
            }
            assert!(!visible());

            let (corner, _) = ui.place("Diagnostic de l'appareil…").unwrap();
            ui.run(move |window| {
                window
                    .window()
                    .dispatch_event(WindowEvent::PointerScrolled {
                        position: LogicalPosition::new(corner.x + 20.0, HEIGHT / 2.0),
                        delta_x: 0.0,
                        delta_y: -2000.0,
                    });
            });
            ui.settle();
            assert!(visible(), "à la molette");
        },
    );
}

/// Les réglages techniques sont repliés, sauf si l'un d'eux est refusé à l'enregistrement.
#[test]
fn a_rejected_field_unfolds_the_advanced_settings() {
    play(
        "a_rejected_field_unfolds_the_advanced_settings",
        |_| {},
        |ui, _| {
            ui.run(|window| {
                window.window().set_size(LogicalSize::new(1024.0, 900.0));
                window.invoke_show_settings();
            });
            ui.settle();
            assert!(ui.shown("Pendant un scan"));
            assert!(!ui.shown("Sondes et ports"));
            ui.run(|window| {
                let mut form = window.get_settings_form();
                form.concurrency = "x".into();
                window.set_settings_form(form);
            });
            ui.click("Enregistrer");
            assert!(settings_open(&ui));
            assert!(ui.shown("Sondes et ports"));
            assert!(
                ui.shown("Sondes simultanées"),
                "le champ refusé est visible"
            );
        },
    );
}

#[test]
fn the_watch_button_opens_from_the_keyboard() {
    play(
        "the_watch_button_opens_from_the_keyboard",
        |_| {},
        |ui, _| {
            // Plage invalide : « Scanner », sur le chemin de Tab, ne lance rien.
            ui.run(|window| window.set_range_text("x".into()));
            for _ in 0..12 {
                if ui.run(|window| window.get_watch_open()) {
                    return;
                }
                ui.key(Key::Tab);
                ui.key(Key::Space);
                if !ui.run(|window| window.get_watch_open()) {
                    // « Récents », sur le chemin, a ouvert sa liste.
                    ui.key(Key::Escape);
                }
            }
            panic!("la surveillance ne s'ouvre pas au clavier");
        },
    );
}

/// Ce que proposaient les menus, sous le nom affiché dans la barre de gauche.
const PLACES: [&str; 17] = [
    "Appareils",
    "Surveillance",
    "Historique",
    "Adresses libres",
    "Partages",
    "Réseau du client",
    "Serveurs DHCP",
    "Diagnostic",
    "Scan de ports",
    "Test de débit",
    "Importer une liste d'adresses",
    "Exporter le tableau",
    "Rapport de réseau (PDF, HTML, CSV)",
    "Nouveautés",
    "À propos",
    "Réglages",
    "Quitter",
];

/// Aucune entrée n'a disparu avec les menus : toutes sont à l'écran, ou à un clic quand la place
/// manque.
#[test]
fn every_menu_entry_is_in_the_sidebar() {
    play(
        "every_menu_entry_is_in_the_sidebar",
        |_| {},
        |ui, _| {
            let seen = |ui: &Ui, label: &'static str, size: LogicalSize| {
                ui.run(move |window| {
                    ElementHandle::find_by_accessible_label(window, label).any(|element| {
                        let (corner, area) = (element.absolute_position(), element.size());
                        corner.x < 204.0 && corner.y >= 0.0 && corner.y + area.height <= size.height
                    })
                })
            };
            for (width, height, grouped, more) in [
                (1100.0, 700.0, false, false),
                (1100.0, 510.0, false, true),
                (1100.0, 460.0, true, true),
                (1024.0, 700.0, false, true),
                (645.0, 425.0, true, true),
            ] {
                let size = LogicalSize::new(width, height);
                ui.run(move |window| window.window().set_size(size));
                ui.settle();
                for (rank, label) in PLACES.into_iter().enumerate() {
                    let hidden =
                        grouped && (10..13).contains(&rank) || more && [13, 14, 16].contains(&rank);
                    assert_eq!(
                        seen(&ui, label, size),
                        !hidden,
                        "{label}, {width} × {height}"
                    );
                }
                let lists = [
                    (
                        grouped,
                        "Importer / Exporter",
                        [
                            "Importer une liste…",
                            "Exporter le tableau…",
                            "Rapport de réseau…",
                        ],
                    ),
                    (more, "Plus", ["Nouveautés", "À propos", "Quitter"]),
                ];
                for (_, button, entries) in lists.into_iter().filter(|(shown, ..)| *shown) {
                    ui.click(button);
                    for entry in entries {
                        let (corner, element) = ui.place(entry).expect(entry);
                        assert!(
                            corner.y >= 0.0 && corner.y + element.height <= height,
                            "{entry}, {width} × {height}"
                        );
                    }
                    ui.key(Key::Escape);
                    assert!(!ui.shown(entries[2]), "Échap ferme la liste");
                }
            }
        },
    );
}

/// F10 va à la barre, les flèches la parcourent, Entrée ouvre et Échap revient au tableau, sans
/// arrêter le scan.
#[test]
fn the_sidebar_works_from_the_keyboard() {
    play(
        "the_sidebar_works_from_the_keyboard",
        |paths| save_scan(paths, SCAN, vec![host(5), host(6)]),
        |ui, _| {
            open_scan(&ui);
            ui.click("192.0.2.5");
            ui.key(Key::Escape);
            ui.key(Key::F10);
            ui.run(|window| window.set_phase(Phase::Scanning));
            ui.key(Key::Escape);
            assert_eq!(ui.run(|window| window.get_phase()), Phase::Scanning);
            ui.run(|window| window.set_phase(Phase::Idle));
            ui.key(Key::DownArrow);
            assert_eq!(ui.run(|window| window.get_current_ip()), "192.0.2.6");

            ui.key(Key::F10);
            ui.key(Key::DownArrow);
            ui.key(Key::Return);
            assert!(ui.run(|window| window.get_watch_open()));
            ui.key(Key::Escape);
            assert!(!ui.run(|window| window.get_watch_open()));

            ui.key(Key::F10);
            ui.key(Key::End);
            ui.key(Key::Return);
            assert!(ui.run(|window| window.get_settings_open()));
            ui.key(Key::Escape);

            // « Plus », juste au-dessus des réglages, au clavier aussi.
            ui.key(Key::F10);
            ui.key(Key::End);
            ui.key(Key::UpArrow);
            ui.key(Key::Return);
            ui.key(Key::DownArrow);
            ui.key(Key::DownArrow);
            ui.key(Key::Return);
            assert!(ui.run(|window| window.get_about_open()));
        },
    );
}

#[test]
fn the_reduced_sidebar_is_remembered() {
    play(
        "the_reduced_sidebar_is_remembered",
        |_| {},
        |ui, paths| {
            let saved = || {
                Settings::load(&paths.settings_file())
                    .unwrap()
                    .sidebar_reduced
            };
            assert!(!ui.shown("Réduire la barre"), "pas la place de l'ouvrir");
            ui.run(|window| window.window().set_size(LogicalSize::new(1200.0, 760.0)));
            ui.settle();
            ui.click("Réduire la barre");
            assert!(saved());
            assert!(ui.place("Réglages").unwrap().1.width < 64.0);
            ui.click("Agrandir la barre");
            assert!(!saved());
        },
    );
}

/// Les raccourcis des anciens menus répondent toujours, le clavier dans un champ ou non.
#[test]
fn shortcuts_work_without_a_visible_menu() {
    play(
        "shortcuts_work_without_a_visible_menu",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            let control = |ui: &Ui, key: &'static str| {
                ui.run(move |window| {
                    let window = window.window();
                    let (control, text) =
                        (SharedString::from(Key::Control), SharedString::from(key));
                    for event in [
                        WindowEvent::KeyPressed {
                            text: control.clone(),
                        },
                        WindowEvent::KeyPressed { text: text.clone() },
                        WindowEvent::KeyReleased { text },
                        WindowEvent::KeyReleased { text: control },
                    ] {
                        window.dispatch_event(event);
                    }
                });
                ui.settle();
            };
            let zoom = |ui: &Ui| ui.run(|window| window.get_zoom_percent());
            open_scan(&ui);
            for table in [false, true] {
                if table {
                    ui.click("192.0.2.5");
                    ui.key(Key::Escape);
                }
                control(&ui, "+");
                assert_eq!(zoom(&ui), 110);
                control(&ui, "-");
                assert_eq!(zoom(&ui), 100);
                control(&ui, "+");
                control(&ui, "0");
                assert_eq!(zoom(&ui), 100);
                control(&ui, "h");
                assert!(ui.run(|window| window.get_history_open()));
                ui.key(Key::Escape);
            }
            ui.click("192.0.2.5");
            control(&ui, "d");
            assert!(ui.run(|window| window.get_details().row.favorite));
            control(&ui, "f");
            ui.key("z");
            assert_eq!(ui.run(|window| window.get_search_text()), "z");
            ui.run(|window| window.set_range_text("x".into()));
            control(&ui, "r");
            assert_ne!(ui.run(|window| window.get_error()), "", "la plage est lue");

            // Ceux qui ouvrent un dialogue du système ou ferment tout : l'appel suffit.
            let calls = Arc::new(Mutex::new(Vec::new()));
            let note = calls.clone();
            ui.run(move |window| {
                let call = |name: &'static str| {
                    let note = note.clone();
                    move || note.lock().unwrap().push(name)
                };
                window.on_import_list(call("importer"));
                window.on_export_hosts(call("exporter"));
                window.on_quit(call("quitter"));
            });
            for key in ["o", "e", "q"] {
                control(&ui, key);
            }
            assert_eq!(*calls.lock().unwrap(), ["importer", "exporter", "quitter"]);
        },
    );
}

/// La liste des scans récents s'ouvre toujours, et s'efface même pendant un scan.
#[test]
fn recent_scans_stay_within_reach_during_a_scan() {
    play(
        "recent_scans_stay_within_reach_during_a_scan",
        |paths| {
            let mut settings = Settings::load(&paths.settings_file()).unwrap();
            settings.recent_ranges = vec!["192.0.2.0/24".into(), "198.51.100.0/24".into()];
            settings.save(&paths.settings_file()).unwrap();
        },
        |ui, paths| {
            let kept = move || {
                Settings::load(&paths.settings_file())
                    .unwrap()
                    .recent_ranges
                    .len()
            };
            // Les éléments de la liste sont placés par rapport à elle, sous le bouton.
            let choose = |label: &str| {
                ui.click("Récents");
                let (button, size) = ui.place("Récents").unwrap();
                let (corner, element) = ui.place(label).expect(label);
                ui.click_at(LogicalPosition::new(
                    button.x + size.width - 260.0 + corner.x + element.width / 2.0,
                    button.y + size.height + 6.0 + corner.y + element.height / 2.0,
                ));
            };
            ui.run(|window| window.set_phase(Phase::Scanning));
            choose("198.51.100.0/24");
            assert_ne!(ui.run(|window| window.get_range_text()), "198.51.100.0/24");
            ui.key(Key::Escape);
            assert_eq!(ui.run(|window| window.get_phase()), Phase::Scanning);
            assert!(!ui.shown("Effacer la liste"), "Échap ferme la liste");
            choose("Effacer la liste");
            assert_eq!(kept(), 0);
            ui.click("Récents");
            assert!(ui.shown("Aucun scan récent"));
        },
    );
}

/// Dix scans récents dans la plus petite fenêtre : la dernière entrée reste accessible.
#[test]
fn a_long_recent_list_scrolls_in_a_small_window() {
    play(
        "a_long_recent_list_scrolls_in_a_small_window",
        |paths| {
            let mut settings = Settings::load(&paths.settings_file()).unwrap();
            settings.recent_ranges = (0..10).map(|n| format!("192.0.2.{n}")).collect();
            settings.save(&paths.settings_file()).unwrap();
        },
        |ui, paths| {
            const HEIGHT: f32 = 460.0;
            const CLEAR: &str = "Effacer la liste";
            ui.run(|window| {
                window.window().set_size(LogicalSize::new(880.0, HEIGHT));
            });
            ui.settle();
            ui.click("Récents");
            let (button, size) = ui.place("Récents").unwrap();
            let (left, top) = (button.x + size.width - 260.0, button.y + size.height + 6.0);
            let visible = || {
                let (corner, size) = ui.place(CLEAR).unwrap();
                top + corner.y + size.height <= HEIGHT - 8.0
            };
            assert!(!visible(), "la liste devrait dépasser");
            for _ in 0..11 {
                ui.key(Key::DownArrow);
            }
            assert!(visible(), "au clavier");
            ui.key(Key::Escape);
            ui.click("Récents");
            assert!(!visible());
            ui.run(move |window| {
                window
                    .window()
                    .dispatch_event(WindowEvent::PointerScrolled {
                        position: LogicalPosition::new(left + 40.0, top + 100.0),
                        delta_x: 0.0,
                        delta_y: -2000.0,
                    });
            });
            ui.settle();
            assert!(visible(), "à la molette");
            let (corner, size) = ui.place(CLEAR).unwrap();
            ui.click_at(LogicalPosition::new(
                left + corner.x + 40.0,
                top + corner.y + size.height / 2.0,
            ));
            assert!(
                Settings::load(&paths.settings_file())
                    .unwrap()
                    .recent_ranges
                    .is_empty()
            );
        },
    );
}

/// Une petite liste trop haute se fait défiler à la souris sans se fermer ; un choix la ferme.
#[test]
fn scrolling_a_menu_keeps_it_open() {
    play(
        "scrolling_a_menu_keeps_it_open",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            // Flèche du bas, puis piste : `bottom` est le bas de la liste, `right` son bord droit.
            let scroll = |first: &str, last: &str, right: f32, bottom: f32| {
                assert!(!ui.shown(last), "{last} devrait dépasser");
                let y = || ui.place(first).expect("la liste reste ouverte").0.y;
                let start = y();
                ui.click_at(LogicalPosition::new(right - 7.0, bottom - 7.0));
                assert!((y() - start + 10.0).abs() < 1.0, "flèche");
                for _ in 0..3 {
                    ui.click_at(LogicalPosition::new(right - 7.0, bottom - 18.0));
                }
                ui.place(last).expect("la liste reste ouverte")
            };

            const LAST: &str = "Copier toutes les informations";
            open_scan(&ui);
            ui.run(|window| window.window().set_size(LogicalSize::new(880.0, 380.0)));
            ui.settle();
            let (corner, size) = ui.place("192.0.2.5").unwrap();
            let position = LogicalPosition::new(corner.x + 5.0, corner.y + size.height / 2.0);
            ui.run(move |window| {
                let button = PointerEventButton::Right;
                let window = window.window();
                window.dispatch_event(WindowEvent::PointerMoved { position });
                window.dispatch_event(WindowEvent::PointerPressed { position, button });
                window.dispatch_event(WindowEvent::PointerReleased { position, button });
            });
            ui.settle();
            let (corner, size) = scroll("Détails", LAST, position.x + 290.0, 380.0 - 8.0);
            let last = 8.0 + corner.y + size.height / 2.0;
            assert!(last < 380.0 - 8.0, "dernière ligne visible : {last}");
            ui.click_at(LogicalPosition::new(position.x + 60.0, last));
            assert!(!ui.shown(LAST), "un choix ferme la liste");

            ui.run(|window| window.window().set_size(LogicalSize::new(880.0, 300.0)));
            ui.settle();
            let (button, _) = ui.place("Niveau de zoom").unwrap();
            let left = (button.x - 30.0).min(880.0 - 150.0 - 8.0);
            ui.click("Niveau de zoom");
            let (corner, size) = scroll("200 %", "50 %", left + 150.0, button.y - 6.0);
            ui.click_at(LogicalPosition::new(
                left + 40.0,
                8.0 + corner.y + size.height / 2.0,
            ));
            assert_eq!(ui.run(|window| window.get_zoom_percent()), 50);
            assert!(!ui.shown("67 %"), "un choix ferme la liste");
        },
    );
}

/// À 150 et 200 % dans une fenêtre de 1024 × 768 : les boutons des fenêtres internes y restent tous.
#[test]
fn dialog_buttons_stay_in_a_small_window() {
    play(
        "dialog_buttons_stay_in_a_small_window",
        |paths| save_scan(paths, SCAN, vec![host(5)]),
        |ui, _| {
            type Open = fn(&AppWindow);
            let dialogs: [(Open, &[&str]); 10] = [
                (
                    |w| w.invoke_show_diagnose(),
                    &["Démarrer", "Exporter en CSV…", "Fermer"],
                ),
                (
                    |w| w.invoke_show_history(),
                    &["Afficher", "Relancer", "Effacer l'historique", "Fermer"],
                ),
                (
                    |w| w.invoke_show_ports(),
                    &["Lancer", "Copier la liste", "Fermer"],
                ),
                (
                    |w| w.invoke_show_speed(),
                    &["Attendre un test", "Lancer le test", "Fermer"],
                ),
                (
                    |w| w.invoke_show_network(),
                    &["Oublier ce réseau", "Enregistrer", "Fermer"],
                ),
                (|w| w.invoke_show_dhcp(), &["Chercher", "Fermer"]),
                (|w| w.invoke_show_settings(), &["Annuler", "Enregistrer"]),
                (|w| w.set_net_shares_open(true), &["Fermer"]),
                (
                    |w| w.invoke_show_watch(),
                    &["Rapport…", "Enregistrer", "Fermer"],
                ),
                (
                    |w| {
                        w.set_free_ranges("192.0.2.1-4".into());
                        w.set_free_note("Une adresse libre peut déjà servir. ".repeat(10).into());
                        w.set_free_open(true);
                    },
                    &["Copier", "Fermer"],
                ),
            ];
            let sizes = [(645.0, 425.0), (483.0, 329.0)].map(|(w, h)| LogicalSize::new(w, h));
            let mut out = Vec::new();
            for (size, (open, labels)) in sizes
                .iter()
                .flat_map(|s| dialogs.iter().map(move |d| (*s, *d)))
            {
                ui.run(move |window| window.window().set_size(size));
                ui.run(open);
                ui.wait("historique lu", |window| !window.get_history_loading());
                ui.settle();
                for label in labels {
                    let place = ui.place(label);
                    if !place.is_some_and(|(corner, button)| {
                        corner.x >= 0.0
                            && corner.y >= 0.0
                            && corner.x + button.width <= size.width
                            && corner.y + button.height <= size.height
                    }) {
                        out.push(format!("{label}, {size:?} : {place:?}"));
                    }
                }
                ui.key(Key::Escape);
                ui.settle();
            }
            assert!(out.is_empty(), "{out:#?}");
        },
    );
}

/// À la molette, une longue liste va jusqu'à sa dernière ligne, même quand la zone qui la contient
/// défile aussi.
#[test]
fn the_wheel_reaches_the_end_of_long_lists() {
    play(
        "the_wheel_reaches_the_end_of_long_lists",
        |paths| {
            let lines: Vec<String> = (1..=600_u64)
                .rev()
                .map(|n| {
                    let event = match n % 3 {
                        0 => r#""arrived","unknown":true"#,
                        1 => r#""left","absent_secs":184"#,
                        _ => r#""unstable","outages":4,"window_secs":600"#,
                    };
                    format!(
                        r#"{{"at_ms":{},"event":{event},"device":{{"ip":"192.0.2.{}","mac":"02:00:00:AA:0{}:C6","name":"poste-{n}"}}}}"#,
                        1_798_000_000_000 - n * 60_000,
                        100 + n % 100,
                        n / 100
                    )
                })
                .collect();
            let journal = journal_file(paths);
            std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
            std::fs::write(journal, lines.join("\n") + "\n").unwrap();
        },
        |ui, _| {
            let bottom = |part: &'static str| {
                ui.run(move |window| {
                    ElementQuery::from_root(window)
                        .match_accessible_role(AccessibleRole::Text)
                        .find_all()
                        .into_iter()
                        .filter(|text| text.accessible_label().is_some_and(|l| l.contains(part)))
                        .map(|text| text.absolute_position().y + text.size().height)
                        .next_back()
                })
            };
            let wheel_down = |x: f32| {
                let top = ui.run(|window| {
                    ElementHandle::find_by_element_type_name(window, "ListView")
                        .last()
                        .map(|list| list.absolute_position().y)
                });
                let position = LogicalPosition::new(x, top.expect("liste") + 20.0);
                ui.run(move |window| {
                    window.global::<Pointer>().set_touch(false);
                    window
                        .window()
                        .dispatch_event(WindowEvent::PointerMoved { position });
                });
                for _ in 0..12 {
                    ui.run(move |window| {
                        window
                            .window()
                            .dispatch_event(WindowEvent::PointerScrolled {
                                position,
                                delta_x: 0.0,
                                delta_y: -5000.0,
                            });
                    });
                    std::thread::sleep(Duration::from_millis(250));
                }
                ui.settle();
            };
            let finger = |from: f32, to: f32| {
                for step in 0..=11 {
                    let phase = match step {
                        0 => TouchPhase::Started,
                        11 => TouchPhase::Ended,
                        _ => TouchPhase::Moved,
                    };
                    let y = from + (to - from) * (step.min(10) as f32) / 10.0;
                    ui.run(move |window| {
                        window.global::<Pointer>().set_touch(true);
                        window.window().dispatch_event(WindowEvent::internal(
                            InternalEvent::Touch {
                                id: 7,
                                position: LogicalPoint::new(700.0, y),
                                phase,
                            },
                        ));
                    });
                    std::thread::sleep(Duration::from_millis(20));
                }
                std::thread::sleep(Duration::from_secs(1));
            };
            for height in [659.0, 900.0] {
                ui.run(move |window| {
                    window.window().set_size(LogicalSize::new(967.0, height));
                    window.invoke_show_watch();
                });
                // Le journal est lu à l'ouverture, puis toutes les cinq secondes.
                std::thread::sleep(Duration::from_secs(1));
                let limit = ui.place("Fermer").unwrap().0.y - 12.0;
                // Au doigt, la liste défile elle-même : ici, rien d'autre ne peut défiler.
                if height == 900.0 {
                    let first = bottom("poste-1 ").unwrap();
                    finger(limit - 20.0, limit - 100.0);
                    let moved = bottom("poste-1 ");
                    assert!(
                        moved.is_none_or(|y| y < first - 40.0),
                        "glissement : {first} puis {moved:?}"
                    );
                }
                wheel_down(700.0);
                for wait in [0, 6] {
                    std::thread::sleep(Duration::from_secs(wait));
                    let end = bottom("poste-500 ");
                    assert!(
                        end.is_some_and(|end| end <= limit + 1.0),
                        "journal, {height}, après {wait} s : {end:?} pour {limit}"
                    );
                }
                // Juste après la souris, le premier glissement compte déjà.
                if height == 900.0 {
                    finger(limit - 100.0, limit - 20.0);
                    let moved = bottom("poste-500 ");
                    assert!(
                        moved.is_none_or(|y| y > limit + 20.0),
                        "glissement au bout : {moved:?} pour {limit}"
                    );
                }
                ui.key(Key::Escape);
                ui.settle();
            }

            ui.run(|window| {
                window.window().set_size(LogicalSize::new(967.0, 659.0));
                window.invoke_show_diagnose();
                let outages: Vec<DiagnoseOutage> = (1..=24)
                    .map(|n| DiagnoseOutage {
                        start: format!("06:{n:02}:00").into(),
                        length: "2,0 s".into(),
                        lost: "2 sondes perdues".into(),
                        ongoing: false,
                    })
                    .collect();
                window.set_diagnose_outages(ModelRc::from(Rc::new(VecModel::from(outages))));
            });
            ui.settle();
            wheel_down(300.0);
            let limit = ui.place("Fermer").unwrap().0.y - 12.0;
            let end = bottom("06:24:00");
            assert!(
                end.is_some_and(|end| end <= limit + 1.0),
                "coupures : {end:?} pour {limit}"
            );
        },
    );
}

/// Dans une fenêtre très basse : Tab amène à l'écran le champ choisi, et la molette va
/// jusqu'au dernier port ouvert.
#[test]
fn the_focused_field_scrolls_into_view() {
    play(
        "the_focused_field_scrolls_into_view",
        |_| {},
        |ui, _| {
            ui.run(|window| {
                window.window().set_size(LogicalSize::new(483.0, 250.0));
                window.invoke_show_speed();
            });
            ui.settle();
            let title = ui.place("Test de débit").unwrap();
            let (top, end) = (title.0.y + title.1.height, ui.place("Fermer").unwrap().0.y);
            assert!(
                ui.place("Code affiché sur l'autre PC").is_none(),
                "tout tient déjà"
            );
            // « Attendre un test », l'adresse, puis le code ; et retour à l'adresse.
            ui.key(Key::Tab);
            for (key, typed) in [(Key::Tab, "x"), (Key::Tab, "y"), (Key::Backtab, "z")] {
                ui.key(key);
                ui.settle();
                ui.key(typed);
                let field = ui.run(move |window| {
                    ElementQuery::from_root(window)
                        .match_accessible_role(AccessibleRole::TextInput)
                        .find_all()
                        .into_iter()
                        .find(|field| field.accessible_value().is_some_and(|v| v.contains(typed)))
                        .map(|field| (field.absolute_position().y, field.size().height))
                });
                assert!(
                    field.is_some_and(|(y, height)| y >= top && y + height <= end),
                    "champ {typed} : {field:?} entre {top} et {end}"
                );
            }
            ui.key(Key::Escape);
            ui.settle();

            ui.run(|window| {
                window.window().set_size(LogicalSize::new(483.0, 329.0));
                window.invoke_show_ports();
                let found: Vec<SharedString> =
                    (1..=30).map(|n| format!("Port {n}").into()).collect();
                window.set_ports_found(ModelRc::from(Rc::new(VecModel::from(found))));
            });
            ui.settle();
            // La fenêtre d'abord, puis la liste après une pause.
            for _ in 0..4 {
                ui.run(|window| {
                    window
                        .window()
                        .dispatch_event(WindowEvent::PointerScrolled {
                            position: LogicalPosition::new(240.0, 200.0),
                            delta_x: 0.0,
                            delta_y: -5000.0,
                        });
                });
                std::thread::sleep(Duration::from_secs(1));
            }
            let end = ui.place("Fermer").unwrap().0.y;
            let last = ui.place("Port 30");
            assert!(
                last.is_some_and(|(corner, size)| corner.y + size.height <= end),
                "dernier port : {last:?} pour {end}"
            );
        },
    );
}

/// Un champ sorti de l'écran à la molette perdait le clavier : Échap ne fermait plus le dialogue,
/// et Tab passait dans la fenêtre derrière.
#[test]
fn a_scrolled_dialog_keeps_the_keyboard() {
    play(
        "a_scrolled_dialog_keeps_the_keyboard",
        |_| {},
        |ui, _| {
            type Dialog = (&'static str, fn(&AppWindow), fn(&AppWindow) -> bool);
            let dialogs: [Dialog; 3] = [
                ("ports", |w| w.invoke_show_ports(), |w| w.get_ports_open()),
                (
                    "réglages",
                    |w| w.invoke_show_settings(),
                    |w| w.get_settings_open(),
                ),
                ("débit", |w| w.invoke_show_speed(), |w| w.get_speed_open()),
            ];
            ui.run(|window| window.window().set_size(LogicalSize::new(483.0, 300.0)));
            for (name, open, is_open) in dialogs {
                for tab in [false, true] {
                    ui.run(open);
                    ui.settle();
                    // Le premier champ ou bouton du dialogue, puis tout en bas à la molette.
                    if name != "ports" {
                        ui.key(Key::Tab);
                    }
                    let position = LogicalPosition::new(240.0, 150.0);
                    for _ in 0..3 {
                        ui.run(move |window| {
                            let window = window.window();
                            window.dispatch_event(WindowEvent::PointerMoved { position });
                            window.dispatch_event(WindowEvent::PointerScrolled {
                                position,
                                delta_x: 0.0,
                                delta_y: -5000.0,
                            });
                        });
                        std::thread::sleep(Duration::from_millis(600));
                    }
                    if tab {
                        ui.key(Key::Tab);
                    }
                    ui.key(Key::Escape);
                    ui.settle();
                    assert!(!ui.run(is_open), "{name}, Tab : {tab}");
                }
            }
        },
    );
}

/// Le tableau, déjà défilé derrière un dialogue, ne fait pas perdre le clavier à un champ du
/// dialogue qui bouge sans sortir de l'écran.
#[test]
fn a_visible_field_keeps_the_keyboard_when_its_dialog_scrolls() {
    play(
        "a_visible_field_keeps_the_keyboard_when_its_dialog_scrolls",
        |paths| save_scan(paths, SCAN, (1..=60).map(host).collect()),
        |ui, _| {
            let wheel = |x: f32, y: f32, delta_y: f32| {
                ui.run(move |window| {
                    let position = LogicalPosition::new(x, y);
                    let window = window.window();
                    window.dispatch_event(WindowEvent::PointerMoved { position });
                    window.dispatch_event(WindowEvent::PointerScrolled {
                        position,
                        delta_x: 0.0,
                        delta_y,
                    });
                });
                std::thread::sleep(Duration::from_millis(600));
            };
            open_scan(&ui);
            ui.run(|window| window.window().set_size(LogicalSize::new(700.0, 360.0)));
            ui.settle();
            wheel(400.0, 280.0, -200.0);
            assert!(!ui.shown("192.0.2.1"), "le tableau n'a pas défilé");
            ui.run(|window| {
                window.invoke_show_ports();
                let found: Vec<SharedString> =
                    (1..=30).map(|n| format!("Port {n}").into()).collect();
                window.set_ports_found(ModelRc::from(Rc::new(VecModel::from(found))));
            });
            ui.settle();
            ui.key("7");
            let field = |typed: &'static str| {
                ui.run(move |window| {
                    ElementQuery::from_root(window)
                        .match_accessible_role(AccessibleRole::TextInput)
                        .find_all()
                        .into_iter()
                        .find(|field| field.accessible_value().is_some_and(|v| v == typed))
                        .map(|field| field.absolute_position().y)
                })
            };
            let before = field("7").expect("adresse");
            wheel(350.0, 180.0, -12.0);
            let after = field("7").expect("adresse");
            assert!(
                after < before,
                "le dialogue n'a pas défilé : {before}, {after}"
            );
            ui.key("8");
            assert!(
                field("78").is_some(),
                "clavier perdu, champ de {before} à {after}"
            );
        },
    );
}

/// À 150 % dans une fenêtre de 1024 × 768 : les boutons du bas restent dans la fenêtre, et la
/// tâche de fond, plus bas dans la colonne de droite, s'atteint à la molette.
#[test]
fn monitoring_settings_fit_a_small_window() {
    play(
        "monitoring_settings_fit_a_small_window",
        |_| {},
        |ui, _| {
            const SIZE: LogicalSize = LogicalSize::new(645.0, 425.0);
            ui.run(|window| {
                window.window().set_size(SIZE);
                window.invoke_show_watch();
            });
            ui.settle();
            for label in ["Fermer", "Enregistrer", "Notification du bureau"] {
                let (corner, size) = ui.place(label).expect(label);
                assert!(
                    corner.x >= 0.0
                        && corner.x + size.width <= SIZE.width
                        && corner.y + size.height <= SIZE.height,
                    "{label} : {corner:?} {size:?}"
                );
            }
            let only = ui.place("Seulement pour les appareils jamais vus").unwrap();
            let try_it = ui.place("Essayer la notification").unwrap();
            assert!(
                try_it.0.y >= only.0.y + only.1.height,
                "bouton sous la case"
            );
            let task = "Continuer en tâche de fond quand NetScout est fermé";
            let before = ui.place(task).expect(task);
            let position = LogicalPosition::new(before.0.x + 5.0, 200.0);
            ui.run(move |window| {
                window
                    .window()
                    .dispatch_event(WindowEvent::PointerScrolled {
                        position,
                        delta_x: 0.0,
                        delta_y: -60.0,
                    });
            });
            ui.settle();
            assert!(ui.place(task).expect(task).0.y < before.0.y);
        },
    );
}

/// Les flèches au bout d'une barre de défilement avancent d'un petit pas.
#[test]
fn scroll_arrows_move_by_a_small_step() {
    play(
        "scroll_arrows_move_by_a_small_step",
        |paths| save_scan(paths, SCAN, (1..60).map(host).collect()),
        |ui, _| {
            open_scan(&ui);
            ui.run(|window| window.window().set_size(LogicalSize::new(1400.0, 700.0)));
            ui.settle();
            let (corner, size) = ui
                .run(|window| {
                    ElementHandle::find_by_element_type_name(window, "ListView")
                        .map(|element| (element.absolute_position(), element.size()))
                        .find(|(_, size)| size.width > 600.0)
                })
                .expect("tableau");
            let moved = |y: f32| {
                let top = || ui.place("192.0.2.2").unwrap().0.y;
                let before = top();
                ui.click_at(LogicalPosition::new(corner.x + size.width - 7.0, y));
                top() - before
            };
            let down = corner.y + size.height - 7.0;
            for (name, y, step) in [
                ("bas", down, -10.0),
                ("bas", down, -10.0),
                ("haut", corner.y + 7.0, 10.0),
            ] {
                let moved = moved(y);
                assert!((moved - step).abs() < 1.0, "flèche du {name} : {moved}");
            }
        },
    );
}

/// Langue et zoom : la molette, le clavier et l'action qu'appelle un lecteur d'écran.
#[test]
fn language_and_zoom_choices_answer_to_everything() {
    play(
        "language_and_zoom_choices_answer_to_everything",
        |_| {},
        |ui, _| {
            let act = |ui: &Ui, label: &'static str| {
                ui.run(move |window| {
                    ElementHandle::find_by_accessible_label(window, label)
                        .last()
                        .expect(label)
                        .invoke_accessible_default_action();
                });
                ui.settle();
            };
            let zoom = |ui: &Ui| ui.run(|window| window.get_zoom_percent());
            act(&ui, "Niveau de zoom");
            act(&ui, "110 %");
            assert_eq!(zoom(&ui), 110);
            assert!(!ui.shown("90 %"), "la liste se ferme");
            act(&ui, "Niveau de zoom");
            for _ in 0..6 {
                ui.key(Key::DownArrow);
            }
            ui.key(Key::Return);
            assert_eq!(zoom(&ui), 100);

            ui.run(|window| {
                window.window().set_size(LogicalSize::new(1024.0, 900.0));
                window.invoke_show_settings();
            });
            ui.settle();
            let language = |ui: &Ui| ui.run(|window| window.get_language_choice());
            let combo = ui
                .run(|window| {
                    ElementHandle::find_by_element_type_name(window, "ComboBox")
                        .next()
                        .map(|element| (element.absolute_position(), element.size()))
                })
                .expect("choix de la langue");
            let position = LogicalPosition::new(
                combo.0.x + combo.1.width / 2.0,
                combo.0.y + combo.1.height / 2.0,
            );
            let wheel = |ui: &Ui, delta_y: f32| {
                ui.run(move |window| {
                    window
                        .window()
                        .dispatch_event(WindowEvent::PointerScrolled {
                            position,
                            delta_x: 0.0,
                            delta_y,
                        });
                });
                ui.settle();
            };
            assert_eq!(language(&ui), 1);
            wheel(&ui, -20.0);
            assert_eq!(
                language(&ui),
                1,
                "sans le clavier, la molette ne change rien"
            );
            ui.click_at(position);
            ui.key(Key::Escape);
            wheel(&ui, -20.0);
            assert_eq!(language(&ui), 2);
            wheel(&ui, 20.0);
            assert_eq!(language(&ui), 1);
            act(&ui, "Langue");
            act(&ui, "English");
            assert_eq!(language(&ui), 2);
        },
    );
}
