//! Outil de développement : lance un vrai scan puis enregistre le rendu de la fenêtre.
//!
//! Usage : `snapshot <sortie.rgba> <plage> [delai_s] [light|dark|system] [action]`.
//!
//! Actions : `stop` arrête le scan après une seconde, `all` affiche aussi les hôtes hors ligne.
//! Après trois secondes : `select=IP` ouvre le panneau de détails, `ping=IP`, `trace=IP` et
//! `shares=IP` y lancent l'outil, `copy=texte` passe par le presse-papiers, `fav=IP` épingle
//! l'hôte, `search=texte` filtre, `sort=name|rtt|vendor` trie,
//! `dialog=history|settings|changelog|about|recent|zoom|watch|free|dhcp|network|speed|shares`
//! ouvre un dialogue, `scandisk=IP:partage` ouvre les partages du réseau puis analyse ce
//! partage avec ScanDisk, `speed=receive` ouvre le test de débit et attend un test, `speed=send:IP:CODE`
//! le lance vers ce PC,
//! `portscan=<ip>` lance le scan de ports (1-1024) de cet appareil,
//! `watch-scroll=N` ouvre la surveillance et fait défiler ses réglages de N pixels,
//! `watch-interval=texte` l'ouvre en mode personnalisé avec ce texte dans le champ d'intervalle,
//! `watch-help=N[,P]` l'ouvre avec l'explication N ouverte (comme son bouton « ? »), puis fait
//! défiler ses réglages de P pixels, `watch-reopen=N` l'ouvre avec l'explication N, la ferme et
//! la rouvre, `settings-scroll=N` ouvre les réglages et les fait défiler de N pixels,
//! `watch-start=IP` démarre la surveillance, ferme son dialogue puis ouvre la fiche de
//! cet appareil (`-` : aucune),
//! `keys=dialogue:texte` ouvre `diagnose`, `settings`, `watch` ou `history` comme le menu (`main` :
//! aucun) puis
//! tape ce texte au clavier (`\\n` : Entrée), pour voir quel champ le reçoit,
//! `diagnose=IP` ouvre le diagnostic de cet appareil et le démarre,
//! `background=on|off` coche ou décoche la tâche de fond de la surveillance puis enregistre
//! (à ne lancer que dans un conteneur ou une VM : l'unité ou la valeur Run est vraiment écrite), `zoom=N` zoome de N crans
//! (négatif : dézoome), `minimize` réduit la fenêtre puis la rouvre 2 s plus tard (écran noir
//! sous Windows : capturer alors la vraie fenêtre, la capture de Slint redessine tout),
//! `language=N[,IP]` ouvre la fiche de cet appareil et les réglages, puis choisit la langue N
//! (0 : système, 1 : français, 2 : anglais),
//! `rightclick=x,y` fait un clic droit à cette position (pixels logiques). Pour ne pas toucher aux données de l'utilisateur, lancer avec
//! `XDG_CONFIG_HOME` et `XDG_DATA_HOME` pointant vers un dossier jetable.
//! La variable `SNAPSHOT_SIZE=LxH` fixe la taille de la fenêtre, en pixels logiques.
//! Le fichier contient la largeur et la hauteur (u32 petit-boutiste), puis les pixels RGBA.

use std::cell::Cell;
use std::fs;
use std::time::Duration;

use anyhow::{Context, Result};
use netscout_gui::app::App;
use netscout_gui::ui::{ActionKind, AppWindow, SortColumn};
use slint::{ComponentHandle, Timer, TimerMode};

fn main() -> Result<()> {
    netscout_core::history::init_local_offset();
    let mut args = std::env::args().skip(1);
    let output = args.next().context("chemin de sortie manquant")?;
    let range = args.next().context("plage manquante")?;
    let delay: u64 = args.next().map_or(Ok(10), |value| value.parse())?;
    let scheme = args.next();
    let action = args.next();
    let detail_action = action.clone();

    let app = App::new()?;
    let window = app.window();
    if let Some((width, height)) = std::env::var("SNAPSHOT_SIZE").ok().and_then(|size| {
        let (width, height) = size.split_once('x')?;
        Some((width.parse::<f32>().ok()?, height.parse::<f32>().ok()?))
    }) {
        window
            .window()
            .set_size(slint::LogicalSize::new(width, height));
    }
    match scheme.as_deref() {
        Some("light") => window.invoke_force_color_scheme(false),
        Some("dark") => window.invoke_force_color_scheme(true),
        _ => {}
    }

    let start = Timer::default();
    let weak = window.as_weak();
    start.start(
        TimerMode::SingleShot,
        Duration::from_millis(300),
        move || {
            if let Some(window) = weak.upgrade() {
                window.invoke_start_scan(range.as_str().into());
            }
        },
    );

    let act = Timer::default();
    let weak = window.as_weak();
    act.start(
        TimerMode::SingleShot,
        Duration::from_millis(1300),
        move || {
            let Some(window) = weak.upgrade() else { return };
            match action.as_deref() {
                Some("stop") => window.invoke_stop_scan(),
                Some("all") => {
                    window.set_online_only(false);
                    window.invoke_view_changed();
                }
                _ => {}
            }
        },
    );

    let detail = Timer::default();
    let weak = window.as_weak();
    detail.start(TimerMode::SingleShot, Duration::from_secs(3), move || {
        let Some(window) = weak.upgrade() else { return };
        if detail_action.as_deref() == Some("minimize") {
            use slint::winit_030::WinitWindowAccessor;
            window
                .window()
                .with_winit_window(|winit| winit.set_minimized(true));
            let weak = window.as_weak();
            Timer::single_shot(Duration::from_secs(2), move || {
                if let Some(window) = weak.upgrade() {
                    window
                        .window()
                        .with_winit_window(|winit| winit.set_minimized(false));
                }
            });
            return;
        }
        // `rightclick=x,y` : clic droit à cette position (pixels logiques).
        if let Some((x, y)) = detail_action
            .as_deref()
            .and_then(|a| a.strip_prefix("rightclick="))
            .and_then(|xy| xy.split_once(','))
            .and_then(|(x, y)| Some((x.parse::<f32>().ok()?, y.parse::<f32>().ok()?)))
        {
            use slint::platform::{PointerEventButton, WindowEvent};
            let position = slint::LogicalPosition::new(x, y);
            window
                .window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            window.window().dispatch_event(WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Right,
            });
            window
                .window()
                .dispatch_event(WindowEvent::PointerReleased {
                    position,
                    button: PointerEventButton::Right,
                });
            return;
        }
        let Some((verb, value)) = detail_action.as_deref().and_then(|a| a.split_once('=')) else {
            return;
        };
        let kind = match verb {
            "ping" => Some(ActionKind::Ping),
            "trace" => Some(ActionKind::Traceroute),
            "shares" => Some(ActionKind::ListShares),
            "copy" => {
                window.invoke_copy_text(value.into());
                return;
            }
            "language" => {
                let (index, ip) = value.split_once(',').unwrap_or((value, ""));
                if !ip.is_empty() {
                    window.invoke_select_host(ip.into());
                }
                window.invoke_show_settings();
                window.invoke_choose_language(index.parse().unwrap_or(0));
                return;
            }
            "portscan" => {
                window.invoke_show_ports();
                window.set_ports_ip(value.into());
                window.invoke_start_ports();
                return;
            }
            "speed" => {
                window.invoke_show_speed();
                match value.split(':').collect::<Vec<_>>().as_slice() {
                    ["send", ip, code] => {
                        window.set_speed_target((*ip).into());
                        window.set_speed_input_code((*code).into());
                        window.invoke_speed_send();
                    }
                    _ => window.invoke_speed_receive(),
                }
                return;
            }
            "fav" => {
                window.invoke_toggle_favorite(value.into());
                window.invoke_select_host(value.into());
                return;
            }
            "search" => {
                window.set_search_text(value.into());
                window.invoke_view_changed();
                return;
            }
            "sort" => {
                let column = match value {
                    "name" => SortColumn::Name,
                    "rtt" => SortColumn::Rtt,
                    "vendor" => SortColumn::Vendor,
                    _ => SortColumn::Ip,
                };
                window.invoke_sort_by(column);
                return;
            }
            "zoom" => {
                let steps: i32 = value.parse().unwrap_or(0);
                for _ in 0..steps.unsigned_abs() {
                    window.invoke_zoom(steps.signum());
                }
                return;
            }
            "dialog" => {
                match value {
                    "history" => window.invoke_show_history(),
                    "changelog" => window.set_changelog_open(true),
                    "about" => window.set_about_open(true),
                    "free" => window.invoke_show_free(),
                    "dhcp" => window.invoke_show_dhcp(),
                    "network" => window.invoke_show_network(),
                    "speed" => window.invoke_show_speed(),
                    "shares" => window.invoke_show_net_shares(),
                    "recent" => window.invoke_show_recent(),
                    "zoom" => window.invoke_show_zoom_levels(),
                    "watch" => window.invoke_show_watch(),
                    _ => window.invoke_show_settings(),
                }
                return;
            }
            "scandisk" => {
                window.invoke_show_net_shares();
                let (ip, share) = value.split_once(':').unwrap_or((value, ""));
                let (ip, share) = (ip.to_owned(), share.to_owned());
                let weak = window.as_weak();
                Timer::single_shot(Duration::from_millis(1500), move || {
                    if let Some(window) = weak.upgrade() {
                        window.invoke_analyse_share(ip.into(), share.into());
                    }
                });
                return;
            }
            "watch-scroll" => {
                window.invoke_show_watch();
                scroll_watch(&window, value.parse().unwrap_or(0.0));
                return;
            }
            "keys" => {
                let (dialog, text) = value.split_once(':').unwrap_or((value, ""));
                match dialog {
                    "diagnose" => window.invoke_show_diagnose(),
                    "settings" => window.invoke_show_settings(),
                    "watch" => window.invoke_show_watch(),
                    "history" => window.invoke_show_history(),
                    _ => {}
                }
                let text = text.replace("\\n", "\n");
                let weak = window.as_weak();
                Timer::single_shot(Duration::from_millis(700), move || {
                    let Some(window) = weak.upgrade() else { return };
                    use slint::platform::WindowEvent;
                    for key in text.chars() {
                        let text = slint::SharedString::from(key.to_string());
                        window
                            .window()
                            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
                        window
                            .window()
                            .dispatch_event(WindowEvent::KeyReleased { text });
                    }
                });
                return;
            }
            "watch-help" => {
                let (help, scroll) = value.split_once(',').unwrap_or((value, "0"));
                window.invoke_show_watch();
                window.set_watch_help(help.parse().unwrap_or(-1));
                scroll_watch(&window, scroll.parse().unwrap_or(0.0));
                return;
            }
            "watch-reopen" => {
                window.invoke_show_watch();
                window.set_watch_help(value.parse().unwrap_or(-1));
                window.invoke_close_watch();
                window.invoke_show_watch();
                return;
            }
            "settings-scroll" => {
                window.invoke_show_settings();
                scroll_watch(&window, value.parse().unwrap_or(0.0));
                return;
            }
            "watch-start" => {
                window.invoke_show_watch();
                window.invoke_start_watch();
                window.invoke_close_watch();
                if value != "-" {
                    window.invoke_select_host(value.into());
                }
                return;
            }
            "watch-interval" => {
                window.invoke_show_watch();
                let mut form = window.get_watch_form();
                form.mode = 3;
                form.custom_interval = value.into();
                window.set_watch_form(form);
                return;
            }
            "diagnose" => {
                window.invoke_show_diagnose();
                window.set_diagnose_ip(value.into());
                window.invoke_start_diagnose();
                return;
            }
            "background" => {
                window.invoke_show_watch();
                let mut form = window.get_watch_form();
                form.background = value == "on";
                window.set_watch_form(form);
                window.invoke_save_watch();
                return;
            }
            _ => None,
        };
        window.invoke_select_host(value.into());
        if let Some(kind) = kind {
            window.invoke_details_action(kind);
        }
    });

    let snapshot = Timer::default();
    let weak = window.as_weak();
    let failed = std::rc::Rc::new(Cell::new(false));
    let failed_in_timer = std::rc::Rc::clone(&failed);
    snapshot.start(
        TimerMode::SingleShot,
        Duration::from_secs(delay),
        move || {
            let saved = weak
                .upgrade()
                .context("fenêtre fermée")
                .and_then(|window| {
                    let size = window.window().size();
                    eprintln!(
                        "fenêtre {}x{} px, échelle {}",
                        size.width,
                        size.height,
                        window.window().scale_factor()
                    );
                    Ok(window.window().take_snapshot()?)
                })
                .and_then(|buffer| {
                    let mut data = Vec::with_capacity(8 + buffer.as_bytes().len());
                    data.extend_from_slice(&buffer.width().to_le_bytes());
                    data.extend_from_slice(&buffer.height().to_le_bytes());
                    data.extend_from_slice(buffer.as_bytes());
                    Ok(fs::write(&output, data)?)
                });
            if let Err(error) = saved {
                eprintln!("{error:#}");
                failed_in_timer.set(true);
            }
            let _ = slint::quit_event_loop();
        },
    );

    app.run()?;
    anyhow::ensure!(!failed.get(), "capture impossible");
    Ok(())
}

/// Fait défiler de `delta` pixels les réglages de la surveillance, une demi-seconde après son
/// ouverture.
fn scroll_watch(window: &AppWindow, delta: f32) {
    if delta == 0.0 {
        return;
    }
    let weak = window.as_weak();
    Timer::single_shot(Duration::from_millis(500), move || {
        let Some(window) = weak.upgrade() else { return };
        let size = window
            .window()
            .size()
            .to_logical(window.window().scale_factor());
        let position = slint::LogicalPosition::new(size.width * 0.3, size.height * 0.6);
        use slint::platform::WindowEvent;
        window
            .window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        window
            .window()
            .dispatch_event(WindowEvent::PointerScrolled {
                position,
                delta_x: 0.0,
                delta_y: -delta,
            });
    });
}
