//! `netscout-cli watch` : surveillance des arrivées, départs et changements d'IP.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, ValueEnum};
use netscout_core::history;
use netscout_core::i18n::{tr, trf};
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use netscout_core::watch::background::{self, Background};
use netscout_core::watch::notify::{DesktopNotifier, Notice, Notifier};
use netscout_core::watch::system::{SystemWatch, run_service, run_system};
use netscout_core::watch::{
    self, Event, JournalEntry, WatchMode, WatchSettings, WatchUpdate, format_duration,
    parse_duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Args, Debug, Default, PartialEq)]
pub struct WatchArgs {
    #[arg(help = tr("Plages à surveiller (par défaut : le réseau de l'interface active)"))]
    ranges: Vec<String>,

    #[arg(long, help = tr(
        "rapide (toutes les 10 s), normal (toutes les minutes), discret (toutes les 5 min) ou \
         personnalise (intervalle enregistré, ou --interval)"
    ))]
    mode: Option<WatchMode>,

    #[arg(long, value_parser = parse_duration, conflicts_with = "mode", help = tr(
        "Intervalle entre deux passages, de 5 s à 1 h (30s, 2m…) : mode personnalisé"
    ))]
    interval: Option<Duration>,

    #[arg(long, value_parser = parse_duration, help = tr(
        "Absence avant de déclarer un appareil hors ligne, en secondes ou avec une unité, de \
         10 s à 24 h (10 par défaut), jamais moins de deux sondes de suivi. Un téléphone en \
         veille peut se taire quelques minutes : un délai plus long (5m) évite ces fausses \
         déconnexions"
    ))]
    grace: Option<Duration>,

    #[arg(long, help = tr(
        "Ne notifie que les appareils jamais vus (ni surveillés, ni en favori, ni dans \
         l'historique)"
    ))]
    unknown_only: bool,

    #[arg(long, help = tr("Joue un son avec chaque notification"))]
    sound: bool,

    #[arg(long, help = tr("Pas de notification du bureau ; le journal est toujours tenu"))]
    no_notify: bool,

    #[arg(long, help = tr(
        "N'utilise pas le balayage ARP, même si netscout-arp-helper a le privilège nécessaire"
    ))]
    no_arp: bool,

    #[arg(long, help = tr(
        "Coupe la détection des appareils instables (micro-coupures) et sa sonde de suivi"
    ))]
    no_instability: bool,

    #[arg(long, value_parser = parse_duration, help = tr(
        "Sonde de suivi des appareils présents, de 5 à 60 s (5s par défaut) : un ping, puis \
         l'ARP s'il reste sans réponse"
    ))]
    followup: Option<Duration>,

    #[arg(long, help = tr(
        "Micro-coupures qui rendent un appareil instable, de 2 à 20 (3 par défaut). Une \
         micro-coupure : plus de réponse, ni au ping ni à l'ARP, puis un retour en moins de 2 min"
    ))]
    unstable: Option<u32>,

    #[arg(long, value_parser = parse_duration, help = tr(
        "Fenêtre dans laquelle elles sont comptées, de 5 min à 1 h (10m par défaut) ; l'alerte \
         n'est relancée qu'après autant de temps sans coupure"
    ))]
    unstable_window: Option<Duration>,

    #[arg(long, help = tr("Événements en JSON, un par ligne"))]
    json: bool,

    #[arg(long, help = tr("Affiche le journal des arrivées et départs, puis quitte"))]
    journal: bool,

    #[arg(long, conflicts_with = "journal", help = tr(
        "Envoie une notification d'essai, puis quitte"
    ))]
    test_notification: bool,

    #[arg(
        long,
        value_enum,
        conflicts_with_all = ["journal", "test_notification"],
        help = tr(
            "Surveillance fenêtre fermée : on (maintenant et à chaque ouverture de session), \
             off (l'arrête et la retire) ou status"
        )
    )]
    background: Option<BackgroundAction>,

    /// Surveillance de la tâche de fond : réglages enregistrés, attend son tour si NetScout
    /// surveille déjà (lancée par l'unité systemd)
    #[arg(long, hide = true)]
    service: bool,

    #[arg(
        long,
        value_name = tr("FICHIER"),
        value_parser = crate::report_file,
        conflicts_with_all = ["journal", "test_notification", "background"],
        help = tr(
            "Écrit le rapport de réseau (.pdf, .html, .htm ou .csv) de la surveillance en cours ou de \
             la dernière (son journal), avec un scan du réseau surveillé, puis quitte sans \
             surveiller"
        )
    )]
    report: Option<PathBuf>,
}

impl WatchArgs {
    /// `watch --report F [plages]` : la même chose que `netscout-cli --report F [plages]`, qui
    /// joint le bilan de la surveillance au rapport.
    pub fn report_command(&self) -> Option<Vec<std::ffi::OsString>> {
        let path = self.report.as_ref()?;
        let mut argv: Vec<std::ffi::OsString> =
            vec!["netscout-cli".into(), "--report".into(), path.into()];
        argv.extend(self.ranges.iter().map(Into::into));
        Some(argv)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum BackgroundAction {
    On,
    Off,
    Status,
}

impl WatchArgs {
    /// Applique les options aux réglages ; `true` si l'une d'elles remplace ceux enregistrés.
    fn apply(&self, settings: &mut WatchSettings) -> bool {
        let before = settings.clone();
        if let Some(mode) = self.mode {
            settings.mode = mode;
        }
        if let Some(interval) = self.interval {
            settings.mode = WatchMode::Custom;
            settings.custom_interval_secs = interval.as_secs();
        }
        if let Some(grace) = self.grace {
            settings.grace_secs = grace.as_secs();
        }
        settings.unknown_only |= self.unknown_only;
        settings.sound |= self.sound;
        settings.notify &= !self.no_notify;
        settings.instability &= !self.no_instability;
        if let Some(followup) = self.followup {
            settings.followup_secs = followup.as_secs();
        }
        if let Some(outages) = self.unstable {
            settings.unstable_outages = outages;
        }
        if let Some(window) = self.unstable_window {
            settings.unstable_window_mins = window.as_secs() / 60;
        }
        *settings != before
    }
}

pub async fn run(args: WatchArgs) -> Result<ExitCode> {
    let paths = Paths::detect().context(tr("dossier des données de NetScout introuvable"))?;
    if args.journal {
        print_journal(&paths, args.json)?;
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(action) = args.background {
        manage_background(action, &paths)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.service {
        let (updates_tx, updates) = mpsc::channel(64);
        let printer = tokio::spawn(print_updates(updates, args.json, None));
        run_service(paths, updates_tx, ctrl_c_token()).await?;
        printer
            .await
            .context(tr("arrêt anormal de l'affichage"))??;
        return Ok(ExitCode::SUCCESS);
    }
    let mut settings = Settings::load(&paths.settings_file())?;
    let overridden = args.apply(&mut settings.watch);
    settings.watch.validate()?;
    if args.no_arp {
        settings.arp = false;
    }
    if args.test_notification {
        DesktopNotifier::new().notify(&Notice {
            title: "NetScout".into(),
            body: tr("Les notifications de la surveillance fonctionnent.").into(),
            sound: settings.watch.sound,
        })?;
        println!("{}", tr("Notification envoyée."));
        return Ok(ExitCode::SUCCESS);
    }

    let watch_settings = &settings.watch;
    let raised = if watch_settings.grace_raised() {
        tr(" (allongé à deux passages)")
    } else {
        ""
    };
    eprintln!(
        "{}",
        trf(
            "Surveillance en mode {} : un passage toutes les {}, déconnexion après {} \
             d'absence{}. Ctrl+C pour arrêter.",
            &[
                &watch_settings.mode.local_name(),
                &format_duration(watch_settings.interval()),
                &format_duration(watch_settings.grace()),
                &raised,
            ]
        )
    );
    let followup = watch_settings.followup();
    match followup {
        Some(every) => eprintln!(
            "{}",
            trf(
                "Appareils instables : {} micro-coupures en {} (silence complet, ni ping ni ARP, \
                 de moins de 2 min) ; sonde de suivi toutes les {}.",
                &[
                    &watch_settings.unstable_outages(),
                    &format_duration(watch_settings.unstable_window()),
                    &format_duration(every),
                ]
            )
        ),
        None => eprintln!("{}", tr("Détection des appareils instables coupée.")),
    }
    let (updates_tx, updates) = mpsc::channel(64);
    let watch = tokio::spawn(run_system(
        SystemWatch {
            paths,
            ranges: (!args.ranges.is_empty()).then(|| args.ranges.join(",")),
            settings,
            follow_settings: !overridden,
        },
        updates_tx,
        ctrl_c_token(),
    ));
    print_updates(updates, args.json, followup).await?;
    watch
        .await
        .context(tr("arrêt anormal de la surveillance"))??;
    Ok(ExitCode::SUCCESS)
}

/// Annulé au premier Ctrl+C, ou à l'arrêt demandé par systemd (SIGTERM) : la surveillance
/// note alors son arrêt dans le journal.
pub(crate) fn ctrl_c_token() -> CancellationToken {
    let cancel = CancellationToken::new();
    tokio::spawn({
        let cancel = cancel.clone();
        async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                if let Ok(mut terminate) = signal(SignalKind::terminate()) {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = terminate.recv() => {}
                    }
                    cancel.cancel();
                    return;
                }
            }
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        }
    });
    cancel
}

/// Affiche les événements jusqu'à la fin de la surveillance ; la liste des appareils
/// présents une seule fois, après l'inventaire, puis le trafic mesuré à la première sonde de suivi.
async fn print_updates(
    mut updates: mpsc::Receiver<WatchUpdate>,
    json: bool,
    followup: Option<Duration>,
) -> Result<()> {
    let mut inventory_shown = false;
    let mut traffic_shown = false;
    while let Some(update) = updates.recv().await {
        match update {
            WatchUpdate::Entry(entry) => print_entry(&entry, json)?,
            WatchUpdate::Present(devices) if !json && !inventory_shown => {
                for device in &devices {
                    println!("    {}", trf("présent : {}", &[&device.label()]));
                }
                inventory_shown = true;
            }
            WatchUpdate::Present(_) => {}
            WatchUpdate::Followup(load) if !json && !traffic_shown => {
                if let Some(every) = followup {
                    println!(
                        "    {}",
                        trf(
                            "sonde de suivi : {}",
                            &[&watch::describe_followup_traffic(load, every)]
                        )
                    );
                }
                traffic_shown = true;
            }
            WatchUpdate::Followup(_) => {}
            WatchUpdate::SlowPass {
                took,
                interval,
                pause,
            } => {
                if json {
                    println!(
                        "{}",
                        slow_pass_json(history::now_millis(), took, interval, pause)
                    );
                } else {
                    println!("    {}", watch::describe_slow_pass(took, interval, pause));
                }
            }
        }
    }
    Ok(())
}

fn manage_background(action: BackgroundAction, paths: &Paths) -> Result<()> {
    let tasks = Background::new()?;
    match action {
        BackgroundAction::On => {
            let exe = std::env::current_exe().context(tr("chemin de netscout-cli introuvable"))?;
            let program = background::program_beside(&exe).context(tr(
                "programme de surveillance introuvable à côté de netscout-cli",
            ))?;
            tasks.enable(&program)?;
            println!(
                "{}",
                trf(
                    "Surveillance en tâche de fond activée : elle démarre maintenant et à chaque \
                     ouverture de session ({}).",
                    &[&program.display()]
                )
            );
        }
        BackgroundAction::Off => {
            tasks.disable()?;
            println!(
                "{}",
                tr("Surveillance en tâche de fond désactivée et retirée.")
            );
        }
        BackgroundAction::Status => {
            let state = if tasks.is_enabled() {
                tr("activée")
            } else {
                tr("désactivée")
            };
            let running = if watch::is_running(paths) {
                tr("oui")
            } else {
                tr("non")
            };
            println!(
                "{}",
                trf(
                    "Tâche de fond : {}\nSurveillance en cours : {}",
                    &[&state, &running]
                )
            );
        }
    }
    Ok(())
}

/// Passage lent en `--json`, à plat comme les lignes du journal : `at_ms`, `event`, puis les
/// durées en millisecondes.
fn slow_pass_json(
    at_ms: u64,
    took: Duration,
    interval: Duration,
    pause: Duration,
) -> serde_json::Value {
    serde_json::json!({
        "at_ms": at_ms,
        "event": "slow_pass",
        "took_ms": took.as_millis(),
        "interval_ms": interval.as_millis(),
        "pause_ms": pause.as_millis(),
    })
}

fn print_entry(entry: &JournalEntry, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(entry)?);
    } else {
        let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        println!("{}", entry_line(entry, color));
    }
    Ok(())
}

/// Ligne du journal ; un passage hors ligne en rouge dans un terminal.
fn entry_line(entry: &JournalEntry, color: bool) -> String {
    let text = entry.event.describe();
    let text = match entry.event {
        Event::Left { .. } if color => format!("\x1b[1;31m{text}\x1b[0m"),
        _ => text,
    };
    format!("{}  {text}", history::format_timestamp(entry.at_ms))
}

fn print_journal(paths: &Paths, json: bool) -> Result<()> {
    let entries = watch::read_journal(&watch::journal_file(paths))?;
    if entries.is_empty() && !json {
        eprintln!(
            "{}",
            tr("Journal vide : aucune surveillance n'a encore tourné.")
        );
    }
    for entry in &entries {
        print_entry(entry, json)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn departures_are_red_in_a_terminal() {
        let device = watch::Sighting {
            ip: std::net::Ipv4Addr::new(10, 0, 0, 9),
            mac: None,
            name: None,
            vendor: None,
        };
        let left = JournalEntry {
            at_ms: 0,
            event: Event::Left {
                device: device.clone(),
                absent_secs: 10,
            },
        };
        let line = entry_line(&left, true);
        assert!(line.contains("\x1b[1;31mHors-ligne : "), "{line}");
        assert!(line.ends_with("10 s\x1b[0m"), "{line}");
        assert!(!entry_line(&left, false).contains('\x1b'));
        let arrived = JournalEntry {
            at_ms: 0,
            event: Event::Arrived {
                device,
                unknown: false,
            },
        };
        assert!(!entry_line(&arrived, true).contains('\x1b'));
    }

    #[test]
    fn options_override_saved_settings_only_when_given() {
        let mut settings = WatchSettings::default();
        assert!(!WatchArgs::default().apply(&mut settings));
        assert_eq!(settings, WatchSettings::default());
        let args = WatchArgs {
            interval: Some(Duration::from_secs(20)),
            grace: Some(Duration::from_secs(600)),
            no_notify: true,
            ..WatchArgs::default()
        };
        assert!(args.apply(&mut settings));
        assert_eq!(settings.mode, WatchMode::Custom);
        assert_eq!(settings.interval(), Duration::from_secs(20));
        assert_eq!(settings.grace_secs, 600);
        assert!(!settings.notify);
    }

    #[test]
    fn instability_options_override_saved_settings() {
        let mut settings = WatchSettings::default();
        let args = WatchArgs {
            followup: Some(Duration::from_secs(20)),
            unstable: Some(5),
            unstable_window: Some(Duration::from_secs(15 * 60)),
            ..WatchArgs::default()
        };
        assert!(args.apply(&mut settings));
        assert_eq!(settings.followup(), Some(Duration::from_secs(20)));
        assert_eq!(settings.unstable_outages(), 5);
        assert_eq!(settings.unstable_window(), Duration::from_secs(900));
        let off = WatchArgs {
            no_instability: true,
            ..WatchArgs::default()
        };
        assert!(off.apply(&mut settings));
        assert_eq!(settings.followup(), None);
        let mut settings = WatchSettings::default();
        let bad = WatchArgs {
            followup: Some(Duration::from_secs(2)),
            ..WatchArgs::default()
        };
        bad.apply(&mut settings);
        assert!(settings.validate().is_err());
    }

    #[test]
    fn slow_pass_json_has_the_shape_of_journal_events() {
        let value = slow_pass_json(
            7,
            Duration::from_millis(5050),
            Duration::from_secs(5),
            Duration::from_millis(2500),
        );
        assert_eq!(
            value,
            serde_json::json!({
                "at_ms": 7,
                "event": "slow_pass",
                "took_ms": 5050,
                "interval_ms": 5000,
                "pause_ms": 2500,
            })
        );
        let entry = serde_json::to_value(JournalEntry {
            at_ms: 7,
            event: watch::Event::Stopped,
        })
        .unwrap();
        assert_eq!(entry["at_ms"], value["at_ms"]);
        assert!(entry["event"].is_string() && value["event"].is_string());
    }
}
