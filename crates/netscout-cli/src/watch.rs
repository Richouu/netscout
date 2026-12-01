//! `netscout-cli watch` : surveillance des arrivées, départs et changements d'IP.

use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;
use netscout_core::history;
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use netscout_core::watch::notify::{DesktopNotifier, Notice, Notifier};
use netscout_core::watch::system::{SystemWatch, run_system};
use netscout_core::watch::{
    self, JournalEntry, WatchMode, WatchSettings, WatchUpdate, format_duration, parse_duration,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[derive(Args, Debug, Default, PartialEq)]
pub struct WatchArgs {
    /// Plages à surveiller (par défaut : le réseau de l'interface active)
    ranges: Vec<String>,

    /// rapide (toutes les 10 s), normal (toutes les minutes), discret (toutes les 5 min)
    /// ou personnalise (intervalle enregistré, ou --interval)
    #[arg(long)]
    mode: Option<WatchMode>,

    /// Intervalle entre deux passages, de 5 s à 1 h (30s, 2m…) : mode personnalisé
    #[arg(long, value_parser = parse_duration, conflicts_with = "mode")]
    interval: Option<Duration>,

    /// Absence avant de déclarer un appareil déconnecté, de 1 min à 24 h (5m par défaut).
    /// Un téléphone en veille ne répond plus pendant quelques minutes sans avoir quitté le réseau.
    #[arg(long, value_parser = parse_duration)]
    grace: Option<Duration>,

    /// Ne notifie que les appareils jamais vus (ni surveillés, ni en favori, ni dans l'historique)
    #[arg(long)]
    unknown_only: bool,

    /// Joue un son avec chaque notification
    #[arg(long)]
    sound: bool,

    /// Pas de notification du bureau ; le journal est toujours tenu
    #[arg(long)]
    no_notify: bool,

    /// N'utilise pas le balayage ARP, même si netscout-arp-helper a le privilège nécessaire
    #[arg(long)]
    no_arp: bool,

    /// Événements en JSON, un par ligne
    #[arg(long)]
    json: bool,

    /// Affiche le journal des arrivées et départs, puis quitte
    #[arg(long)]
    journal: bool,

    /// Envoie une notification d'essai, puis quitte
    #[arg(long, conflicts_with = "journal")]
    test_notification: bool,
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
        *settings != before
    }
}

pub async fn run(args: WatchArgs) -> Result<ExitCode> {
    let paths = Paths::detect().context("dossier des données de NetScout introuvable")?;
    if args.journal {
        print_journal(&paths, args.json)?;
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
            body: "Les notifications de la surveillance fonctionnent.".into(),
            sound: settings.watch.sound,
        })?;
        println!("Notification envoyée.");
        return Ok(ExitCode::SUCCESS);
    }

    let watch_settings = &settings.watch;
    eprintln!(
        "Surveillance en mode {} : un passage toutes les {}, déconnexion après {} d'absence{}. \
         Ctrl+C pour arrêter.",
        watch_settings.mode.name(),
        format_duration(watch_settings.interval()),
        format_duration(watch_settings.grace()),
        if watch_settings.grace_raised() {
            " (allongé à deux passages)"
        } else {
            ""
        },
    );
    let cancel = CancellationToken::new();
    tokio::spawn({
        let cancel = cancel.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        }
    });
    let (updates_tx, mut updates) = mpsc::channel(64);
    let watch = tokio::spawn(run_system(
        SystemWatch {
            paths,
            ranges: (!args.ranges.is_empty()).then(|| args.ranges.join(",")),
            settings,
            follow_settings: !overridden,
        },
        updates_tx,
        cancel,
    ));
    let mut inventory_shown = false;
    while let Some(update) = updates.recv().await {
        match update {
            WatchUpdate::Entry(entry) => print_entry(&entry, args.json)?,
            WatchUpdate::Present(devices) if !args.json && !inventory_shown => {
                for device in devices {
                    println!("    présent : {}", device.label());
                }
                inventory_shown = true;
            }
            WatchUpdate::Present(_) => {}
        }
    }
    watch.await.context("arrêt anormal de la surveillance")??;
    Ok(ExitCode::SUCCESS)
}

fn print_entry(entry: &JournalEntry, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string(entry)?);
    } else {
        println!(
            "{}  {}",
            history::format_timestamp(entry.at_ms),
            entry.event.describe()
        );
    }
    Ok(())
}

fn print_journal(paths: &Paths, json: bool) -> Result<()> {
    let entries = watch::read_journal(&watch::journal_file(paths))?;
    if entries.is_empty() && !json {
        eprintln!("Journal vide : aucune surveillance n'a encore tourné.");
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
}
