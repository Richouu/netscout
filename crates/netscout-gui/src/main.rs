// Sous Windows, une application graphique sans fenêtre de console.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use netscout_core::i18n::{self, tr};
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use netscout_core::watch::background::{Background, WINDOWS_ARG};
use netscout_core::watch::system::run_service;
use netscout_gui::app::App;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    // Avant tout autre thread : c'est la seule façon fiable de connaître le fuseau local.
    netscout_core::history::init_local_offset();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    // Dès le départ : messages d'erreur de démarrage, notifications et journal de la
    // surveillance en tâche de fond suivent eux aussi la langue choisie.
    let settings = Paths::detect()
        .and_then(|paths| Settings::load(&paths.settings_file()).ok())
        .unwrap_or_default();
    i18n::set(settings.ui_language());
    // Sans fenêtre (tâche de fond), aucune boîte de dialogue : le journal suffit.
    let windowed = !std::env::args().any(|arg| arg == WINDOWS_ARG);
    let crash_log = Paths::detect().map(|paths| paths.data.join("crash.log"));
    if let Some(path) = &crash_log {
        netscout_gui::crash::install(path.clone(), windowed);
    }
    let result = if windowed {
        App::new().and_then(App::run)
    } else {
        watch_in_background()
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            netscout_gui::crash::report_error(crash_log.as_deref(), &error, windowed);
            ExitCode::FAILURE
        }
    }
}

/// Surveillance sans fenêtre, lancée à l'ouverture de session sous Windows. S'arrête dans
/// les 5 s quand la tâche de fond est désactivée (valeur Run retirée).
fn watch_in_background() -> Result<()> {
    let paths = Paths::detect().context(tr("dossier des données de NetScout introuvable"))?;
    tokio::runtime::Runtime::new()?.block_on(async move {
        let cancel = CancellationToken::new();
        tokio::spawn({
            let cancel = cancel.clone();
            async move {
                let mut ticks = tokio::time::interval(Duration::from_secs(5));
                loop {
                    ticks.tick().await;
                    if !Background::new().is_ok_and(|tasks| tasks.is_enabled()) {
                        cancel.cancel();
                        return;
                    }
                }
            }
        });
        let (updates, mut received) = mpsc::channel(64);
        tokio::spawn(async move { while received.recv().await.is_some() {} });
        run_service(paths, updates, cancel).await?;
        Ok(())
    })
}
