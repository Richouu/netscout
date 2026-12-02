// Sous Windows, une application graphique sans fenêtre de console.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::time::Duration;

use anyhow::{Context, Result};
use netscout_core::store::Paths;
use netscout_core::watch::background::{Background, WINDOWS_ARG};
use netscout_core::watch::system::run_service;
use netscout_gui::app::App;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    // Avant tout autre thread : c'est la seule façon fiable de connaître le fuseau local.
    netscout_core::history::init_local_offset();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    if let Some(paths) = Paths::detect() {
        netscout_gui::crash::install(paths.data.join("crash.log"));
    }
    if std::env::args().any(|arg| arg == WINDOWS_ARG) {
        return watch_in_background();
    }
    App::new()?.run()
}

/// Surveillance sans fenêtre, lancée à l'ouverture de session sous Windows. S'arrête dans
/// les 5 s quand la tâche de fond est désactivée (valeur Run retirée).
fn watch_in_background() -> Result<()> {
    let paths = Paths::detect().context("dossier des données de NetScout introuvable")?;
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
