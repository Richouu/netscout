// Sous Windows, une application graphique sans fenêtre de console.
#![cfg_attr(windows, windows_subsystem = "windows")]

use anyhow::Result;
use netscout_gui::app::App;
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
    App::new()?.run()
}
