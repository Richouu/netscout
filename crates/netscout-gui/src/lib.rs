//! Interface graphique de NetScout.

pub mod app;
mod batch;
pub mod crash;
mod details;
mod diagnose;
mod display;
mod engine;
mod help;
mod library;
mod netshares;
mod ports;
mod question;
mod speed;
mod table;
mod updates;
mod watch;

/// Code généré par Slint depuis `ui/app.slint`.
#[allow(clippy::all, clippy::unwrap_used, clippy::expect_used)]
pub mod ui {
    slint::include_modules!();
}
