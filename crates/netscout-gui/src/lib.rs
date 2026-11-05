//! Interface graphique de NetScout.

pub mod app;
mod batch;
mod details;
mod engine;
mod library;
mod table;

/// Code généré par Slint depuis `ui/app.slint`.
#[allow(clippy::all, clippy::unwrap_used, clippy::expect_used)]
pub mod ui {
    slint::include_modules!();
}
