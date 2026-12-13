//! Journal des paniques. Sous Windows, la fenêtre n'a pas de console : une panique la fermait
//! sans laisser de trace, pas même dans le journal Application. Chaque panique est ajoutée à
//! `crash.log`, dans le dossier des données, avec la version, l'heure, le fil d'exécution et la
//! pile d'appels.

use std::backtrace::Backtrace;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use netscout_core::history;
use netscout_core::i18n::{tr, trf};

/// Au-delà, le journal repart de zéro (l'ancien est gardé en `crash.log.old`).
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Installe le journal des paniques, en plus de la sortie d'erreur habituelle. Avec `dialog`, une
/// panique du fil principal, qui arrête NetScout, est aussi annoncée par une boîte de dialogue
/// sous Windows.
pub fn install(path: PathBuf, dialog: bool) {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let report = format!(
            "{}  NetScout {}, fil « {} »\n{info}\n{}\n\n",
            history::format_timestamp_seconds(history::now_millis()),
            env!("CARGO_PKG_VERSION"),
            thread.name().unwrap_or("sans nom"),
            Backtrace::force_capture()
        );
        let saved = match append(&path, &report) {
            Ok(()) => true,
            Err(error) => {
                eprintln!("journal des paniques {} : {error}", path.display());
                false
            }
        };
        default(info);
        if dialog && thread.name() == Some("main") {
            let text = message(&info.to_string(), saved.then_some(path.as_path()));
            // Dans un fil à part : la panique peut survenir pendant que la fenêtre traite un
            // message, et la boîte ne doit pas faire repasser ses messages par elle.
            let _ = std::thread::spawn(move || show(&text)).join();
        }
    }));
}

/// Erreur qui arrête NetScout : ajoutée à `crash.log` (`path`), écrite sur la sortie d'erreur
/// et, avec `dialog`, montrée dans une boîte de dialogue sous Windows. Sans console, l'erreur
/// rendue par `main` disparaissait sans un mot : un double-clic semblait ne rien faire.
pub fn report_error(path: Option<&Path>, error: &anyhow::Error, dialog: bool) {
    eprintln!("Erreur : {error:#}");
    let saved = path.filter(|path| match append(path, &error_report(error)) {
        Ok(()) => true,
        Err(append_error) => {
            eprintln!("journal des plantages {} : {append_error}", path.display());
            false
        }
    });
    if dialog {
        show(&message(&format!("{error:#}"), saved));
    }
}

fn error_report(error: &anyhow::Error) -> String {
    format!(
        "{}  NetScout {}, arrêt sur erreur\n{error:?}\n\n",
        history::format_timestamp_seconds(history::now_millis()),
        env!("CARGO_PKG_VERSION"),
    )
}

fn message(detail: &str, log: Option<&Path>) -> String {
    let mut text = format!("{}\n\n{detail}", tr("NetScout s'est arrêté."));
    if let Some(log) = log {
        text.push_str("\n\n");
        text.push_str(&trf("Détails enregistrés dans :\n{}", &[&log.display()]));
    }
    text
}

#[cfg(windows)]
fn show(text: &str) {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("NetScout")
        .set_description(text)
        .set_buttons(rfd::MessageButtons::Ok)
        .show();
}

#[cfg(not(windows))]
fn show(_text: &str) {}

fn append(path: &Path, report: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::metadata(path).is_ok_and(|meta| meta.len() > MAX_LOG_BYTES) {
        fs::rename(path, path.with_extension("log.old"))?;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(report.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_is_written_to_the_log() {
        let dir = std::env::temp_dir().join(format!("netscout-crash-{}", std::process::id()));
        let path = dir.join("donnees").join("crash.log");
        install(path.clone(), false);
        let result = std::thread::Builder::new()
            .name("essai".into())
            .spawn(|| panic!("panique d'essai"))
            .unwrap()
            .join();
        let _ = std::panic::take_hook();
        assert!(result.is_err());
        let log = fs::read_to_string(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            log.contains(concat!("NetScout ", env!("CARGO_PKG_VERSION"))),
            "{log}"
        );
        assert!(log.contains("fil « essai »"), "{log}");
        assert!(log.contains("panique d'essai"), "{log}");
        assert!(log.contains("crash.rs"), "{log}");
    }

    #[test]
    fn a_startup_error_is_written_to_the_log() {
        let dir = std::env::temp_dir().join(format!("netscout-error-{}", std::process::id()));
        let path = dir.join("donnees").join("crash.log");
        let error =
            anyhow::anyhow!("aucun moteur d'affichage").context("impossible de créer la fenêtre");
        report_error(Some(&path), &error, false);
        let log = fs::read_to_string(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            log.contains(concat!("NetScout ", env!("CARGO_PKG_VERSION"))),
            "{log}"
        );
        assert!(log.contains("impossible de créer la fenêtre"), "{log}");
        assert!(log.contains("aucun moteur d'affichage"), "{log}");
    }

    #[test]
    fn the_message_names_the_log() {
        let text = message(
            "impossible de créer la fenêtre",
            Some(Path::new("crash.log")),
        );
        assert!(text.starts_with("NetScout s'est arrêté."), "{text}");
        assert!(text.contains("impossible de créer la fenêtre"), "{text}");
        assert!(text.ends_with("crash.log"), "{text}");
        assert!(!message("x", None).contains("Détails"));
    }
}
