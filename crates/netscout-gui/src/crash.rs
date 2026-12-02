//! Journal des paniques. Sous Windows, la fenêtre n'a pas de console : une panique la fermait
//! sans laisser de trace, pas même dans le journal Application. Chaque panique est ajoutée à
//! `crash.log`, dans le dossier des données, avec la version, l'heure, le fil d'exécution et la
//! pile d'appels.

use std::backtrace::Backtrace;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use netscout_core::history;

/// Au-delà, le journal repart de zéro (l'ancien est gardé en `crash.log.old`).
const MAX_LOG_BYTES: u64 = 1024 * 1024;

/// Installe le journal des paniques, en plus de la sortie d'erreur habituelle.
pub fn install(path: PathBuf) {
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
        if let Err(error) = append(&path, &report) {
            eprintln!("journal des paniques {} : {error}", path.display());
        }
        default(info);
    }));
}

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
        install(path.clone());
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
}
