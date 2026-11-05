//! Emplacements XDG et écriture sûre des fichiers de NetScout.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("impossible de lire ou d'écrire {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("fichier {} illisible : {reason}", path.display())]
    Format { path: PathBuf, reason: String },
}

impl StoreError {
    pub(crate) fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            source,
        }
    }

    pub(crate) fn format(path: &Path, reason: impl ToString) -> Self {
        Self::Format {
            path: path.to_owned(),
            reason: reason.to_string(),
        }
    }
}

/// Répertoires de NetScout : réglages dans `~/.config/netscout`, données (favoris,
/// historique, base OUI) dans `~/.local/share/netscout`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub config: PathBuf,
    pub data: PathBuf,
}

impl Paths {
    /// `None` sans répertoire personnel : rien ne sera alors enregistré.
    pub fn detect() -> Option<Self> {
        let dirs = ProjectDirs::from("", "", "netscout")?;
        Some(Self {
            config: dirs.config_dir().to_owned(),
            data: dirs.data_dir().to_owned(),
        })
    }

    /// Tout sous un même dossier, pour les tests.
    pub fn under(root: &Path) -> Self {
        Self {
            config: root.join("config"),
            data: root.join("data"),
        }
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config.join("settings.toml")
    }

    pub fn favorites_file(&self) -> PathBuf {
        self.data.join("favorites.json")
    }

    pub fn history_dir(&self) -> PathBuf {
        self.data.join("history")
    }
}

/// Lit un fichier ; `None` s'il n'existe pas encore.
pub(crate) fn read_optional(path: &Path) -> Result<Option<String>, StoreError> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StoreError::io(path, error)),
    }
}

/// Écrit dans un fichier temporaire puis le renomme : une coupure ne laisse jamais un
/// fichier à moitié écrit.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|error| StoreError::io(parent, error))?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let write = || -> io::Result<()> {
        let mut file = fs::File::create(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    };
    write().map_err(|error| {
        let _ = fs::remove_file(&temporary);
        StoreError::io(path, error)
    })
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::PathBuf;

    /// Dossier temporaire supprimé à la fin du test.
    pub struct TempDir(pub PathBuf);

    impl TempDir {
        pub fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "netscout-test-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::TempDir;
    use super::*;

    #[test]
    fn atomic_write_creates_parents_and_replaces() {
        let dir = TempDir::new("store");
        let path = dir.0.join("a/b/file.txt");
        write_atomic(&path, b"un").unwrap();
        write_atomic(&path, b"deux").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "deux");
        assert!(!dir.0.join("a/b/file.txt.tmp").exists());
    }

    #[test]
    fn missing_file_reads_as_none() {
        let dir = TempDir::new("missing");
        assert!(read_optional(&dir.0.join("absent")).unwrap().is_none());
    }
}
