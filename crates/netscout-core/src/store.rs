//! Emplacements XDG et écriture sûre des fichiers de NetScout.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use thiserror::Error;

use crate::i18n::trf;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{}", trf("impossible de lire ou d'écrire {} : {}", &[&.path.display(), .source]))]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}", trf("fichier {} illisible : {}", &[&.path.display(), .reason]))]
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

/// Fichier qui, posé à côté de l'exécutable, rend NetScout portable.
pub const PORTABLE_MARKER: &str = "portable.txt";
/// Dossier des données d'une installation portable, à côté de l'exécutable.
pub const PORTABLE_DATA_DIR: &str = "donnees";

impl Paths {
    /// Mode portable si `portable.txt` est à côté de l'exécutable : tout dans `donnees\`.
    /// Sinon les dossiers de l'utilisateur. `None` sans répertoire personnel : rien ne sera
    /// alors enregistré.
    pub fn detect() -> Option<Self> {
        if let Some(paths) = Self::portable() {
            return Some(paths);
        }
        let dirs = ProjectDirs::from("", "", "netscout")?;
        Some(Self {
            config: dirs.config_dir().to_owned(),
            data: dirs.data_dir().to_owned(),
        })
    }

    /// Emplacement portable, si l'exécutable en cours en est une copie portable.
    pub fn portable() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        Self::portable_in(exe.parent()?)
    }

    /// Réglages et données dans `dir/donnees` si `dir` contient le marqueur portable.
    pub fn portable_in(dir: &Path) -> Option<Self> {
        dir.join(PORTABLE_MARKER).is_file().then(|| {
            let data = dir.join(PORTABLE_DATA_DIR);
            Self {
                config: data.clone(),
                data,
            }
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

    pub fn networks_file(&self) -> PathBuf {
        self.data.join("networks.json")
    }

    pub fn history_dir(&self) -> PathBuf {
        self.data.join("history")
    }

    /// Journal, appareils déjà vus et verrou de la surveillance.
    pub fn watch_dir(&self) -> PathBuf {
        self.data.join("watch")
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
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|error| StoreError::io(parent, error))?;
    let write = || -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(contents)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    };
    write().map_err(|error| StoreError::io(path, error))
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
    fn portable_marker_keeps_data_next_to_the_program() {
        let dir = TempDir::new("portable");
        assert_eq!(Paths::portable_in(&dir.0), None);
        fs::write(dir.0.join(PORTABLE_MARKER), "portable").unwrap();
        let paths = Paths::portable_in(&dir.0).unwrap();
        assert_eq!(
            paths.settings_file(),
            dir.0.join("donnees").join("settings.toml")
        );
        assert_eq!(
            paths.favorites_file(),
            dir.0.join("donnees").join("favorites.json")
        );
    }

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
    fn atomic_write_does_not_reuse_an_existing_temporary_file() {
        let dir = TempDir::new("store-occupied");
        let target = dir.0.join("settings.toml");
        let existing = dir.0.join("settings.toml.tmp");
        fs::write(&existing, b"autre sauvegarde").unwrap();

        write_atomic(&target, b"nouvelle sauvegarde").unwrap();

        assert_eq!(fs::read(target).unwrap(), b"nouvelle sauvegarde");
        assert_eq!(fs::read(existing).unwrap(), b"autre sauvegarde");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
    }

    #[test]
    fn missing_file_reads_as_none() {
        let dir = TempDir::new("missing");
        assert!(read_optional(&dir.0.join("absent")).unwrap().is_none());
    }
}
