//! Surveillance en tâche de fond, fenêtre fermée. Linux : unité systemd utilisateur
//! (`~/.config/systemd/user/netscout-watch.service`). Windows : valeur de la clé
//! `HKCU\…\Run`, lancée à l'ouverture de session sans droits administrateur et visible dans
//! Gestionnaire des tâches › Démarrage. Désactiver retire l'unité ou la valeur.

use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::store::StoreError;

/// Argument de `netscout.exe` pour surveiller sans fenêtre (Windows).
pub const WINDOWS_ARG: &str = "--watch-background";

#[derive(Debug, Error)]
pub enum BackgroundError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{}", crate::i18n::trf("{} a échoué : {}", &[.command, .detail]))]
    Command { command: String, detail: String },
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{0}")]
    System(String),
}

/// Programme lancé en tâche de fond, à côté de l'exécutable en cours : `netscout-cli` sous
/// Linux, `netscout.exe` (sans console) sous Windows.
pub fn program_beside(current_exe: &Path) -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "netscout.exe"
    } else {
        "netscout-cli"
    };
    let candidate = current_exe.with_file_name(name);
    if candidate.is_file() {
        return Some(candidate);
    }
    if cfg!(windows) {
        None
    } else {
        which::which(name).ok()
    }
}

#[cfg(target_os = "linux")]
pub use linux::{Background, unit_text};
#[cfg(windows)]
pub use windows::Background;

#[cfg(target_os = "linux")]
mod linux {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::BackgroundError;
    use crate::store::{self, StoreError};

    pub const UNIT: &str = "netscout-watch.service";

    /// Guillemets de systemd : `%` et `$` sont doublés, `"` et `\` échappés.
    fn quote(text: &str) -> String {
        let mut quoted = String::from('"');
        for c in text.chars() {
            match c {
                '"' | '\\' => {
                    quoted.push('\\');
                    quoted.push(c);
                }
                '%' => quoted.push_str("%%"),
                '$' => quoted.push_str("$$"),
                _ => quoted.push(c),
            }
        }
        quoted.push('"');
        quoted
    }

    pub fn unit_text(program: &Path) -> Result<String, BackgroundError> {
        let program = program
            .to_str()
            .filter(|path| !path.contains(['\n', '\r']))
            .ok_or_else(|| {
                BackgroundError::Unsupported(
                    crate::i18n::tr("chemin du programme inutilisable par systemd").into(),
                )
            })?;
        Ok(format!(
            "# Écrit par NetScout (Surveillance › En tâche de fond) ; le désactiver dans NetScout\n\
             # retire ce fichier.\n\
             [Unit]\n\
             Description=NetScout : surveillance des appareils du réseau\n\
             \n\
             [Service]\n\
             ExecStart={} watch --service\n\
             Restart=on-failure\n\
             RestartSec=30\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            quote(program)
        ))
    }

    /// Unité systemd de l'utilisateur.
    pub struct Background {
        unit_dir: PathBuf,
        /// Programme, puis ses premiers arguments (les tests passent par `sh script`).
        systemctl: Vec<PathBuf>,
    }

    impl Background {
        pub fn new() -> Result<Self, BackgroundError> {
            let dirs = directories::BaseDirs::new().ok_or_else(|| {
                BackgroundError::Unsupported(
                    crate::i18n::tr("dossier personnel introuvable").into(),
                )
            })?;
            let systemctl = which::which("systemctl").map_err(|_| {
                BackgroundError::Unsupported(
                    crate::i18n::tr("systemctl introuvable : la tâche de fond demande systemd")
                        .into(),
                )
            })?;
            Ok(Self::with(
                dirs.config_dir().join("systemd/user"),
                vec![systemctl],
            ))
        }

        pub(crate) fn with(unit_dir: PathBuf, systemctl: Vec<PathBuf>) -> Self {
            Self {
                unit_dir,
                systemctl,
            }
        }

        pub fn unit_file(&self) -> PathBuf {
            self.unit_dir.join(UNIT)
        }

        pub fn is_enabled(&self) -> bool {
            self.unit_file().is_file()
        }

        /// Écrit l'unité, l'active pour les prochaines sessions et la démarre.
        pub fn enable(&self, program: &Path) -> Result<(), BackgroundError> {
            let unit = self.unit_file();
            store::write_atomic(&unit, unit_text(program)?.as_bytes())?;
            let started = self
                .systemctl(&["daemon-reload"])
                .and_then(|()| self.systemctl(&["enable", "--now", UNIT]));
            if started.is_err() {
                let _ = std::fs::remove_file(&unit);
                let _ = self.systemctl(&["daemon-reload"]);
            }
            started
        }

        /// Arrête la surveillance, désactive l'unité et retire son fichier.
        pub fn disable(&self) -> Result<(), BackgroundError> {
            let unit = self.unit_file();
            if !unit.exists() {
                return Ok(());
            }
            let stopped = self.systemctl(&["disable", "--now", UNIT]);
            std::fs::remove_file(&unit).map_err(|error| StoreError::io(&unit, error))?;
            self.systemctl(&["daemon-reload"])?;
            stopped
        }

        fn systemctl(&self, args: &[&str]) -> Result<(), BackgroundError> {
            let command = format!("systemctl --user {}", args.join(" "));
            let (program, first) = self
                .systemctl
                .split_first()
                .ok_or_else(|| BackgroundError::Unsupported("systemctl introuvable".into()))?;
            let output = Command::new(program)
                .args(first)
                .arg("--user")
                .args(args)
                .output()
                .map_err(|error| BackgroundError::Command {
                    command: command.clone(),
                    detail: error.to_string(),
                })?;
            if output.status.success() {
                return Ok(());
            }
            Err(BackgroundError::Command {
                command,
                detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::store::testing::TempDir;

        /// Faux systemctl : note ses arguments et échoue sur la sous-commande `fail`. Lancé
        /// par `sh`, pas exécuté directement : un fichier tout juste écrit peut encore être
        /// ouvert dans un processus en cours de création par un autre test (ETXTBSY).
        fn fake(dir: &Path, fail: &str) -> Background {
            let script = dir.join("systemctl");
            let log = dir.join("calls.txt");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\necho \"$*\" >> '{}'\ncase \"$2\" in {fail}) echo refus >&2; exit 1;; esac\n",
                    log.display()
                ),
            )
            .unwrap();
            Background::with(dir.join("units"), vec!["/bin/sh".into(), script])
        }

        fn calls(dir: &Path) -> Vec<String> {
            std::fs::read_to_string(dir.join("calls.txt"))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        #[test]
        fn unit_quotes_the_program_path() {
            let text = unit_text(Path::new("/opt/Mes outils/50%$\"x/netscout-cli")).unwrap();
            assert!(text.contains(
                "ExecStart=\"/opt/Mes outils/50%%$$\\\"x/netscout-cli\" watch --service\n"
            ));
            assert!(text.contains("WantedBy=default.target"));
            assert!(unit_text(Path::new("/tmp/a\nb")).is_err());
        }

        #[test]
        fn enable_then_disable_leaves_nothing_behind() {
            let dir = TempDir::new("background");
            let background = fake(&dir.0, "never");
            assert!(!background.is_enabled());
            background
                .enable(Path::new("/usr/bin/netscout-cli"))
                .unwrap();
            assert!(background.is_enabled());
            assert!(
                std::fs::read_to_string(background.unit_file())
                    .unwrap()
                    .contains("ExecStart=\"/usr/bin/netscout-cli\" watch --service")
            );
            background.disable().unwrap();
            assert!(!background.is_enabled());
            assert!(!background.unit_file().exists());
            assert_eq!(
                calls(&dir.0),
                [
                    "--user daemon-reload",
                    "--user enable --now netscout-watch.service",
                    "--user disable --now netscout-watch.service",
                    "--user daemon-reload",
                ]
            );
            // Déjà désactivée : rien à faire.
            background.disable().unwrap();
            assert_eq!(calls(&dir.0).len(), 4);
        }

        #[test]
        fn failed_start_removes_the_unit() {
            let dir = TempDir::new("background-fail");
            let background = fake(&dir.0, "enable");
            let error = background
                .enable(Path::new("/usr/bin/netscout-cli"))
                .unwrap_err();
            assert!(error.to_string().contains("refus"), "{error}");
            assert!(!background.is_enabled());
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
        SetHandleInformation,
    };
    use windows_sys::Win32::System::Console::{
        GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegSetValueExW,
    };

    use super::{BackgroundError, WINDOWS_ARG};

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "NetScout surveillance";

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    fn failed(what: &str, code: u32) -> BackgroundError {
        BackgroundError::System(format!(
            "{what} : {}",
            std::io::Error::from_raw_os_error(code as i32)
        ))
    }

    /// Valeur de lancement à l'ouverture de session.
    pub struct Background {
        value: &'static str,
    }

    impl Background {
        pub fn new() -> Result<Self, BackgroundError> {
            Ok(Self { value: VALUE })
        }

        #[cfg(test)]
        pub(super) fn named(value: &'static str) -> Self {
            Self { value }
        }

        /// Commande enregistrée, si la valeur existe.
        pub fn command(&self) -> Option<String> {
            let key = wide(RUN_KEY);
            let value = wide(self.value);
            let mut buffer = [0u16; 2048];
            let mut size = u32::try_from(std::mem::size_of_val(&buffer)).unwrap_or(0);
            // SAFETY : tampon et taille cohérents, chaînes terminées par un zéro.
            let status = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    key.as_ptr(),
                    value.as_ptr(),
                    RRF_RT_REG_SZ,
                    std::ptr::null_mut(),
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if status != ERROR_SUCCESS {
                return None;
            }
            let units = (size as usize / 2).min(buffer.len());
            let text = &buffer[..units];
            let end = text
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(text.len());
            Some(String::from_utf16_lossy(&text[..end]))
        }

        pub fn is_enabled(&self) -> bool {
            self.command().is_some()
        }

        /// Inscrit le lancement à l'ouverture de session et lance la surveillance tout de suite.
        pub fn enable(&self, program: &Path) -> Result<(), BackgroundError> {
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            self.write(&format!("\"{}\" {WINDOWS_ARG}", program.display()))?;
            // Windows transmet toutes les poignées héritables, pas seulement les trois choisies
            // ici : sans cela, le tube par lequel PowerShell lit la sortie de netscout-cli passe
            // à la surveillance, et la commande ne rend jamais la main.
            for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                // SAFETY : poignées standard de ce processus ; seul leur héritage change.
                unsafe {
                    let handle = GetStdHandle(which);
                    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
                    }
                }
            }
            Command::new(program)
                .arg(WINDOWS_ARG)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
                .spawn()
                .map(drop)
                .map_err(|error| BackgroundError::System(format!("lancement impossible : {error}")))
        }

        /// Retire la valeur ; la surveillance en cours le voit et s'arrête dans les 5 s.
        pub fn disable(&self) -> Result<(), BackgroundError> {
            let key = self.open()?;
            let value = wide(self.value);
            // SAFETY : clé ouverte ci-dessus, fermée juste après.
            let status = unsafe { RegDeleteValueW(key, value.as_ptr()) };
            unsafe { RegCloseKey(key) };
            if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(failed("suppression du lancement automatique", status))
            }
        }

        pub(super) fn write(&self, command: &str) -> Result<(), BackgroundError> {
            let key = self.open()?;
            let value = wide(self.value);
            let data = wide(command);
            let bytes = u32::try_from(data.len() * 2).unwrap_or(u32::MAX);
            // SAFETY : `data` est une chaîne UTF-16 terminée par un zéro, de `bytes` octets.
            let status = unsafe {
                RegSetValueExW(key, value.as_ptr(), 0, REG_SZ, data.as_ptr().cast(), bytes)
            };
            unsafe { RegCloseKey(key) };
            if status == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(failed("inscription du lancement automatique", status))
            }
        }

        fn open(&self) -> Result<HKEY, BackgroundError> {
            let path = wide(RUN_KEY);
            let mut key: HKEY = std::ptr::null_mut();
            // SAFETY : chemin terminé par un zéro, `key` reçoit la clé ouverte.
            let status = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    path.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_SET_VALUE,
                    std::ptr::null(),
                    &mut key,
                    std::ptr::null_mut(),
                )
            };
            if status == ERROR_SUCCESS {
                Ok(key)
            } else {
                Err(failed("ouverture de la clé Run", status))
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Écrit dans le registre de l'utilisateur : joué dans la VM Windows jetable.
        #[test]
        #[ignore = "modifie HKCU\\…\\Run"]
        fn run_value_is_written_and_removed() {
            let background = Background::named("NetScout test");
            background.disable().unwrap();
            assert!(!background.is_enabled());
            background
                .write(r#""C:\Program Files\NetScout\netscout.exe" --watch-background"#)
                .unwrap();
            assert_eq!(
                background.command().as_deref(),
                Some(r#""C:\Program Files\NetScout\netscout.exe" --watch-background"#)
            );
            background.disable().unwrap();
            assert!(!background.is_enabled());
            background.disable().unwrap();
        }
    }
}
