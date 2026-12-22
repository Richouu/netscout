//! Programmes externes installés : seules les actions réalisables sont proposées.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Programmes cherchés dans le `PATH`.
#[cfg(not(windows))]
const PROGRAMS: [&str; 12] = [
    "xdg-open",
    "smbclient",
    "ssh",
    "traceroute",
    "tracepath",
    "xfreerdp3",
    "xfreerdp",
    "remmina",
    "krdc",
    "vncviewer",
    "gvncviewer",
    "vinagre",
];

/// Sous Windows : l'Explorateur ouvre URL et partages, `mstsc` le bureau à distance, le client
/// OpenSSH est une fonctionnalité facultative, les clients VNC sont à installer.
#[cfg(windows)]
const PROGRAMS: [&str; 5] = ["explorer", "mstsc", "ssh", "vncviewer", "tvnviewer"];

/// Comment un terminal reçoit la commande à exécuter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalStyle {
    /// `konsole -e ssh 10.0.0.1`
    DashE,
    /// `gnome-terminal -- ssh 10.0.0.1`
    DoubleDash,
    /// `xfce4-terminal -x ssh 10.0.0.1`
    DashX,
    /// `kitty ssh 10.0.0.1`
    Direct,
    /// `wezterm start -- ssh 10.0.0.1`
    WeztermStart,
    /// `cmd /c start "NetScout SSH" cmd /k ssh 10.0.0.1` : `start` ouvre une vraie console,
    /// même lancé depuis une application graphique qui n'en a pas.
    CmdStart,
}

/// Terminaux connus, dans l'ordre de préférence : celui du bureau d'abord.
#[cfg(not(windows))]
const TERMINALS: [(&str, TerminalStyle); 13] = [
    ("xdg-terminal-exec", TerminalStyle::Direct),
    ("konsole", TerminalStyle::DashE),
    ("gnome-terminal", TerminalStyle::DoubleDash),
    ("ptyxis", TerminalStyle::DoubleDash),
    ("kgx", TerminalStyle::DoubleDash),
    ("xfce4-terminal", TerminalStyle::DashX),
    ("mate-terminal", TerminalStyle::DashX),
    ("kitty", TerminalStyle::Direct),
    ("foot", TerminalStyle::Direct),
    ("alacritty", TerminalStyle::DashE),
    ("wezterm", TerminalStyle::WeztermStart),
    ("x-terminal-emulator", TerminalStyle::DashE),
    ("xterm", TerminalStyle::DashE),
];

/// Windows Terminal (`wt ssh …` ouvre un onglet), sinon la console classique.
#[cfg(windows)]
const TERMINALS: [(&str, TerminalStyle); 2] = [
    ("wt", TerminalStyle::Direct),
    ("cmd", TerminalStyle::CmdStart),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terminal {
    pub program: PathBuf,
    pub style: TerminalStyle,
}

impl Terminal {
    /// Arguments à donner au terminal pour qu'il lance `command`.
    pub fn wrap(&self, command: Vec<String>) -> Vec<String> {
        let program = self.program.display().to_string();
        let prefix: &[&str] = match self.style {
            TerminalStyle::DashE => &["-e"],
            TerminalStyle::DoubleDash => &["--"],
            TerminalStyle::DashX => &["-x"],
            TerminalStyle::Direct => &[],
            TerminalStyle::WeztermStart => &["start", "--"],
            // Chemin complet : `start` chercherait « cmd » d'abord dans le dossier courant.
            TerminalStyle::CmdStart => &["/c", "start", "NetScout SSH", &program, "/k"],
        };
        prefix
            .iter()
            .map(|arg| (*arg).to_owned())
            .chain(command)
            .collect()
    }
}

/// Programmes disponibles sur la machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Toolbox {
    programs: BTreeMap<&'static str, PathBuf>,
    terminal: Option<Terminal>,
}

impl Toolbox {
    /// Cherche les programmes dans le `PATH`. `$TERMINAL` passe avant les terminaux connus.
    pub fn detect() -> Self {
        let mut toolbox = Self::default();
        for name in PROGRAMS {
            if let Ok(path) = which::which(name) {
                toolbox.programs.insert(name, path);
            }
        }
        toolbox.terminal = std::env::var_os("TERMINAL")
            .and_then(|terminal| preferred_terminal(&terminal))
            .or_else(|| {
                TERMINALS.iter().find_map(|&(name, style)| {
                    let program = which::which(name).ok()?;
                    Some(Terminal { program, style })
                })
            });
        tracing::debug!(?toolbox, "programmes externes");
        toolbox
    }

    /// Boîte construite à la main, pour les tests.
    pub fn with(programs: &[&'static str], terminal: Option<Terminal>) -> Self {
        Self {
            programs: programs
                .iter()
                .map(|&name| (name, PathBuf::from("/usr/bin").join(name)))
                .collect(),
            terminal,
        }
    }

    pub fn program(&self, name: &str) -> Option<&Path> {
        self.programs.get(name).map(PathBuf::as_path)
    }

    /// Premier programme présent parmi `names`, avec son nom.
    pub fn first_of(&self, names: &[&'static str]) -> Option<(&'static str, &Path)> {
        names
            .iter()
            .find_map(|&name| Some((name, self.program(name)?)))
    }

    pub fn terminal(&self) -> Option<&Terminal> {
        self.terminal.as_ref()
    }
}

/// `$TERMINAL` peut désigner un terminal inconnu : on suppose alors qu'il comprend `-e`.
fn preferred_terminal(value: &OsString) -> Option<Terminal> {
    let program = which::which(value).ok()?;
    let name = program.file_name()?.to_str()?;
    let style = TERMINALS
        .iter()
        .find(|(known, _)| *known == name)
        .map_or(TerminalStyle::DashE, |&(_, style)| style);
    Some(Terminal { program, style })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal(style: TerminalStyle) -> Terminal {
        Terminal {
            program: PathBuf::from("/usr/bin/term"),
            style,
        }
    }

    #[test]
    fn terminals_wrap_commands() {
        let ssh = || vec!["ssh".to_owned(), "10.0.0.1".to_owned()];
        assert_eq!(
            terminal(TerminalStyle::DashE).wrap(ssh()),
            ["-e", "ssh", "10.0.0.1"]
        );
        assert_eq!(
            terminal(TerminalStyle::DoubleDash).wrap(ssh()),
            ["--", "ssh", "10.0.0.1"]
        );
        assert_eq!(
            terminal(TerminalStyle::Direct).wrap(ssh()),
            ["ssh", "10.0.0.1"]
        );
        assert_eq!(
            terminal(TerminalStyle::WeztermStart).wrap(ssh()),
            ["start", "--", "ssh", "10.0.0.1"]
        );
        let console = Terminal {
            program: PathBuf::from(r"C:\Windows\System32\cmd.exe"),
            style: TerminalStyle::CmdStart,
        };
        assert_eq!(
            console.wrap(ssh())[..5],
            [
                "/c",
                "start",
                "NetScout SSH",
                r"C:\Windows\System32\cmd.exe",
                "/k"
            ]
        );
    }

    #[test]
    fn first_of_respects_preference() {
        let tools = Toolbox::with(&["remmina", "xfreerdp"], None);
        assert_eq!(
            tools
                .first_of(&["xfreerdp3", "xfreerdp", "remmina"])
                .map(|(name, _)| name),
            Some("xfreerdp")
        );
        assert_eq!(tools.first_of(&["krdc"]), None);
    }

    #[test]
    fn detection_finds_programs_on_this_machine() {
        // `sh` existe partout ; on vérifie surtout que la détection ne panique pas.
        let tools = Toolbox::detect();
        assert!(tools.program("absent-de-la-liste").is_none());
    }
}
