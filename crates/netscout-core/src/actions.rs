//! Actions sur un hôte : quelles actions proposer, et quelle commande lancer pour chacune.
//!
//! Les commandes sont des listes d'arguments, jamais une ligne de shell : un nom venu du réseau
//! ne peut pas devenir une commande. Seule l'IP, validée, et des URL encodées y figurent.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;

#[cfg(not(windows))]
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use thiserror::Error;

use crate::host::HostRecord;
use crate::nas;
use crate::services::ServiceKind;
use crate::snmp;
use crate::tools::Toolbox;

#[cfg(not(windows))]
const OPENER: &str = "xdg-open";
#[cfg(not(windows))]
const RDP_CLIENTS: [&str; 4] = ["xfreerdp3", "xfreerdp", "remmina", "krdc"];
#[cfg(not(windows))]
const VNC_CLIENTS: [&str; 5] = ["vncviewer", "remmina", "krdc", "gvncviewer", "vinagre"];
#[cfg(not(windows))]
const TRACE_TOOLS: [&str; 2] = ["traceroute", "tracepath"];

/// L'Explorateur ouvre les URL dans le navigateur par défaut et les chemins `\\hôte\partage`.
#[cfg(windows)]
const OPENER: &str = "explorer";
#[cfg(windows)]
const RDP_CLIENTS: [&str; 1] = ["mstsc"];
#[cfg(windows)]
const VNC_CLIENTS: [&str; 2] = ["vncviewer", "tvnviewer"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Interface d'administration d'un NAS reconnu (Synology DSM…).
    OpenNas,
    OpenWeb,
    OpenFiles,
    ListShares,
    Ssh,
    Rdp,
    Vnc,
    Ftp,
    WakeOnLan,
    Ping,
    /// Diagnostic : latence, pertes et coupures, dans sa propre fenêtre.
    Diagnose,
    /// Scan de ports TCP de l'appareil, dans sa propre fenêtre.
    PortScan,
    /// Encre ou toner et compteur de pages d'une imprimante, par SNMP.
    PrinterSupplies,
    Traceroute,
    Shutdown,
    Reboot,
}

/// Programme manquant pour une action, à indiquer à l'utilisateur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    XdgOpen,
    Smbclient,
    Ssh,
    Terminal,
    RdpClient,
    VncClient,
    Traceroute,
}

/// Famille de distribution, pour nommer les paquets à installer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Distro {
    Arch,
    Fedora,
    Debian,
    Windows,
    Other,
}

impl Distro {
    /// Lit `/etc/os-release` une fois.
    pub fn current() -> Self {
        if cfg!(windows) {
            return Self::Windows;
        }
        static CURRENT: OnceLock<Distro> = OnceLock::new();
        *CURRENT.get_or_init(|| {
            std::fs::read_to_string("/etc/os-release")
                .map(|text| Self::from_os_release(&text))
                .unwrap_or(Self::Other)
        })
    }

    /// `ID` puis `ID_LIKE` : CachyOS est « arch », Nobara « fedora », Ubuntu « debian ».
    pub fn from_os_release(text: &str) -> Self {
        let field = |key: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .map(|value| value.trim().trim_matches('"').to_ascii_lowercase())
                .unwrap_or_default()
        };
        let ids = format!("{} {}", field("ID"), field("ID_LIKE"));
        let has = |name: &str| ids.split_whitespace().any(|id| id == name);
        if has("arch") {
            Self::Arch
        } else if has("fedora") || has("rhel") {
            Self::Fedora
        } else if has("debian") || has("ubuntu") {
            Self::Debian
        } else {
            Self::Other
        }
    }
}

impl Missing {
    /// Paquets à installer sur cette machine.
    pub fn packages(self) -> &'static str {
        self.packages_for(Distro::current())
    }

    pub fn packages_for(self, distro: Distro) -> &'static str {
        match (self, distro) {
            (Self::XdgOpen, Distro::Windows) => "l'Explorateur Windows",
            (Self::Smbclient | Self::Traceroute, Distro::Windows) => "rien (intégré à NetScout)",
            (Self::Ssh, Distro::Windows) => {
                "le client OpenSSH (Paramètres › Système › Fonctionnalités facultatives)"
            }
            (Self::Terminal, Distro::Windows) => "Windows Terminal",
            (Self::RdpClient, Distro::Windows) => "la Connexion Bureau à distance (mstsc)",
            (Self::VncClient, Distro::Windows) => "TigerVNC ou TightVNC",
            (Self::XdgOpen, _) => "xdg-utils",
            (Self::Smbclient, Distro::Fedora) => "samba-client",
            (Self::Smbclient, _) => "smbclient",
            (Self::Ssh, Distro::Fedora) => "openssh-clients",
            (Self::Ssh, Distro::Debian) => "openssh-client",
            (Self::Ssh, _) => "openssh",
            (Self::Terminal, _) => "konsole",
            (Self::RdpClient, Distro::Debian) => "freerdp3-x11, remmina ou krdc",
            (Self::RdpClient, _) => "freerdp, remmina ou krdc",
            (Self::VncClient, Distro::Debian) => "tigervnc-viewer, remmina ou krdc",
            (Self::VncClient, _) => "tigervnc, remmina ou krdc",
            (Self::Traceroute, _) => "traceroute",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer {
    pub action: Action,
    /// `Some` : action pertinente mais impossible faute de programme.
    pub missing: Option<Missing>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ActionError {
    #[error("programme manquant : installez {}", .0.packages())]
    Missing(Missing),
    #[error("action impossible sur cet hôte")]
    NotApplicable,
    #[error("impossible de lancer {program} : {reason}")]
    Spawn { program: String, reason: String },
}

/// Sous Windows, un programme lancé depuis l'interface ne doit pas ouvrir de console vide :
/// `CREATE_NO_WINDOW`. Une console voulue (SSH) est ouverte par `start`, qui en crée une.
trait CreationFlags {
    fn creation_flags_if_windows(&mut self) -> &mut Self;
}

impl CreationFlags for tokio::process::Command {
    #[cfg(windows)]
    fn creation_flags_if_windows(&mut self) -> &mut Self {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        self.creation_flags(CREATE_NO_WINDOW)
    }

    #[cfg(not(windows))]
    fn creation_flags_if_windows(&mut self) -> &mut Self {
        self
    }
}

/// Commande prête à lancer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl Launch {
    fn new(program: &Path, args: Vec<String>) -> Self {
        Self {
            program: program.to_owned(),
            args,
        }
    }

    /// Lance le programme détaché ; une tâche le récupère à sa fin pour ne pas laisser de zombie.
    /// Doit être appelé depuis un runtime tokio.
    pub fn spawn(&self) -> Result<(), ActionError> {
        let mut child = tokio::process::Command::new(&self.program)
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags_if_windows()
            .spawn()
            .map_err(|error| ActionError::Spawn {
                program: self.program.display().to_string(),
                reason: error.to_string(),
            })?;
        let program = self.program.display().to_string();
        tokio::spawn(async move {
            match child.wait().await {
                Ok(status) if !status.success() => {
                    tracing::info!(%program, %status, "programme externe terminé en erreur");
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%program, %error, "attente du programme externe"),
            }
        });
        Ok(())
    }
}

/// Actions pertinentes pour l'hôte, dans l'ordre d'affichage. Une action dont le service n'est
/// pas ouvert n'est pas proposée ; une action dont le programme manque l'est, grisée.
pub fn offers(record: &HostRecord, tools: &Toolbox) -> Vec<Offer> {
    let has = |kind: ServiceKind| record.services.iter().any(|s| s.kind == Some(kind));
    let ssh_missing = || {
        if tools.program("ssh").is_none() {
            Some(Missing::Ssh)
        } else if tools.terminal().is_none() {
            Some(Missing::Terminal)
        } else {
            None
        }
    };
    let xdg = || tools.program(OPENER).is_none().then_some(Missing::XdgOpen);
    let mut offers = Vec::new();
    let mut offer = |action, missing| offers.push(Offer { action, missing });

    if nas::link(record).is_some() {
        offer(Action::OpenNas, xdg());
    }
    if web_url(record).is_some() {
        offer(Action::OpenWeb, xdg());
    }
    if has(ServiceKind::Smb) {
        offer(Action::OpenFiles, xdg());
        offer(Action::ListShares, shares_missing(tools));
    }
    if has(ServiceKind::Ssh) {
        offer(Action::Ssh, ssh_missing());
    }
    if has(ServiceKind::Rdp) {
        offer(
            Action::Rdp,
            tools
                .first_of(&RDP_CLIENTS)
                .is_none()
                .then_some(Missing::RdpClient),
        );
    }
    if has(ServiceKind::Vnc) {
        offer(
            Action::Vnc,
            tools
                .first_of(&VNC_CLIENTS)
                .is_none()
                .then_some(Missing::VncClient),
        );
    }
    if has(ServiceKind::Ftp) {
        offer(Action::Ftp, xdg());
    }
    if snmp::is_printer(record) {
        offer(Action::PrinterSupplies, None);
    }
    if record.mac.is_some() {
        offer(Action::WakeOnLan, None);
    }
    offer(Action::Ping, None);
    offer(Action::Diagnose, None);
    offer(Action::PortScan, None);
    offer(Action::Traceroute, traceroute_missing(tools));
    if has(ServiceKind::Ssh) {
        offer(Action::Reboot, ssh_missing());
        offer(Action::Shutdown, ssh_missing());
    }
    offers
}

/// Commande d'une action qui ouvre un programme externe. Ping, diagnostic, traceroute,
/// Wake-on-LAN et la liste des partages sont exécutés par NetScout lui-même : `NotApplicable`.
pub fn launch(action: Action, record: &HostRecord, tools: &Toolbox) -> Result<Launch, ActionError> {
    let ip = record.ip;
    match action {
        Action::OpenNas => {
            let link = nas::link(record).ok_or(ActionError::NotApplicable)?;
            open_url(tools, link.url)
        }
        Action::OpenWeb => {
            let url = web_url(record).ok_or(ActionError::NotApplicable)?;
            open_url(tools, url)
        }
        Action::OpenFiles => open_url(
            tools,
            share_location(ip, None).ok_or(ActionError::NotApplicable)?,
        ),
        Action::Ftp => open_url(tools, format!("ftp://{ip}/")),
        Action::Ssh => in_terminal(tools, ssh_command(ip, &[])),
        Action::Reboot => in_terminal(tools, ssh_command(ip, &["sudo", "shutdown", "-r", "now"])),
        Action::Shutdown => in_terminal(tools, ssh_command(ip, &["sudo", "shutdown", "-h", "now"])),
        Action::Rdp => {
            let (name, program) = tools
                .first_of(&RDP_CLIENTS)
                .ok_or(ActionError::Missing(Missing::RdpClient))?;
            let args = match name {
                "mstsc" => vec![format!("/v:{ip}")],
                "xfreerdp3" | "xfreerdp" => vec![format!("/v:{ip}"), "/dynamic-resolution".into()],
                "remmina" => vec!["-c".into(), format!("rdp://{ip}")],
                _ => vec![format!("rdp://{ip}")],
            };
            Ok(Launch::new(program, args))
        }
        Action::Vnc => {
            let port = record
                .services
                .iter()
                .find(|service| service.kind == Some(ServiceKind::Vnc))
                .map_or(5900, |service| service.port);
            let (name, program) = tools
                .first_of(&VNC_CLIENTS)
                .ok_or(ActionError::Missing(Missing::VncClient))?;
            let args = match name {
                // TigerVNC : « hôte::port » désigne un port, « hôte:n » un écran.
                "vncviewer" => vec![format!("{ip}::{port}")],
                "tvnviewer" => vec![format!("-host={ip}"), format!("-port={port}")],
                "remmina" => vec!["-c".into(), format!("vnc://{ip}:{port}")],
                _ => vec![format!("vnc://{ip}:{port}")],
            };
            Ok(Launch::new(program, args))
        }
        Action::ListShares
        | Action::WakeOnLan
        | Action::Ping
        | Action::Diagnose
        | Action::PortScan
        | Action::PrinterSupplies
        | Action::Traceroute => Err(ActionError::NotApplicable),
    }
}

/// Ouvre un partage précis dans le gestionnaire de fichiers. Le nom vient du réseau : sous
/// Linux il est encodé dans une URL `smb://`, sous Windows il est refusé s'il contient un
/// caractère qu'un vrai partage ne peut pas porter.
pub fn open_share(ip: Ipv4Addr, share: &str, tools: &Toolbox) -> Result<Launch, ActionError> {
    let location = share_location(ip, Some(share)).ok_or(ActionError::NotApplicable)?;
    open_url(tools, location)
}

/// Emplacement d'un partage, ou de la liste des partages, pour le gestionnaire de fichiers.
#[cfg(not(windows))]
fn share_location(ip: Ipv4Addr, share: Option<&str>) -> Option<String> {
    Some(match share {
        Some(share) => format!(
            "smb://{ip}/{}/",
            utf8_percent_encode(share, NON_ALPHANUMERIC)
        ),
        None => format!("smb://{ip}/"),
    })
}

#[cfg(windows)]
fn share_location(ip: Ipv4Addr, share: Option<&str>) -> Option<String> {
    const FORBIDDEN: &[char] = &['\\', '/', ':', '*', '?', '"', '<', '>', '|', ','];
    match share {
        None => Some(format!(r"\\{ip}\")),
        Some(share)
            if share.is_empty()
                || share.contains(FORBIDDEN)
                || share.contains(char::is_control) =>
        {
            None
        }
        Some(share) => Some(format!(r"\\{ip}\{share}")),
    }
}

/// Liste des partages : `smbclient` sous Linux, l'API Windows sinon.
#[cfg(not(windows))]
fn shares_missing(tools: &Toolbox) -> Option<Missing> {
    tools
        .program("smbclient")
        .is_none()
        .then_some(Missing::Smbclient)
}

#[cfg(windows)]
fn shares_missing(_tools: &Toolbox) -> Option<Missing> {
    None
}

/// Traceroute : `traceroute` ou `tracepath` sous Linux, fait par NetScout sous Windows.
#[cfg(not(windows))]
fn traceroute_missing(tools: &Toolbox) -> Option<Missing> {
    tools
        .first_of(&TRACE_TOOLS)
        .is_none()
        .then_some(Missing::Traceroute)
}

#[cfg(windows)]
fn traceroute_missing(_tools: &Toolbox) -> Option<Missing> {
    None
}

/// URL web de l'hôte : HTTPS de préférence, sur le port standard si possible.
pub fn web_url(record: &HostRecord) -> Option<String> {
    let open = |port: u16| record.services.iter().any(|service| service.port == port);
    let ip = record.ip;
    [
        (443, "https"),
        (80, "http"),
        (8443, "https"),
        (8080, "http"),
        (8000, "http"),
        (8081, "http"),
    ]
    .into_iter()
    .find(|&(port, _)| open(port))
    .map(|(port, scheme)| match port {
        443 | 80 => format!("{scheme}://{ip}/"),
        _ => format!("{scheme}://{ip}:{port}/"),
    })
    .or_else(|| {
        record
            .services
            .iter()
            .find(|service| matches!(service.kind, Some(ServiceKind::Http | ServiceKind::Https)))
            .map(|service| {
                let scheme = if service.kind == Some(ServiceKind::Https) {
                    "https"
                } else {
                    "http"
                };
                format!("{scheme}://{ip}:{}/", service.port)
            })
    })
}

fn open_url(tools: &Toolbox, url: String) -> Result<Launch, ActionError> {
    let program = tools
        .program(OPENER)
        .ok_or(ActionError::Missing(Missing::XdgOpen))?;
    Ok(Launch::new(program, vec![url]))
}

/// `-t` : un terminal pour que `sudo` puisse demander le mot de passe. L'utilisateur distant
/// vient de `~/.ssh/config`, à défaut c'est l'utilisateur local.
fn ssh_command(ip: Ipv4Addr, remote: &[&str]) -> Vec<String> {
    let mut command = vec!["ssh".to_owned()];
    if !remote.is_empty() {
        command.push("-t".to_owned());
    }
    command.push(ip.to_string());
    command.extend(remote.iter().map(|arg| (*arg).to_owned()));
    command
}

fn in_terminal(tools: &Toolbox, mut command: Vec<String>) -> Result<Launch, ActionError> {
    let ssh = tools
        .program("ssh")
        .ok_or(ActionError::Missing(Missing::Ssh))?;
    let terminal = tools
        .terminal()
        .ok_or(ActionError::Missing(Missing::Terminal))?;
    command[0] = ssh.display().to_string();
    Ok(Launch::new(&terminal.program, terminal.wrap(command)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Detection;
    #[cfg(not(windows))]
    use crate::mac::MacAddr;
    use crate::services::Service;
    use crate::tools::{Terminal, TerminalStyle};

    fn host(ports: &[u16]) -> HostRecord {
        let mut record = HostRecord::online(Ipv4Addr::new(10, 0, 0, 5), Detection::Icmp, None);
        record.services = ports.iter().copied().map(Service::new).collect();
        record
    }

    #[cfg(not(windows))]
    fn konsole() -> Option<Terminal> {
        Some(Terminal {
            program: PathBuf::from("/usr/bin/konsole"),
            style: TerminalStyle::DashE,
        })
    }

    #[cfg(not(windows))]
    fn full_tools() -> Toolbox {
        Toolbox::with(
            &[
                "xdg-open",
                "smbclient",
                "ssh",
                "tracepath",
                "remmina",
                "vncviewer",
            ],
            konsole(),
        )
    }

    fn actions(offers: &[Offer]) -> Vec<Action> {
        offers.iter().map(|offer| offer.action).collect()
    }

    #[cfg(not(windows))]
    #[test]
    fn offers_follow_open_services() {
        let offers = offers(&host(&[22, 445, 443]), &full_tools());
        assert_eq!(
            actions(&offers),
            [
                Action::OpenWeb,
                Action::OpenFiles,
                Action::ListShares,
                Action::Ssh,
                Action::Ping,
                Action::Diagnose,
                Action::PortScan,
                Action::Traceroute,
                Action::Reboot,
                Action::Shutdown,
            ]
        );
        assert!(offers.iter().all(|offer| offer.missing.is_none()));
    }

    #[cfg(not(windows))]
    #[test]
    fn bare_host_gets_ping_traceroute_and_wol_with_mac() {
        let mut record = host(&[]);
        assert_eq!(
            actions(&offers(&record, &full_tools())),
            [
                Action::Ping,
                Action::Diagnose,
                Action::PortScan,
                Action::Traceroute
            ]
        );
        record.mac = Some(MacAddr::new([0, 1, 2, 3, 4, 5]));
        assert!(actions(&offers(&record, &full_tools())).contains(&Action::WakeOnLan));
    }

    #[cfg(not(windows))]
    #[test]
    fn printers_offer_their_supplies() {
        assert!(!actions(&offers(&host(&[80]), &full_tools())).contains(&Action::PrinterSupplies));
        assert!(
            actions(&offers(&host(&[80, 9100]), &full_tools())).contains(&Action::PrinterSupplies)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn missing_programs_are_reported() {
        let tools = Toolbox::with(&["ssh"], None);
        let offers = offers(&host(&[22, 445, 3389]), &tools);
        let missing = |action| {
            offers
                .iter()
                .find(|offer| offer.action == action)
                .unwrap()
                .missing
        };
        assert_eq!(missing(Action::Ssh), Some(Missing::Terminal));
        assert_eq!(missing(Action::ListShares), Some(Missing::Smbclient));
        assert_eq!(missing(Action::Rdp), Some(Missing::RdpClient));
        assert_eq!(missing(Action::Traceroute), Some(Missing::Traceroute));
        assert_eq!(missing(Action::Ping), None);
    }

    #[test]
    fn web_url_prefers_https_and_keeps_odd_ports() {
        assert_eq!(
            web_url(&host(&[80, 443])).as_deref(),
            Some("https://10.0.0.5/")
        );
        assert_eq!(web_url(&host(&[80])).as_deref(), Some("http://10.0.0.5/"));
        assert_eq!(
            web_url(&host(&[8080])).as_deref(),
            Some("http://10.0.0.5:8080/")
        );
        assert_eq!(web_url(&host(&[22])), None);
    }

    // Commandes Linux (terminal, `ssh`, `/bin/echo`) ; Windows a les siennes.
    #[cfg(unix)]
    #[test]
    fn ssh_runs_in_terminal() {
        let launch = launch(Action::Ssh, &host(&[22]), &full_tools()).unwrap();
        assert_eq!(launch.program, PathBuf::from("/usr/bin/konsole"));
        assert_eq!(launch.args, ["-e", "/usr/bin/ssh", "10.0.0.5"]);
    }

    // Commandes Linux (terminal, `ssh`, `/bin/echo`) ; Windows a les siennes.
    #[cfg(unix)]
    #[test]
    fn shutdown_uses_sudo_over_ssh() {
        let launch = launch(Action::Shutdown, &host(&[22]), &full_tools()).unwrap();
        assert_eq!(
            launch.args,
            [
                "-e",
                "/usr/bin/ssh",
                "-t",
                "10.0.0.5",
                "sudo",
                "shutdown",
                "-h",
                "now"
            ]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn clients_get_their_own_syntax() {
        let rdp = launch(Action::Rdp, &host(&[3389]), &full_tools()).unwrap();
        assert_eq!(rdp.args, ["-c", "rdp://10.0.0.5"]);
        let vnc = launch(Action::Vnc, &host(&[5901]), &full_tools()).unwrap();
        assert_eq!(vnc.args, ["10.0.0.5::5901"]);
        let files = launch(Action::OpenFiles, &host(&[445]), &full_tools()).unwrap();
        assert_eq!(files.args, ["smb://10.0.0.5/"]);
        assert_eq!(
            launch(Action::Ping, &host(&[]), &full_tools()),
            Err(ActionError::NotApplicable)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn share_names_are_encoded() {
        let launch = open_share(
            Ipv4Addr::new(10, 0, 0, 5),
            "Mes docs/../x;rm",
            &full_tools(),
        )
        .unwrap();
        assert_eq!(
            launch.args,
            ["smb://10.0.0.5/Mes%20docs%2F%2E%2E%2Fx%3Brm/"]
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn missing_xdg_open_is_an_error() {
        let tools = Toolbox::with(&[], None);
        assert_eq!(
            launch(Action::OpenFiles, &host(&[445]), &tools),
            Err(ActionError::Missing(Missing::XdgOpen))
        );
    }

    #[tokio::test]
    async fn spawn_reports_missing_program() {
        // Un programme présent sur chaque système : /bin/true n'existe pas sous Windows.
        let present = if cfg!(windows) {
            std::path::PathBuf::from(
                std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
            )
            .join("System32")
            .join("whoami.exe")
        } else {
            std::path::PathBuf::from("/bin/true")
        };
        let launch = Launch::new(&present, vec![]);
        assert!(launch.spawn().is_ok());
        let missing = Launch::new(Path::new("/nonexistent/prog"), vec![]);
        assert!(matches!(missing.spawn(), Err(ActionError::Spawn { .. })));
    }

    #[test]
    fn distro_comes_from_os_release() {
        let cachyos = "NAME=\"CachyOS Linux\"\nID=cachyos\nID_LIKE=arch\n";
        assert_eq!(Distro::from_os_release(cachyos), Distro::Arch);
        let fedora = "NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n";
        assert_eq!(Distro::from_os_release(fedora), Distro::Fedora);
        let ubuntu = "ID=ubuntu\nID_LIKE=debian\n";
        assert_eq!(Distro::from_os_release(ubuntu), Distro::Debian);
        assert_eq!(Distro::from_os_release(""), Distro::Other);
    }

    #[test]
    fn package_names_follow_the_distro() {
        assert_eq!(
            Missing::Smbclient.packages_for(Distro::Fedora),
            "samba-client"
        );
        assert_eq!(Missing::Smbclient.packages_for(Distro::Arch), "smbclient");
        assert_eq!(Missing::Ssh.packages_for(Distro::Fedora), "openssh-clients");
        assert_eq!(Missing::Ssh.packages_for(Distro::Arch), "openssh");
    }

    #[cfg(windows)]
    fn windows_tools(terminal: TerminalStyle) -> Toolbox {
        Toolbox::with(
            &["explorer", "mstsc", "ssh", "tvnviewer"],
            Some(Terminal {
                program: PathBuf::from("cmd"),
                style: terminal,
            }),
        )
    }

    #[cfg(windows)]
    #[test]
    fn windows_offers_need_no_extra_program() {
        let offers = offers(
            &host(&[22, 445, 3389]),
            &windows_tools(TerminalStyle::Direct),
        );
        assert!(offers.iter().all(|offer| offer.missing.is_none()));
        assert!(actions(&offers).contains(&Action::ListShares));
        assert!(actions(&offers).contains(&Action::Traceroute));
    }

    #[cfg(windows)]
    #[test]
    fn windows_commands() {
        let tools = windows_tools(TerminalStyle::CmdStart);
        let files = launch(Action::OpenFiles, &host(&[445]), &tools).unwrap();
        assert_eq!(files.args, [r"\\10.0.0.5\"]);
        let rdp = launch(Action::Rdp, &host(&[3389]), &tools).unwrap();
        assert_eq!(rdp.args, ["/v:10.0.0.5"]);
        let vnc = launch(Action::Vnc, &host(&[5900]), &tools).unwrap();
        assert_eq!(vnc.args, ["-host=10.0.0.5", "-port=5900"]);
        let ssh = launch(Action::Ssh, &host(&[22]), &tools).unwrap();
        assert_eq!(ssh.args[..5], ["/c", "start", "NetScout SSH", "cmd", "/k"]);
        assert_eq!(ssh.args.last().map(String::as_str), Some("10.0.0.5"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_share_names_are_checked() {
        let tools = windows_tools(TerminalStyle::Direct);
        let ip = Ipv4Addr::new(10, 0, 0, 5);
        assert_eq!(
            open_share(ip, "Photos", &tools).unwrap().args,
            [r"\\10.0.0.5\Photos"]
        );
        assert_eq!(
            open_share(ip, r"..\x", &tools),
            Err(ActionError::NotApplicable)
        );
        assert_eq!(
            open_share(ip, "a,b", &tools),
            Err(ActionError::NotApplicable)
        );
    }

    #[test]
    fn windows_package_hints() {
        assert_eq!(
            Missing::VncClient.packages_for(Distro::Windows),
            "TigerVNC ou TightVNC"
        );
        assert!(
            Missing::Ssh
                .packages_for(Distro::Windows)
                .contains("OpenSSH")
        );
    }
}
