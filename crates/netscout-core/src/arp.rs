//! Mode ARP : balayage du réseau local par `netscout-arp-helper`, seul binaire à porter
//! `cap_net_raw`. Sans lui, ou sans le privilège, le scan continue sans ARP.

use std::future::Future;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::iface::{InterfaceKind, NetInterface};
use crate::mac::MacAddr;
use crate::range::TargetSet;

pub const HELPER_NAME: &str = "netscout-arp-helper";
/// Le helper refuse au-delà ; on n'essaie même pas.
const MAX_SWEEP: u64 = 65_536;
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// Emplacements des paquets de distribution, après le dossier du binaire courant.
const SYSTEM_DIRS: [&str; 2] = ["/usr/lib/netscout", "/usr/libexec/netscout"];

/// État du mode ARP sur cette machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArpStatus {
    Ready(PathBuf),
    /// Helper installé mais sans `cap_net_raw`.
    NoPermission(PathBuf),
    Missing,
    Failed(PathBuf, String),
}

impl ArpStatus {
    pub fn helper(&self) -> Option<&Path> {
        match self {
            Self::Ready(path) => Some(path),
            _ => None,
        }
    }

    /// Phrase pour l'utilisateur.
    pub fn describe(&self) -> String {
        match self {
            Self::Ready(_) => "Mode ARP actif.".to_owned(),
            Self::NoPermission(path) => format!(
                "Fonction ARP désactivée : lancez `{}`",
                setcap_command(path)
            ),
            Self::Missing => format!("Fonction ARP désactivée : {HELPER_NAME} introuvable."),
            Self::Failed(_, error) => format!("Fonction ARP désactivée : {error}"),
        }
    }
}

/// Commande à donner à l'utilisateur pour activer le mode ARP.
pub fn setcap_command(helper: &Path) -> String {
    format!("sudo setcap cap_net_raw+ep {}", helper.display())
}

/// Cherche le helper à côté du binaire courant, puis dans les dossiers système, puis le `PATH`.
pub fn locate_helper() -> Option<PathBuf> {
    let beside = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join(HELPER_NAME)));
    // Les exemples et tests de cargo vivent un dossier plus bas que les binaires.
    let above = std::env::current_exe().ok().and_then(|exe| {
        exe.parent()
            .and_then(Path::parent)
            .map(|dir| dir.join(HELPER_NAME))
    });
    beside
        .into_iter()
        .chain(above)
        .chain(
            SYSTEM_DIRS
                .iter()
                .map(|dir| Path::new(dir).join(HELPER_NAME)),
        )
        .find(|path| path.is_file())
        .or_else(|| which::which(HELPER_NAME).ok())
}

/// Vérifie que le helper peut ouvrir une socket brute (`--check`), sans rien envoyer.
pub async fn detect() -> ArpStatus {
    let Some(path) = locate_helper() else {
        return ArpStatus::Missing;
    };
    let output = tokio::process::Command::new(&path)
        .arg("--check")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(CHECK_TIMEOUT, output).await {
        Ok(Ok(output)) => match String::from_utf8_lossy(&output.stdout).trim() {
            "ok" => ArpStatus::Ready(path),
            "no-permission" => ArpStatus::NoPermission(path),
            other => ArpStatus::Failed(path, other.to_owned()),
        },
        // Le noyau refuse d'exécuter un binaire à capacité qu'il ne peut pas accorder : conteneur,
        // service avec `NoNewPrivileges`. `setcap` n'y changerait rien.
        Ok(Err(error)) if error.raw_os_error() == Some(libc::EPERM) => ArpStatus::Failed(
            path,
            "le système refuse d'accorder CAP_NET_RAW au helper (conteneur ou no_new_privs)"
                .to_owned(),
        ),
        Ok(Err(error)) => ArpStatus::Failed(path, error.to_string()),
        Err(_) => ArpStatus::Failed(path, "le helper ne répond pas".to_owned()),
    }
}

/// Balayage d'une interface : les cibles qui sont sur l'un de ses réseaux.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepJob {
    pub interface: String,
    pub ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
}

/// Répartit les cibles entre les interfaces Ethernet et Wi-Fi qui les portent. Une cible hors de
/// tout réseau local n'a pas d'ARP : seules les sondes ICMP et TCP la verront.
pub fn plan(targets: &TargetSet, interfaces: &[NetInterface]) -> Vec<SweepJob> {
    let mut jobs: Vec<SweepJob> = Vec::new();
    for interface in interfaces {
        if !interface.is_up || interface.kind == InterfaceKind::Loopback || interface.mac.is_none()
        {
            continue;
        }
        for network in &interface.networks {
            if network.prefix_len() > 30 {
                continue;
            }
            let first = Ipv4Addr::from(u32::from(network.network()) + 1);
            let last = Ipv4Addr::from(u32::from(network.broadcast()) - 1);
            let ranges = targets.intersect(first, last);
            if ranges.is_empty() {
                continue;
            }
            match jobs.iter_mut().find(|job| job.interface == interface.name) {
                Some(job) => job.ranges.extend(ranges),
                None => jobs.push(SweepJob {
                    interface: interface.name.clone(),
                    ranges,
                }),
            }
        }
    }
    jobs.retain(|job| {
        let count: u64 = job
            .ranges
            .iter()
            .map(|(start, end)| u64::from(u32::from(*end) - u32::from(*start)) + 1)
            .sum();
        count <= MAX_SWEEP
    });
    jobs
}

/// Réponse ARP : l'hôte est sur le lien, voici sa MAC.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ArpReply {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub rtt: Duration,
}

#[derive(Deserialize)]
struct HelperLine {
    ip: Ipv4Addr,
    mac: MacAddr,
    rtt_us: u64,
}

/// Une ligne de sortie du helper.
pub fn parse_line(line: &str) -> Option<ArpReply> {
    let line: HelperLine = serde_json::from_str(line).ok()?;
    Some(ArpReply {
        ip: line.ip,
        mac: line.mac,
        rtt: Duration::from_micros(line.rtt_us),
    })
}

/// Balayage ARP, remplaçable dans les tests.
pub trait LinkSweeper: Send + Sync + 'static {
    fn sweep(
        &self,
        jobs: Vec<SweepJob>,
        timeout: Duration,
        replies: mpsc::Sender<ArpReply>,
        cancel: CancellationToken,
    ) -> impl Future<Output = ()> + Send;
}

/// Lance un helper par interface ; annuler les tue.
pub struct HelperSweeper {
    path: PathBuf,
}

impl HelperSweeper {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl LinkSweeper for HelperSweeper {
    async fn sweep(
        &self,
        jobs: Vec<SweepJob>,
        timeout: Duration,
        replies: mpsc::Sender<ArpReply>,
        cancel: CancellationToken,
    ) {
        let mut runs = JoinSet::new();
        for job in jobs {
            let mut command = tokio::process::Command::new(&self.path);
            command
                .arg("--interface")
                .arg(&job.interface)
                .arg("--timeout-ms")
                .arg(timeout.as_millis().to_string())
                .args(
                    job.ranges
                        .iter()
                        .map(|(start, end)| format!("{start}-{end}")),
                )
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            tracing::debug!(interface = %job.interface, ranges = job.ranges.len(), "balayage ARP");
            let replies = replies.clone();
            let cancel = cancel.clone();
            runs.spawn(async move { run_helper(command, &job.interface, replies, cancel).await });
        }
        while runs.join_next().await.is_some() {}
    }
}

async fn run_helper(
    mut command: tokio::process::Command,
    interface: &str,
    replies: mpsc::Sender<ArpReply>,
    cancel: CancellationToken,
) {
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(%error, interface, "lancement du helper ARP");
            return;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        return;
    };
    let mut lines = BufReader::new(stdout).lines();
    loop {
        let line = tokio::select! {
            () = cancel.cancelled() => return,
            line = lines.next_line() => line,
        };
        match line {
            Ok(Some(line)) => {
                if let Some(reply) = parse_line(&line)
                    && replies.send(reply).await.is_err()
                {
                    return;
                }
            }
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(%error, interface, "sortie du helper ARP");
                break;
            }
        }
    }
    match child.wait_with_output().await {
        Ok(output) if !output.status.success() => {
            let error = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(interface, status = %output.status, error = %error.trim(), "helper ARP en échec");
        }
        Ok(_) => {}
        Err(error) => tracing::warn!(%error, interface, "attente du helper ARP"),
    }
}

/// Absence de mode ARP, pour `LinkLayer::neighbors_only`.
pub struct NoArp;

impl LinkSweeper for NoArp {
    async fn sweep(
        &self,
        _jobs: Vec<SweepJob>,
        _timeout: Duration,
        _replies: mpsc::Sender<ArpReply>,
        _cancel: CancellationToken,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interface(name: &str, network: &str, kind: InterfaceKind) -> NetInterface {
        NetInterface {
            name: name.into(),
            index: 2,
            kind,
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 1])),
            networks: vec![network.parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: false,
        }
    }

    #[test]
    fn plan_keeps_only_local_targets() {
        let interfaces = [
            interface("lo", "127.0.0.1/8", InterfaceKind::Loopback),
            interface("enp6s0", "192.168.1.73/24", InterfaceKind::Ethernet),
            interface("docker0", "172.17.0.1/16", InterfaceKind::Virtual),
        ];
        let targets = TargetSet::parse("192.168.1.0/24, 8.8.8.8, 127.0.0.1").unwrap();
        let jobs = plan(&targets, &interfaces);
        assert_eq!(
            jobs,
            [SweepJob {
                interface: "enp6s0".into(),
                ranges: vec![(
                    Ipv4Addr::new(192, 168, 1, 1),
                    Ipv4Addr::new(192, 168, 1, 254)
                )],
            }]
        );
    }

    #[test]
    fn plan_skips_huge_and_macless_interfaces() {
        let mut vpn = interface("wg0", "10.8.0.2/24", InterfaceKind::Virtual);
        vpn.mac = None;
        let wide = interface("eth1", "10.0.0.1/8", InterfaceKind::Ethernet);
        let targets = TargetSet::parse("10.8.0.0/24, 10.0.0.0/8").unwrap();
        assert!(plan(&targets, &[vpn, wide]).is_empty());
    }

    #[test]
    fn parses_helper_output() {
        let reply =
            parse_line(r#"{"ip":"10.99.0.2","mac":"6a:7f:d6:9e:76:2c","rtt_us":412}"#).unwrap();
        assert_eq!(reply.ip, Ipv4Addr::new(10, 99, 0, 2));
        assert_eq!(reply.mac.to_string(), "6A:7F:D6:9E:76:2C");
        assert_eq!(reply.rtt, Duration::from_micros(412));
        assert!(parse_line("bruit").is_none());
    }

    #[test]
    fn status_explains_how_to_enable() {
        let status =
            ArpStatus::NoPermission(PathBuf::from("/usr/lib/netscout/netscout-arp-helper"));
        assert_eq!(
            status.describe(),
            "Fonction ARP désactivée : lancez `sudo setcap cap_net_raw+ep /usr/lib/netscout/netscout-arp-helper`"
        );
        assert!(status.helper().is_none());
    }
}
