//! Mode ARP : balayage du réseau local.
//!
//! Sous Linux, par `netscout-arp-helper`, seul binaire à porter `cap_net_raw` ; sans lui, ou
//! sans le privilège, le scan continue sans ARP. Sous Windows, `SendARP` d'IP Helper le fait
//! sans privilège : le mode est toujours disponible.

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
#[cfg(not(windows))]
const CHECK_TIMEOUT: Duration = Duration::from_secs(3);
/// Emplacements des paquets de distribution, après le dossier du binaire courant.
const SYSTEM_DIRS: [&str; 2] = ["/usr/lib/netscout", "/usr/libexec/netscout"];

/// État du mode ARP sur cette machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArpStatus {
    Ready(PathBuf),
    /// Windows : `SendARP`, sans helper ni privilège.
    Native,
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
            Self::Native => "Mode ARP actif (intégré à Windows).".to_owned(),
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

/// Sous Windows, `SendARP` n'exige aucun privilège.
#[cfg(windows)]
pub async fn detect() -> ArpStatus {
    ArpStatus::Native
}

/// Balayeur du système pour cet état, s'il permet le mode ARP.
#[cfg(windows)]
pub fn system_sweeper(status: &ArpStatus) -> Option<SendArpSweeper> {
    (*status == ArpStatus::Native).then_some(SendArpSweeper)
}

#[cfg(not(windows))]
pub fn system_sweeper(status: &ArpStatus) -> Option<HelperSweeper> {
    status
        .helper()
        .map(|path| HelperSweeper::new(path.to_owned()))
}

/// Vérifie que le helper peut ouvrir une socket brute (`--check`), sans rien envoyer.
#[cfg(not(windows))]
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
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            ArpStatus::Failed(
                path,
                "le système refuse d'accorder CAP_NET_RAW au helper (conteneur ou no_new_privs)"
                    .to_owned(),
            )
        }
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

/// Dernière ligne d'un balayage du helper qui tranche : ses adresses muettes sont vides.
const SETTLED_LINE: &str = r#"{"settled":true}"#;

/// Une ligne de sortie du helper.
pub fn parse_line(line: &str) -> Option<ArpReply> {
    let line: HelperLine = serde_json::from_str(line).ok()?;
    Some(ArpReply {
        ip: line.ip,
        mac: line.mac,
        rtt: Duration::from_micros(line.rtt_us),
    })
}

/// Balayage ARP, remplaçable dans les tests. Rend les balayages qui ont tranché : une adresse
/// muette de ceux-là n'est pas sur le lien. Un balayage en échec, annulé, ou qui doute encore
/// parce que trop de requêtes se perdent n'y est pas : les sondes ping et TCP décident.
pub trait LinkSweeper: Send + Sync + 'static {
    fn sweep(
        &self,
        jobs: Vec<SweepJob>,
        timeout: Duration,
        replies: mpsc::Sender<ArpReply>,
        cancel: CancellationToken,
    ) -> impl Future<Output = Vec<SweepJob>> + Send;
}

/// Balayage partagé entre les passages de la surveillance.
impl<T: LinkSweeper> LinkSweeper for std::sync::Arc<T> {
    fn sweep(
        &self,
        jobs: Vec<SweepJob>,
        timeout: Duration,
        replies: mpsc::Sender<ArpReply>,
        cancel: CancellationToken,
    ) -> impl Future<Output = Vec<SweepJob>> + Send {
        (**self).sweep(jobs, timeout, replies, cancel)
    }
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
    ) -> Vec<SweepJob> {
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
            runs.spawn(async move {
                let settled = run_helper(command, &job.interface, replies, cancel).await;
                settled.then_some(job)
            });
        }
        let mut settled = Vec::new();
        while let Some(joined) = runs.join_next().await {
            settled.extend(joined.ok().flatten());
        }
        settled
    }
}

/// `true` si le helper a tranché (sa dernière ligne, `{"settled":true}`) et s'est terminé sans
/// erreur. Sans cette ligne, la perte de requêtes qu'il a mesurée laissait un doute.
async fn run_helper(
    mut command: tokio::process::Command,
    interface: &str,
    replies: mpsc::Sender<ArpReply>,
    cancel: CancellationToken,
) -> bool {
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            tracing::warn!(%error, interface, "lancement du helper ARP");
            return false;
        }
    };
    let Some(stdout) = child.stdout.take() else {
        return false;
    };
    let mut lines = BufReader::new(stdout).lines();
    let mut settled = false;
    loop {
        let line = tokio::select! {
            () = cancel.cancelled() => return false,
            line = lines.next_line() => line,
        };
        match line {
            Ok(Some(line)) => {
                settled = line == SETTLED_LINE;
                if let Some(reply) = parse_line(&line)
                    && replies.send(reply).await.is_err()
                {
                    return false;
                }
            }
            Ok(None) => break,
            Err(error) => {
                tracing::warn!(%error, interface, "sortie du helper ARP");
                return false;
            }
        }
    }
    match child.wait_with_output().await {
        Ok(output) if output.status.success() => settled,
        Ok(output) => {
            let error = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(interface, status = %output.status, error = %error.trim(), "helper ARP en échec");
            false
        }
        Err(error) => {
            tracing::warn!(%error, interface, "attente du helper ARP");
            false
        }
    }
}

#[cfg(windows)]
pub use send_arp::SendArpSweeper;

#[cfg(windows)]
mod send_arp {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::sync::{Semaphore, mpsc};
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

    use super::{ArpReply, LinkSweeper, SweepJob};
    use crate::mac::MacAddr;

    /// Requêtes `SendARP` simultanées : chacune bloque un thread de tokio jusqu'à trois
    /// secondes quand l'adresse est muette. Avec les échos ICMP (192), on reste loin des 512
    /// threads bloquants, pour que la table des voisins puisse toujours être lue.
    const PARALLEL: usize = 96;

    /// Une requête `SendARP` par adresse, en parallèle sur des threads bloquants. Il ne tranche
    /// jamais : Windows refait ses requêtes sans dire combien se sont perdues, alors une adresse
    /// muette reste aux sondes ping et TCP.
    pub struct SendArpSweeper;

    impl LinkSweeper for SendArpSweeper {
        async fn sweep(
            &self,
            jobs: Vec<SweepJob>,
            _timeout: Duration,
            replies: mpsc::Sender<ArpReply>,
            cancel: CancellationToken,
        ) -> Vec<SweepJob> {
            let slots = Arc::new(Semaphore::new(PARALLEL));
            let mut requests = JoinSet::new();
            let targets = jobs
                .into_iter()
                .flat_map(|job| job.ranges)
                .flat_map(|(start, end)| (u32::from(start)..=u32::from(end)).map(Ipv4Addr::from));
            for ip in targets {
                let permit = tokio::select! {
                    () = cancel.cancelled() => return Vec::new(),
                    permit = Arc::clone(&slots).acquire_owned() => permit,
                };
                let Ok(permit) = permit else {
                    return Vec::new();
                };
                while requests.try_join_next().is_some() {}
                let replies = replies.clone();
                requests.spawn(async move {
                    let answer = tokio::task::spawn_blocking(move || resolve(ip)).await;
                    drop(permit);
                    if let Ok(Some(reply)) = answer {
                        let _ = replies.send(reply).await;
                    }
                });
            }
            tokio::select! {
                () = cancel.cancelled() => {}
                () = async { while requests.join_next().await.is_some() {} } => {}
            }
            Vec::new()
        }
    }

    /// Bloque le thread : à lancer avec `spawn_blocking`.
    fn resolve(ip: Ipv4Addr) -> Option<ArpReply> {
        let mut buffer = [0u32; 2];
        let mut length: u32 = 6;
        let started = Instant::now();
        // SAFETY: `buffer` offre 8 octets pour une adresse de 6 ; `length` indique sa taille
        // utile. L'adresse est en ordre réseau ; 0 laisse Windows choisir l'interface.
        let status = unsafe {
            SendARP(
                u32::from(ip).to_be(),
                0,
                buffer.as_mut_ptr().cast(),
                &raw mut length,
            )
        };
        if status != NO_ERROR || length < 6 {
            return None;
        }
        let rtt = started.elapsed();
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        let mac = MacAddr::from_slice(bytes.get(..6)?)?;
        (!mac.is_zero()).then_some(ArpReply { ip, mac, rtt })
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
    ) -> Vec<SweepJob> {
        Vec::new()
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

    /// Faux helper : un script qui répond pour 10.0.0.2, avec ou sans `{"settled":true}`.
    #[cfg(unix)]
    async fn sweep_with(script: &str) -> (Vec<SweepJob>, Vec<ArpReply>) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(HELPER_NAME);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let job = SweepJob {
            interface: "eth0".into(),
            ranges: vec![(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 254))],
        };
        let (tx, mut rx) = mpsc::channel(8);
        let settled = HelperSweeper::new(path)
            .sweep(
                vec![job],
                Duration::from_millis(100),
                tx,
                CancellationToken::new(),
            )
            .await;
        let mut replies = Vec::new();
        while let Ok(reply) = rx.try_recv() {
            replies.push(reply);
        }
        (settled, replies)
    }

    /// Recette : la 0.6.1 tenait pour vides les adresses muettes de tout balayage terminé, même
    /// quand le helper avait vu se perdre une requête sur deux. Seul `{"settled":true}` tranche.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_settled_helper_run_settles() {
        let reply = r#"echo '{"ip":"10.0.0.2","mac":"aa:bb:cc:00:00:02","rtt_us":5}'"#;
        let (settled, replies) = sweep_with(&format!("#!/bin/sh\n{reply}\n")).await;
        assert!(settled.is_empty());
        assert_eq!(replies.len(), 1);
        let script = format!("#!/bin/sh\n{reply}\necho '{SETTLED_LINE}'\n");
        let (settled, replies) = sweep_with(&script).await;
        assert_eq!(settled.len(), 1);
        assert_eq!(replies.len(), 1);
        let failed = format!("#!/bin/sh\n{reply}\necho '{SETTLED_LINE}'\nexit 1\n");
        assert!(sweep_with(&failed).await.0.is_empty());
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
