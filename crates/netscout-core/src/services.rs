//! Détection des services par connexion TCP sur une liste de ports.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Ports testés par défaut : partage de fichiers, accès à distance, web, impression et
/// interfaces des NAS (Synology 5000/5001, Ugreen 9443/9999).
pub const DEFAULT_SERVICE_PORTS: [u16; 18] = [
    21, 22, 80, 139, 443, 445, 515, 548, 631, 3389, 5000, 5001, 5900, 8080, 8443, 9100, 9443, 9999,
];

/// Liste par défaut d'avant les ports des NAS : remplacée à la lecture des réglages, pour
/// qu'un utilisateur qui n'y a pas touché profite des nouveaux ports.
pub const PREVIOUS_DEFAULT_SERVICE_PORTS: [u16; 14] = [
    21, 22, 80, 139, 443, 445, 515, 548, 631, 3389, 5900, 8080, 8443, 9100,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    Ftp,
    Ssh,
    Http,
    Https,
    Smb,
    Afp,
    Rdp,
    Vnc,
    /// Impression IPP (CUPS, imprimantes réseau).
    Ipp,
    /// Impression LPD.
    Lpd,
    /// Impression brute, « JetDirect ».
    RawPrint,
}

impl ServiceKind {
    pub fn from_port(port: u16) -> Option<Self> {
        Some(match port {
            21 => Self::Ftp,
            22 => Self::Ssh,
            80 | 8000 | 8080 | 8081 => Self::Http,
            443 | 8443 => Self::Https,
            139 | 445 => Self::Smb,
            548 => Self::Afp,
            3389 => Self::Rdp,
            5900..=5909 => Self::Vnc,
            631 => Self::Ipp,
            515 => Self::Lpd,
            9100 => Self::RawPrint,
            _ => return None,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ftp => "FTP",
            Self::Ssh => "SSH",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Smb => "SMB",
            Self::Afp => "AFP",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
            Self::Ipp => "IPP",
            Self::Lpd => "LPD",
            Self::RawPrint => "JetDirect",
        }
    }

    pub fn is_printing(self) -> bool {
        matches!(self, Self::Ipp | Self::Lpd | Self::RawPrint)
    }
}

/// Port ouvert, avec le service qu'il porte habituellement s'il est connu.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub port: u16,
    pub kind: Option<ServiceKind>,
}

impl Service {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            kind: ServiceKind::from_port(port),
        }
    }
}

/// Un service d'impression répond, sans accès SSH ni bureau à distance : une imprimante, plutôt
/// qu'un ordinateur qui partage la sienne.
pub fn only_prints(services: &[Service]) -> bool {
    let has = |wanted: fn(ServiceKind) -> bool| {
        services
            .iter()
            .any(|service| service.kind.is_some_and(wanted))
    };
    has(ServiceKind::is_printing)
        && !has(|kind| matches!(kind, ServiceKind::Ssh | ServiceKind::Rdp | ServiceKind::Vnc))
}

/// Libellé court d'une liste de services : un service connu n'apparaît qu'une fois
/// (139 et 445 donnent « SMB »), un port inconnu apparaît par son numéro.
pub fn summary(services: &[Service]) -> String {
    let mut labels: Vec<String> = Vec::new();
    for service in services {
        let label = match service.kind {
            Some(kind) => kind.label().to_owned(),
            None => service.port.to_string(),
        };
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    labels.join(", ")
}

/// Ports de `ports` qui acceptent une connexion, triés.
pub async fn open_ports(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    sockets: &Arc<Semaphore>,
) -> Vec<u16> {
    let mut attempts = JoinSet::new();
    for &port in ports {
        let sockets = Arc::clone(sockets);
        attempts.spawn(async move {
            let _permit = sockets.acquire_owned().await.ok()?;
            let address = SocketAddr::from((ip, port));
            match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
                Ok(Ok(_)) => Some(port),
                _ => None,
            }
        });
    }
    let mut open: Vec<u16> = attempts.join_all().await.into_iter().flatten().collect();
    open.sort_unstable();
    open.dedup();
    open
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn known_ports_have_a_kind() {
        assert_eq!(ServiceKind::from_port(445), Some(ServiceKind::Smb));
        assert_eq!(ServiceKind::from_port(5901), Some(ServiceKind::Vnc));
        assert_eq!(ServiceKind::from_port(12345), None);
        assert!(ServiceKind::RawPrint.is_printing());
        assert!(!ServiceKind::Ssh.is_printing());
    }

    #[test]
    fn a_computer_that_shares_a_printer_is_not_one() {
        let only = |ports: &[u16]| {
            let services: Vec<Service> = ports.iter().copied().map(Service::new).collect();
            only_prints(&services)
        };
        assert!(only(&[80, 9100]));
        assert!(only(&[631, 445]));
        assert!(!only(&[22, 631]));
        assert!(!only(&[80, 443]));
        assert!(!only(&[]));
    }

    #[test]
    fn summary_merges_same_service() {
        let services: Vec<Service> = [22, 139, 445, 8080, 80, 32400]
            .into_iter()
            .map(Service::new)
            .collect();
        assert_eq!(summary(&services), "SSH, SMB, HTTP, 32400");
        assert_eq!(summary(&[]), "");
    }

    #[tokio::test]
    async fn finds_open_ports_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let (_reserved, closed) = crate::test_support::closed_port();
        let sockets = Arc::new(Semaphore::new(4));
        let found = open_ports(
            Ipv4Addr::LOCALHOST,
            &[closed, open, open],
            Duration::from_millis(500),
            &sockets,
        )
        .await;
        assert_eq!(found, vec![open]);
    }
}
