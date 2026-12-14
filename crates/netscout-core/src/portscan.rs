//! Scan de ports à la demande sur un seul appareil (R6) : connexions TCP complètes, sans
//! paquet forgé, avec une limite de connexions simultanées.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ipnet::Ipv4Net;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::i18n::{tr, trf};

/// Ports proposés par défaut.
pub const DEFAULT_PORTS: &str = "1-1024";
/// Connexions ouvertes en même temps.
pub const CONCURRENCY: usize = 100;
/// Délai de chaque connexion.
pub const TIMEOUT: Duration = Duration::from_millis(800);

/// À afficher avant tout scan de ports.
pub fn warning() -> &'static str {
    tr(
        "À faire seulement sur un réseau dont vous avez la charge : un scan de ports peut alerter \
        un pare-feu ou un antivirus, et il est interdit sur le réseau d'autrui sans son accord.",
    )
}

/// Ports saisis : « 1-1024 », « 3389, 8080-8090 », triés et sans doublon.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in text
        .split([',', ';', ' ', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let invalid = || {
            trf(
                "« {} » n'est pas un port ni une plage de ports (de 1 à 65535)",
                &[&part],
            )
        };
        let (first, last) = match part.split_once('-') {
            Some((first, last)) => (first.trim(), last.trim()),
            None => (part, part),
        };
        let first: u16 = first
            .parse()
            .ok()
            .filter(|port| *port > 0)
            .ok_or_else(invalid)?;
        let last: u16 = last
            .parse()
            .ok()
            .filter(|port| *port >= first)
            .ok_or_else(invalid)?;
        ports.extend(first..=last);
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err(trf(
            "aucun port indiqué (exemple : {} ou 3389, 8080-8090)",
            &[&DEFAULT_PORTS],
        ));
    }
    Ok(ports)
}

/// Nom du service habituel d'un port.
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => tr("SMTP (courrier)"),
        53 => "DNS",
        67 | 68 => "DHCP",
        69 => "TFTP",
        80 | 8000 | 8008 | 8080 | 8081 | 8888 => "HTTP (web)",
        88 => "Kerberos",
        110 => tr("POP3 (courrier)"),
        111 => "RPC (portmap)",
        123 => tr("NTP (heure)"),
        135 => "RPC Windows",
        137..=139 => tr("NetBIOS / partage Windows"),
        143 => tr("IMAP (courrier)"),
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 | 8443 => "HTTPS (web)",
        445 => tr("SMB (partage de fichiers)"),
        465 | 587 => tr("SMTP sécurisé (courrier)"),
        500 | 4500 => "IPsec (VPN)",
        515 => tr("LPD (impression)"),
        548 => tr("AFP (partage Apple)"),
        554 => tr("RTSP (caméra, flux vidéo)"),
        631 => tr("IPP (impression)"),
        636 => tr("LDAP sécurisé"),
        873 => "rsync",
        993 => tr("IMAP sécurisé (courrier)"),
        995 => tr("POP3 sécurisé (courrier)"),
        1194 => "OpenVPN",
        1433 => "SQL Server",
        1521 => "Oracle",
        1723 => "PPTP (VPN)",
        1883 => tr("MQTT (domotique)"),
        2049 => "NFS",
        3000 => tr("Web (applications)"),
        3128 => "Proxy",
        3306 => "MySQL / MariaDB",
        3389 => tr("RDP (bureau à distance)"),
        5000 => "Synology DSM (web)",
        5001 => "Synology DSM (HTTPS)",
        5060 | 5061 => tr("SIP (téléphonie)"),
        5353 => "mDNS",
        5432 => "PostgreSQL",
        5900..=5909 => tr("VNC (bureau à distance)"),
        5985 | 5986 => tr("WinRM (administration Windows)"),
        6379 => "Redis",
        8006 => "Proxmox",
        8123 => "Home Assistant",
        8291 => "MikroTik Winbox",
        9000 => "Portainer / web",
        9100 => tr("JetDirect (impression)"),
        9443 => "HTTPS (administration)",
        9999 => "Ugreen NAS",
        27017 => "MongoDB",
        32400 => "Plex",
        37777 => tr("Caméra Dahua"),
        _ => return None,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: Option<&'static str>,
}

impl OpenPort {
    fn new(port: u16) -> Self {
        Self {
            port,
            service: service_name(port),
        }
    }

    /// « 3389 RDP (bureau à distance) ».
    pub fn label(&self) -> String {
        match self.service {
            Some(service) => format!("{} {service}", self.port),
            None => self.port.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortEvent {
    Open(OpenPort),
    Progress { done: usize, total: usize },
}

/// Vérifie que `ip` désigne un appareil du réseau local : adresse privée, lien local, boucle
/// locale, ou adresse d'un réseau de cet ordinateur (`networks`). 0.0.0.0, la diffusion (y
/// compris celle de ces réseaux) et la multidiffusion sont toujours refusées ; une adresse hors
/// du réseau local ne passe qu'avec `outside_lan`.
pub fn check_target(ip: Ipv4Addr, networks: &[Ipv4Net], outside_lan: bool) -> Result<(), String> {
    if ip.is_unspecified() {
        return Err(trf(
            "{} ne désigne aucun appareil : donnez l'adresse d'un appareil",
            &[&ip],
        ));
    }
    if ip.is_broadcast()
        || networks
            .iter()
            .any(|network| network.prefix_len() < 31 && network.broadcast() == ip)
    {
        return Err(trf(
            "{} est une adresse de diffusion, pas celle d'un appareil",
            &[&ip],
        ));
    }
    if ip.is_multicast() {
        return Err(trf(
            "{} est une adresse de multidiffusion, pas celle d'un appareil",
            &[&ip],
        ));
    }
    let local = ip.is_private()
        || ip.is_link_local()
        || ip.is_loopback()
        || networks.iter().any(|network| network.contains(&ip));
    if !local && !outside_lan {
        return Err(trf(
            "{} n'est pas une adresse du réseau local : ajoutez --outside-lan seulement si ce \
             réseau est sous votre responsabilité",
            &[&ip],
        ));
    }
    Ok(())
}

/// Tente une connexion TCP sur chaque port ; les ports ouverts et la progression partent dans
/// `events`. Rend les ports ouverts triés, et `false` si le scan a été interrompu.
pub async fn scan(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    events: mpsc::Sender<PortEvent>,
    cancel: CancellationToken,
) -> (Vec<OpenPort>, bool) {
    let sockets = Arc::new(Semaphore::new(concurrency.max(1)));
    let total = ports.len();
    let mut tasks = JoinSet::new();
    for &port in ports {
        let sockets = Arc::clone(&sockets);
        tasks.spawn(async move {
            let _permit = sockets.acquire_owned().await.ok()?;
            let connect = TcpStream::connect(SocketAddr::from((ip, port)));
            matches!(tokio::time::timeout(timeout, connect).await, Ok(Ok(_))).then_some(port)
        });
    }
    let mut open = Vec::new();
    let mut done = 0;
    let mut last_sent = 0;
    loop {
        let joined = tokio::select! {
            () = cancel.cancelled() => {
                tasks.abort_all();
                open.sort_unstable_by_key(|port: &OpenPort| port.port);
                return (open, false);
            }
            joined = tasks.join_next() => joined,
        };
        let Some(joined) = joined else {
            break;
        };
        done += 1;
        if let Ok(Some(port)) = joined {
            let port = OpenPort::new(port);
            let _ = events.send(PortEvent::Open(port.clone())).await;
            open.push(port);
        }
        if done == total || done - last_sent >= total.div_ceil(100) {
            last_sent = done;
            let _ = events.send(PortEvent::Progress { done, total }).await;
        }
    }
    open.sort_unstable_by_key(|port| port.port);
    (open, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_local_devices_only() {
        let networks: Vec<Ipv4Net> = vec![
            "10.89.0.10/24".parse().unwrap(),
            "100.100.1.2/16".parse().unwrap(),
        ];
        for ip in [
            "192.168.100.20",
            "10.89.0.30",
            "172.16.0.1",
            "169.254.3.4",
            "127.0.0.1",
        ] {
            assert_eq!(check_target(ip.parse().unwrap(), &networks, false), Ok(()));
        }
        // Réseau de cet ordinateur, même hors des plages privées.
        assert_eq!(
            check_target(Ipv4Addr::new(100, 100, 7, 8), &networks, false),
            Ok(())
        );
        let outside = Ipv4Addr::new(8, 8, 8, 8);
        assert!(
            check_target(outside, &networks, false)
                .unwrap_err()
                .contains("--outside-lan")
        );
        assert_eq!(check_target(outside, &networks, true), Ok(()));
        for (ip, reason) in [
            ("0.0.0.0", "aucun appareil"),
            ("255.255.255.255", "diffusion"),
            ("10.89.0.255", "diffusion"),
            ("100.100.255.255", "diffusion"),
            ("224.0.0.251", "multidiffusion"),
            ("239.255.255.250", "multidiffusion"),
        ] {
            for outside_lan in [false, true] {
                let error = check_target(ip.parse().unwrap(), &networks, outside_lan).unwrap_err();
                assert!(error.contains(reason), "{ip} : {error}");
            }
        }
        // Un lien point à point (/31, /32) n'a pas d'adresse de diffusion.
        let point: Vec<Ipv4Net> = vec!["10.0.0.0/31".parse().unwrap()];
        assert_eq!(
            check_target(Ipv4Addr::new(10, 0, 0, 1), &point, false),
            Ok(())
        );
    }

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse_ports("1-1024").unwrap().len(), 1024);
        assert_eq!(
            parse_ports("3389, 8080-8082 ;22 22").unwrap(),
            [22, 3389, 8080, 8081, 8082]
        );
        assert_eq!(parse_ports(" 65535 ").unwrap(), [65535]);
        for wrong in ["0", "70000", "80-22", "http", "1-", "-5"] {
            let error = parse_ports(wrong).unwrap_err();
            assert!(error.contains(wrong), "{wrong} : {error}");
        }
        assert!(parse_ports("  ").unwrap_err().contains("aucun port"));
    }

    #[test]
    fn known_services_have_names() {
        assert_eq!(OpenPort::new(3389).label(), "3389 RDP (bureau à distance)");
        assert_eq!(OpenPort::new(554).label(), "554 RTSP (caméra, flux vidéo)");
        assert_eq!(OpenPort::new(40000).label(), "40000");
    }

    #[tokio::test]
    async fn finds_listening_ports() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let (tx, mut rx) = mpsc::channel(64);
        let (found, complete) = scan(
            Ipv4Addr::LOCALHOST,
            &[closed_port, open],
            TIMEOUT,
            4,
            tx,
            CancellationToken::new(),
        )
        .await;
        assert!(complete);
        assert_eq!(
            found.iter().map(|port| port.port).collect::<Vec<_>>(),
            [open]
        );
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        assert!(events.contains(&PortEvent::Progress { done: 2, total: 2 }));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, PortEvent::Open(p) if p.port == open))
        );
    }

    #[tokio::test]
    async fn stops_when_cancelled() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (tx, _rx) = mpsc::channel(64);
        let ports: Vec<u16> = (1..=1024).collect();
        let (_, complete) = scan(Ipv4Addr::LOCALHOST, &ports, TIMEOUT, 4, tx, cancel).await;
        assert!(!complete);
    }
}
