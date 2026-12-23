//! Recherche des serveurs DHCP du réseau (R2) : un second serveur (box ou routeur branché par
//! erreur) distribue des adresses fausses et provoque des pannes « aléatoires ».
//!
//! Ce qui est envoyé : un seul message DHCPDISCOVER, diffusé une fois, au nom de la carte réseau
//! de cet ordinateur (sa MAC), qui demande « quels serveurs sont là ? ». Chaque serveur répond par une offre (DHCPOFFER), qu'on lit pendant 3 secondes.
//! NetScout n'envoie jamais de DHCPREQUEST : aucune offre n'est acceptée, aucun bail n'est pris,
//! et l'adresse de cet ordinateur ne change pas. Un serveur garde au plus l'adresse offerte
//! réservée quelques secondes, comme pour tout appareil qui hésite.

use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::i18n::{tr, trf};
use crate::iface::NetInterface;
use crate::mac::MacAddr;
use crate::netinfo::Dhcp;

/// Durée d'écoute des réponses.
pub const LISTEN: Duration = Duration::from_secs(3);
const BOOTP_LEN: usize = 236;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Ce qui part sur le réseau, à afficher avant de chercher.
pub fn explanation() -> String {
    with_firewall_notice(
        tr(
            "NetScout diffuse un seul message DHCPDISCOVER (« quels serveurs DHCP sont là ? »), au \
            nom de cette carte réseau, et écoute les offres pendant 3 secondes. Aucune offre n'est \
            acceptée : aucun bail n'est pris et l'adresse de cet ordinateur ne change pas.",
        ),
        cfg!(windows),
    )
}

/// Annonce de la recherche, avant un rapport. Sous Windows, l'alerte possible du pare-feu tient en
/// quelques mots : la barre d'état n'a qu'une ligne.
pub fn searching() -> String {
    searching_text(cfg!(windows)).to_owned()
}

fn searching_text(windows: bool) -> &'static str {
    if windows {
        tr("Rapport en cours… Alerte possible du pare-feu Windows.")
    } else {
        tr("Rapport en préparation : recherche des serveurs DHCP…")
    }
}

/// Sous Windows, ouvrir le port 68 suffit à faire apparaître l'alerte du pare-feu, sauf si une
/// règle existe déjà pour le programme ; en ajouter une demande les droits d'administrateur.
fn with_firewall_notice(text: &str, windows: bool) -> String {
    if !windows {
        return text.to_owned();
    }
    let notice = tr(
        "Lors de cette recherche de serveurs DHCP, le pare-feu Windows peut vous demander \
         d'autoriser NetScout à recevoir les réponses, notamment sur un réseau classé Public.",
    );
    format!("{text} {notice}")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DhcpServer {
    /// Identifiant du serveur (option 54), sinon l'adresse qui a répondu.
    pub server: Ipv4Addr,
    /// Adresse proposée à cet ordinateur.
    pub offered: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

impl DhcpServer {
    /// « 192.168.1.1 (propose 192.168.1.50, passerelle 192.168.1.1, DNS 192.168.1.1) ».
    pub fn label(&self) -> String {
        let mut details = Vec::new();
        if let Some(offered) = self.offered {
            details.push(trf("propose {}", &[&offered]));
        }
        if let Some(router) = self.router {
            details.push(trf("passerelle {}", &[&router]));
        }
        if !self.dns.is_empty() {
            let dns: Vec<String> = self.dns.iter().map(ToString::to_string).collect();
            details.push(format!("DNS {}", dns.join(", ")));
        }
        if details.is_empty() {
            self.server.to_string()
        } else {
            format!("{} ({})", self.server, details.join(", "))
        }
    }
}

/// Bilan en une phrase : un serveur, aucun, ou plusieurs (l'alerte).
pub fn verdict(servers: &[DhcpServer]) -> String {
    match servers {
        [] => tr(
            "Aucun serveur DHCP n'a répondu : les adresses sont peut-être fixes, ou le \
                  serveur ne répond pas à cet ordinateur.",
        )
        .to_owned(),
        [server] => trf("Un seul serveur DHCP : {}.", &[&server.label()]),
        many => {
            let list: Vec<String> = many.iter().map(DhcpServer::label).collect();
            trf(
                "Attention : {} serveurs DHCP répondent ({}). Un second serveur, souvent une box \
                 ou un routeur branché par erreur, distribue des adresses qui coupent les \
                 appareils du réseau.",
                &[&many.len(), &list.join(" ; ")],
            )
        }
    }
}

/// Bilan d'une recherche. En cas d'échec (sous Windows, port 68 refusé), on se rabat sur le
/// serveur que cet ordinateur connaît, lu dans la fiche du réseau.
pub fn report(result: &Result<Vec<DhcpServer>, String>, known: Dhcp) -> String {
    let error = match result {
        Ok(servers) => return verdict(servers),
        Err(error) => error,
    };
    let fallback = match known {
        Dhcp::Server(server) => trf(
            " Serveur DHCP de cet ordinateur : {}. Un second serveur ne se voit pas sans la \
             recherche, mais les conflits d'adresses qu'il provoque sont signalés au scan.",
            &[&server],
        ),
        Dhcp::Static => tr(" Cet ordinateur a une adresse fixe.").to_owned(),
        Dhcp::Unknown => String::new(),
    };
    trf(
        "Recherche des serveurs DHCP impossible : {}.{}",
        &[error, &fallback],
    )
}

/// DHCPDISCOVER (RFC 2131) au nom de `mac`, réponse demandée en diffusion.
pub fn discover(xid: u32, mac: MacAddr) -> Vec<u8> {
    let mut message = vec![0u8; BOOTP_LEN];
    message[0] = 1;
    message[1] = 1;
    message[2] = 6;
    message[4..8].copy_from_slice(&xid.to_be_bytes());
    message[10] = 0x80;
    message[28..34].copy_from_slice(&mac.octets());
    message.extend_from_slice(&MAGIC_COOKIE);
    message.extend_from_slice(&[53, 1, 1]);
    message.extend_from_slice(&[61, 7, 1]);
    message.extend_from_slice(&mac.octets());
    message.extend_from_slice(&[55, 4, 1, 3, 6, 54]);
    message.push(255);
    message.resize(300, 0);
    message
}

/// Offre d'un serveur en réponse à `xid` (DHCPOFFER, ou DHCPACK).
pub fn parse_offer(message: &[u8], xid: u32) -> Option<DhcpServer> {
    if message.len() < BOOTP_LEN + 4
        || message[0] != 2
        || message[4..8] != xid.to_be_bytes()
        || message[BOOTP_LEN..BOOTP_LEN + 4] != MAGIC_COOKIE
    {
        return None;
    }
    let ip_at = |at: usize| {
        Ipv4Addr::new(
            message[at],
            message[at + 1],
            message[at + 2],
            message[at + 3],
        )
    };
    let mut kind = None;
    let mut server = None;
    let mut router = None;
    let mut dns = Vec::new();
    let mut options = &message[BOOTP_LEN + 4..];
    while let [code, rest @ ..] = options {
        match code {
            0 => options = rest,
            255 => break,
            _ => {
                let (&len, rest) = rest.split_first()?;
                let value = rest.get(..usize::from(len))?;
                let addresses = || value.as_chunks::<4>().0.iter().map(|q| Ipv4Addr::from(*q));
                match code {
                    53 => kind = value.first().copied(),
                    54 => server = addresses().next(),
                    3 => router = addresses().next(),
                    6 => dns = addresses().collect(),
                    _ => {}
                }
                options = &rest[usize::from(len)..];
            }
        }
    }
    if !matches!(kind, Some(2 | 5)) {
        return None;
    }
    let offered = Some(ip_at(16)).filter(|ip| !ip.is_unspecified());
    let server = server.or(Some(ip_at(20)).filter(|ip| !ip.is_unspecified()))?;
    Some(DhcpServer {
        server,
        offered,
        router,
        dns,
    })
}

/// Ajoute un serveur s'il n'a pas déjà répondu (un serveur peut envoyer deux offres).
fn add(servers: &mut Vec<DhcpServer>, found: DhcpServer) {
    if !servers.iter().any(|known| known.server == found.server) {
        servers.push(found);
    }
}

fn transaction_id() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    nanos ^ std::process::id().rotate_left(16)
}

/// Cherche les serveurs DHCP du réseau de `interface`. Sous Linux, l'envoi passe par
/// netscout-arp-helper (socket brute : `helper`) ; sous Windows, par une socket UDP.
pub async fn find_servers(
    interface: &NetInterface,
    helper: Option<&Path>,
) -> Result<Vec<DhcpServer>, String> {
    let mac = interface
        .mac
        .ok_or_else(|| trf("{} n'a pas d'adresse MAC", &[&interface.name]))?;
    let xid = transaction_id();
    let message = discover(xid, mac);
    let replies = sys::exchange(interface, helper, &message).await?;
    let mut servers = Vec::new();
    for reply in replies {
        if let Some(found) = parse_offer(&reply, xid) {
            add(&mut servers, found);
        }
    }
    Ok(servers)
}

#[cfg(not(windows))]
mod sys {
    use std::path::Path;
    use std::process::Stdio;

    use serde::Deserialize;
    use tokio::io::{AsyncBufReadExt, BufReader};

    use super::LISTEN;
    use crate::iface::NetInterface;

    #[derive(Deserialize)]
    struct Line {
        dhcp: String,
    }

    pub(super) async fn exchange(
        interface: &NetInterface,
        helper: Option<&Path>,
        message: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let helper = helper.ok_or_else(|| {
            crate::i18n::tr(
                "la recherche des serveurs DHCP passe par netscout-arp-helper, indisponible \
                 (voir Réglages › Balayage ARP)",
            )
        })?;
        let hex: String = message.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut child = tokio::process::Command::new(helper)
            .arg("--interface")
            .arg(&interface.name)
            .arg("--timeout-ms")
            .arg(LISTEN.as_millis().to_string())
            .arg("--dhcp")
            .arg(hex)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("netscout-arp-helper : {error}"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| crate::i18n::tr("sortie du helper indisponible").to_owned())?;
        let mut lines = BufReader::new(stdout).lines();
        let mut replies = Vec::new();
        let read = async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(bytes) = serde_json::from_str::<Line>(&line)
                    .ok()
                    .and_then(|line| from_hex(&line.dhcp))
                {
                    replies.push(bytes);
                }
            }
        };
        let _ = tokio::time::timeout(LISTEN + std::time::Duration::from_secs(2), read).await;
        let output = child
            .wait_with_output()
            .await
            .map_err(|error| format!("netscout-arp-helper : {error}"))?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            return Err(error
                .trim()
                .trim_start_matches("netscout-arp-helper : ")
                .to_owned());
        }
        Ok(replies)
    }

    fn from_hex(text: &str) -> Option<Vec<u8>> {
        if !text.len().is_multiple_of(2) {
            return None;
        }
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect()
    }
}

#[cfg(windows)]
mod sys {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::Path;

    use super::LISTEN;
    use crate::iface::NetInterface;

    /// Socket UDP sur le port 68 de l'adresse de l'interface, ce qui fait partir la diffusion par
    /// cette carte (Windows remet aussi les diffusions reçues à une socket liée à une adresse).
    /// Le client DHCP de Windows tient déjà ce port : on le partage (SO_REUSEADDR) ; s'il est
    /// refusé, l'erreur « port 68 indisponible » remonte et l'appelant se rabat sur le serveur
    /// connu de la fiche réseau.
    pub(super) async fn exchange(
        interface: &NetInterface,
        _helper: Option<&Path>,
        message: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .map_err(|error| format!("socket UDP : {error}"))?;
        let address = interface
            .networks
            .first()
            .map(|network| network.addr())
            .ok_or_else(|| crate::i18n::trf("{} n'a pas d'adresse IPv4", &[&interface.name]))?;
        socket
            .set_reuse_address(true)
            .and_then(|()| socket.set_broadcast(true))
            .and_then(|()| socket.set_nonblocking(true))
            .map_err(|error| format!("socket UDP : {error}"))?;
        socket
            .bind(&SocketAddrV4::new(address, 68).into())
            .map_err(|error| format!("port 68 indisponible : {error}"))?;
        let socket = tokio::net::UdpSocket::from_std(socket.into())
            .map_err(|error| format!("socket UDP : {error}"))?;
        let target = SocketAddrV4::new(Ipv4Addr::BROADCAST, 67);
        super::send_and_listen(&socket, message, target, LISTEN).await
    }
}

/// Envoie le message une fois, puis garde les datagrammes reçus pendant `listen`.
#[cfg_attr(not(windows), allow(dead_code))]
async fn send_and_listen(
    socket: &tokio::net::UdpSocket,
    message: &[u8],
    target: std::net::SocketAddrV4,
    listen: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    socket
        .send_to(message, target)
        .await
        .map_err(|error| format!("envoi DHCP : {error}"))?;
    let mut replies = Vec::new();
    let mut buffer = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + listen;
    while tokio::time::Instant::now() < deadline {
        let received =
            tokio::time::timeout(Duration::from_millis(250), socket.recv(&mut buffer)).await;
        if let Ok(Ok(len)) = received {
            replies.push(buffer[..len].to_vec());
        }
    }
    Ok(replies)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 1]);

    /// Recette : le DISCOVER partait deux fois (envoi de Windows), alors que la fenêtre, la CLI et
    /// --help annoncent un seul message.
    #[tokio::test]
    async fn discover_is_sent_once() {
        let local = |socket: &std::net::UdpSocket| match socket.local_addr() {
            Ok(std::net::SocketAddr::V4(address)) => address,
            other => panic!("{other:?}"),
        };
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let replies = send_and_listen(
            &client,
            &discover(7, MAC),
            local(&server),
            Duration::from_millis(600),
        )
        .await
        .unwrap();
        assert!(replies.is_empty());
        let mut buffer = [0u8; 1500];
        let mut received = 0;
        while server.recv(&mut buffer).is_ok() {
            received += 1;
        }
        assert_eq!(received, 1);
    }

    #[test]
    fn the_firewall_question_is_announced_on_windows_only() {
        let text = "Recherche…";
        assert_eq!(with_firewall_notice(text, false), text);
        assert_eq!(
            with_firewall_notice(text, true),
            "Recherche… Lors de cette recherche de serveurs DHCP, le pare-feu Windows peut vous \
             demander d'autoriser NetScout à recevoir les réponses, notamment sur un réseau classé \
             Public."
        );
        assert!(!searching_text(false).contains("pare-feu"));
        assert!(searching_text(true).contains("pare-feu Windows"));
        assert!(searching_text(true).chars().count() <= 60);
    }

    fn offer(xid: u32, server: [u8; 4], kind: u8) -> Vec<u8> {
        let mut message = vec![0u8; BOOTP_LEN];
        message[0] = 2;
        message[4..8].copy_from_slice(&xid.to_be_bytes());
        message[16..20].copy_from_slice(&[192, 168, 1, 50]);
        message.extend_from_slice(&MAGIC_COOKIE);
        message.extend_from_slice(&[53, 1, kind, 54, 4]);
        message.extend_from_slice(&server);
        message.extend_from_slice(&[3, 4, 192, 168, 1, 1, 6, 8, 192, 168, 1, 1, 1, 1, 1, 1]);
        message.extend_from_slice(&[0, 0, 255]);
        message
    }

    #[test]
    fn discover_is_a_broadcast_request() {
        let message = discover(0x1234_5678, MAC);
        assert_eq!(&message[..3], &[1, 1, 6]);
        assert_eq!(&message[4..8], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(message[10], 0x80);
        assert_eq!(&message[28..34], &MAC.octets());
        assert_eq!(
            &message[BOOTP_LEN..BOOTP_LEN + 7],
            &[99, 130, 83, 99, 53, 1, 1]
        );
        assert_eq!(message.len(), 300);
        // Jamais de DHCPREQUEST (type 3).
        assert!(!message.windows(3).any(|window| window == [53, 1, 3]));
    }

    #[test]
    fn reads_an_offer() {
        let found = parse_offer(&offer(9, [192, 168, 1, 1], 2), 9).unwrap();
        assert_eq!(
            found,
            DhcpServer {
                server: Ipv4Addr::new(192, 168, 1, 1),
                offered: Some(Ipv4Addr::new(192, 168, 1, 50)),
                router: Some(Ipv4Addr::new(192, 168, 1, 1)),
                dns: vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)],
            }
        );
        assert_eq!(
            found.label(),
            "192.168.1.1 (propose 192.168.1.50, passerelle 192.168.1.1, DNS 192.168.1.1, 1.1.1.1)"
        );
        assert!(parse_offer(&offer(9, [192, 168, 1, 1], 2), 10).is_none());
        assert!(parse_offer(&offer(9, [192, 168, 1, 1], 6), 9).is_none());
        let mut truncated = offer(9, [192, 168, 1, 1], 2);
        truncated.truncate(BOOTP_LEN + 8);
        assert!(parse_offer(&truncated, 9).is_none());
    }

    #[test]
    fn second_server_is_an_alert() {
        let mut servers = Vec::new();
        add(
            &mut servers,
            parse_offer(&offer(1, [192, 168, 1, 1], 2), 1).unwrap(),
        );
        add(
            &mut servers,
            parse_offer(&offer(1, [192, 168, 1, 1], 2), 1).unwrap(),
        );
        assert!(verdict(&servers).starts_with("Un seul serveur DHCP : 192.168.1.1"));
        add(
            &mut servers,
            parse_offer(&offer(1, [192, 168, 1, 2], 2), 1).unwrap(),
        );
        assert!(verdict(&servers).starts_with("Attention : 2 serveurs DHCP répondent"));
        assert!(verdict(&[]).starts_with("Aucun serveur DHCP"));
    }

    #[test]
    fn failure_falls_back_on_the_known_server() {
        let failed = Err("port 68 indisponible : accès refusé".to_owned());
        assert_eq!(
            report(&failed, Dhcp::Server(Ipv4Addr::new(192, 168, 1, 1))),
            "Recherche des serveurs DHCP impossible : port 68 indisponible : accès refusé. \
             Serveur DHCP de cet ordinateur : 192.168.1.1. Un second serveur ne se voit pas \
             sans la recherche, mais les conflits d'adresses qu'il provoque sont signalés au scan."
        );
        assert!(report(&failed, Dhcp::Unknown).ends_with("accès refusé."));
        assert!(report(&Ok(Vec::new()), Dhcp::Unknown).starts_with("Aucun serveur DHCP"));
    }
}
