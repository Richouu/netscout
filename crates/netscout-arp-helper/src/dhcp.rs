//! Trames DHCP (RFC 2131) : la requête préparée par NetScout, envoyée en diffusion depuis le
//! port 68, et les réponses des serveurs vers le port 68 qui portent le même identifiant.
//!
//! L'helper n'écrit pas le message DHCP : il le reçoit en hexadécimal, vérifie que c'est bien
//! un DHCPDISCOVER au nom de l'interface, puis l'emballe dans UDP, IPv4 et Ethernet.

use super::frame::{ETH_P_IP, Mac};

const BROADCAST: Mac = [0xFF; 6];
const IPV4_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ETHERNET_HEADER: usize = 14;
const CLIENT_PORT: u16 = 68;
const SERVER_PORT: u16 = 67;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const BOOTP_LEN: usize = 236;
/// Taille maximale d'un message DHCP qu'un client doit accepter.
const MAX_MESSAGE: usize = 576;
const OPTION_MESSAGE_TYPE: u8 = 53;
const DISCOVER: u8 = 1;

/// Vérifie la requête préparée : un DHCPDISCOVER (op 1, Ethernet) au nom de `mac`. Rend son
/// identifiant de transaction.
pub fn check_request(message: &[u8], mac: Mac) -> Result<u32, String> {
    if message.len() < BOOTP_LEN + 4 || message.len() > MAX_MESSAGE {
        return Err("message DHCP de taille invalide".into());
    }
    if message[0] != 1 || message[1] != 1 || message[2] != 6 {
        return Err("ce n'est pas une requête DHCP Ethernet".into());
    }
    if message[28..34] != mac {
        return Err("la requête DHCP n'est pas au nom de cette interface".into());
    }
    if message[BOOTP_LEN..BOOTP_LEN + 4] != MAGIC_COOKIE {
        return Err("message DHCP sans « magic cookie »".into());
    }
    if message_type(message) != Some(DISCOVER) {
        return Err("seul un DHCPDISCOVER peut être envoyé".into());
    }
    Ok(u32::from_be_bytes([
        message[4], message[5], message[6], message[7],
    ]))
}

/// Type du message (option 53).
fn message_type(message: &[u8]) -> Option<u8> {
    let mut options = message.get(BOOTP_LEN + 4..)?;
    while let [code, rest @ ..] = options {
        match code {
            0 => options = rest,
            255 => return None,
            _ => {
                let (&len, rest) = rest.split_first()?;
                let value = rest.get(..usize::from(len))?;
                if *code == OPTION_MESSAGE_TYPE {
                    return value.first().copied();
                }
                options = &rest[usize::from(len)..];
            }
        }
    }
    None
}

/// Trame Ethernet complète : diffusion de 0.0.0.0:68 vers 255.255.255.255:67.
pub fn request_frame(mac: Mac, message: &[u8]) -> Vec<u8> {
    let udp_len = UDP_HEADER + message.len();
    let ip_len = IPV4_HEADER + udp_len;
    let mut frame = Vec::with_capacity(ETHERNET_HEADER + ip_len);
    frame.extend_from_slice(&BROADCAST);
    frame.extend_from_slice(&mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());
    let mut ip = [0u8; IPV4_HEADER];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[16..20].copy_from_slice(&[255; 4]);
    let checksum = ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&CLIENT_PORT.to_be_bytes());
    frame.extend_from_slice(&SERVER_PORT.to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    // Somme de contrôle UDP facultative en IPv4 : zéro.
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(message);
    frame
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Message DHCP d'une trame reçue, s'il vient du port 67 vers le port 68 et répond à `xid`.
pub fn parse_reply(frame: &[u8], xid: u32) -> Option<&[u8]> {
    let u16_at = |at: usize| Some(u16::from_be_bytes([*frame.get(at)?, *frame.get(at + 1)?]));
    if u16_at(12)? != ETH_P_IP {
        return None;
    }
    let ip = frame.get(ETHERNET_HEADER..)?;
    let header_len = usize::from(ip.first()? & 0x0F) * 4;
    if ip.first()? >> 4 != 4 || header_len < IPV4_HEADER || *ip.get(9)? != 17 {
        return None;
    }
    // Fragment : ignoré.
    if u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]) & 0x3FFF != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([*ip.get(2)?, *ip.get(3)?]));
    let udp = ip.get(header_len..total.min(ip.len()))?;
    let port = |at: usize| Some(u16::from_be_bytes([*udp.get(at)?, *udp.get(at + 1)?]));
    if port(0)? != SERVER_PORT || port(2)? != CLIENT_PORT {
        return None;
    }
    let message = udp.get(UDP_HEADER..)?;
    if message.len() < BOOTP_LEN + 4
        || message[0] != 2
        || message[4..8] != xid.to_be_bytes()
        || message[BOOTP_LEN..BOOTP_LEN + 4] != MAGIC_COOKIE
    {
        return None;
    }
    Some(&message[..message.len().min(MAX_MESSAGE * 2)])
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [0x02, 0, 0, 0, 0, 1];

    fn message(op: u8, xid: u32, kind: u8) -> Vec<u8> {
        let mut message = vec![0u8; BOOTP_LEN];
        message[0] = op;
        message[1] = 1;
        message[2] = 6;
        message[4..8].copy_from_slice(&xid.to_be_bytes());
        message[28..34].copy_from_slice(&MAC);
        message.extend_from_slice(&MAGIC_COOKIE);
        message.extend_from_slice(&[OPTION_MESSAGE_TYPE, 1, kind, 255]);
        message.resize(300, 0);
        message
    }

    #[test]
    fn accepts_only_a_discover_for_this_interface() {
        assert_eq!(check_request(&message(1, 7, DISCOVER), MAC), Ok(7));
        assert!(
            check_request(&message(1, 7, 3), MAC)
                .unwrap_err()
                .contains("DHCPDISCOVER")
        );
        assert!(check_request(&message(2, 7, DISCOVER), MAC).is_err());
        assert!(check_request(&message(1, 7, DISCOVER), [9; 6]).is_err());
        assert!(check_request(&[1; 20], MAC).is_err());
    }

    #[test]
    fn frame_wraps_the_message() {
        let discover = message(1, 7, DISCOVER);
        let frame = request_frame(MAC, &discover);
        assert_eq!(&frame[0..6], &BROADCAST);
        assert_eq!(&frame[6..12], &MAC);
        let ip = &frame[ETHERNET_HEADER..ETHERNET_HEADER + IPV4_HEADER];
        assert_eq!(ipv4_checksum(ip), 0);
        assert_eq!(&ip[16..20], &[255; 4]);
        assert_eq!(
            &frame[ETHERNET_HEADER + IPV4_HEADER..][..4],
            &[0, 68, 0, 67]
        );
        assert_eq!(&frame[frame.len() - discover.len()..], discover.as_slice());
    }

    #[test]
    fn recognizes_a_server_reply() {
        let offer = message(2, 7, 2);
        let mut frame = request_frame(MAC, &offer);
        // Ports inversés : du serveur (67) vers le client (68).
        let udp = ETHERNET_HEADER + IPV4_HEADER;
        frame[udp..udp + 4].copy_from_slice(&[0, 67, 0, 68]);
        assert_eq!(parse_reply(&frame, 7), Some(offer.as_slice()));
        assert_eq!(parse_reply(&frame, 8), None);
        assert_eq!(parse_reply(&request_frame(MAC, &offer), 7), None);
        assert_eq!(parse_reply(&frame[..30], 7), None);
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(from_hex("00ff10"), Some(vec![0, 255, 16]));
        assert_eq!(to_hex(&[0, 255, 16]), "00ff10");
        assert_eq!(from_hex("0"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
