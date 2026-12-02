//! Trames Ethernet ARP (RFC 826) : requête à envoyer, réponse à reconnaître.

use std::net::Ipv4Addr;

pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_IP: u16 = 0x0800;
const HTYPE_ETHERNET: u16 = 1;
const OPER_REQUEST: u16 = 1;
const OPER_REPLY: u16 = 2;
/// En-tête Ethernet (14 octets) puis charge ARP (28 octets).
pub const FRAME_LEN: usize = 42;
const BROADCAST: [u8; 6] = [0xFF; 6];

pub type Mac = [u8; 6];

/// Requête « qui a `target` ? », diffusée sur le lien.
pub fn request(source_mac: Mac, source_ip: Ipv4Addr, target: Ipv4Addr) -> [u8; FRAME_LEN] {
    let mut frame = [0u8; FRAME_LEN];
    frame[0..6].copy_from_slice(&BROADCAST);
    frame[6..12].copy_from_slice(&source_mac);
    frame[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&HTYPE_ETHERNET.to_be_bytes());
    frame[16..18].copy_from_slice(&ETH_P_IP.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&OPER_REQUEST.to_be_bytes());
    frame[22..28].copy_from_slice(&source_mac);
    frame[28..32].copy_from_slice(&source_ip.octets());
    // Adresse matérielle cible inconnue : zéros.
    frame[38..42].copy_from_slice(&target.octets());
    frame
}

/// Réponse ARP adressée à `our_ip` : l'IP qui répond et sa MAC.
pub fn parse_reply(frame: &[u8], our_ip: Ipv4Addr) -> Option<(Ipv4Addr, Mac)> {
    if frame.len() < FRAME_LEN {
        return None;
    }
    let u16_at = |at: usize| u16::from_be_bytes([frame[at], frame[at + 1]]);
    if u16_at(12) != ETH_P_ARP
        || u16_at(14) != HTYPE_ETHERNET
        || u16_at(16) != ETH_P_IP
        || frame[18] != 6
        || frame[19] != 4
        || u16_at(20) != OPER_REPLY
    {
        return None;
    }
    let ip_at = |at: usize| Ipv4Addr::new(frame[at], frame[at + 1], frame[at + 2], frame[at + 3]);
    if ip_at(38) != our_ip {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    if mac == [0; 6] || mac == BROADCAST {
        return None;
    }
    Some((ip_at(28), mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_MAC: Mac = [0x02, 0, 0, 0, 0, 1];
    const OUR_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const PEER_MAC: Mac = [0xAA, 0xBB, 0xCC, 0, 0, 2];
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// Réponse que ferait le pair à notre requête.
    fn reply() -> [u8; FRAME_LEN] {
        let mut frame = request(PEER_MAC, PEER_IP, OUR_IP);
        frame[0..6].copy_from_slice(&OUR_MAC);
        frame[20..22].copy_from_slice(&OPER_REPLY.to_be_bytes());
        frame[32..38].copy_from_slice(&OUR_MAC);
        frame
    }

    #[test]
    fn request_layout() {
        let frame = request(OUR_MAC, OUR_IP, PEER_IP);
        assert_eq!(&frame[0..6], &BROADCAST);
        assert_eq!(&frame[12..14], &[0x08, 0x06]);
        assert_eq!(&frame[20..22], &[0, 1]);
        assert_eq!(&frame[22..28], &OUR_MAC);
        assert_eq!(&frame[28..32], &[10, 0, 0, 1]);
        assert_eq!(&frame[32..38], &[0; 6]);
        assert_eq!(&frame[38..42], &[10, 0, 0, 2]);
    }

    #[test]
    fn parses_reply_to_us() {
        assert_eq!(parse_reply(&reply(), OUR_IP), Some((PEER_IP, PEER_MAC)));
        // Trames Ethernet complétées à 60 octets : le bourrage est ignoré.
        let mut padded = reply().to_vec();
        padded.resize(60, 0);
        assert_eq!(parse_reply(&padded, OUR_IP), Some((PEER_IP, PEER_MAC)));
    }

    #[test]
    fn ignores_other_frames() {
        assert_eq!(parse_reply(&reply(), Ipv4Addr::new(10, 0, 0, 9)), None);
        assert_eq!(
            parse_reply(&request(PEER_MAC, PEER_IP, OUR_IP), OUR_IP),
            None
        );
        assert_eq!(parse_reply(&reply()[..30], OUR_IP), None);
        let mut ipv6 = reply();
        ipv6[12..14].copy_from_slice(&[0x86, 0xDD]);
        assert_eq!(parse_reply(&ipv6, OUR_IP), None);
        let mut null_mac = reply();
        null_mac[22..28].fill(0);
        assert_eq!(parse_reply(&null_mac, OUR_IP), None);
    }
}
