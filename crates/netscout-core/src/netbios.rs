//! Requête NetBIOS NBSTAT (RFC 1002, 4.2.17 et 4.2.18) : nom d'ordinateur, groupe de travail
//! et MAC des machines Windows et des serveurs Samba.

use std::net::Ipv4Addr;
use std::time::Duration;

use thiserror::Error;

use crate::i18n::tr;
use crate::mac::MacAddr;
use crate::names::{self, udp_exchange};

pub const NETBIOS_PORT: u16 = 137;

const QUESTION_TYPE_NBSTAT: u16 = 0x0021;
const CLASS_IN: u16 = 0x0001;
const FLAG_RESPONSE: u16 = 0x8000;
const NAME_FLAG_GROUP: u16 = 0x8000;
/// Nom générique « * » complété de zéros, encodé en demi-octets (RFC 1001, 14.1).
const WILDCARD_NAME: &[u8; 32] = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// Suffixes des noms : 0x00 pour le poste de travail ou le groupe, 0x20 pour le serveur de fichiers.
const SUFFIX_WORKSTATION: u8 = 0x00;
const SUFFIX_SERVER: u8 = 0x20;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NbstatError {
    #[error("{}", tr("réponse NetBIOS tronquée"))]
    Truncated,
    #[error("{}", tr("réponse NetBIOS d'une autre requête"))]
    WrongId,
    #[error("{}", tr("ce n'est pas une réponse NBSTAT"))]
    NotNbstat,
}

/// Une entrée de la table des noms d'un hôte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbstatName {
    pub name: String,
    pub suffix: u8,
    pub group: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NbstatReply {
    pub names: Vec<NbstatName>,
    /// Absente ou nulle chez Samba : seules les piles Windows la renseignent.
    pub mac: Option<MacAddr>,
}

impl NbstatReply {
    /// Nom unique du poste, ou à défaut celui du service serveur.
    pub fn computer_name(&self) -> Option<&str> {
        [SUFFIX_WORKSTATION, SUFFIX_SERVER]
            .iter()
            .find_map(|&suffix| {
                self.names
                    .iter()
                    .find(|entry| !entry.group && entry.suffix == suffix)
                    .map(|entry| entry.name.as_str())
            })
    }

    pub fn workgroup(&self) -> Option<&str> {
        self.names
            .iter()
            .find(|entry| entry.group && entry.suffix == SUFFIX_WORKSTATION)
            .map(|entry| entry.name.as_str())
    }
}

pub fn encode_request(id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&id.to_be_bytes());
    // Drapeaux nuls, une question, aucune autre section.
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    packet.push(32);
    packet.extend_from_slice(WILDCARD_NAME);
    packet.push(0);
    packet.extend_from_slice(&QUESTION_TYPE_NBSTAT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet
}

pub fn parse_reply(packet: &[u8], id: u16) -> Result<NbstatReply, NbstatError> {
    let mut reader = Reader::new(packet);
    if reader.u16()? != id {
        return Err(NbstatError::WrongId);
    }
    let flags = reader.u16()?;
    let questions = reader.u16()?;
    let answers = reader.u16()?;
    reader.skip(4)?;
    if flags & FLAG_RESPONSE == 0 || answers == 0 {
        return Err(NbstatError::NotNbstat);
    }
    for _ in 0..questions {
        reader.skip_name()?;
        reader.skip(4)?;
    }
    reader.skip_name()?;
    if reader.u16()? != QUESTION_TYPE_NBSTAT {
        return Err(NbstatError::NotNbstat);
    }
    // Classe, TTL et longueur : certaines piles se trompent sur la longueur, on lit la suite.
    reader.skip(8)?;
    let count = reader.u8()?;
    let mut names = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let raw = reader.take(15)?;
        let suffix = reader.u8()?;
        let flags = reader.u16()?;
        // Nom en page de code OEM : on garde l'ASCII, le reste devient illisible de toute façon.
        let text: String = raw.iter().map(|&byte| char::from(byte)).collect();
        if let Some(name) = names::clean(&text) {
            names.push(NbstatName {
                name,
                suffix,
                group: flags & NAME_FLAG_GROUP != 0,
            });
        }
    }
    let mac = reader
        .take(6)
        .ok()
        .and_then(MacAddr::from_slice)
        .filter(|mac| !mac.is_zero());
    Ok(NbstatReply { names, mac })
}

/// Interroge l'hôte ; `None` s'il ne répond pas (pas de NetBIOS, pare-feu) dans le délai.
pub async fn query(ip: Ipv4Addr, timeout: Duration) -> Option<NbstatReply> {
    let id = names::transaction_id(ip);
    udp_exchange(ip, NETBIOS_PORT, &encode_request(id), timeout, |packet| {
        parse_reply(packet, id).ok()
    })
    .await
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], NbstatError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(NbstatError::Truncated)?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or(NbstatError::Truncated)?;
        self.position = end;
        Ok(bytes)
    }

    fn skip(&mut self, len: usize) -> Result<(), NbstatError> {
        self.take(len).map(drop)
    }

    fn u8(&mut self) -> Result<u8, NbstatError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NbstatError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Saute un nom DNS : suite de labels terminée par zéro, ou pointeur de compression.
    fn skip_name(&mut self) -> Result<(), NbstatError> {
        loop {
            match self.u8()? {
                0 => return Ok(()),
                len if len & 0xC0 == 0xC0 => return self.skip(1),
                len => self.skip(usize::from(len))?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Réponse d'un Windows : poste « BUREAU », groupe « WORKGROUP », MAC réelle.
    fn windows_reply(id: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        packet.push(32);
        packet.extend_from_slice(WILDCARD_NAME);
        packet.push(0);
        packet.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        let entries: [(&str, u8, u16); 3] = [
            ("BUREAU", 0x00, 0x0400),
            ("WORKGROUP", 0x00, 0x8400),
            ("BUREAU", 0x20, 0x0400),
        ];
        let rdata_len = 1 + entries.len() * 18 + 46;
        packet.extend_from_slice(&(rdata_len as u16).to_be_bytes());
        packet.push(entries.len() as u8);
        for (name, suffix, flags) in entries {
            packet.extend_from_slice(format!("{name:<15}").as_bytes());
            packet.push(suffix);
            packet.extend_from_slice(&flags.to_be_bytes());
        }
        packet.extend_from_slice(&[0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        packet.extend_from_slice(&[0; 40]);
        packet
    }

    #[test]
    fn request_matches_rfc_layout() {
        let packet = encode_request(0xBEEF);
        assert_eq!(packet.len(), 50);
        assert_eq!(&packet[..2], &[0xBE, 0xEF]);
        assert_eq!(&packet[2..6], &[0, 0, 0, 1]);
        assert_eq!(&packet[13..45], WILDCARD_NAME);
        assert_eq!(&packet[46..], &[0, 0x21, 0, 1]);
    }

    #[test]
    fn parses_windows_reply() {
        let reply = parse_reply(&windows_reply(7), 7).unwrap();
        assert_eq!(reply.names.len(), 3);
        assert_eq!(reply.computer_name(), Some("BUREAU"));
        assert_eq!(reply.workgroup(), Some("WORKGROUP"));
        assert_eq!(reply.mac, Some("00:1A:2B:3C:4D:5E".parse().unwrap()));
    }

    #[test]
    fn samba_null_mac_is_dropped() {
        let mut packet = windows_reply(7);
        let mac_at = packet.len() - 46;
        packet[mac_at..mac_at + 6].fill(0);
        assert_eq!(parse_reply(&packet, 7).unwrap().mac, None);
    }

    #[test]
    fn reply_without_statistics_still_gives_names() {
        let mut packet = windows_reply(7);
        packet.truncate(packet.len() - 46);
        let reply = parse_reply(&packet, 7).unwrap();
        assert_eq!(reply.computer_name(), Some("BUREAU"));
        assert_eq!(reply.mac, None);
    }

    #[test]
    fn compressed_answer_name_is_skipped() {
        let full = windows_reply(7);
        let mut packet = full[..12].to_vec();
        packet.extend_from_slice(&[0xC0, 0x0C]);
        packet.extend_from_slice(&full[46..]);
        assert_eq!(
            parse_reply(&packet, 7).unwrap().computer_name(),
            Some("BUREAU")
        );
    }

    #[test]
    fn server_name_is_used_without_workstation_name() {
        let reply = NbstatReply {
            names: vec![NbstatName {
                name: "NAS".into(),
                suffix: SUFFIX_SERVER,
                group: false,
            }],
            mac: None,
        };
        assert_eq!(reply.computer_name(), Some("NAS"));
        assert_eq!(reply.workgroup(), None);
    }

    #[test]
    fn rejects_bad_packets() {
        assert_eq!(parse_reply(&windows_reply(7), 8), Err(NbstatError::WrongId));
        assert_eq!(
            parse_reply(&encode_request(7), 7),
            Err(NbstatError::NotNbstat)
        );
        let reply = windows_reply(7);
        for len in [0, 5, 12, 40, 60] {
            assert!(parse_reply(&reply[..len], 7).is_err(), "longueur {len}");
        }
    }
}
