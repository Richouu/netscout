//! Nom `.local` par une requête mDNS PTR envoyée directement à l'hôte (« legacy unicast »,
//! RFC 6762, 6.7) : Avahi et les appareils Apple répondent au port source, sans multicast.

use std::net::Ipv4Addr;
use std::time::Duration;

use hickory_resolver::proto::op::{Message, MessageType, OpCode, Query};
use hickory_resolver::proto::rr::{Name, RData, RecordType};

use crate::names::{self, udp_exchange};

pub const MDNS_PORT: u16 = 5353;

pub fn encode_request(ip: Ipv4Addr, id: u16) -> Option<Vec<u8>> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(Name::from(ip), RecordType::PTR));
    message.to_vec().ok()
}

/// Premier enregistrement PTR de la réponse qui porte sur `ip`.
pub fn parse_reply(packet: &[u8], ip: Ipv4Addr, id: u16) -> Option<String> {
    let message = Message::from_vec(packet).ok()?;
    if message.metadata.message_type != MessageType::Response || message.metadata.id != id {
        return None;
    }
    let wanted = Name::from(ip);
    message
        .answers
        .iter()
        .filter(|record| record.name == wanted)
        .find_map(|record| match &record.data {
            RData::PTR(target) => names::clean(&target.0.to_utf8()),
            _ => None,
        })
}

pub async fn query(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let id = names::transaction_id(ip);
    let request = encode_request(ip, id)?;
    udp_exchange(ip, MDNS_PORT, &request, timeout, |packet| {
        parse_reply(packet, ip, id)
    })
    .await
}

/// Service que les appareils Apple et certains NAS annoncent avec leur modèle.
const DEVICE_INFO: &str = "_device-info._tcp.local.";

/// Modèle de l'appareil (`model=MacBookPro18,3`), s'il l'annonce.
pub async fn device_model(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let id = names::transaction_id(ip);
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    let name = Name::from_ascii(DEVICE_INFO).ok()?;
    message.add_query(Query::query(name, RecordType::PTR));
    let request = message.to_vec().ok()?;
    udp_exchange(ip, MDNS_PORT, &request, timeout, |packet| {
        parse_model(packet, id)
    })
    .await
}

fn parse_model(packet: &[u8], id: u16) -> Option<String> {
    let message = Message::from_vec(packet).ok()?;
    if message.metadata.message_type != MessageType::Response || message.metadata.id != id {
        return None;
    }
    message
        .answers
        .iter()
        .chain(&message.additionals)
        .find_map(|record| match &record.data {
            RData::TXT(txt) => txt.txt_data.iter().find_map(|entry| {
                let text = String::from_utf8_lossy(entry);
                names::clean(text.strip_prefix("model=")?)
            }),
            _ => None,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::Record;
    use hickory_resolver::proto::rr::rdata::PTR;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);

    fn reply(id: u16, owner: Ipv4Addr, target: &str) -> Vec<u8> {
        let mut message = Message::new(id, MessageType::Response, OpCode::Query);
        let target = Name::from_ascii(target).unwrap();
        message.answers.push(Record::from_rdata(
            Name::from(owner),
            120,
            RData::PTR(PTR(target)),
        ));
        message.to_vec().unwrap()
    }

    #[test]
    fn request_asks_reverse_ptr() {
        let packet = encode_request(IP, 42).unwrap();
        let message = Message::from_vec(&packet).unwrap();
        assert_eq!(message.metadata.id, 42);
        assert_eq!(message.queries.len(), 1);
        assert_eq!(message.queries[0].query_type(), RecordType::PTR);
        assert_eq!(
            message.queries[0].name().to_utf8(),
            "50.1.168.192.in-addr.arpa."
        );
    }

    #[test]
    fn extracts_local_name() {
        let packet = reply(42, IP, "NAS-SALON.local.");
        assert_eq!(
            parse_reply(&packet, IP, 42).as_deref(),
            Some("NAS-SALON.local")
        );
    }

    #[test]
    fn ignores_other_hosts_and_transactions() {
        let other = Ipv4Addr::new(192, 168, 1, 51);
        assert_eq!(parse_reply(&reply(42, other, "x.local."), IP, 42), None);
        assert_eq!(parse_reply(&reply(43, IP, "x.local."), IP, 42), None);
        assert_eq!(parse_reply(&encode_request(IP, 42).unwrap(), IP, 42), None);
        assert_eq!(parse_reply(&[1, 2, 3], IP, 42), None);
    }
}
