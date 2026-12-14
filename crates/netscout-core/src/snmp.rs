//! Encre, toner et compteur de pages des imprimantes réseau, lus par SNMP (R5).
//!
//! Ce qui est envoyé : des requêtes SNMP GETNEXT en lecture seule (v2c, puis v1 sans réponse),
//! sur le port UDP 161 de l'imprimante, avec la communauté des réglages (`public` par défaut).
//! On lit la table des consommables de la Printer-MIB (RFC 3805 : prtMarkerSuppliesDescription,
//! MaxCapacity, Level, Class) et le compteur prtMarkerLifeCount. Rien n'est jamais écrit
//! (aucun SET). L'encodage BER est fait ici, à la main.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use serde::Serialize;

use crate::host::HostRecord;
use crate::i18n::{self, Lang, tr, trf};
use crate::services::ServiceKind;

/// Message affiché quand l'imprimante ne répond pas.
pub fn unavailable() -> &'static str {
    tr("non disponible (SNMP désactivé ou imprimante USB)")
}
const PORT: u16 = 161;
const TIMEOUT: Duration = Duration::from_millis(1200);
const TRIES: usize = 2;
/// Plus grande réponse lue ; au-delà, « réponse trop longue ».
const MAX_RESPONSE: usize = 4096;
/// Garde-fou : une imprimante a rarement plus d'une dizaine de consommables.
const MAX_ROWS: usize = 32;

/// prtMarkerSuppliesEntry : les colonnes sont 43.11.1.1.N.
const SUPPLIES: [u32; 10] = [1, 3, 6, 1, 2, 1, 43, 11, 1, 1];
const COLUMN_CLASS: u32 = 4;
const COLUMN_DESCRIPTION: u32 = 6;
const COLUMN_MAX: u32 = 8;
const COLUMN_LEVEL: u32 = 9;
const LIFE_COUNT: [u32; 10] = [1, 3, 6, 1, 2, 1, 43, 10, 2, 1];
const COLUMN_LIFE: u32 = 4;
/// prtMarkerSuppliesClass : receptacle (bac de récupération du toner usagé).
const CLASS_RECEPTACLE: i64 = 3;

/// Fabricants d'imprimantes reconnus par la MAC (HP est écarté : il fait aussi des PC).
const PRINTER_VENDORS: [&str; 11] = [
    "brother", "canon", "epson", "kyocera", "lexmark", "ricoh", "xerox", "konica", "sharp", "oki",
    "zebra",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Percent(u8),
    /// L'imprimante dit seulement qu'il en reste.
    SomeRemaining,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Supply {
    pub name: String,
    pub level: Level,
    /// Bac de récupération : le niveau est la place qui reste.
    pub receptacle: bool,
}

impl Supply {
    /// « Toner noir : 45 % ».
    pub fn label(&self) -> String {
        let level = match self.level {
            Level::Percent(percent) if self.receptacle => trf("place restante {} %", &[&percent]),
            Level::Percent(percent) => trf("{} %", &[&percent]),
            Level::SomeRemaining => tr("il en reste").to_owned(),
            Level::Unknown => tr("niveau inconnu").to_owned(),
        };
        trf("{} : {}", &[&self.name, &level])
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PrinterReport {
    pub supplies: Vec<Supply>,
    /// Pages imprimées depuis la fabrication (prtMarkerLifeCount).
    pub pages: Option<u64>,
}

impl PrinterReport {
    /// Une information par ligne, pour l'affichage et la copie.
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self.supplies.iter().map(Supply::label).collect();
        if let Some(pages) = self.pages {
            lines.push(trf("Pages imprimées : {}", &[&group_thousands(pages)]));
        }
        if lines.is_empty() {
            lines.push(tr("L'imprimante répond mais ne décrit pas ses consommables.").to_owned());
        }
        lines
    }
}

fn group_thousands(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(match i18n::current() {
                Lang::Fr => '\u{202f}',
                Lang::En => ',',
            });
        }
        out.push(digit);
    }
    out
}

/// Appareil reconnu comme imprimante : port d'impression ouvert ou fabricant connu.
pub fn is_printer(record: &HostRecord) -> bool {
    record
        .services
        .iter()
        .any(|service| service.kind.is_some_and(ServiceKind::is_printing))
        || record.vendor.as_deref().is_some_and(|vendor| {
            let vendor = vendor.to_lowercase();
            PRINTER_VENDORS.iter().any(|known| {
                vendor
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|word| word == *known)
            })
        })
}

// --- BER ---------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Integer(i64),
    Text(Vec<u8>),
    Unsigned(u64),
    /// NULL, noSuchObject, noSuchInstance, endOfMibView, ou un type sans intérêt ici.
    Nothing,
}

fn push_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_length(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn integer(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let redundant = (bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut chunk = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        content.extend(chunk.iter().rev());
    }
    tlv(0x06, &content)
}

/// Requête GETNEXT (PDU 0xa1) pour ces OID ; `version` 1 = v2c, 0 = v1.
fn get_next(version: i64, community: &str, request_id: i32, oids: &[Vec<u32>]) -> Vec<u8> {
    let bindings: Vec<u8> = oids
        .iter()
        .flat_map(|arcs| tlv(0x30, &[oid(arcs), vec![0x05, 0x00]].concat()))
        .collect();
    let pdu = [
        integer(i64::from(request_id)),
        integer(0),
        integer(0),
        tlv(0x30, &bindings),
    ]
    .concat();
    let message = [
        integer(version),
        tlv(0x04, community.as_bytes()),
        tlv(0xa1, &pdu),
    ]
    .concat();
    tlv(0x30, &message)
}

/// Lit un TLV : (étiquette, contenu, reste).
fn read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let len = rest[..count]
            .iter()
            .fold(0usize, |len, &byte| (len << 8) | usize::from(byte));
        (len, &rest[count..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

fn read_integer(content: &[u8]) -> Option<i64> {
    if content.is_empty() || content.len() > 8 {
        return None;
    }
    let negative = content[0] & 0x80 != 0;
    Some(
        content
            .iter()
            .fold(if negative { -1 } else { 0 }, |value, &byte| {
                (value << 8) | i64::from(byte)
            }),
    )
}

fn read_oid(content: &[u8]) -> Option<Vec<u32>> {
    let (&first, rest) = content.split_first()?;
    let mut arcs = vec![u32::from(first / 40).min(2), 0];
    arcs[1] = u32::from(first) - arcs[0] * 40;
    let mut arc: u32 = 0;
    for &byte in rest {
        arc = arc.checked_mul(128)? | u32::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            arcs.push(arc);
            arc = 0;
        }
    }
    Some(arcs)
}

/// Réponse (PDU 0xa2) à `request_id` : (OID, valeur) de chaque liaison, ou None si l'agent
/// signale une erreur (v1 : fin de la MIB) ou si le message est illisible.
fn parse_response(data: &[u8], request_id: i32) -> Option<Vec<(Vec<u32>, Value)>> {
    let (0x30, message, _) = read_tlv(data)? else {
        return None;
    };
    let (0x02, _, rest) = read_tlv(message)? else {
        return None;
    };
    let (0x04, _, rest) = read_tlv(rest)? else {
        return None;
    };
    let (0xa2, pdu, _) = read_tlv(rest)? else {
        return None;
    };
    let (0x02, id, rest) = read_tlv(pdu)? else {
        return None;
    };
    if read_integer(id)? != i64::from(request_id) {
        return None;
    }
    let (0x02, status, rest) = read_tlv(rest)? else {
        return None;
    };
    if read_integer(status)? != 0 {
        return None;
    }
    let (0x02, _, rest) = read_tlv(rest)? else {
        return None;
    };
    let (0x30, mut bindings, _) = read_tlv(rest)? else {
        return None;
    };
    let mut out = Vec::new();
    while !bindings.is_empty() {
        let (0x30, binding, rest) = read_tlv(bindings)? else {
            return None;
        };
        bindings = rest;
        let (0x06, name, rest) = read_tlv(binding)? else {
            return None;
        };
        let (tag, value, _) = read_tlv(rest)?;
        let value = match tag {
            0x02 => Value::Integer(read_integer(value)?),
            0x04 => Value::Text(value.to_vec()),
            0x41 | 0x42 | 0x43 | 0x46 => Value::Unsigned(
                value
                    .iter()
                    .fold(0u64, |acc, &byte| (acc << 8) | u64::from(byte)),
            ),
            _ => Value::Nothing,
        };
        out.push((read_oid(name)?, value));
    }
    Some(out)
}

// --- Lecture -----------------------------------------------------------------------------

fn column(table: &[u32], column: u32) -> Vec<u32> {
    let mut arcs = table.to_vec();
    arcs.push(column);
    arcs
}

/// Texte d'un agent : nettoyé et borné comme un nom reçu du réseau.
fn text(bytes: &[u8]) -> String {
    crate::names::clean(&String::from_utf8_lossy(bytes)).unwrap_or_default()
}

/// Assemble les lignes de la table des consommables, par index.
fn supplies(rows: &BTreeMap<Vec<u32>, BTreeMap<u32, Value>>) -> Vec<Supply> {
    rows.values()
        .map(|row| {
            let number = |column| match row.get(&column) {
                Some(Value::Integer(value)) => Some(*value),
                _ => None,
            };
            let name = match row.get(&COLUMN_DESCRIPTION) {
                Some(Value::Text(bytes)) if !text(bytes).is_empty() => text(bytes),
                _ => "Consommable".to_owned(),
            };
            let level = match (number(COLUMN_LEVEL), number(COLUMN_MAX)) {
                (Some(level), Some(max)) if level >= 0 && max > 0 => {
                    Level::Percent((level.min(max) * 100 / max) as u8)
                }
                (Some(-3), _) => Level::SomeRemaining,
                _ => Level::Unknown,
            };
            Supply {
                name,
                level,
                receptacle: number(COLUMN_CLASS) == Some(CLASS_RECEPTACLE),
            }
        })
        .collect()
}

struct Agent {
    socket: tokio::net::UdpSocket,
    community: String,
    version: i64,
    request_id: i32,
}

impl Agent {
    async fn get_next(&mut self, oids: &[Vec<u32>]) -> Result<Vec<(Vec<u32>, Value)>, Failure> {
        let mut buffer = [0u8; MAX_RESPONSE + 1];
        for _ in 0..TRIES {
            self.request_id = self.request_id.wrapping_add(1) & 0x7fff_ffff;
            let request = get_next(self.version, &self.community, self.request_id, oids);
            self.socket
                .send(&request)
                .await
                .map_err(|_| Failure::Silent)?;
            let deadline = tokio::time::Instant::now() + TIMEOUT;
            while let Ok(received) =
                tokio::time::timeout_at(deadline, self.socket.recv(&mut buffer)).await
            {
                let len = match received {
                    Ok(len) if len > MAX_RESPONSE => return Err(Failure::TooLong),
                    Ok(len) => len,
                    // Windows refuse un datagramme plus grand que le tampon (WSAEMSGSIZE).
                    Err(error) if cfg!(windows) && error.raw_os_error() == Some(10040) => {
                        return Err(Failure::TooLong);
                    }
                    Err(_) => break,
                };
                if let Some(bindings) = parse_response(&buffer[..len], self.request_id) {
                    return Ok(bindings);
                }
                // Erreur de l'agent (v1 : fin de la MIB) pour cette requête : rien de plus.
                if parse_status(&buffer[..len], self.request_id) {
                    return Ok(Vec::new());
                }
            }
        }
        Err(Failure::Silent)
    }
}

/// Réponse d'erreur à cette requête (statut non nul), à ne pas confondre avec un silence.
fn parse_status(data: &[u8], request_id: i32) -> bool {
    (|| {
        let (_, message, _) = read_tlv(data)?;
        let (_, _, rest) = read_tlv(message)?;
        let (_, _, rest) = read_tlv(rest)?;
        let (0xa2, pdu, _) = read_tlv(rest)? else {
            return None;
        };
        let (_, id, rest) = read_tlv(pdu)?;
        let (_, status, _) = read_tlv(rest)?;
        Some(read_integer(id)? == i64::from(request_id) && read_integer(status)? != 0)
    })()
    .unwrap_or(false)
}

enum Failure {
    Silent,
    TooLong,
}

impl Failure {
    fn message(self) -> String {
        match self {
            Self::Silent => unavailable().to_owned(),
            Self::TooLong => trf("réponse trop longue (plus de {} octets)", &[&MAX_RESPONSE]),
        }
    }
}

/// Lit les consommables et le compteur de l'imprimante `ip`.
pub async fn read(ip: Ipv4Addr, community: &str) -> Result<PrinterReport, String> {
    read_at(SocketAddrV4::new(ip, PORT), community).await
}

async fn read_at(address: SocketAddrV4, community: &str) -> Result<PrinterReport, String> {
    let socket = tokio::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|error| format!("socket UDP : {error}"))?;
    socket
        .connect(address)
        .await
        .map_err(|error| format!("{} : {error}", address.ip()))?;
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |elapsed| elapsed.subsec_nanos());
    let mut agent = Agent {
        socket,
        community: community.to_owned(),
        version: 1,
        request_id: (seed & 0x3fff_ffff) as i32,
    };
    let columns = [COLUMN_CLASS, COLUMN_DESCRIPTION, COLUMN_MAX, COLUMN_LEVEL];
    let mut cursor: Vec<Vec<u32>> = columns.iter().map(|&c| column(&SUPPLIES, c)).collect();
    let mut first = agent.get_next(&cursor).await;
    if matches!(first, Err(Failure::Silent)) {
        agent.version = 0;
        first = agent.get_next(&cursor).await;
    }
    let mut bindings = first.map_err(Failure::message)?;
    let mut rows: BTreeMap<Vec<u32>, BTreeMap<u32, Value>> = BTreeMap::new();
    for _ in 0..MAX_ROWS {
        let mut progressed = false;
        for (slot, (name, value)) in bindings.into_iter().enumerate().take(columns.len()) {
            let prefix = column(&SUPPLIES, columns[slot]);
            if name.len() > prefix.len() && name.starts_with(&prefix) && name > cursor[slot] {
                rows.entry(name[prefix.len()..].to_vec())
                    .or_default()
                    .insert(columns[slot], value);
                cursor[slot] = name;
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
        bindings = agent.get_next(&cursor).await.map_err(Failure::message)?;
    }
    let life = column(&LIFE_COUNT, COLUMN_LIFE);
    let pages = agent
        .get_next(std::slice::from_ref(&life))
        .await
        .ok()
        .and_then(|bindings| bindings.into_iter().next())
        .and_then(|(name, value)| match value {
            Value::Integer(count) if name.starts_with(&life) && count >= 0 => Some(count as u64),
            Value::Unsigned(count) if name.starts_with(&life) => Some(count),
            _ => None,
        });
    Ok(PrinterReport {
        supplies: supplies(&rows),
        pages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::Service;
    use std::net::SocketAddr;

    /// Recette : U+202E passait, et un nom de consommable de 3000 caractères restait entier.
    #[test]
    fn agent_text_is_cleaned_and_bounded() {
        let long = format!("Toner\u{202E}noir\u{1b}[2J{}", "x".repeat(3000));
        let cleaned = text(long.as_bytes());
        assert!(cleaned.starts_with("Tonernoir[2Jxxx"), "{cleaned}");
        assert!(cleaned.chars().count() <= 128);
        assert!(!cleaned.chars().any(crate::names::is_unsafe));
    }

    /// Recette : une réponse plus grande que le tampon donnait un « non disponible » muet.
    #[tokio::test]
    async fn oversized_reply_is_reported() {
        let agent = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let Ok(SocketAddr::V4(address)) = agent.local_addr() else {
            panic!("adresse IPv4 attendue");
        };
        tokio::spawn(async move {
            let mut request = [0u8; 1500];
            while let Ok((_, from)) = agent.recv_from(&mut request).await {
                let _ = agent.send_to(&[0x30; 5000], from).await;
            }
        });
        let started = std::time::Instant::now();
        let error = read_at(address, "public").await.unwrap_err();
        assert!(error.starts_with("réponse trop longue"), "{error}");
        assert!(started.elapsed() < TIMEOUT, "{:?}", started.elapsed());
    }

    #[test]
    fn encodes_a_get_next_like_net_snmp() {
        // Équivalent de « snmpgetnext -v2c -c public <ip> 1.3.6.1.2.1.1.1 », request-id 0x1234,
        // octet par octet selon RFC 3416 et les règles BER.
        let request = get_next(1, "public", 0x1234, &[vec![1, 3, 6, 1, 2, 1, 1, 1]]);
        assert_eq!(
            request,
            [
                0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa1,
                0x19, 0x02, 0x02, 0x12, 0x34, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x30,
                0x0b, 0x06, 0x07, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x05, 0x00,
            ]
        );
    }

    #[test]
    fn integers_and_oids_round_trip() {
        for value in [
            0,
            1,
            127,
            128,
            255,
            256,
            -1,
            -2,
            -3,
            -128,
            -129,
            65_535,
            i64::from(i32::MAX),
        ] {
            let encoded = integer(value);
            let (tag, content, rest) = read_tlv(&encoded).unwrap();
            assert_eq!((tag, rest.len()), (0x02, 0));
            assert_eq!(read_integer(content), Some(value), "{value}");
        }
        assert_eq!(integer(128), [0x02, 0x02, 0x00, 0x80]);
        assert_eq!(integer(-3), [0x02, 0x01, 0xfd]);
        let arcs = vec![1, 3, 6, 1, 4, 1, 2_680, 1_000_000];
        let encoded = oid(&arcs);
        let (_, content, _) = read_tlv(&encoded).unwrap();
        assert_eq!(read_oid(content), Some(arcs));
        assert_eq!(
            oid(&[1, 3, 6, 1, 4, 1, 311]),
            [0x06, 0x07, 0x2b, 6, 1, 4, 1, 0x82, 0x37]
        );
    }

    #[test]
    fn long_lengths_are_read() {
        let content = vec![b'x'; 300];
        let encoded = tlv(0x04, &content);
        assert_eq!(&encoded[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let (_, read, _) = read_tlv(&encoded).unwrap();
        assert_eq!(read.len(), 300);
        assert!(read_tlv(&encoded[..100]).is_none());
    }

    fn response(request_id: i32, status: i64, bindings: &[(Vec<u32>, Vec<u8>)]) -> Vec<u8> {
        let list: Vec<u8> = bindings
            .iter()
            .flat_map(|(name, value)| tlv(0x30, &[oid(name), value.clone()].concat()))
            .collect();
        let pdu = [
            integer(i64::from(request_id)),
            integer(status),
            integer(0),
            tlv(0x30, &list),
        ]
        .concat();
        tlv(
            0x30,
            &[integer(1), tlv(0x04, b"public"), tlv(0xa2, &pdu)].concat(),
        )
    }

    #[test]
    fn reads_a_response() {
        let name = vec![1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 1];
        let data = response(
            7,
            0,
            &[
                (name.clone(), integer(45)),
                (name.clone(), tlv(0x04, b"Black Toner\0")),
                (name.clone(), tlv(0x41, &[0x01, 0x00])),
                (name.clone(), vec![0x82, 0x00]),
            ],
        );
        let bindings = parse_response(&data, 7).unwrap();
        assert_eq!(bindings[0], (name.clone(), Value::Integer(45)));
        assert_eq!(bindings[1].1, Value::Text(b"Black Toner\0".to_vec()));
        assert_eq!(bindings[2].1, Value::Unsigned(256));
        assert_eq!(bindings[3].1, Value::Nothing);
        assert!(parse_response(&data, 8).is_none());
        let error = response(7, 2, &[]);
        assert!(parse_response(&error, 7).is_none());
        assert!(parse_status(&error, 7));
        assert!(!parse_status(&data, 7));
    }

    #[test]
    fn supplies_become_percentages() {
        let mut rows: BTreeMap<Vec<u32>, BTreeMap<u32, Value>> = BTreeMap::new();
        let row = |description: &str, class: i64, max: i64, level: i64| {
            BTreeMap::from([
                (
                    COLUMN_DESCRIPTION,
                    Value::Text(description.as_bytes().to_vec()),
                ),
                (COLUMN_CLASS, Value::Integer(class)),
                (COLUMN_MAX, Value::Integer(max)),
                (COLUMN_LEVEL, Value::Integer(level)),
            ])
        };
        rows.insert(vec![1, 1], row("Toner noir", 4, 7_000, 3_150));
        rows.insert(vec![1, 2], row("Toner cyan", 4, -2, -3));
        rows.insert(vec![1, 3], row("Bac de récupération", 3, 100, 70));
        rows.insert(vec![1, 4], row("", 4, -2, -2));
        let report = PrinterReport {
            supplies: supplies(&rows),
            pages: Some(12_345),
        };
        assert_eq!(
            report.lines(),
            [
                "Toner noir : 45 %",
                "Toner cyan : il en reste",
                "Bac de récupération : place restante 70 %",
                "Consommable : niveau inconnu",
                "Pages imprimées : 12\u{202f}345",
            ]
        );
    }

    #[test]
    fn printers_are_recognised() {
        let mut record = HostRecord::default();
        assert!(!is_printer(&record));
        record.vendor = Some("Brother Industries, LTD.".into());
        assert!(is_printer(&record));
        record.vendor = Some("Hewlett Packard".into());
        assert!(!is_printer(&record));
        record.vendor = Some("Okidata".into());
        assert!(!is_printer(&record));
        record.services = vec![Service::new(9100)];
        assert!(is_printer(&record));
    }
}
