//! Résolution des noms d'hôte : DNS inverse, mDNS et NetBIOS, interrogés en parallèle.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

use crate::iface::NetInterface;
use crate::mac::MacAddr;
use crate::{mdns, netbios};

/// Les noms viennent du réseau : on les borne pour qu'un appareil ne casse pas l'affichage.
const MAX_NAME_CHARS: usize = 128;
const MAX_DATAGRAM: usize = 1500;

/// Origine d'un nom, dans l'ordre de préférence pour l'affichage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    Dns,
    Mdns,
    Netbios,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostName {
    pub name: String,
    pub source: NameSource,
}

/// Tout ce que la résolution a appris sur un hôte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameLookup {
    /// Triés par préférence de source.
    pub names: Vec<HostName>,
    pub workgroup: Option<String>,
    /// MAC annoncée par NetBIOS, utile hors du sous-réseau local.
    pub mac: Option<MacAddr>,
}

/// Caractère à retirer d'un texte venu du réseau : les contrôles (ESC des séquences de
/// terminal compris), et ceux qui changent le sens ou la visibilité du texte affiché : marques
/// et isolats bidirectionnels (U+202E retourne la ligne), largeur nulle, séparateurs de ligne.
pub fn is_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
        )
}

/// Nettoie un nom reçu du réseau : sans caractères de contrôle ni bidirectionnels, sans point
/// final, borné. `None` s'il ne reste rien.
pub fn clean(raw: &str) -> Option<String> {
    let name: String = raw
        .trim_matches(|c: char| c.is_whitespace() || c == '\0')
        .trim_end_matches('.')
        .chars()
        .filter(|&c| !is_unsafe(c))
        .take(MAX_NAME_CHARS)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// Identifiant de transaction peu prévisible, sans dépendre d'un générateur aléatoire.
pub(crate) fn transaction_id(ip: Ipv4Addr) -> u16 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    (nanos ^ (nanos >> 16) ^ u32::from(ip)) as u16
}

/// Envoie un datagramme et attend la première réponse de `ip` que `parse` accepte.
pub(crate) async fn udp_exchange<T>(
    ip: Ipv4Addr,
    port: u16,
    request: &[u8],
    timeout: Duration,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> Option<T> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()?;
    let target = SocketAddr::from((ip, port));
    socket.send_to(request, target).await.ok()?;
    let mut buffer = vec![0; MAX_DATAGRAM];
    let receive = async {
        loop {
            let (len, from) = socket.recv_from(&mut buffer).await.ok()?;
            if from.ip() != IpAddr::V4(ip) {
                continue;
            }
            if let Some(parsed) = parse(&buffer[..len]) {
                return Some(parsed);
            }
        }
    };
    tokio::time::timeout(timeout, receive).await.ok().flatten()
}

/// Serveur DNS d'un réseau local, interrogé en plus du système pour les adresses de ce réseau.
struct LocalDns {
    network: Ipv4Net,
    resolver: TokioResolver,
}

/// Résolveur des trois sources. À créer dans un runtime tokio.
pub struct NameResolver {
    system: Option<TokioResolver>,
    /// Passerelles des interfaces : la box connaît souvent les noms DHCP que le DNS du système
    /// (résolveur public, systemd-resolved) ignore.
    local: Vec<LocalDns>,
}

impl NameResolver {
    pub fn new(interfaces: &[NetInterface]) -> Self {
        let system = match Resolver::builder_tokio() {
            Ok(mut builder) => {
                tune(builder.options_mut());
                builder.build().ok()
            }
            Err(error) => {
                tracing::warn!(%error, "configuration DNS du système illisible");
                None
            }
        };
        let local = interfaces
            .iter()
            .filter(|interface| interface.is_up)
            .filter_map(|interface| Some((interface.gateway?, &interface.networks)))
            .flat_map(|(gateway, networks)| {
                networks
                    .iter()
                    .filter(move |network| network.contains(&gateway))
                    .map(move |network| (gateway, network.trunc()))
            })
            .filter_map(|(gateway, network)| {
                let config = ResolverConfig::from_name_servers(vec![NameServerConfig::udp(
                    IpAddr::V4(gateway),
                )]);
                let mut builder =
                    Resolver::builder_with_config(config, TokioRuntimeProvider::default());
                tune(builder.options_mut());
                let resolver = builder.build().ok()?;
                Some(LocalDns { network, resolver })
            })
            .collect();
        Self { system, local }
    }

    pub async fn resolve(&self, ip: Ipv4Addr, timeout: Duration) -> NameLookup {
        let (dns, mdns, nbstat) = tokio::join!(
            self.reverse_dns(ip, timeout),
            mdns::query(ip, timeout),
            netbios::query(ip, timeout),
        );
        let mut lookup = NameLookup::default();
        let mut add = |name: Option<String>, source| {
            if let Some(name) = name {
                lookup.names.push(HostName { name, source });
            }
        };
        add(dns, NameSource::Dns);
        add(mdns, NameSource::Mdns);
        if let Some(reply) = nbstat {
            add(
                reply.computer_name().map(str::to_owned),
                NameSource::Netbios,
            );
            lookup.workgroup = reply.workgroup().map(str::to_owned);
            lookup.mac = reply.mac;
        }
        lookup
    }

    async fn reverse_dns(&self, ip: Ipv4Addr, timeout: Duration) -> Option<String> {
        let local = self
            .local
            .iter()
            .find(|dns| dns.network.contains(&ip))
            .map(|dns| &dns.resolver);
        let (system, local) = tokio::join!(
            ptr(self.system.as_ref(), ip, timeout),
            ptr(local, ip, timeout),
        );
        system.or(local)
    }
}

fn tune(options: &mut hickory_resolver::config::ResolverOpts) {
    options.attempts = 1;
    options.cache_size = 0;
}

async fn ptr(resolver: Option<&TokioResolver>, ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let lookup = tokio::time::timeout(timeout, resolver?.reverse_lookup(IpAddr::V4(ip)))
        .await
        .ok()?
        .ok()?;
    // Un hôte peut avoir plusieurs PTR, dans un ordre variable : on garde toujours le même.
    lookup
        .answers()
        .iter()
        .filter_map(|record| match &record.data {
            RData::PTR(target) => clean(&target.0.to_utf8()),
            _ => None,
        })
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_network_names() {
        assert_eq!(clean("nas.lan.").as_deref(), Some("nas.lan"));
        assert_eq!(clean("  BUREAU\0\0 ").as_deref(), Some("BUREAU"));
        assert_eq!(clean("a\u{1b}[31mb\n").as_deref(), Some("a[31mb"));
        // Recette : U+202E (« RLO ») et les autres caractères bidirectionnels passaient.
        assert_eq!(
            clean("facture\u{202E}fdp.exe\u{2066}\u{200F}\u{FEFF}").as_deref(),
            Some("facturefdp.exe")
        );
        assert_eq!(clean("\u{202E}\u{200B}"), None);
        assert_eq!(clean(" . "), None);
        assert_eq!(clean(&"x".repeat(500)).map(|name| name.len()), Some(128));
    }

    #[test]
    fn sources_are_ordered_by_preference() {
        assert!(NameSource::Dns < NameSource::Mdns);
        assert!(NameSource::Mdns < NameSource::Netbios);
    }

    #[tokio::test]
    async fn udp_exchange_ignores_garbage_then_accepts() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let mut buffer = [0; 64];
            let (_, client) = server.recv_from(&mut buffer).await.unwrap();
            server.send_to(b"bruit", client).await.unwrap();
            server.send_to(b"ok", client).await.unwrap();
        });
        let reply = udp_exchange(
            Ipv4Addr::LOCALHOST,
            port,
            b"question",
            Duration::from_secs(2),
            |packet| (packet == b"ok").then_some(()),
        )
        .await;
        assert_eq!(reply, Some(()));
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn udp_exchange_times_out_without_answer() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let reply = udp_exchange(
            Ipv4Addr::LOCALHOST,
            port,
            b"question",
            Duration::from_millis(100),
            |_| Some(()),
        )
        .await;
        assert_eq!(reply, None);
        drop(server);
    }
}
