//! Table des voisins du noyau (ARP), lue par netlink sans privilège.

use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use futures::TryStreamExt;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use thiserror::Error;

use crate::mac::MacAddr;

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum NeighborError {
    #[error("connexion netlink impossible : {0}")]
    Connection(#[from] std::io::Error),
    #[error("lecture de la table des voisins impossible : {0}")]
    Request(#[from] rtnetlink::Error),
    #[error("la table des voisins n'a pas répondu à temps")]
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborState {
    /// Le noyau vient de confirmer la présence de l'hôte.
    Reachable,
    /// Connu, mais sans confirmation récente : l'hôte peut être parti depuis.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
    pub state: NeighborState,
}

/// Source de la table des voisins, remplaçable dans les tests.
pub trait NeighborSource: Send + Sync + 'static {
    fn snapshot(&self) -> impl Future<Output = Result<Vec<Neighbor>, NeighborError>> + Send;
}

/// Lecture réelle via `rtnetlink`.
#[derive(Clone, Copy, Debug, Default)]
pub struct NetlinkNeighbors;

impl NeighborSource for NetlinkNeighbors {
    async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
        let (connection, handle, _messages) = rtnetlink::new_connection()?;
        let connection = tokio::spawn(connection);
        let dump = handle
            .neighbours()
            .get()
            .set_address_family(AddressFamily::Inet)
            .execute()
            .try_collect::<Vec<_>>();
        let result = tokio::time::timeout(SNAPSHOT_TIMEOUT, dump).await;
        connection.abort();
        let messages = result.map_err(|_| NeighborError::Timeout)??;
        Ok(messages.iter().filter_map(from_message).collect())
    }
}

/// Garde les entrées porteuses d'une MAC ; `Failed` et `Incomplete` n'en sont pas des preuves.
fn from_message(message: &NeighbourMessage) -> Option<Neighbor> {
    let state = match message.header.state {
        NeighbourState::Reachable => NeighborState::Reachable,
        NeighbourState::Stale
        | NeighbourState::Delay
        | NeighbourState::Probe
        | NeighbourState::Permanent => NeighborState::Unconfirmed,
        _ => return None,
    };
    let mut ip = None;
    let mut mac = None;
    for attribute in &message.attributes {
        match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(address)) => ip = Some(*address),
            NeighbourAttribute::LinkLayerAddress(bytes) => mac = MacAddr::from_slice(bytes),
            _ => {}
        }
    }
    let mac = mac.filter(|mac| !mac.is_zero())?;
    Some(Neighbor {
        ip: ip?,
        mac,
        state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0xAA, 0xBB, 0xCC, 1, 2, 3];
    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

    fn message(state: NeighbourState, mac: &[u8]) -> NeighbourMessage {
        let mut message = NeighbourMessage::default();
        message.header.state = state;
        message.attributes = vec![
            NeighbourAttribute::Destination(NeighbourAddress::Inet(IP)),
            NeighbourAttribute::LinkLayerAddress(mac.to_vec()),
        ];
        message
    }

    #[test]
    fn reachable_entry_is_kept() {
        let neighbor = from_message(&message(NeighbourState::Reachable, &MAC)).unwrap();
        assert_eq!(neighbor.ip, IP);
        assert_eq!(neighbor.mac, MacAddr::new(MAC));
        assert_eq!(neighbor.state, NeighborState::Reachable);
    }

    #[test]
    fn stale_entry_is_unconfirmed() {
        let neighbor = from_message(&message(NeighbourState::Stale, &MAC)).unwrap();
        assert_eq!(neighbor.state, NeighborState::Unconfirmed);
    }

    #[test]
    fn failed_incomplete_and_empty_mac_are_dropped() {
        assert!(from_message(&message(NeighbourState::Failed, &MAC)).is_none());
        assert!(from_message(&message(NeighbourState::Incomplete, &MAC)).is_none());
        assert!(from_message(&message(NeighbourState::Reachable, &[0; 6])).is_none());
        assert!(from_message(&message(NeighbourState::Reachable, &[])).is_none());
    }
}
