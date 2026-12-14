//! Table des voisins du système (cache ARP), lue sans privilège : netlink sous Linux,
//! IP Helper sous Windows.

use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use thiserror::Error;

use crate::i18n::{tr, trf};
use crate::mac::MacAddr;

#[cfg(windows)]
mod iphlp;
#[cfg(target_os = "linux")]
mod netlink;

#[cfg(windows)]
pub use iphlp::IpHelperNeighbors as SystemNeighbors;
#[cfg(target_os = "linux")]
pub use netlink::NetlinkNeighbors as SystemNeighbors;

const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum NeighborError {
    #[error("{}", trf("connexion à la table des voisins impossible : {}", &[.0]))]
    Connection(std::io::Error),
    #[error("{}", trf("lecture de la table des voisins impossible : {}", &[.0]))]
    Request(String),
    #[error("{}", tr("la table des voisins n'a pas répondu à temps"))]
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighborState {
    /// Le système vient de confirmer la présence de l'hôte.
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

/// Source partagée entre les passages de la surveillance.
impl<T: NeighborSource> NeighborSource for std::sync::Arc<T> {
    fn snapshot(&self) -> impl Future<Output = Result<Vec<Neighbor>, NeighborError>> + Send {
        (**self).snapshot()
    }
}
