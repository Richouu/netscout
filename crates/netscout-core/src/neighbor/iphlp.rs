//! Windows : cache ARP lu par `GetIpNetTable2` (IP Helper), sans privilège.

use std::net::Ipv4Addr;

use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, NL_NEIGHBOR_STATE, NlnsDelay, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale,
};

use super::{Neighbor, NeighborError, NeighborSource, NeighborState, SNAPSHOT_TIMEOUT};
use crate::mac::MacAddr;

#[derive(Clone, Copy, Debug, Default)]
pub struct IpHelperNeighbors;

impl NeighborSource for IpHelperNeighbors {
    async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
        let read = tokio::task::spawn_blocking(read_table);
        match tokio::time::timeout(SNAPSHOT_TIMEOUT, read).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(NeighborError::Request(error.to_string())),
            Err(_) => Err(NeighborError::Timeout),
        }
    }
}

fn read_table() -> Result<Vec<Neighbor>, NeighborError> {
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    // SAFETY: `GetIpNetTable2` alloue la table et y fait pointer `table` ; elle est libérée
    // plus bas par `FreeMibTable`, et seulement si l'appel a réussi.
    let status = unsafe { GetIpNetTable2(AF_INET, &raw mut table) };
    if status != NO_ERROR || table.is_null() {
        return Err(NeighborError::Request(format!(
            "GetIpNetTable2 : code {status}"
        )));
    }
    // SAFETY: la table est valide ; `Table` est un tableau C de `NumEntries` lignes qui
    // commence au champ `Table`, plus long que sa déclaration Rust (`[_; 1]`).
    let rows = unsafe {
        let count = (*table).NumEntries as usize;
        std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPNET_ROW2>(), count)
    };
    let neighbors = rows.iter().filter_map(from_row).collect();
    // SAFETY: `table` vient de `GetIpNetTable2` et n'est plus lue après.
    unsafe { FreeMibTable(table.cast()) };
    Ok(neighbors)
}

fn from_row(row: &MIB_IPNET_ROW2) -> Option<Neighbor> {
    let state = state(row.State)?;
    // SAFETY: la table a été demandée pour AF_INET : l'adresse est une `SOCKADDR_IN`.
    let address = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
    let length = usize::try_from(row.PhysicalAddressLength).ok()?;
    let mac = MacAddr::from_slice(row.PhysicalAddress.get(..length)?)?;
    if mac.is_zero() {
        return None;
    }
    Some(Neighbor {
        ip: Ipv4Addr::from(u32::from_be(address)),
        mac,
        state,
    })
}

/// Comme sous Linux : seules les entrées confirmées prouvent la présence d'un hôte.
fn state(state: NL_NEIGHBOR_STATE) -> Option<NeighborState> {
    if state == NlnsReachable {
        Some(NeighborState::Reachable)
    } else if [NlnsStale, NlnsDelay, NlnsProbe, NlnsPermanent].contains(&state) {
        Some(NeighborState::Unconfirmed)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Networking::WinSock::{NlnsIncomplete, NlnsUnreachable};

    fn row(state: NL_NEIGHBOR_STATE, mac: &[u8]) -> MIB_IPNET_ROW2 {
        let mut row = MIB_IPNET_ROW2::default();
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from(Ipv4Addr::new(192, 168, 1, 10)).to_be();
        row.PhysicalAddress[..mac.len()].copy_from_slice(mac);
        row.PhysicalAddressLength = mac.len() as u32;
        row.State = state;
        row
    }

    #[test]
    fn reads_reachable_row() {
        let neighbor = from_row(&row(NlnsReachable, &[0xAA, 0xBB, 0xCC, 1, 2, 3])).unwrap();
        assert_eq!(neighbor.ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(neighbor.mac, MacAddr::new([0xAA, 0xBB, 0xCC, 1, 2, 3]));
        assert_eq!(neighbor.state, NeighborState::Reachable);
    }

    #[test]
    fn drops_unconfirmed_or_empty_rows() {
        assert!(from_row(&row(NlnsIncomplete, &[0xAA, 0, 0, 0, 0, 1])).is_none());
        assert!(from_row(&row(NlnsUnreachable, &[0xAA, 0, 0, 0, 0, 1])).is_none());
        assert!(from_row(&row(NlnsReachable, &[0; 6])).is_none());
        assert!(from_row(&row(NlnsReachable, &[])).is_none());
        assert_eq!(
            from_row(&row(NlnsStale, &[0xAA, 0, 0, 0, 0, 1]))
                .unwrap()
                .state,
            NeighborState::Unconfirmed
        );
    }
}
