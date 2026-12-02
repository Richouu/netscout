//! Regroupe les événements du scan : l'interface reçoit quelques lots par seconde, pas une rafale.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use netscout_core::host::{HostRecord, HostStatus};
use netscout_core::scanner::ScanEvent;

#[derive(Debug, Default, PartialEq)]
pub struct Batch {
    pub hosts: Vec<HostRecord>,
    pub progress: Option<(u64, u64)>,
}

#[derive(Debug)]
pub struct Batcher {
    hosts: HashMap<Ipv4Addr, HostRecord>,
    progress: Option<(u64, u64)>,
    keep_offline: bool,
}

impl Batcher {
    /// `keep_offline = false` écarte les hôtes hors ligne à la source : un grand scan
    /// presque vide ne doit remplir ni la mémoire ni le tableau.
    pub fn new(keep_offline: bool) -> Self {
        Self {
            hosts: HashMap::new(),
            progress: None,
            keep_offline,
        }
    }

    pub fn push(&mut self, event: ScanEvent) {
        match event {
            ScanEvent::Host(record) => {
                if self.keep_offline || record.status == HostStatus::Online {
                    self.hosts.insert(record.ip, *record);
                }
            }
            ScanEvent::Progress { done, total } => self.progress = Some((done, total)),
        }
    }

    /// Vide le lot en cours ; `None` s'il n'y a rien de nouveau.
    pub fn take(&mut self) -> Option<Batch> {
        if self.hosts.is_empty() && self.progress.is_none() {
            return None;
        }
        Some(Batch {
            hosts: self.hosts.drain().map(|(_, record)| record).collect(),
            progress: self.progress.take(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netscout_core::host::Detection;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    #[test]
    fn empty_batcher_has_nothing_to_send() {
        assert_eq!(Batcher::new(true).take(), None);
    }

    #[test]
    fn last_host_value_and_progress_win() {
        let mut batcher = Batcher::new(true);
        batcher.push(ScanEvent::Host(Box::new(HostRecord::offline(IP))));
        let online = HostRecord::online(IP, Detection::Icmp, None);
        batcher.push(ScanEvent::Host(Box::new(online.clone())));
        batcher.push(ScanEvent::Progress { done: 1, total: 9 });
        batcher.push(ScanEvent::Progress { done: 2, total: 9 });
        let batch = batcher.take().unwrap();
        assert_eq!(batch.hosts, [online]);
        assert_eq!(batch.progress, Some((2, 9)));
        assert_eq!(batcher.take(), None);
    }

    #[test]
    fn offline_hosts_can_be_dropped() {
        let mut batcher = Batcher::new(false);
        batcher.push(ScanEvent::Host(Box::new(HostRecord::offline(IP))));
        assert_eq!(batcher.take(), None);
    }
}
