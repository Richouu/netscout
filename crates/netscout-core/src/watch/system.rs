//! Surveillance avec les vraies sondes du système : commune à la ligne de commande, à la
//! fenêtre et à la tâche de fond.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::notify::DesktopNotifier;
use super::{RunError, Sources, WatchFiles, WatchSetup, WatchUpdate};
use crate::arp;
use crate::iface::{self, NetInterface};
use crate::inspect::SystemInspector;
use crate::neighbor::SystemNeighbors;
use crate::oui::OuiDb;
use crate::probe::SystemProber;
use crate::range::TargetSet;
use crate::scanner::ScanConfig;
use crate::settings::Settings;
use crate::store::Paths;

/// Adresses surveillées au plus : la surveillance est faite pour le réseau local, et chaque
/// passage sonde toute la plage.
pub const MAX_WATCHED_ADDRESSES: u64 = 4096;

pub struct SystemWatch {
    pub paths: Paths,
    /// Plages saisies ; par défaut le réseau de l'interface active.
    pub ranges: Option<String>,
    pub settings: Settings,
    /// Relit les réglages avant chaque passage ; faux quand la ligne de commande les impose.
    pub follow_settings: bool,
}

/// Plage à surveiller et son libellé pour le journal.
pub fn resolve_targets(
    ranges: Option<&str>,
    interfaces: &[NetInterface],
) -> Result<(TargetSet, String), RunError> {
    let (targets, network) = match ranges.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => (TargetSet::parse(text)?, text.to_owned()),
        None => {
            let network = iface::pick_active(interfaces)
                .and_then(NetInterface::suggested_network)
                .ok_or(RunError::NoNetwork)?;
            (TargetSet::from_network(network), network.to_string())
        }
    };
    if targets.len() > MAX_WATCHED_ADDRESSES {
        return Err(RunError::TooLarge(targets.len()));
    }
    Ok((targets, network))
}

/// Prend le verrou et surveille jusqu'à `cancel`.
pub async fn run_system(
    watch: SystemWatch,
    updates: mpsc::Sender<WatchUpdate>,
    cancel: CancellationToken,
) -> Result<(), RunError> {
    let interfaces = iface::list_interfaces();
    let (targets, network) = resolve_targets(watch.ranges.as_deref(), &interfaces)?;
    let files = WatchFiles::open(&watch.paths)?;
    let mut scan = ScanConfig::new(targets);
    watch.settings.apply(&mut scan);
    scan.interfaces = interfaces.clone();
    // Repli silencieux, comme pour un scan : sans mode ARP, la table des voisins suffit.
    let arp = if watch.settings.arp {
        arp::system_sweeper(&arp::detect().await).map(Arc::new)
    } else {
        None
    };
    let sources = Sources {
        prober: Arc::new(SystemProber::new()),
        inspector: Arc::new(SystemInspector::new(&interfaces)),
        neighbors: Arc::new(SystemNeighbors),
        arp,
        oui: Arc::new(OuiDb::load_default()),
        notifier: Arc::new(DesktopNotifier::new()),
    };
    let setup = WatchSetup {
        scan,
        network,
        settings: watch.settings.watch.clone(),
        settings_file: watch.follow_settings.then(|| watch.paths.settings_file()),
    };
    super::run(setup, sources, files, updates, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_ranges_are_kept_and_bounded() {
        let (targets, network) = resolve_targets(Some(" 10.0.0.1-20 "), &[]).unwrap();
        assert_eq!((targets.len(), network.as_str()), (20, "10.0.0.1-20"));
        assert!(matches!(
            resolve_targets(Some("10.0.0.0/16"), &[]),
            Err(RunError::TooLarge(n)) if n > MAX_WATCHED_ADDRESSES
        ));
        assert!(resolve_targets(Some("10.0.0.0/20"), &[]).is_ok());
        assert!(matches!(
            resolve_targets(None, &[]),
            Err(RunError::NoNetwork)
        ));
        assert!(matches!(
            resolve_targets(Some("pas une plage"), &[]),
            Err(RunError::Range(_))
        ));
    }
}
