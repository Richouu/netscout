//! Boucle de surveillance : un passage complet à chaque intervalle et, entre deux, la table
//! des voisins relue sans émettre de paquet.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::notify::{self, Notifier};
use super::{Change, ChangeKind, Event, JournalEntry, RunError, Sighting, Tracker, WatchFiles};
use super::{
    FollowupLoad, Instability, MISSED_PASSES_BEFORE_LEAVING, NEIGHBOR_POLL, WatchSettings,
    format_duration,
};
use crate::arp::{self, LinkSweeper};
use crate::host::{Detection, HostRecord, HostStatus};
use crate::iface::{NetInterface, is_local_address};
use crate::inspect::{InspectContext, Inspector};
use crate::mac::MacAddr;
use crate::neighbor::{NeighborSource, NeighborState};
use crate::oui::OuiDb;
use crate::probe::{ProbeContext, Prober};
use crate::range::TargetSet;
use crate::scanner::{self, LinkLayer, ScanConfig, ScanEvent};
use crate::settings::Settings;

/// Attente d'une réponse au ping de la sonde de suivi.
const FOLLOWUP_TIMEOUT: Duration = Duration::from_secs(1);
/// Attente de l'ARP de la sonde de suivi. Pour un appareil muet, le helper fait huit passages
/// d'une demi-attente chacun : 2 s au plus ici. À 1 s, une sonde manquée durait 5 s avec le ping,
/// toute la période de la sonde, et le départ tombait jusqu'à 5 s après le délai réglé.
const FOLLOWUP_ARP_TIMEOUT: Duration = Duration::from_millis(500);

/// Ce qui sonde le réseau, remplaçable dans les tests.
pub struct Sources<P, I, N, A> {
    pub prober: Arc<P>,
    pub inspector: Arc<I>,
    pub neighbors: Arc<N>,
    pub arp: Option<Arc<A>>,
    pub oui: Arc<OuiDb>,
    pub notifier: Arc<dyn Notifier>,
}

pub struct WatchSetup {
    /// Plage et paramètres des sondes ; noms, services et système sont désactivés à chaque
    /// passage pour rester léger.
    pub scan: ScanConfig,
    /// Réseau surveillé, tel qu'il s'affiche dans le journal.
    pub network: String,
    pub settings: WatchSettings,
    /// Fichier de réglages relu avant chaque passage : un changement fait dans la fenêtre
    /// s'applique aussi à la tâche de fond.
    pub settings_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum WatchUpdate {
    Entry(JournalEntry),
    /// Appareils présents, après chaque passage complet.
    Present(Vec<Sighting>),
    /// Passage plus long que l'intervalle : le suivant attend `pause` au lieu de partir aussitôt.
    SlowPass {
        took: Duration,
        interval: Duration,
        pause: Duration,
    },
    /// Après chaque sonde de suivi : les paquets réellement émis.
    Followup(FollowupLoad),
}

/// « Passage plus long que l'intervalle (1 min 04 s pour 30 s) : pause de 15 s avant le suivant. »
pub fn describe_slow_pass(took: Duration, interval: Duration, pause: Duration) -> String {
    format!(
        "Passage plus long que l'intervalle ({} pour {}) : pause de {} avant le suivant. Un mode \
         plus lent ou une plage plus petite l'évite.",
        format_duration(took),
        format_duration(interval),
        format_duration(pause)
    )
}

/// Début du passage suivant : à l'intervalle, mais jamais moins d'une demi-période après la fin
/// de celui-ci, pour qu'un passage trop long ne soit pas suivi d'un autre sans pause.
fn next_pass(started: Instant, ended: Instant, interval: Duration) -> Instant {
    (started + interval).max(ended + interval / 2)
}

/// Surveille jusqu'à `cancel`. Le premier passage fait l'inventaire, sans événement par
/// appareil ; l'arrêt est noté dans le journal.
pub async fn run<P, I, N, A>(
    mut setup: WatchSetup,
    sources: Sources<P, I, N, A>,
    mut files: WatchFiles,
    updates: mpsc::Sender<WatchUpdate>,
    cancel: CancellationToken,
) -> Result<(), RunError>
where
    P: Prober,
    I: Inspector,
    N: NeighborSource,
    A: LinkSweeper,
{
    setup.scan.resolve_names = false;
    setup.scan.detect_os = false;
    setup.scan.service_ports.clear();
    let mut tracker = Tracker::new(setup.settings.grace());
    let mut instability = Instability::new(
        setup.settings.unstable_outages(),
        setup.settings.unstable_window(),
    );
    let mut next_followup = Instant::now();
    let mut primed = false;
    'watch: loop {
        if let Some(path) = &setup.settings_file
            && let Ok(settings) = Settings::load(path)
        {
            setup.settings = settings.watch;
            tracker.set_grace(setup.settings.grace());
        }
        instability.configure(
            setup.settings.unstable_outages(),
            setup.settings.unstable_window(),
        );
        if setup.settings.followup().is_none() {
            instability.clear();
        }
        let started = Instant::now();
        let Some((seen, answered)) = scan_pass(&setup.scan, &sources, &cancel).await? else {
            break;
        };
        let now = Instant::now().into_std();
        // L'absence se compte depuis le début des sondes, qui ont lieu à intervalles réguliers :
        // mesurée à leur fin, elle variait avec la durée de chaque sonde.
        let probed_at = started.into_std();
        if primed {
            let mut changes = tracker.see_passive(&seen, &answered, now);
            tracker.answered(&answered, probed_at);
            // En mode ARP, le passage interroge chaque adresse de la plage : un appareil présent
            // qui n'y répond pas a manqué une sonde, comme à la sonde de suivi. Avec des passages
            // rapprochés, celle-ci passait rarement et le départ tardait.
            if sources.arp.is_some() {
                let probed: Vec<Ipv4Addr> = followup_targets(&tracker, &setup.scan.interfaces)
                    .iter()
                    .map(|device| device.ip)
                    .collect();
                let replied: HashSet<Ipv4Addr> = answered.iter().copied().collect();
                tracker.probed_between(&probed, &replied, probed_at, now);
                changes.extend(tracker.expire_silent(probed_at, MISSED_PASSES_BEFORE_LEAVING));
            }
            name_arrivals(&mut changes, &mut tracker, &sources, &setup.scan).await;
            changes.extend(tracker.expire(now));
            report(changes, &setup.settings, &sources, &mut files, &updates).await;
        } else {
            let seen = with_names(seen, &*sources.inspector, &setup.scan).await;
            let present = tracker.inventory(&seen, now);
            tracker.answered(&answered, now);
            files.remember(&seen);
            let entry = files.record(Event::Started {
                network: setup.network.clone(),
                present,
            });
            let _ = updates.send(WatchUpdate::Entry(entry)).await;
            primed = true;
        }
        let present = tracker.present().into_iter().cloned().collect();
        let _ = updates.send(WatchUpdate::Present(present)).await;

        let interval = setup.settings.interval();
        let ended = Instant::now();
        let next = next_pass(started, ended, interval);
        if ended - started > interval {
            let _ = updates
                .send(WatchUpdate::SlowPass {
                    took: ended - started,
                    interval,
                    pause: next - ended,
                })
                .await;
        }
        loop {
            let mut wake = (Instant::now() + NEIGHBOR_POLL).min(next);
            if setup.settings.followup().is_some() {
                wake = wake.min(next_followup);
            }
            tokio::select! {
                () = cancel.cancelled() => break 'watch,
                () = tokio::time::sleep_until(wake) => {}
            }
            if wake >= next {
                break;
            }
            if let Some(every) = setup.settings.followup()
                && Instant::now() >= next_followup
            {
                let probed_at = Instant::now();
                next_followup = probed_at + every;
                let probed_at = probed_at.into_std();
                let mut present = followup_targets(&tracker, &setup.scan.interfaces);
                let departed: Vec<Sighting> = tracker
                    .recently_departed(Instant::now().into_std())
                    .into_iter()
                    .filter(|device| !is_local_address(&setup.scan.interfaces, device.ip))
                    .collect();
                let doubtful: HashSet<Ipv4Addr> = departed.iter().map(|device| device.ip).collect();
                present.extend(departed.iter().cloned());
                let (answered, rtts, load) =
                    followup_round(&present, &doubtful, &setup.scan, &sources, &cancel).await;
                instability.note_rtts(rtts);
                let _ = updates.send(WatchUpdate::Followup(load)).await;
                let now = Instant::now().into_std();
                let probed: Vec<Ipv4Addr> = present.iter().map(|device| device.ip).collect();
                tracker.probed_between(&probed, &answered, probed_at, now);
                // Une réponse à l'IP d'un appareil parti ne le fait revenir que si personne d'autre
                // ne l'occupe : après une réattribution, elle vient du nouvel appareil.
                let returned: Vec<Sighting> = departed
                    .into_iter()
                    .filter(|device| {
                        answered.contains(&device.ip) && !tracker.taken_by_another(device)
                    })
                    .collect();
                let mut changes = tracker.see(&returned, now);
                tracker.answered(
                    &returned.iter().map(|device| device.ip).collect::<Vec<_>>(),
                    probed_at,
                );
                changes.extend(tracker.expire_silent(probed_at, MISSED_PASSES_BEFORE_LEAVING));
                changes.extend(instability.observe(&present, &answered, now));
                report(changes, &setup.settings, &sources, &mut files, &updates).await;
            }
            let seen = reachable_neighbors(&setup.scan, &sources).await;
            let mut changes = tracker.see_passive(&seen, &[], Instant::now().into_std());
            name_arrivals(&mut changes, &mut tracker, &sources, &setup.scan).await;
            report(changes, &setup.settings, &sources, &mut files, &updates).await;
        }
    }
    let entry = files.record(Event::Stopped);
    let _ = updates.send(WatchUpdate::Entry(entry)).await;
    Ok(())
}

/// Un scan léger de la plage : appareils vus et IP qui ont vraiment répondu aux sondes (et non
/// seulement figuré dans la table des voisins) ; `None` s'il a été interrompu.
async fn scan_pass<P, I, N, A>(
    config: &ScanConfig,
    sources: &Sources<P, I, N, A>,
    cancel: &CancellationToken,
) -> Result<Option<(Vec<Sighting>, Vec<Ipv4Addr>)>, RunError>
where
    P: Prober,
    I: Inspector,
    N: NeighborSource,
    A: LinkSweeper,
{
    let (events_tx, mut events) = mpsc::channel(256);
    let scan = scanner::run_scan(
        config.clone(),
        Arc::clone(&sources.prober),
        Arc::clone(&sources.inspector),
        LinkLayer {
            neighbors: Arc::clone(&sources.neighbors),
            arp: sources.arp.clone(),
        },
        Arc::clone(&sources.oui),
        events_tx,
        cancel.clone(),
    );
    let collect = async {
        let mut hosts = BTreeMap::new();
        while let Some(event) = events.recv().await {
            if let ScanEvent::Host(record) = event {
                hosts.insert(record.ip, *record);
            }
        }
        hosts
    };
    let (summary, hosts) = tokio::join!(scan, collect);
    if summary?.cancelled {
        return Ok(None);
    }
    // Une MAC qui a répondu aux sondes à une IP n'est plus à l'ancienne, même si la table
    // des voisins l'y croit encore (« ARP seul »).
    let answering: Vec<&HostRecord> = hosts
        .values()
        .filter(|host| host.status == HostStatus::Online)
        .filter(|host| host.detection != Some(Detection::Neighbor))
        .collect();
    let answered_ips: Vec<Ipv4Addr> = answering.iter().map(|host| host.ip).collect();
    let answered: HashSet<MacAddr> = answering.iter().filter_map(|host| host.mac).collect();
    let seen = hosts
        .into_values()
        .filter(|host| host.status == HostStatus::Online)
        .filter(|host| {
            host.detection != Some(Detection::Neighbor)
                || !host.mac.is_some_and(|mac| answered.contains(&mac))
        })
        .map(|host| Sighting {
            ip: host.ip,
            mac: host.mac,
            name: host.hostname,
            vendor: host.vendor,
        })
        .collect();
    Ok(Some((seen, answered_ips)))
}

/// Appareils visés par la sonde de suivi : les présents, sauf cet ordinateur, dont le ping ne
/// passe pas par le réseau.
fn followup_targets(tracker: &Tracker, interfaces: &[NetInterface]) -> Vec<Sighting> {
    tracker
        .present()
        .into_iter()
        .filter(|device| !is_local_address(interfaces, device.ip))
        .cloned()
        .collect()
}

/// Sonde de suivi des appareils présents : un ping chacun, puis une requête ARP pour ceux qui
/// n'y ont pas répondu, car en économie d'énergie beaucoup de téléphones ignorent des pings
/// mais répondent à l'ARP. Sans mode ARP (helper absent), la table des voisins est relue juste
/// après le ping, qui a fait vérifier l'adresse MAC par le système. Renvoie les IP qui ont
/// répondu, et les paquets émis. Les IP `doubtful` (départs récents) ne se fient pas à la table
/// des voisins, qui peut encore les dire confirmées.
async fn followup_round<P, I, N, A>(
    devices: &[Sighting],
    doubtful: &HashSet<Ipv4Addr>,
    config: &ScanConfig,
    sources: &Sources<P, I, N, A>,
    cancel: &CancellationToken,
) -> (HashSet<Ipv4Addr>, HashMap<Ipv4Addr, Duration>, FollowupLoad)
where
    P: Prober,
    N: NeighborSource,
    A: LinkSweeper,
{
    let ctx = ProbeContext {
        timeout: FOLLOWUP_TIMEOUT,
        icmp_attempts: 1,
        tcp_ports: Arc::from([]),
        sockets: Arc::new(Semaphore::new(config.concurrency.max(1))),
    };
    let ctx = &ctx;
    let pinged = futures::future::join_all(devices.iter().map(|device| async move {
        sources
            .prober
            .probe(device.ip, ctx)
            .await
            .map(|alive| (device.ip, alive.rtt))
    }))
    .await;
    let rtts: HashMap<Ipv4Addr, Duration> = pinged.into_iter().flatten().collect();
    let mut answered: HashSet<Ipv4Addr> = rtts.keys().copied().collect();
    let silent: Vec<String> = devices
        .iter()
        .filter(|device| !answered.contains(&device.ip))
        .map(|device| device.ip.to_string())
        .collect();
    let mut load = FollowupLoad {
        devices: devices.len(),
        ping_silent: silent.len(),
        arp: false,
    };
    let Ok(targets) = TargetSet::parse(&silent.join(",")) else {
        return (answered, rtts, load);
    };
    match &sources.arp {
        Some(sweeper) => {
            let jobs = arp::plan(&targets, &config.interfaces);
            if jobs.is_empty() {
                return (answered, rtts, load);
            }
            load.arp = true;
            let (replies_tx, mut replies) = mpsc::channel(64);
            let sweep = sweeper.sweep(jobs, FOLLOWUP_ARP_TIMEOUT, replies_tx, cancel.child_token());
            let collect = async {
                while let Some(reply) = replies.recv().await {
                    if targets.contains(reply.ip) {
                        answered.insert(reply.ip);
                    }
                }
            };
            tokio::join!(sweep, collect);
        }
        None => match sources.neighbors.snapshot().await {
            Ok(neighbors) => answered.extend(
                neighbors
                    .into_iter()
                    .filter(|n| {
                        n.state == NeighborState::Reachable
                            && targets.contains(n.ip)
                            && !doubtful.contains(&n.ip)
                    })
                    .map(|n| n.ip),
            ),
            Err(error) => tracing::debug!(%error, "table des voisins illisible"),
        },
    }
    tracing::debug!(?silent, ?answered, "sonde de suivi");
    (answered, rtts, load)
}

/// Entrées confirmées de la table des voisins, dans la plage surveillée.
async fn reachable_neighbors<P, I, N, A>(
    config: &ScanConfig,
    sources: &Sources<P, I, N, A>,
) -> Vec<Sighting>
where
    N: NeighborSource,
{
    match sources.neighbors.snapshot().await {
        Ok(neighbors) => neighbors
            .into_iter()
            .filter(|n| n.state == NeighborState::Reachable && config.targets.contains(n.ip))
            .map(|n| Sighting {
                ip: n.ip,
                mac: Some(n.mac),
                name: None,
                vendor: sources.oui.lookup(n.mac).map(str::to_owned),
            })
            .collect(),
        Err(error) => {
            tracing::debug!(%error, "table des voisins illisible");
            Vec::new()
        }
    }
}

/// Cherche le nom des appareils qui n'en ont pas (DNS inverse, mDNS, NetBIOS).
async fn with_names<I: Inspector>(
    devices: Vec<Sighting>,
    inspector: &I,
    config: &ScanConfig,
) -> Vec<Sighting> {
    let ctx = InspectContext {
        timeout: config.timeout,
        resolve_names: true,
        detect_os: false,
        web_titles: false,
        service_ports: Arc::from([]),
        sockets: Arc::new(Semaphore::new(config.concurrency.max(1))),
    };
    let ctx = &ctx;
    futures::future::join_all(devices.into_iter().map(|mut device| async move {
        if device.name.is_none() {
            let mut names = inspector.inspect(device.ip, ctx).await.names.names;
            names.sort_by_key(|name| name.source);
            device.name = names.into_iter().next().map(|name| name.name);
        }
        device
    }))
    .await
}

/// Nomme les appareils qui arrivent, une seule fois, et garde ce nom dans le suivi.
async fn name_arrivals<P, I, N, A>(
    changes: &mut [Change],
    tracker: &mut Tracker,
    sources: &Sources<P, I, N, A>,
    config: &ScanConfig,
) where
    I: Inspector,
{
    let arrived: Vec<Sighting> = changes
        .iter()
        .filter(|change| change.kind == ChangeKind::Arrived && change.device.name.is_none())
        .map(|change| change.device.clone())
        .collect();
    if arrived.is_empty() {
        return;
    }
    let named = with_names(arrived, &*sources.inspector, config).await;
    let _ = tracker.see(&named, Instant::now().into_std());
    for change in changes.iter_mut() {
        if let Some(device) = named
            .iter()
            .find(|device| device.key() == change.device.key())
        {
            change.device.name.clone_from(&device.name);
        }
    }
}

/// Note les événements dans le journal, les transmet, puis envoie les notifications.
async fn report<P, I, N, A>(
    changes: Vec<Change>,
    settings: &WatchSettings,
    sources: &Sources<P, I, N, A>,
    files: &mut WatchFiles,
    updates: &mpsc::Sender<WatchUpdate>,
) {
    let mut events = Vec::with_capacity(changes.len());
    for change in changes {
        let event = match change.kind {
            ChangeKind::Arrived => Event::Arrived {
                unknown: !files.known().contains(&change.device),
                device: change.device,
            },
            ChangeKind::Left { absent_for } => Event::Left {
                device: change.device,
                absent_secs: absent_for.as_secs(),
            },
            ChangeKind::IpChanged { previous } => Event::IpChanged {
                device: change.device,
                previous,
            },
            ChangeKind::Unstable {
                outages,
                window,
                quality,
            } => Event::Unstable {
                device: change.device,
                outages,
                window_secs: window.as_secs(),
                quality: Some(quality),
            },
        };
        if let Event::Arrived { device, .. } | Event::IpChanged { device, .. } = &event {
            files.remember([device]);
        }
        let entry = files.record(event);
        events.push(entry.event.clone());
        let _ = updates.send(WatchUpdate::Entry(entry)).await;
    }
    let notices = notify::notices(&events, settings);
    if notices.is_empty() {
        return;
    }
    let notifier = Arc::clone(&sources.notifier);
    let sent = tokio::task::spawn_blocking(move || {
        for notice in &notices {
            if let Err(error) = notifier.notify(notice) {
                tracing::warn!(%error, "notification non envoyée");
            }
        }
    });
    if let Err(error) = sent.await {
        tracing::warn!(%error, "notifications interrompues");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::arp::NoArp;
    use crate::favorites::Favorites;
    use crate::host::{Detection, HostRecord};
    use crate::inspect::Inspection;
    use crate::mac::MacAddr;
    use crate::names::{HostName, NameLookup, NameSource};
    use crate::neighbor::{Neighbor, NeighborError};
    use crate::probe::{Alive, ProbeContext};
    use crate::range::TargetSet;
    use crate::store::Paths;
    use crate::store::testing::TempDir;
    use crate::watch::notify::Notice;
    use crate::watch::{WatchMode, files};

    const GRACE: Duration = Duration::from_secs(60);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn mac(last: u8) -> MacAddr {
        MacAddr::new([0x02, 0, 0, 0, 0, last])
    }

    /// Réseau simulé : les appareils branchés répondent au ping et figurent, confirmés, dans
    /// la table des voisins.
    #[derive(Clone, Default)]
    struct Lan(
        Arc<Mutex<HashMap<Ipv4Addr, MacAddr>>>,
        Arc<Mutex<HashMap<Ipv4Addr, MacAddr>>>,
    );

    impl Lan {
        fn plug(&self, last: u8, mac_last: u8) {
            self.0.lock().unwrap().insert(ip(last), mac(mac_last));
        }

        fn unplug(&self, last: u8) {
            self.0.lock().unwrap().remove(&ip(last));
            self.1.lock().unwrap().remove(&ip(last));
        }

        /// Entrée restée confirmée dans la table des voisins, sans appareil derrière : ce
        /// que laisse un appareil qui vient de changer d'IP.
        fn ghost(&self, last: u8, mac_last: u8) {
            self.1.lock().unwrap().insert(ip(last), mac(mac_last));
        }
    }

    impl Prober for Lan {
        async fn probe(&self, ip: Ipv4Addr, _ctx: &ProbeContext) -> Option<Alive> {
            self.0.lock().unwrap().contains_key(&ip).then_some(Alive {
                detection: Detection::Icmp,
                rtt: Duration::from_millis(1),
            })
        }
    }

    impl NeighborSource for Lan {
        async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
            let mut table = self.1.lock().unwrap().clone();
            table.extend(self.0.lock().unwrap().iter());
            Ok(table
                .into_iter()
                .map(|(ip, mac)| Neighbor {
                    ip,
                    mac,
                    state: NeighborState::Reachable,
                })
                .collect())
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Notice>>);

    impl Notifier for Recorder {
        fn notify(&self, notice: &Notice) -> Result<(), crate::watch::notify::NotifyError> {
            self.0.lock().unwrap().push(notice.clone());
            Ok(())
        }
    }

    struct Names;

    impl Inspector for Names {
        async fn inspect(&self, ip: Ipv4Addr, _ctx: &InspectContext) -> Inspection {
            Inspection {
                names: NameLookup {
                    names: vec![HostName {
                        name: format!("appareil-{}", ip.octets()[3]),
                        source: NameSource::Dns,
                    }],
                    ..NameLookup::default()
                },
                ..Inspection::default()
            }
        }
    }

    async fn next_event(updates: &mut mpsc::Receiver<WatchUpdate>) -> Event {
        loop {
            match updates.recv().await {
                Some(WatchUpdate::Entry(entry)) => return entry.event,
                Some(
                    WatchUpdate::Present(_)
                    | WatchUpdate::SlowPass { .. }
                    | WatchUpdate::Followup(_),
                ) => {}
                None => panic!("surveillance arrêtée sans événement"),
            }
        }
    }

    #[test]
    fn a_pass_longer_than_the_interval_is_followed_by_a_pause() {
        let interval = Duration::from_secs(30);
        let started = Instant::now();
        // Passage court : le suivant part à l'intervalle.
        let ended = started + Duration::from_secs(2);
        assert_eq!(next_pass(started, ended, interval), started + interval);
        // 64 s pour un intervalle de 30 s : 15 s de pause, pas un enchaînement immédiat.
        let ended = started + Duration::from_secs(64);
        assert_eq!(
            next_pass(started, ended, interval),
            ended + Duration::from_secs(15)
        );
        assert_eq!(
            describe_slow_pass(Duration::from_secs(64), interval, Duration::from_secs(15)),
            "Passage plus long que l'intervalle (1 min 04 s pour 30 s) : pause de 15 s avant le \
             suivant. Un mode plus lent ou une plage plus petite l'évite."
        );
        assert_eq!(
            describe_slow_pass(
                Duration::from_millis(5050),
                Duration::from_secs(5),
                Duration::from_millis(2500)
            ),
            "Passage plus long que l'intervalle (5,1 s pour 5 s) : pause de 2,5 s avant le \
             suivant. Un mode plus lent ou une plage plus petite l'évite."
        );
    }

    #[tokio::test(start_paused = true)]
    async fn detects_arrivals_departures_and_ip_changes() {
        let dir = TempDir::new("watch-run");
        let paths = Paths::under(&dir.0);
        // Appareil déjà mis en favori ailleurs, jamais vu par la surveillance : pas inconnu.
        let mut favorite = HostRecord::online(ip(9), Detection::Icmp, None);
        favorite.mac = Some(mac(5));
        let mut favorites = Favorites::default();
        favorites.toggle(&favorite);
        favorites.save(&paths.favorites_file()).unwrap();

        let recorder = Arc::new(Recorder::default());
        let lan = Lan::default();
        lan.plug(1, 1);
        lan.plug(2, 2);
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.timeout = Duration::from_millis(100);
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings {
                mode: WatchMode::Custom,
                custom_interval_secs: 10,
                grace_secs: GRACE.as_secs(),
                ..WatchSettings::default()
            },
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(lan.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(lan.clone()),
            arp: None::<Arc<NoArp>>,
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::clone(&recorder) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));

        let mut events = vec![next_event(&mut updates).await];
        assert_eq!(
            events[0],
            Event::Started {
                network: "10.0.0.0/24".into(),
                present: 2
            }
        );

        // Arrivée vue dans la table des voisins, sans attendre le passage suivant.
        lan.plug(3, 3);
        let plugged = Instant::now();
        events.push(next_event(&mut updates).await);
        assert!(plugged.elapsed() <= NEIGHBOR_POLL);
        let Event::Arrived { device, unknown } = &events[1] else {
            panic!("arrivée attendue : {:?}", events[1]);
        };
        assert!(*unknown);
        assert_eq!((device.ip, device.mac), (ip(3), Some(mac(3))));
        assert_eq!(device.name.as_deref(), Some("appareil-3"));

        // Départ : rien pendant le délai de grâce, puis un seul événement pour .2.
        lan.unplug(2);
        let unplugged = Instant::now();
        events.push(next_event(&mut updates).await);
        let waited = unplugged.elapsed();
        let Event::Left {
            device,
            absent_secs,
        } = &events[2]
        else {
            panic!("départ attendu : {:?}", events[2]);
        };
        assert_eq!(device.ip, ip(2));
        assert!(*absent_secs >= GRACE.as_secs());
        assert!(waited >= GRACE - NEIGHBOR_POLL, "départ après {waited:?}");
        assert!(
            waited <= GRACE + Duration::from_secs(10),
            "départ après {waited:?}"
        );

        // Même MAC, autre IP ; l'ancienne reste confirmée un moment dans la table.
        lan.unplug(1);
        lan.ghost(1, 1);
        lan.plug(4, 1);
        events.push(next_event(&mut updates).await);
        assert_eq!(
            events[3],
            Event::IpChanged {
                device: Sighting {
                    ip: ip(4),
                    mac: Some(mac(1)),
                    name: Some("appareil-1".into()),
                    vendor: None,
                },
                previous: ip(1),
            }
        );

        lan.plug(9, 5);
        events.push(next_event(&mut updates).await);
        assert!(matches!(
            &events[4],
            Event::Arrived { device, unknown: false } if device.mac == Some(mac(5))
        ));

        cancel.cancel();
        events.push(next_event(&mut updates).await);
        assert_eq!(events[5], Event::Stopped);
        task.await.unwrap().unwrap();

        let journal = files::read_journal(&files::journal_file(&paths)).unwrap();
        let logged: Vec<Event> = journal.into_iter().map(|entry| entry.event).collect();
        assert_eq!(logged, events);

        // Une notification par événement, aucune pour le début et la fin.
        let titles: Vec<String> = recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|notice| notice.title.clone())
            .collect();
        assert_eq!(
            titles,
            [
                "Appareil jamais vu sur le réseau",
                "Appareil hors-ligne",
                "Changement d'adresse IP",
                "Appareil connecté",
            ]
        );
    }

    /// Réseau simulé pour l'instabilité : chaque appareil répond au ping, à l'ARP, aux deux ou
    /// à rien. Un appareil qui répond à l'ARP figure, confirmé, dans la table des voisins.
    /// MAC, réponse au ping, réponse à l'ARP.
    type Radios = HashMap<Ipv4Addr, (MacAddr, bool, bool)>;

    #[derive(Clone, Default)]
    struct Radio(Arc<Mutex<Radios>>);

    impl Radio {
        /// Un autre appareil (`mac`) répond désormais à cette IP.
        fn give(&self, last: u8, mac: MacAddr) {
            self.0.lock().unwrap().insert(ip(last), (mac, true, true));
        }

        fn set(&self, last: u8, ping: bool, arp: bool) {
            self.0
                .lock()
                .unwrap()
                .insert(ip(last), (mac(last), ping, arp));
        }

        fn answering(&self, wanted: impl Fn(bool, bool) -> bool) -> Vec<(Ipv4Addr, MacAddr)> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, (_, ping, arp))| wanted(*ping, *arp))
                .map(|(ip, (mac, _, _))| (*ip, *mac))
                .collect()
        }
    }

    /// Balayage ARP de `Radio` qui compte ses passages.
    struct CountingSweeper {
        radio: Radio,
        sweeps: Arc<AtomicUsize>,
    }

    impl LinkSweeper for CountingSweeper {
        async fn sweep(
            &self,
            jobs: Vec<arp::SweepJob>,
            timeout: Duration,
            replies: mpsc::Sender<arp::ArpReply>,
            cancel: CancellationToken,
        ) -> Vec<arp::SweepJob> {
            self.sweeps.fetch_add(1, Ordering::Relaxed);
            self.radio.sweep(jobs, timeout, replies, cancel).await
        }
    }

    /// Table des voisins du système : une entrée reste confirmée un moment après la dernière
    /// réponse de l'appareil (une trentaine de secondes sous Linux).
    struct LingeringNeighbors {
        radio: Radio,
        hold: Duration,
        heard: Mutex<HashMap<Ipv4Addr, (MacAddr, Instant)>>,
    }

    impl NeighborSource for LingeringNeighbors {
        async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
            let now = Instant::now();
            let mut heard = self.heard.lock().unwrap();
            for (ip, mac) in self.radio.answering(|_, arp| arp) {
                heard.insert(ip, (mac, now));
            }
            Ok(heard
                .iter()
                .filter(|(_, (_, at))| now.duration_since(*at) < self.hold)
                .map(|(ip, (mac, _))| Neighbor {
                    ip: *ip,
                    mac: *mac,
                    state: NeighborState::Reachable,
                })
                .collect())
        }
    }

    /// Comme les vraies sondes, une adresse muette coûte l'attente entière : le ping attend
    /// `timeout`, le helper ARP huit passages d'une demi-attente.
    impl Prober for Radio {
        async fn probe(&self, target: Ipv4Addr, ctx: &ProbeContext) -> Option<Alive> {
            let alive = self
                .answering(|ping, _| ping)
                .iter()
                .any(|(ip, _)| *ip == target);
            if !alive {
                tokio::time::sleep(ctx.timeout).await;
            }
            alive.then_some(Alive {
                detection: Detection::Icmp,
                rtt: Duration::from_millis(1),
            })
        }
    }

    impl NeighborSource for Radio {
        async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
            Ok(self
                .answering(|_, arp| arp)
                .into_iter()
                .map(|(ip, mac)| Neighbor {
                    ip,
                    mac,
                    state: NeighborState::Reachable,
                })
                .collect())
        }
    }

    impl LinkSweeper for Radio {
        async fn sweep(
            &self,
            jobs: Vec<arp::SweepJob>,
            timeout: Duration,
            replies: mpsc::Sender<arp::ArpReply>,
            _cancel: CancellationToken,
        ) -> Vec<arp::SweepJob> {
            let swept = |ip: Ipv4Addr| {
                jobs.iter().any(|job| {
                    job.ranges
                        .iter()
                        .any(|(start, end)| (*start..=*end).contains(&ip))
                })
            };
            let answering = self.answering(|_, arp| arp);
            let targets = jobs
                .iter()
                .flat_map(|job| job.ranges.iter())
                .map(|(start, end)| u32::from(*end) - u32::from(*start) + 1);
            let found = answering.iter().filter(|(ip, _)| swept(*ip)).count();
            let passes = if targets.sum::<u32>() as usize > found {
                8
            } else {
                1
            };
            tokio::time::sleep(timeout / 2 * passes).await;
            for (ip, mac) in answering {
                if swept(ip) {
                    let reply = arp::ArpReply {
                        ip,
                        mac,
                        rtt: Duration::from_micros(300),
                    };
                    let _ = replies.send(reply).await;
                }
            }
            jobs
        }
    }

    /// .7 coupe 10 s toutes les 30 s ; .8 ignore le ping mais répond à l'ARP (Wi-Fi en économie
    /// d'énergie) ; .9 dort 3 min puis se réveille. Seul .7 est signalé instable, une fois.
    /// .20, cet ordinateur, reste hors de la sonde de suivi et de son trafic. Réglages d'avant
    /// la 0.7.0 (délai de 5 min, sonde toutes les 10 s) : aucun départ.
    #[tokio::test(start_paused = true)]
    async fn short_outages_make_a_device_unstable_but_not_sleep_or_ignored_pings() {
        let dir = TempDir::new("watch-unstable");
        let paths = Paths::under(&dir.0);
        let recorder = Arc::new(Recorder::default());
        let radio = Radio::default();
        for last in [7, 8, 9, 20] {
            radio.set(last, true, true);
        }
        radio.set(8, false, true);
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.timeout = Duration::from_millis(100);
        scan.interfaces = vec![crate::iface::NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(mac(20)),
            networks: vec!["10.0.0.20/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings {
                grace_secs: 300,
                followup_secs: 10,
                ..WatchSettings::default()
            },
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(radio.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(radio.clone()),
            arp: Some(Arc::new(radio.clone())),
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::clone(&recorder) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));
        assert!(matches!(
            next_event(&mut updates).await,
            Event::Started { present: 4, .. }
        ));
        let started = Instant::now();

        let network = radio.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            network.set(9, false, false);
            tokio::time::sleep(Duration::from_secs(10)).await;
            for _ in 0..30 {
                network.set(7, false, false);
                tokio::time::sleep(Duration::from_secs(10)).await;
                network.set(7, true, true);
                if started.elapsed() > Duration::from_secs(180) {
                    network.set(9, true, true);
                }
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
        });

        let collect = async {
            let mut events = Vec::new();
            let mut loads = Vec::new();
            while let Some(update) = updates.recv().await {
                match update {
                    WatchUpdate::Entry(entry) => events.push((started.elapsed(), entry.event)),
                    WatchUpdate::Followup(load) => loads.push(load),
                    _ => {}
                }
            }
            (events, loads)
        };
        let stop = async {
            tokio::time::sleep(Duration::from_secs(12 * 60)).await;
            cancel.cancel();
        };
        let ((events, loads), ()) = tokio::join!(collect, stop);
        task.await.unwrap().unwrap();

        assert_eq!(
            loads[0],
            FollowupLoad {
                devices: 3,
                ping_silent: 1,
                arp: true,
            }
        );

        let (at, unstable) = &events[0];
        assert_eq!(
            *unstable,
            Event::Unstable {
                device: Sighting {
                    ip: ip(7),
                    mac: Some(mac(7)),
                    name: Some("appareil-7".into()),
                    vendor: None,
                },
                outages: 3,
                window_secs: 600,
                quality: Some(crate::watch::LinkQuality {
                    probes: 10,
                    lost: 3,
                    rtt_avg_us: Some(1000),
                    rtt_max_us: Some(1000),
                }),
            }
        );
        // Troisième retour vers 1 min 25 s (coupures à 15, 45 et 75 s).
        assert!(
            (Duration::from_secs(80)..Duration::from_secs(100)).contains(at),
            "instable après {at:?}"
        );
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1].1, Event::Stopped);
        let titles: Vec<String> = recorder
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|notice| notice.title.clone())
            .collect();
        assert_eq!(titles, ["Appareil instable"]);
    }

    /// Interface Ethernet de cet ordinateur (.20) sur 10.0.0.0/24 : les passages et la sonde de
    /// suivi y font leur balayage ARP.
    fn lan() -> Vec<NetInterface> {
        vec![NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(mac(20)),
            networks: vec!["10.0.0.20/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }]
    }

    fn absent(events: &[(Duration, Event)], last: u8) -> Vec<u64> {
        events
            .iter()
            .filter_map(|(_, event)| match event {
                Event::Left {
                    device,
                    absent_secs,
                } if device.ip == ip(last) => Some(*absent_secs),
                _ => None,
            })
            .collect()
    }

    /// réglages par défaut (délai de 10 s, sonde toutes les 5 s, passages toutes les
    /// minutes) : .9 s'en va à 2 s et passe hors ligne au plus 15 s après, quand il n'a plus
    /// répondu depuis 10 s tout juste (l'absence se compte depuis le début de la sonde), sans
    /// attendre le passage ; .7
    /// coupe 30 s toutes les minutes : chaque coupure est un départ puis un retour, et le
    /// troisième retour en moins de 2 min le rend instable.
    #[tokio::test(start_paused = true)]
    async fn ten_seconds_grace_follows_departures_between_passes() {
        let dir = TempDir::new("watch-ten");
        let paths = Paths::under(&dir.0);
        let radio = Radio::default();
        for last in [7, 9, 20] {
            radio.set(last, true, true);
        }
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.timeout = Duration::from_millis(100);
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings::default(),
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(radio.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(radio.clone()),
            arp: Some(Arc::new(radio.clone())),
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::new(Recorder::default()) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));
        assert!(matches!(
            next_event(&mut updates).await,
            Event::Started { present: 3, .. }
        ));
        let started = Instant::now();
        let network = radio.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            network.set(9, false, false);
            for _ in 0..3 {
                tokio::time::sleep(Duration::from_secs(20)).await;
                network.set(7, false, false);
                tokio::time::sleep(Duration::from_secs(30)).await;
                network.set(7, true, true);
            }
        });
        let collect = async {
            let mut events = Vec::new();
            while let Some(update) = updates.recv().await {
                if let WatchUpdate::Entry(entry) = update {
                    events.push((started.elapsed(), entry.event));
                }
            }
            events
        };
        let stop = async {
            tokio::time::sleep(Duration::from_secs(4 * 60)).await;
            cancel.cancel();
        };
        let (events, ()) = tokio::join!(collect, stop);
        task.await.unwrap().unwrap();

        let left = |last: u8| {
            events
                .iter()
                .filter(|(_, event)| matches!(event, Event::Left { device, .. } if device.ip == ip(last)))
                .map(|(at, _)| *at)
                .collect::<Vec<_>>()
        };
        let gone = left(9);
        assert_eq!(gone.len(), 1, "{events:?}");
        assert!(
            (Duration::from_secs(2 + 5)..Duration::from_secs(2 + 15)).contains(&gone[0]),
            ".9 hors ligne après {:?}",
            gone[0]
        );
        assert_eq!(absent(&events, 9), [10], "{events:?}");
        assert_eq!(left(7).len(), 3, "{events:?}");
        let back = events
            .iter()
            .filter(|(_, event)| matches!(event, Event::Arrived { device, unknown: false } if device.ip == ip(7)))
            .count();
        assert_eq!(back, 3, "{events:?}");
        let unstable: Vec<&Event> = events
            .iter()
            .map(|(_, event)| event)
            .filter(|event| matches!(event, Event::Unstable { .. }))
            .collect();
        assert!(
            matches!(unstable[..], [Event::Unstable { device, outages: 3, .. }] if device.ip == ip(7)),
            "{events:?}"
        );
    }
    /// Passages toutes les 5 s, délai de 10 s : le passage ARP compte comme une sonde. .9
    /// s'en va à 2 s ; il passe hors ligne 10 s après sa dernière réponse, à une sonde près,
    /// alors que la table des voisins le garde encore 30 s.
    #[tokio::test(start_paused = true)]
    async fn passes_every_five_seconds_keep_the_ten_seconds_grace() {
        let dir = TempDir::new("watch-five");
        let paths = Paths::under(&dir.0);
        let radio = Radio::default();
        for last in [7, 9, 20] {
            radio.set(last, true, true);
        }
        let sweeps = Arc::new(AtomicUsize::new(0));
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.interfaces = lan();
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings {
                mode: WatchMode::Custom,
                custom_interval_secs: 5,
                ..WatchSettings::default()
            },
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(radio.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(LingeringNeighbors {
                radio: radio.clone(),
                hold: Duration::from_secs(30),
                heard: Mutex::default(),
            }),
            arp: Some(Arc::new(CountingSweeper {
                radio: radio.clone(),
                sweeps: Arc::clone(&sweeps),
            })),
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::new(Recorder::default()) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));
        assert!(matches!(
            next_event(&mut updates).await,
            Event::Started { present: 3, .. }
        ));
        let started = Instant::now();
        let network = radio.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            network.set(9, false, false);
        });
        let collect = async {
            let mut events = Vec::new();
            while let Some(update) = updates.recv().await {
                if let WatchUpdate::Entry(entry) = update {
                    events.push((started.elapsed(), entry.event));
                }
            }
            events
        };
        let stop = async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            cancel.cancel();
        };
        let (events, ()) = tokio::join!(collect, stop);
        task.await.unwrap().unwrap();

        let gone: Vec<Duration> = events
            .iter()
            .filter(|(_, event)| matches!(event, Event::Left { device, .. } if device.ip == ip(9)))
            .map(|(at, _)| *at)
            .collect();
        assert_eq!(gone.len(), 1, "{events:?}");
        assert!(
            gone[0] < Duration::from_secs(2 + 10 + 5),
            ".9 hors ligne après {:?}",
            gone[0]
        );
        let absent = absent(&events, 9);
        assert!((10..15).contains(&absent[0]), "{events:?}");
        let others = events
            .iter()
            .filter(|(_, event)| matches!(event, Event::Left { device, .. } if device.ip != ip(9)))
            .count();
        assert_eq!(others, 0, "{events:?}");
        // Passages et sondes de suivi balaient bien en ARP : une dizaine de chaque en 60 s.
        assert!(sweeps.load(Ordering::Relaxed) >= 10, "{sweeps:?}");
    }

    /// .9 s'en va à 2 s et un autre appareil reprend aussitôt son IP. Le passage suivant voit le
    /// nouveau ; l'ancien part une seule fois, et les réponses du nouveau à la sonde de suivi ne
    /// le font pas revenir.
    #[tokio::test(start_paused = true)]
    async fn a_reassigned_ip_does_not_bring_the_old_device_back() {
        let dir = TempDir::new("watch-reassigned");
        let paths = Paths::under(&dir.0);
        let radio = Radio::default();
        for last in [7, 9, 20] {
            radio.set(last, true, true);
        }
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.interfaces = lan();
        scan.timeout = Duration::from_millis(100);
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings::default(),
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(radio.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(radio.clone()),
            arp: Some(Arc::new(radio.clone())),
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::new(Recorder::default()) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));
        assert!(matches!(
            next_event(&mut updates).await,
            Event::Started { present: 3, .. }
        ));
        let newcomer = MacAddr::new([0x02, 0, 0, 0, 0, 0x99]);
        let network = radio.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            network.give(9, newcomer);
        });
        let collect = async {
            let mut events = Vec::new();
            while let Some(update) = updates.recv().await {
                if let WatchUpdate::Entry(entry) = update {
                    events.push(entry.event);
                }
            }
            events
        };
        let stop = async {
            tokio::time::sleep(Duration::from_secs(4 * 60)).await;
            cancel.cancel();
        };
        let (events, ()) = tokio::join!(collect, stop);
        task.await.unwrap().unwrap();
        let old = Some(mac(9));
        let left = events
            .iter()
            .filter(|event| matches!(event, Event::Left { device, .. } if device.mac == old))
            .count();
        let back = events
            .iter()
            .filter(|event| matches!(event, Event::Arrived { device, .. } if device.mac == old))
            .count();
        let arrived_new = events
            .iter()
            .filter(|event| {
                matches!(event, Event::Arrived { device, .. } if device.mac == Some(newcomer))
            })
            .count();
        assert_eq!((left, back, arrived_new), (1, 0, 1), "{events:?}");
    }

    /// Un passage ARP de 12 s, plus long que le délai de 10 s : les appareils qui y répondent
    /// restent présents. L'heure du début du passage servait aussi de dernière présence, et
    /// l'expiration vérifiée à sa fin les déclarait partis.
    #[tokio::test(start_paused = true)]
    async fn a_pass_longer_than_the_grace_keeps_answering_devices() {
        let dir = TempDir::new("watch-long");
        let paths = Paths::under(&dir.0);
        let radio = Radio::default();
        for last in [7, 9, 20] {
            radio.set(last, true, true);
        }
        let mut scan = ScanConfig::new(TargetSet::parse("10.0.0.1-20").unwrap());
        scan.interfaces = lan();
        // Huit demi-attentes de 3 s pour les adresses muettes : 12 s par passage.
        scan.timeout = Duration::from_secs(3);
        let setup = WatchSetup {
            scan,
            network: "10.0.0.0/24".into(),
            settings: WatchSettings {
                mode: WatchMode::Custom,
                custom_interval_secs: 5,
                ..WatchSettings::default()
            },
            settings_file: None,
        };
        let sources = Sources {
            prober: Arc::new(radio.clone()),
            inspector: Arc::new(Names),
            neighbors: Arc::new(radio.clone()),
            arp: Some(Arc::new(radio.clone())),
            oui: Arc::new(OuiDb::embedded()),
            notifier: Arc::new(Recorder::default()) as Arc<dyn Notifier>,
        };
        let files = WatchFiles::open(&paths).unwrap();
        let (updates_tx, mut updates) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run(setup, sources, files, updates_tx, cancel.clone()));
        assert!(matches!(
            next_event(&mut updates).await,
            Event::Started { present: 3, .. }
        ));
        let collect = async {
            let mut events = Vec::new();
            while let Some(update) = updates.recv().await {
                if let WatchUpdate::Entry(entry) = update {
                    events.push(entry.event);
                }
            }
            events
        };
        let stop = async {
            tokio::time::sleep(Duration::from_secs(2 * 60)).await;
            cancel.cancel();
        };
        let (events, ()) = tokio::join!(collect, stop);
        task.await.unwrap().unwrap();
        assert_eq!(events, [Event::Stopped], "{events:?}");
    }
}
