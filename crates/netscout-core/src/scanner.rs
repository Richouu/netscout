//! Orchestration d'un scan : sondes concurrentes, table des voisins, événements au fil de l'eau.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::arp::{self, ArpReply, LinkSweeper, NoArp};
use crate::host::{Detection, HostRecord};
use crate::i18n::tr;
use crate::iface::NetInterface;
use crate::inspect::{InspectContext, Inspection, Inspector};
use crate::limits;
use crate::mac::MacAddr;
use crate::neighbor::{Neighbor, NeighborSource, NeighborState};
use crate::oui::OuiDb;
use crate::probe::{Alive, ProbeContext, Prober};
use crate::range::TargetSet;
use crate::services::DEFAULT_SERVICE_PORTS;

/// Ports du repli TCP : services courants des PC, serveurs et NAS, plus le service de
/// synchronisation des iPhone, qui écoute souvent quand tout le reste est fermé.
pub const DEFAULT_TCP_PORTS: [u16; 8] = [22, 80, 139, 443, 445, 3389, 8080, 62078];
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);
pub const DEFAULT_CONCURRENCY: usize = 512;

/// Relevé périodique de la table : sur un grand scan, le noyau oublie d'anciennes entrées
/// (`gc_thresh3`, 1024 par défaut), un unique relevé final en perdrait.
const NEIGHBOR_POLL: Duration = Duration::from_secs(2);
const EVENT_BUFFER: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScanError {
    #[error("{}", tr("aucune adresse à scanner"))]
    NoTargets,
}

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub targets: TargetSet,
    /// Délai de chaque tentative ICMP et de chaque connexion TCP.
    pub timeout: Duration,
    /// Nombre d'hôtes sondés et de connexions TCP ouvertes simultanément.
    pub concurrency: usize,
    pub icmp_attempts: u8,
    pub tcp_ports: Vec<u16>,
    /// Cherche les noms des hôtes vivants (DNS inverse, mDNS, NetBIOS).
    pub resolve_names: bool,
    /// Devine le système des hôtes vivants (connexions SSH, SMB, RDP et web).
    pub detect_os: bool,
    /// Lit le titre de la page des appareils web.
    pub web_titles: bool,
    /// Ports testés sur chaque hôte vivant ; vide pour ne pas chercher les services.
    pub service_ports: Vec<u16>,
    /// Interfaces locales : le noyau ne se liste pas lui-même dans la table des voisins.
    pub interfaces: Vec<NetInterface>,
}

impl ScanConfig {
    pub fn new(targets: TargetSet) -> Self {
        Self {
            targets,
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
            icmp_attempts: 2,
            tcp_ports: DEFAULT_TCP_PORTS.to_vec(),
            resolve_names: true,
            detect_os: true,
            web_titles: true,
            service_ports: DEFAULT_SERVICE_PORTS.to_vec(),
            interfaces: Vec::new(),
        }
    }
}

/// Sources de la couche liaison : la table des voisins du noyau, et le balayage ARP s'il est
/// disponible (helper avec `cap_net_raw`).
pub struct LinkLayer<N, A> {
    pub neighbors: N,
    pub arp: Option<A>,
}

impl<N> LinkLayer<N, NoArp> {
    pub fn neighbors_only(neighbors: N) -> Self {
        Self {
            neighbors,
            arp: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ScanEvent {
    /// Hôte nouveau ou mis à jour : la dernière valeur reçue pour une IP remplace les précédentes.
    Host(Box<HostRecord>),
    Progress {
        done: u64,
        total: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanSummary {
    pub total: u64,
    pub probed: u64,
    pub online: u64,
    pub cancelled: bool,
    /// `false` si la table des voisins est restée illisible : pas de MAC ni de détection ARP.
    pub neighbors_available: bool,
    pub duration_ms: u64,
}

/// Lance un scan et attend sa fin. Les résultats partent dans `events` ; annuler `cancel`
/// ou fermer `events` interrompt le scan, le résumé indique alors `cancelled`.
///
/// Chaque hôte vivant est d'abord publié tel quel, puis une seconde fois avec ses noms et
/// services une fois examiné : l'examen tourne pendant que les sondes continuent.
///
/// Sur le réseau local, un appareil répond forcément à l'ARP : quand le balayage ARP va jusqu'au
/// bout, une adresse locale qui n'y a pas répondu est déclarée vide sans attendre sa sonde, et
/// la sonde d'une adresse qui y a répondu s'arrête. Derrière un routeur, sans ARP, ou si le
/// balayage échoue, la sonde seule décide.
pub async fn run_scan<P, I, N, A>(
    config: ScanConfig,
    prober: Arc<P>,
    inspector: Arc<I>,
    link: LinkLayer<N, A>,
    oui: Arc<OuiDb>,
    events: mpsc::Sender<ScanEvent>,
    cancel: CancellationToken,
) -> Result<ScanSummary, ScanError>
where
    P: Prober,
    I: Inspector,
    N: NeighborSource,
    A: LinkSweeper,
{
    if config.targets.is_empty() {
        return Err(ScanError::NoTargets);
    }
    let started = Instant::now();
    let total = config.targets.len();
    let budget = usize::try_from(limits::raise_socket_budget()).unwrap_or(usize::MAX);
    let concurrency = config.concurrency.clamp(1, budget);
    let sockets = Arc::new(Semaphore::new(concurrency));
    let context = ProbeContext {
        timeout: config.timeout,
        icmp_attempts: config.icmp_attempts,
        tcp_ports: config.tcp_ports.as_slice().into(),
        sockets: Arc::clone(&sockets),
    };
    let inspect_context = InspectContext {
        timeout: config.timeout,
        resolve_names: config.resolve_names,
        detect_os: config.detect_os,
        web_titles: config.web_titles,
        service_ports: config.service_ports.as_slice().into(),
        sockets,
    };
    let local_macs = local_macs(&config.interfaces);

    let stop = cancel.child_token();
    let LinkLayer { neighbors, arp } = link;
    let mut sweep: Option<JoinHandle<Vec<arp::SweepJob>>> = None;
    let mut arp_replies = arp.and_then(|sweeper| {
        let jobs = arp::plan(&config.targets, &config.interfaces);
        if jobs.is_empty() {
            return None;
        }
        let (replies_tx, replies) = mpsc::channel(EVENT_BUFFER);
        let (stop, timeout) = (stop.clone(), config.timeout);
        sweep = Some(tokio::spawn(async move {
            sweeper.sweep(jobs, timeout, replies_tx, stop).await
        }));
        Some(replies)
    });
    let (settled_tx, settled) = watch::channel(Arc::new(HashSet::new()));
    let (results_tx, mut results) = mpsc::channel(EVENT_BUFFER);
    let feeder = tokio::spawn(feed(
        config.targets.clone(),
        prober,
        context,
        concurrency,
        settled,
        results_tx,
        stop.clone(),
    ));

    let mut state = ScanState {
        targets: config.targets,
        hosts: HashMap::new(),
        local_macs,
        oui,
        events,
        neighbors_available: true,
        closed: false,
        inspector,
        inspect_context,
        inspections: JoinSet::new(),
        inspected: HashSet::new(),
        arp_answered: HashSet::new(),
    };
    let mut poll = tokio::time::interval(NEIGHBOR_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut probed = 0;

    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            result = results.recv() => {
                let Some((ip, alive)) = result else { break };
                probed += 1;
                state.record_probe(ip, alive).await;
                state.emit(ScanEvent::Progress { done: probed, total }).await;
            }
            Some(inspected) = state.inspections.join_next(), if !state.inspections.is_empty() => {
                state.record_inspection(inspected).await;
            }
            reply = next_reply(&mut arp_replies), if arp_replies.is_some() => match reply {
                Some(reply) => state.record_arp(reply).await,
                None => {
                    arp_replies = None;
                    let swept = match sweep.take() {
                        Some(sweep) => sweep.await.unwrap_or_default(),
                        None => Vec::new(),
                    };
                    // Cet ordinateur ne se répond pas en ARP : sa sonde décide.
                    let settled: HashSet<Ipv4Addr> = swept
                        .iter()
                        .flat_map(|job| &job.ranges)
                        .flat_map(|&(start, end)| {
                            (u32::from(start)..=u32::from(end)).map(Ipv4Addr::from)
                        })
                        .filter(|ip| !state.local_macs.contains_key(ip))
                        .collect();
                    tracing::debug!(adresses = settled.len(), "balayage ARP tranché");
                    let _ = settled_tx.send(Arc::new(settled));
                }
            },
            _ = poll.tick() => state.refresh_neighbors(&neighbors).await,
        }
        if state.closed {
            stop.cancel();
            break;
        }
    }

    if !stop.is_cancelled() {
        state.refresh_neighbors(&neighbors).await;
    }
    // Les dernières sondes ont lancé des examens, le balayage ARP peut finir après les sondes :
    // on les attend, toujours annulables.
    while !stop.is_cancelled()
        && !state.closed
        && (!state.inspections.is_empty() || arp_replies.is_some())
    {
        tokio::select! {
            () = stop.cancelled() => {}
            Some(inspected) = state.inspections.join_next(), if !state.inspections.is_empty() => {
                state.record_inspection(inspected).await;
            }
            reply = next_reply(&mut arp_replies), if arp_replies.is_some() => match reply {
                Some(reply) => state.record_arp(reply).await,
                None => arp_replies = None,
            },
        }
    }
    if state.closed {
        stop.cancel();
    }
    let cancelled = stop.is_cancelled();
    state.inspections.abort_all();
    drop(results);
    if let Err(error) = feeder.await {
        tracing::warn!(%error, "arrêt anormal de la tâche de sondage");
    }

    Ok(ScanSummary {
        total,
        probed,
        online: state.hosts.len() as u64,
        cancelled,
        neighbors_available: state.neighbors_available,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Prochaine réponse ARP ; n'est appelée que si le canal est encore ouvert.
async fn next_reply(replies: &mut Option<mpsc::Receiver<ArpReply>>) -> Option<ArpReply> {
    match replies {
        Some(replies) => replies.recv().await,
        None => None,
    }
}

/// Lance les sondes sans énumérer d'avance : une adresse n'est prise que si une place est libre.
/// La sonde d'une adresse de `settled` (tranchée par le balayage ARP) s'arrête sans réponse.
async fn feed<P: Prober>(
    targets: TargetSet,
    prober: Arc<P>,
    context: ProbeContext,
    concurrency: usize,
    settled: watch::Receiver<Arc<HashSet<Ipv4Addr>>>,
    results: mpsc::Sender<(Ipv4Addr, Option<Alive>)>,
    stop: CancellationToken,
) {
    let slots = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for ip in targets.iter() {
        let permit = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            permit = Arc::clone(&slots).acquire_owned() => permit,
        };
        let Ok(permit) = permit else { return };
        while tasks.try_join_next().is_some() {}
        let prober = Arc::clone(&prober);
        let context = context.clone();
        let results = results.clone();
        let mut settled = settled.clone();
        tasks.spawn(async move {
            let alive = tokio::select! {
                alive = prober.probe(ip, &context) => alive,
                Ok(_) = settled.wait_for(|settled| settled.contains(&ip)) => None,
            };
            drop(permit);
            // Récepteur fermé : le scan est terminé, le résultat n'intéresse plus personne.
            let _ = results.send((ip, alive)).await;
        });
    }
    tokio::select! {
        () = stop.cancelled() => {}
        () = async { while tasks.join_next().await.is_some() {} } => {}
    }
}

struct ScanState<I> {
    targets: TargetSet,
    /// Hôtes en ligne uniquement : un /8 presque vide ne doit pas remplir la mémoire.
    hosts: HashMap<Ipv4Addr, HostRecord>,
    local_macs: HashMap<Ipv4Addr, MacAddr>,
    oui: Arc<OuiDb>,
    events: mpsc::Sender<ScanEvent>,
    neighbors_available: bool,
    closed: bool,
    inspector: Arc<I>,
    inspect_context: InspectContext,
    inspections: JoinSet<(Ipv4Addr, Inspection)>,
    /// Hôtes dont l'examen est lancé ou fini : un hôte n'est examiné qu'une fois.
    inspected: HashSet<Ipv4Addr>,
    /// Adresses dont la MAC vient du balayage ARP de ce scan : une autre MAC y est un conflit.
    arp_answered: HashSet<Ipv4Addr>,
}

impl<I: Inspector> ScanState<I> {
    async fn emit(&mut self, event: ScanEvent) {
        if self.events.send(event).await.is_err() {
            self.closed = true;
        }
    }

    async fn record_probe(&mut self, ip: Ipv4Addr, alive: Option<Alive>) {
        let record = match alive {
            Some(alive) => {
                // La table des voisins a pu le déclarer avant : on garde MAC, noms et services.
                let record = self
                    .hosts
                    .entry(ip)
                    .or_insert_with(|| HostRecord::online(ip, alive.detection, None));
                record.detection = Some(alive.detection);
                record.rtt_ms = Some(alive.rtt.as_secs_f64() * 1000.0);
                if let Some(mac) = self.local_macs.get(&ip) {
                    record.set_mac(*mac, &self.oui);
                }
                let record = record.clone();
                self.start_inspection(ip);
                record
            }
            // Déjà vu vivant par la table des voisins : le silence de la sonde ne l'efface pas.
            None if self.hosts.contains_key(&ip) => return,
            None => HostRecord::offline(ip),
        };
        self.emit(ScanEvent::Host(Box::new(record))).await;
    }

    /// Un hôte a répondu à l'ARP : il est sur le lien, donc en ligne, et voici sa MAC.
    async fn record_arp(&mut self, reply: ArpReply) {
        tracing::debug!(ip = %reply.ip, mac = %reply.mac, "réponse ARP");
        if !self.targets.contains(reply.ip) {
            return;
        }
        let first_answer = self.arp_answered.insert(reply.ip);
        let changed = match self.hosts.get_mut(&reply.ip) {
            Some(record) if !first_answer && record.mac.is_some_and(|mac| mac != reply.mac) => {
                // Une deuxième carte répond pour la même adresse pendant le balayage.
                let known = record.conflict_macs.contains(&reply.mac);
                if !known {
                    tracing::info!(ip = %reply.ip, mac = %reply.mac, "conflit d'adresses IP");
                    record.conflict_macs.push(reply.mac);
                }
                !known
            }
            Some(record) => {
                // La table du noyau l'avait vu sans temps de réponse : l'ARP en donne un.
                let upgraded = record.detection == Some(Detection::Neighbor);
                if upgraded {
                    record.detection = Some(Detection::Arp);
                    record.rtt_ms = Some(reply.rtt.as_secs_f64() * 1000.0);
                }
                record.set_mac(reply.mac, &self.oui) || upgraded
            }
            None => {
                let mut record = HostRecord::online(reply.ip, Detection::Arp, Some(reply.rtt));
                record.set_mac(reply.mac, &self.oui);
                self.hosts.insert(reply.ip, record);
                true
            }
        };
        if changed && let Some(record) = self.hosts.get(&reply.ip).cloned() {
            self.start_inspection(reply.ip);
            self.emit(ScanEvent::Host(Box::new(record))).await;
        }
    }

    fn start_inspection(&mut self, ip: Ipv4Addr) {
        if !self.inspect_context.is_enabled() || !self.inspected.insert(ip) {
            return;
        }
        let inspector = Arc::clone(&self.inspector);
        let context = self.inspect_context.clone();
        self.inspections
            .spawn(async move { (ip, inspector.inspect(ip, &context).await) });
    }

    async fn record_inspection(&mut self, joined: Result<(Ipv4Addr, Inspection), JoinError>) {
        let (ip, inspection) = match joined {
            Ok(done) => done,
            Err(error) => {
                tracing::warn!(%error, "arrêt anormal de l'examen d'un hôte");
                return;
            }
        };
        let Some(record) = self.hosts.get_mut(&ip) else {
            return;
        };
        record.apply_inspection(inspection, &self.oui);
        let record = record.clone();
        self.emit(ScanEvent::Host(Box::new(record))).await;
    }

    async fn refresh_neighbors<N: NeighborSource>(&mut self, source: &N) {
        match source.snapshot().await {
            Ok(neighbors) => {
                self.neighbors_available = true;
                let changed =
                    merge_neighbors(&mut self.hosts, &neighbors, &self.targets, &self.oui);
                for record in changed {
                    self.start_inspection(record.ip);
                    self.emit(ScanEvent::Host(Box::new(record))).await;
                }
            }
            Err(error) => {
                self.neighbors_available = false;
                tracing::warn!(%error, "table des voisins indisponible");
            }
        }
    }
}

/// Applique un relevé de la table : ajoute les MAC manquantes et déclare en ligne les hôtes
/// silencieux que le noyau vient de confirmer. Une entrée non confirmée peut désigner un hôte
/// parti depuis : elle complète un hôte vivant mais n'en crée jamais. Renvoie les hôtes modifiés.
fn merge_neighbors(
    hosts: &mut HashMap<Ipv4Addr, HostRecord>,
    neighbors: &[Neighbor],
    targets: &TargetSet,
    oui: &OuiDb,
) -> Vec<HostRecord> {
    let mut changed = Vec::new();
    for neighbor in neighbors {
        if !targets.contains(neighbor.ip) {
            continue;
        }
        let updated = match hosts.get_mut(&neighbor.ip) {
            Some(record) => record.set_mac(neighbor.mac, oui),
            None if neighbor.state == NeighborState::Reachable => {
                let mut record = HostRecord::online(neighbor.ip, Detection::Neighbor, None);
                record.set_mac(neighbor.mac, oui);
                hosts.insert(neighbor.ip, record);
                true
            }
            None => false,
        };
        if updated && let Some(record) = hosts.get(&neighbor.ip) {
            changed.push(record.clone());
        }
    }
    changed
}

fn local_macs(interfaces: &[NetInterface]) -> HashMap<Ipv4Addr, MacAddr> {
    interfaces
        .iter()
        .filter_map(|interface| Some((interface, interface.mac?)))
        .flat_map(|(interface, mac)| interface.networks.iter().map(move |net| (net.addr(), mac)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostStatus;
    use crate::names::{HostName, NameLookup, NameSource};
    use crate::neighbor::NeighborError;
    use crate::services::{Service, ServiceKind};
    use std::collections::BTreeMap;

    const ALIVE_MAC: MacAddr = MacAddr::new([0x28, 0x6F, 0xB9, 0, 0, 1]);
    const SILENT_MAC: MacAddr = MacAddr::new([0xDA, 0, 0, 0, 0, 2]);
    const NETBIOS_MAC: MacAddr = MacAddr::new([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    /// Hôtes vivants : .1 répond au ping, .2 en TCP sur le port 80.
    struct FakeProber {
        delay: Duration,
    }

    impl Prober for FakeProber {
        async fn probe(&self, ip: Ipv4Addr, _ctx: &ProbeContext) -> Option<Alive> {
            tokio::time::sleep(self.delay).await;
            let rtt = Duration::from_millis(5);
            match ip.octets()[3] {
                1 => Some(Alive {
                    detection: Detection::Icmp,
                    rtt,
                }),
                2 => Some(Alive {
                    detection: Detection::Tcp {
                        port: 80,
                        open: true,
                    },
                    rtt,
                }),
                _ => None,
            }
        }
    }

    /// .1 a des noms, un groupe de travail, une MAC NetBIOS et deux services ; les autres rien.
    struct FakeInspector;

    impl Inspector for FakeInspector {
        async fn inspect(&self, ip: Ipv4Addr, _ctx: &InspectContext) -> Inspection {
            if ip.octets()[3] != 1 {
                return Inspection::default();
            }
            Inspection {
                names: NameLookup {
                    names: vec![
                        HostName {
                            name: "UN".into(),
                            source: NameSource::Netbios,
                        },
                        HostName {
                            name: "un.lan".into(),
                            source: NameSource::Dns,
                        },
                    ],
                    workgroup: Some("WORKGROUP".into()),
                    mac: Some(NETBIOS_MAC),
                },
                open_ports: vec![22, 445],
                os: None,
                web_title: Some("Box Internet".into()),
            }
        }
    }

    struct FakeNeighbors(Result<Vec<Neighbor>, ()>);

    impl NeighborSource for FakeNeighbors {
        async fn snapshot(&self) -> Result<Vec<Neighbor>, NeighborError> {
            self.0.clone().map_err(|()| NeighborError::Timeout)
        }
    }

    fn neighbor(last: u8, mac: MacAddr, state: NeighborState) -> Neighbor {
        Neighbor {
            ip: ip(last),
            mac,
            state,
        }
    }

    struct Outcome {
        summary: ScanSummary,
        hosts: BTreeMap<Ipv4Addr, HostRecord>,
        /// Tous les `ScanEvent::Host`, dans l'ordre.
        updates: Vec<HostRecord>,
        last_progress: Option<(u64, u64)>,
    }

    async fn scan(range: &str, neighbors: FakeNeighbors) -> Outcome {
        scan_with(ScanConfig::new(TargetSet::parse(range).unwrap()), neighbors).await
    }

    async fn scan_with(config: ScanConfig, neighbors: FakeNeighbors) -> Outcome {
        let (tx, mut rx) = mpsc::channel(16);
        let prober = Arc::new(FakeProber {
            delay: Duration::ZERO,
        });
        let oui = Arc::new(OuiDb::embedded());
        let task = tokio::spawn(run_scan(
            config,
            prober,
            Arc::new(FakeInspector),
            LinkLayer::neighbors_only(neighbors),
            oui,
            tx,
            CancellationToken::new(),
        ));
        let mut hosts = BTreeMap::new();
        let mut updates = Vec::new();
        let mut last_progress = None;
        while let Some(event) = rx.recv().await {
            match event {
                ScanEvent::Host(record) => {
                    updates.push((*record).clone());
                    hosts.insert(record.ip, *record);
                }
                ScanEvent::Progress { done, total } => last_progress = Some((done, total)),
            }
        }
        let summary = task.await.unwrap().unwrap();
        Outcome {
            summary,
            hosts,
            updates,
            last_progress,
        }
    }

    #[tokio::test]
    async fn reports_every_host_and_progress() {
        let outcome = scan("10.0.0.1-5", FakeNeighbors(Ok(vec![]))).await;
        assert_eq!(outcome.hosts.len(), 5);
        assert_eq!(outcome.hosts[&ip(1)].detection, Some(Detection::Icmp));
        assert_eq!(
            outcome.hosts[&ip(2)].detection,
            Some(Detection::Tcp {
                port: 80,
                open: true
            })
        );
        assert_eq!(outcome.hosts[&ip(3)].status, HostStatus::Offline);
        assert_eq!(outcome.last_progress, Some((5, 5)));
        assert_eq!(outcome.summary.online, 2);
        assert!(!outcome.summary.cancelled);
        assert!(outcome.summary.neighbors_available);
    }

    #[tokio::test]
    async fn live_hosts_are_published_then_inspected() {
        let outcome = scan("10.0.0.1-3", FakeNeighbors(Ok(vec![]))).await;
        let first: Vec<_> = outcome.updates.iter().filter(|r| r.ip == ip(1)).collect();
        assert_eq!(first.len(), 2);
        assert!(!first[0].inspected);
        let host = &outcome.hosts[&ip(1)];
        assert!(host.inspected);
        assert_eq!(host.hostname.as_deref(), Some("un.lan"));
        assert_eq!(host.names[1].source, NameSource::Netbios);
        assert_eq!(host.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(host.web_title.as_deref(), Some("Box Internet"));
        assert_eq!(
            host.services,
            vec![
                Service {
                    port: 22,
                    kind: Some(ServiceKind::Ssh)
                },
                Service {
                    port: 445,
                    kind: Some(ServiceKind::Smb)
                },
            ]
        );
        assert_eq!(host.mac, Some(NETBIOS_MAC));
        assert!(outcome.hosts[&ip(2)].inspected);
        // Les hôtes morts ne sont jamais examinés.
        assert!(!outcome.hosts[&ip(3)].inspected);
    }

    #[tokio::test]
    async fn neighbor_mac_wins_over_netbios_mac() {
        let table = vec![neighbor(1, ALIVE_MAC, NeighborState::Reachable)];
        let outcome = scan("10.0.0.1", FakeNeighbors(Ok(table))).await;
        assert_eq!(outcome.hosts[&ip(1)].mac, Some(ALIVE_MAC));
        assert!(outcome.hosts[&ip(1)].inspected);
    }

    #[tokio::test]
    async fn inspection_can_be_disabled() {
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1").unwrap());
        config.resolve_names = false;
        config.detect_os = false;
        config.service_ports.clear();
        let outcome = scan_with(config, FakeNeighbors(Ok(vec![]))).await;
        assert_eq!(outcome.updates.len(), 1);
        assert!(!outcome.hosts[&ip(1)].inspected);
    }

    #[tokio::test]
    async fn host_seen_by_kernel_only_is_inspected_too() {
        let table = vec![neighbor(4, SILENT_MAC, NeighborState::Reachable)];
        let outcome = scan("10.0.0.4", FakeNeighbors(Ok(table))).await;
        assert_eq!(outcome.hosts[&ip(4)].detection, Some(Detection::Neighbor));
        assert!(outcome.hosts[&ip(4)].inspected);
    }

    #[tokio::test]
    async fn neighbor_table_adds_mac_and_vendor() {
        let table = vec![neighbor(1, ALIVE_MAC, NeighborState::Unconfirmed)];
        let host = scan("10.0.0.1", FakeNeighbors(Ok(table))).await.hosts[&ip(1)].clone();
        assert_eq!(host.mac, Some(ALIVE_MAC));
        assert_eq!(
            host.vendor.as_deref(),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(host.detection, Some(Detection::Icmp));
    }

    #[tokio::test]
    async fn silent_host_confirmed_by_kernel_is_online() {
        let table = vec![neighbor(3, SILENT_MAC, NeighborState::Reachable)];
        let outcome = scan("10.0.0.3", FakeNeighbors(Ok(table))).await;
        let host = &outcome.hosts[&ip(3)];
        assert_eq!(host.status, HostStatus::Online);
        assert_eq!(host.detection, Some(Detection::Neighbor));
        assert!(host.randomized_mac);
        assert_eq!(outcome.summary.online, 1);
    }

    #[tokio::test]
    async fn unconfirmed_entry_does_not_revive_host() {
        let table = vec![neighbor(3, SILENT_MAC, NeighborState::Unconfirmed)];
        let outcome = scan("10.0.0.3", FakeNeighbors(Ok(table))).await;
        assert_eq!(outcome.hosts[&ip(3)].status, HostStatus::Offline);
        assert_eq!(outcome.summary.online, 0);
    }

    #[tokio::test]
    async fn neighbors_outside_targets_are_ignored() {
        let table = vec![neighbor(9, SILENT_MAC, NeighborState::Reachable)];
        let outcome = scan("10.0.0.3", FakeNeighbors(Ok(table))).await;
        assert!(!outcome.hosts.contains_key(&ip(9)));
    }

    #[tokio::test]
    async fn unavailable_table_is_reported_without_failing() {
        let outcome = scan("10.0.0.1", FakeNeighbors(Err(()))).await;
        assert!(!outcome.summary.neighbors_available);
        assert_eq!(outcome.summary.online, 1);
    }

    #[tokio::test]
    async fn local_address_gets_interface_mac() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1").unwrap());
        config.interfaces = vec![NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(ALIVE_MAC),
            networks: vec!["10.0.0.1/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        let prober = Arc::new(FakeProber {
            delay: Duration::ZERO,
        });
        let task = tokio::spawn(run_scan(
            config,
            prober,
            Arc::new(FakeInspector),
            LinkLayer::neighbors_only(FakeNeighbors(Ok(vec![]))),
            Arc::new(OuiDb::embedded()),
            tx,
            CancellationToken::new(),
        ));
        let mut mac = None;
        while let Some(event) = rx.recv().await {
            if let ScanEvent::Host(record) = event {
                mac = record.mac;
            }
        }
        task.await.unwrap().unwrap();
        assert_eq!(mac, Some(ALIVE_MAC));
    }

    #[tokio::test]
    async fn cancellation_stops_a_huge_scan_quickly() {
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let config = ScanConfig::new(TargetSet::parse("10.0.0.0/8").unwrap());
        let prober = Arc::new(FakeProber {
            delay: Duration::from_secs(30),
        });
        let task = tokio::spawn(run_scan(
            config,
            prober,
            Arc::new(FakeInspector),
            LinkLayer::neighbors_only(FakeNeighbors(Ok(vec![]))),
            Arc::new(OuiDb::embedded()),
            tx,
            cancel.clone(),
        ));
        let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        cancel.cancel();
        let summary = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("le scan aurait dû s'arrêter")
            .unwrap()
            .unwrap();
        assert!(summary.cancelled);
        assert!(summary.probed < summary.total);
        drain.await.unwrap();
    }

    #[tokio::test]
    async fn dropping_the_receiver_stops_the_scan() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let config = ScanConfig::new(TargetSet::parse("10.0.0.0/16").unwrap());
        let prober = Arc::new(FakeProber {
            delay: Duration::ZERO,
        });
        let summary = tokio::time::timeout(
            Duration::from_secs(5),
            run_scan(
                config,
                prober,
                Arc::new(FakeInspector),
                LinkLayer::neighbors_only(FakeNeighbors(Ok(vec![]))),
                Arc::new(OuiDb::embedded()),
                tx,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("le scan aurait dû s'arrêter")
        .unwrap();
        assert!(summary.cancelled);
    }

    /// Balayage ARP simulé : .1 (déjà vivant) et .7 (muet en ICMP et TCP) répondent. Il ne se
    /// dit pas complet : seules ses réponses comptent, les sondes décident du reste.
    struct FakeArp;

    impl LinkSweeper for FakeArp {
        async fn sweep(
            &self,
            jobs: Vec<arp::SweepJob>,
            _timeout: Duration,
            replies: mpsc::Sender<ArpReply>,
            _cancel: CancellationToken,
        ) -> Vec<arp::SweepJob> {
            assert_eq!(jobs.len(), 1);
            for (last, mac) in [(1, ALIVE_MAC), (7, SILENT_MAC)] {
                let reply = ArpReply {
                    ip: ip(last),
                    mac,
                    rtt: Duration::from_micros(300),
                };
                let _ = replies.send(reply).await;
            }
            Vec::new()
        }
    }

    #[tokio::test]
    async fn arp_sweep_finds_silent_hosts_and_macs() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1-10.0.0.9").unwrap());
        config.interfaces = vec![NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 0x50])),
            networks: vec!["10.0.0.50/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        let task = tokio::spawn(run_scan(
            config,
            Arc::new(FakeProber {
                delay: Duration::from_millis(20),
            }),
            Arc::new(FakeInspector),
            LinkLayer {
                neighbors: FakeNeighbors(Ok(vec![])),
                arp: Some(FakeArp),
            },
            Arc::new(OuiDb::embedded()),
            tx,
            CancellationToken::new(),
        ));
        let mut hosts = BTreeMap::new();
        while let Some(event) = rx.recv().await {
            if let ScanEvent::Host(record) = event {
                hosts.insert(record.ip, *record);
            }
        }
        let summary = task.await.unwrap().unwrap();
        let silent = &hosts[&ip(7)];
        assert_eq!(silent.status, HostStatus::Online);
        assert_eq!(silent.detection, Some(Detection::Arp));
        assert_eq!(silent.mac, Some(SILENT_MAC));
        assert!(silent.inspected);
        assert_eq!(hosts[&ip(1)].mac, Some(ALIVE_MAC));
        assert_eq!(summary.online, 3);
    }

    /// Deux cartes répondent pour .7 (conflit d'adresses), la seconde deux fois.
    struct ConflictArp;

    const OTHER_MAC: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x77]);

    impl LinkSweeper for ConflictArp {
        async fn sweep(
            &self,
            _jobs: Vec<arp::SweepJob>,
            _timeout: Duration,
            replies: mpsc::Sender<ArpReply>,
            _cancel: CancellationToken,
        ) -> Vec<arp::SweepJob> {
            for mac in [SILENT_MAC, OTHER_MAC, OTHER_MAC, SILENT_MAC] {
                let reply = ArpReply {
                    ip: ip(7),
                    mac,
                    rtt: Duration::from_micros(300),
                };
                let _ = replies.send(reply).await;
            }
            Vec::new()
        }
    }

    #[tokio::test]
    async fn two_macs_for_one_address_is_a_conflict() {
        let (tx, mut rx) = mpsc::channel(16);
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1-10.0.0.9").unwrap());
        config.interfaces = vec![NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 0x50])),
            networks: vec!["10.0.0.50/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        let task = tokio::spawn(run_scan(
            config,
            Arc::new(FakeProber {
                delay: Duration::from_millis(20),
            }),
            Arc::new(FakeInspector),
            LinkLayer {
                neighbors: FakeNeighbors(Ok(vec![])),
                arp: Some(ConflictArp),
            },
            Arc::new(OuiDb::embedded()),
            tx,
            CancellationToken::new(),
        ));
        let mut hosts = BTreeMap::new();
        while let Some(event) = rx.recv().await {
            if let ScanEvent::Host(record) = event {
                hosts.insert(record.ip, *record);
            }
        }
        task.await.unwrap().unwrap();
        let shared = &hosts[&ip(7)];
        assert_eq!(shared.mac, Some(SILENT_MAC));
        assert_eq!(shared.conflict_macs, vec![OTHER_MAC]);
        assert!(shared.conflict_note().unwrap().starts_with(&format!(
            "Conflit d'adresses : 2 cartes répondent pour 10.0.0.7 ({SILENT_MAC}, {OTHER_MAC})"
        )));
        assert_eq!(hosts[&ip(1)].conflict_note(), None);
        assert!(hosts[&ip(1)].conflict_macs.is_empty());
    }

    /// Réseau lent : seuls 10.0.0.50 (cet ordinateur) et 10.1.0.5 (derrière un routeur)
    /// répondent à la sonde, en 300 ms ; les autres sondes ne rendent rien avant 1,5 s.
    struct SlowProber;

    impl Prober for SlowProber {
        async fn probe(&self, ip: Ipv4Addr, _ctx: &ProbeContext) -> Option<Alive> {
            if [Ipv4Addr::new(10, 0, 0, 50), Ipv4Addr::new(10, 1, 0, 5)].contains(&ip) {
                tokio::time::sleep(Duration::from_millis(300)).await;
                return Some(Alive {
                    detection: Detection::Icmp,
                    rtt: Duration::from_millis(1),
                });
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
            None
        }
    }

    /// Balayage complet en 100 ms : .1 et .7 répondent, comme le helper qui a tranché le rend.
    /// Sans ARP (`complete` faux), il ne dit rien des adresses muettes.
    struct CompleteArp {
        complete: bool,
    }

    impl LinkSweeper for CompleteArp {
        async fn sweep(
            &self,
            jobs: Vec<arp::SweepJob>,
            _timeout: Duration,
            replies: mpsc::Sender<ArpReply>,
            _cancel: CancellationToken,
        ) -> Vec<arp::SweepJob> {
            tokio::time::sleep(Duration::from_millis(100)).await;
            for (last, mac) in [(1, ALIVE_MAC), (7, SILENT_MAC)] {
                let reply = ArpReply {
                    ip: ip(last),
                    mac,
                    rtt: Duration::from_micros(300),
                };
                let _ = replies.send(reply).await;
            }
            if self.complete { jobs } else { Vec::new() }
        }
    }

    async fn scan_local(complete: bool) -> (Outcome, Duration) {
        let (tx, mut rx) = mpsc::channel(16);
        let mut config = ScanConfig::new(TargetSet::parse("10.0.0.1-10.0.0.60,10.1.0.5").unwrap());
        config.interfaces = vec![NetInterface {
            name: "eth0".into(),
            index: 1,
            kind: crate::iface::InterfaceKind::Ethernet,
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 0x50])),
            networks: vec!["10.0.0.50/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        }];
        // Moins de places que d'adresses : une partie des sondes part après le balayage.
        config.concurrency = 32;
        let started = Instant::now();
        let task = tokio::spawn(run_scan(
            config,
            Arc::new(SlowProber),
            Arc::new(FakeInspector),
            LinkLayer {
                neighbors: FakeNeighbors(Ok(vec![])),
                arp: Some(CompleteArp { complete }),
            },
            Arc::new(OuiDb::embedded()),
            tx,
            CancellationToken::new(),
        ));
        let mut hosts = BTreeMap::new();
        let mut last_progress = None;
        while let Some(event) = rx.recv().await {
            match event {
                ScanEvent::Host(record) => {
                    hosts.insert(record.ip, *record);
                }
                ScanEvent::Progress { done, total } => last_progress = Some((done, total)),
            }
        }
        let summary = task.await.unwrap().unwrap();
        let outcome = Outcome {
            summary,
            hosts,
            updates: Vec::new(),
            last_progress,
        };
        (outcome, started.elapsed())
    }

    fn online(outcome: &Outcome) -> Vec<Ipv4Addr> {
        outcome
            .hosts
            .values()
            .filter(|host| host.status == HostStatus::Online)
            .map(|host| host.ip)
            .collect()
    }

    #[tokio::test]
    async fn complete_arp_sweep_settles_silent_local_addresses() {
        let (outcome, took) = scan_local(true).await;
        assert!(took < Duration::from_secs(1), "{took:?}");
        assert_eq!(
            online(&outcome),
            [ip(1), ip(7), ip(50), Ipv4Addr::new(10, 1, 0, 5)]
        );
        assert_eq!(outcome.hosts[&ip(7)].detection, Some(Detection::Arp));
        assert_eq!(outcome.hosts[&ip(3)].status, HostStatus::Offline);
        assert_eq!(outcome.last_progress, Some((61, 61)));
        assert!(!outcome.summary.cancelled);
        assert_eq!(outcome.summary.probed, 61);
    }

    #[tokio::test]
    async fn without_a_complete_sweep_probes_decide() {
        let (outcome, took) = scan_local(false).await;
        assert!(took >= Duration::from_millis(1500), "{took:?}");
        assert_eq!(
            online(&outcome),
            [ip(1), ip(7), ip(50), Ipv4Addr::new(10, 1, 0, 5)]
        );
    }
}
