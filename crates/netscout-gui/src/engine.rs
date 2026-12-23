//! Côté tokio : lance le scan et les actions, et transmet leurs résultats à l'interface.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use netscout_core::actions::Launch;
use netscout_core::arp::{self, ArpStatus};
use netscout_core::dhcp;
use netscout_core::diagnose::{self, DiagnoseConfig, Sample, SystemPinger};
use netscout_core::export::{self, ExportFormat, ExportHost};
use netscout_core::history::{History, Snapshot, SnapshotInfo};
use netscout_core::host::HostRecord;
use netscout_core::i18n::{pluralf, tr, trf};
use netscout_core::report::{self, Report, ReportFormat};

use netscout_core::iface::{self, NetInterface};
use netscout_core::inspect::SystemInspector;
use netscout_core::mac::MacAddr;
use netscout_core::monitor::{self, MonitorLine};
use netscout_core::neighbor::SystemNeighbors;
use netscout_core::netinfo::{self, Dhcp, NetworkSheet};
use netscout_core::oui::OuiDb;
use netscout_core::portscan::{self, PortEvent};
use netscout_core::probe::SystemProber;
use netscout_core::range::{self, LARGE_SCAN_THRESHOLD, TargetSet};
use netscout_core::scandisk;
use netscout_core::scanner::{self, LinkLayer, ScanConfig, ScanEvent, ScanSummary};
use netscout_core::settings::Settings;
use netscout_core::smb::{self, Credentials, Share, ShareLister, SmbError};
use netscout_core::snmp::{self, PrinterReport};
use netscout_core::speedtest;
use netscout_core::store::Paths;
use netscout_core::tools::Toolbox;
use netscout_core::watch::summary;
use netscout_core::watch::{JournalEntry, WatchSettings, WatchUpdate};
use netscout_core::wol;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use update_notice::{Checker, Status, Trigger};

use crate::batch::{Batch, Batcher};
use crate::speed::SpeedUpdate;
use crate::watch::BackgroundChange;

/// Cadence d'envoi vers l'interface : fluide à l'œil, sans saturer le thread UI.
const FLUSH_INTERVAL: Duration = Duration::from_millis(80);
const EVENT_BUFFER: usize = 256;

static OUI: LazyLock<Arc<OuiDb>> = LazyLock::new(|| Arc::new(OuiDb::load_default()));

/// Messages de tokio vers le thread UI.
#[derive(Debug)]
pub enum UiMessage {
    /// Réseau à proposer au démarrage ; `None` si aucune interface n'est active.
    DefaultRange(Option<String>),
    /// Programmes externes et interfaces, détectés au démarrage.
    Environment {
        tools: Toolbox,
        interfaces: Vec<NetInterface>,
    },
    /// Fiche du réseau de l'interface active (`None` sans interface active), et l'IP publique
    /// quand elle est demandée.
    Network {
        sheet: Option<NetworkSheet>,
        public_ip: Option<Result<Ipv4Addr, String>>,
    },
    /// Encre et compteur d'une imprimante, lus par SNMP.
    Printer {
        ip: Ipv4Addr,
        result: Result<PrinterReport, String>,
    },
    /// Bilan de la recherche des serveurs DHCP ; `alert` : plus d'un serveur a répondu.
    Dhcp {
        report: String,
        alert: bool,
    },
    IcmpUnavailable,
    Batch(Batch),
    Finished(Result<ScanSummary, String>),
    /// Ligne d'un ping continu ou d'un traceroute ; `session` écarte celles d'un outil arrêté.
    Monitor {
        session: u64,
        line: MonitorLine,
    },
    MonitorEnded {
        session: u64,
    },
    Shares {
        ip: Ipv4Addr,
        result: Result<Vec<Share>, SmbError>,
    },
    /// Partages disque de chaque serveur SMB du scan, pour les partages du réseau.
    NetShares(Vec<(Ipv4Addr, Result<Vec<Share>, SmbError>)>),
    /// ScanDisk lancé sur un partage, ou pourquoi il ne l'est pas.
    ScanDisk(String),
    /// Retour d'une action, à afficher dans le panneau de détails.
    ActionStatus(String),
    /// Scan précédent de la même plage, pour repérer les nouveaux appareils. Arrive avant
    /// le premier lot.
    Baseline(Option<Snapshot>),
    HistoryLoaded {
        request: u64,
        result: Result<HistoryResult, String>,
    },
    /// Message pour le bas de la fenêtre (export réussi, historique illisible).
    Notice(String),
    /// Préparation du rapport (`done` faux), puis son résultat, qui la remplace.
    Report {
        text: String,
        done: bool,
    },
    /// Liste d'adresses importée, ou l'erreur à afficher.
    Imported(Result<String, String>),
    /// Disponibilité du mode ARP, vérifiée au démarrage.
    Arp(ArpStatus),
    /// Événement ou appareils présents de la surveillance lancée par la fenêtre.
    Watch(WatchUpdate),
    /// Fin de cette surveillance ; l'erreur est vide si une autre a pris le verrou.
    WatchEnded(Result<(), String>),
    /// Journal relu depuis le disque.
    WatchJournal(Result<Vec<JournalEntry>, String>),
    /// Relecture périodique demandée par le dialogue ouvert.
    WatchPoll,
    /// Tâche de fond activée ou retirée : son nouvel état.
    WatchBackground(BackgroundChange),
    WatchNotified(Result<(), String>),
    /// Sonde du diagnostic ; `session` écarte celles d'un diagnostic arrêté.
    Diagnose {
        session: u64,
        sample: Sample,
    },
    DiagnoseEnded {
        session: u64,
    },
    /// Résultat de l'export des sondes, à afficher dans le dialogue.
    DiagnoseExported(String),
    PortScan {
        session: u64,
        event: PortEvent,
    },
    /// Étape ou fin d'un test de débit.
    Speed {
        session: u64,
        update: SpeedUpdate,
    },
    PortScanEnded {
        session: u64,
        complete: bool,
    },
    /// Résultat de la recherche d'une version plus récente.
    Update {
        trigger: Trigger,
        result: Result<Status, update_notice::Error>,
    },
}

#[derive(Debug)]
pub enum HistoryResult {
    List(Vec<SnapshotInfo>),
    Snapshot(Snapshot),
}

/// Hôte à exporter, avec le nom et la note du favori.
pub struct ExportRow {
    pub record: HostRecord,
    pub label: Option<String>,
    pub note: Option<String>,
    /// Appareil connu : hors ligne, il est « Hors-ligne » et non « Libre ».
    pub known: bool,
}

/// Outil de diagnostic du panneau de détails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorTool {
    Ping,
    /// Avec le programme à lancer (`traceroute` ou `tracepath`).
    Traceroute,
}

pub type UiSender = mpsc::UnboundedSender<UiMessage>;

/// Détecte le réseau à pré-remplir et les programmes externes, hors du thread UI.
pub fn spawn_startup(handle: &Handle, public_ip: bool, ui: UiSender) {
    handle.spawn(async move {
        let detected =
            tokio::task::spawn_blocking(|| (iface::list_interfaces(), Toolbox::detect())).await;
        let (interfaces, tools) = detected.unwrap_or_default();
        let network = iface::pick_active(&interfaces)
            .and_then(NetInterface::suggested_network)
            .map(|network| network.to_string());
        let _ = ui.send(UiMessage::DefaultRange(network));
        let _ = ui.send(UiMessage::Environment { tools, interfaces });
        let _ = ui.send(UiMessage::Arp(arp::detect().await));
        let _ = ui.send(network_sheet(public_ip).await);
    });
}

/// Scan de ports d'un appareil ; chaque port ouvert et la progression reviennent au fil de l'eau.
pub fn spawn_port_scan(
    handle: &Handle,
    ip: Ipv4Addr,
    ports: Vec<u16>,
    session: u64,
    cancel: CancellationToken,
    ui: UiSender,
) {
    handle.spawn(async move {
        let (events_tx, mut events) = mpsc::channel(256);
        let forward = {
            let ui = ui.clone();
            async move {
                while let Some(event) = events.recv().await {
                    if ui.send(UiMessage::PortScan { session, event }).is_err() {
                        return;
                    }
                }
            }
        };
        let scan = portscan::scan(
            ip,
            &ports,
            portscan::TIMEOUT,
            portscan::CONCURRENCY,
            events_tx,
            cancel,
        );
        let ((_, complete), ()) = tokio::join!(scan, forward);
        let _ = ui.send(UiMessage::PortScanEnded { session, complete });
    });
}

/// Relit la fiche du réseau, par exemple quand l'IP publique vient d'être activée.
pub fn spawn_printer(handle: &Handle, ip: Ipv4Addr, community: String, ui: UiSender) {
    handle.spawn(async move {
        let result = snmp::read(ip, &community).await;
        let _ = ui.send(UiMessage::Printer { ip, result });
    });
}

/// Attend un test de débit ; les codes faux et le début du test sont signalés au fur et à mesure.
pub fn spawn_speed_listen(
    handle: &Handle,
    address: Ipv4Addr,
    code: String,
    session: u64,
    cancel: CancellationToken,
    ui: UiSender,
) {
    handle.spawn(async move {
        let (events_tx, mut events) = mpsc::unbounded_channel();
        let forward = {
            let ui = ui.clone();
            async move {
                while let Some(event) = events.recv().await {
                    let update = SpeedUpdate::Listen(event);
                    if ui.send(UiMessage::Speed { session, update }).is_err() {
                        return;
                    }
                }
            }
        };
        let listen = speedtest::listen(address, &code, events_tx, cancel);
        let (result, ()) = tokio::join!(listen, forward);
        let update = SpeedUpdate::Done(result);
        let _ = ui.send(UiMessage::Speed { session, update });
    });
}

pub fn spawn_speed_send(
    handle: &Handle,
    target: Ipv4Addr,
    code: String,
    session: u64,
    cancel: CancellationToken,
    ui: UiSender,
) {
    handle.spawn(async move {
        let result = tokio::select! {
            () = cancel.cancelled() => Err(tr("test arrêté").to_owned()),
            result = speedtest::send(target, &code) => result,
        };
        let update = SpeedUpdate::Done(result);
        let _ = ui.send(UiMessage::Speed { session, update });
    });
}

/// Recherche des serveurs DHCP (un DHCPDISCOVER, aucun bail pris).
pub fn spawn_dhcp(handle: &Handle, interface: NetInterface, helper: Option<PathBuf>, ui: UiSender) {
    handle.spawn(async move {
        let result = dhcp::find_servers(&interface, helper.as_deref()).await;
        let known = match &result {
            Ok(_) => Dhcp::Unknown,
            Err(_) => netinfo::read(&interface).await.dhcp,
        };
        let _ = ui.send(UiMessage::Dhcp {
            report: dhcp::report(&result, known),
            alert: result.as_ref().is_ok_and(|servers| servers.len() > 1),
        });
    });
}

pub fn spawn_network(handle: &Handle, public_ip: bool, ui: UiSender) {
    handle.spawn(async move {
        let _ = ui.send(network_sheet(public_ip).await);
    });
}

async fn network_sheet(public_ip: bool) -> UiMessage {
    let interfaces = tokio::task::spawn_blocking(iface::list_interfaces)
        .await
        .unwrap_or_default();
    let Some(interface) = iface::pick_active(&interfaces) else {
        return UiMessage::Network {
            sheet: None,
            public_ip: None,
        };
    };
    let sheet = netinfo::read(interface).await;
    let public_ip = if public_ip {
        Some(netinfo::public_ip().await)
    } else {
        None
    };
    UiMessage::Network {
        sheet: Some(sheet),
        public_ip,
    }
}

/// Cherche si une version plus récente est annoncée. La requête bloque : hors du thread UI.
pub fn spawn_update_check(
    handle: &Handle,
    checker: Arc<Checker>,
    now: u64,
    trigger: Trigger,
    ui: UiSender,
) {
    handle.spawn_blocking(move || {
        let result = checker.check(now, trigger);
        let _ = ui.send(UiMessage::Update { trigger, result });
    });
}

/// Ouvre une page web ; l'échec éventuel s'affiche en bas de la fenêtre.
pub fn spawn_page(handle: &Handle, launch: Launch, ui: UiSender) {
    handle.spawn(async move {
        if let Err(error) = launch.spawn() {
            let _ = ui.send(UiMessage::Notice(crate::app::capitalize(
                &error.to_string(),
            )));
        }
    });
}

/// Lance un programme externe ; l'échec éventuel revient en `ActionStatus`.
pub fn spawn_launch(handle: &Handle, launch: Launch, ui: UiSender) {
    handle.spawn(async move {
        if let Err(error) = launch.spawn() {
            let _ = ui.send(UiMessage::ActionStatus(crate::app::capitalize(
                &error.to_string(),
            )));
        }
    });
}

pub fn spawn_wake(handle: &Handle, mac: MacAddr, targets: Vec<SocketAddrV4>, ui: UiSender) {
    handle.spawn(async move {
        let status = match wol::wake(mac, &targets).await {
            Ok(()) => trf("Paquet de réveil envoyé à {}.", &[&mac]),
            Err(error) => trf("Échec de l'envoi du paquet de réveil : {}", &[&error]),
        };
        let _ = ui.send(UiMessage::ActionStatus(status));
    });
}

pub fn spawn_monitor(
    handle: &Handle,
    tool: MonitorTool,
    program: Option<PathBuf>,
    ip: Ipv4Addr,
    session: u64,
    cancel: CancellationToken,
    ui: UiSender,
) {
    handle.spawn(async move {
        let (lines_tx, mut lines) = mpsc::channel(64);
        let run = async {
            match (tool, program) {
                (MonitorTool::Ping, _) => monitor::ping(ip, lines_tx, cancel).await,
                #[cfg(windows)]
                (MonitorTool::Traceroute, _) => {
                    monitor::traceroute_native(ip, lines_tx, cancel).await;
                }
                #[cfg(not(windows))]
                (MonitorTool::Traceroute, Some(program)) => {
                    monitor::traceroute(&program, ip, lines_tx, cancel).await;
                }
                #[cfg(not(windows))]
                (MonitorTool::Traceroute, None) => {
                    let _ = lines_tx
                        .send(MonitorLine::Failed(tr("traceroute introuvable").into()))
                        .await;
                }
            }
        };
        let relay = async {
            while let Some(line) = lines.recv().await {
                if ui.send(UiMessage::Monitor { session, line }).is_err() {
                    break;
                }
            }
        };
        tokio::join!(run, relay);
        let _ = ui.send(UiMessage::MonitorEnded { session });
    });
}

pub fn spawn_diagnose(
    handle: &Handle,
    config: DiagnoseConfig,
    session: u64,
    cancel: CancellationToken,
    ui: UiSender,
) {
    handle.spawn(async move {
        let (samples_tx, mut samples) = mpsc::channel(64);
        let run = diagnose::run(config, SystemPinger::new(), samples_tx, cancel);
        let relay = async {
            while let Some(sample) = samples.recv().await {
                if ui.send(UiMessage::Diagnose { session, sample }).is_err() {
                    break;
                }
            }
        };
        tokio::join!(run, relay);
        let _ = ui.send(UiMessage::DiagnoseEnded { session });
    });
}

/// Demande le fichier de destination, puis y écrit les sondes du diagnostic en CSV.
pub fn spawn_diagnose_export(handle: &Handle, ip: Ipv4Addr, samples: Vec<Sample>, ui: UiSender) {
    handle.spawn(async move {
        let file_name = format!(
            "netscout-diagnostic-{ip}-{}.csv",
            netscout_core::history::now_millis() / 1000
        );
        let Some(file) = rfd::AsyncFileDialog::new()
            .set_title(tr("Exporter le diagnostic"))
            .set_file_name(file_name)
            .add_filter("CSV", &["csv"])
            .save_file()
            .await
        else {
            return;
        };
        let mut path = file.path().to_owned();
        if path.extension().is_none() {
            path.set_extension("csv");
        }
        let message = match diagnose::samples_csv(&samples) {
            Ok(bytes) => match tokio::fs::write(&path, bytes).await {
                Ok(()) => pluralf(
                    samples.len() as u64,
                    "{} sonde exportée vers {}",
                    "{} sondes exportées vers {}",
                    &[&path.display()],
                ),
                Err(error) => trf("Export impossible vers {} : {}", &[&path.display(), &error]),
            },
            Err(error) => trf("Export impossible : {}", &[&error]),
        };
        let _ = ui.send(UiMessage::DiagnoseExported(message));
    });
}

pub fn spawn_shares(
    handle: &Handle,
    lister: ShareLister,
    ip: Ipv4Addr,
    credentials: Option<Credentials>,
    ui: UiSender,
) {
    handle.spawn(async move {
        let result = lister.list(ip, credentials.as_ref()).await;
        let _ = ui.send(UiMessage::Shares { ip, result });
    });
}

pub fn spawn_net_shares(handle: &Handle, lister: ShareLister, ips: Vec<Ipv4Addr>, ui: UiSender) {
    handle.spawn(async move {
        let inventory = smb::inventory(&lister, &ips).await;
        let _ = ui.send(UiMessage::NetShares(inventory));
    });
}

pub fn spawn_scandisk(handle: &Handle, ip: Ipv4Addr, share: String, ui: UiSender) {
    handle.spawn(async move {
        let status = match scandisk::analyse(ip, &share).await {
            Ok(target) => trf("ScanDisk analyse {}.", &[&target.display()]),
            Err(error) => crate::app::capitalize(&error.to_string()),
        };
        let _ = ui.send(UiMessage::ScanDisk(status));
    });
}

/// `history` : dossier et plage du scan, pour charger le scan précédent à comparer.
/// `arp` : état du mode ARP, s'il est voulu ; le balayage n'a lieu que s'il est disponible.
pub struct ScanRequest {
    pub targets: TargetSet,
    pub settings: Settings,
    pub history: Option<(PathBuf, String)>,
    pub arp: Option<ArpStatus>,
}

pub fn spawn_scan(handle: &Handle, request: ScanRequest, ui: UiSender, cancel: CancellationToken) {
    let ScanRequest {
        targets,
        settings,
        history,
        arp,
    } = request;
    handle.spawn(async move {
        let keep_offline = targets.len() <= LARGE_SCAN_THRESHOLD;
        let mut config = ScanConfig::new(targets);
        settings.apply(&mut config);
        let previous = tokio::task::spawn_blocking(move || {
            let (dir, range) = history?;
            History::new(dir)
                .previous(&range)
                .inspect_err(|error| tracing::warn!(%error, "historique illisible"))
                .ok()
                .flatten()
        });
        config.interfaces = tokio::task::spawn_blocking(iface::list_interfaces)
            .await
            .unwrap_or_default();
        let _ = ui.send(UiMessage::Baseline(previous.await.unwrap_or_default()));

        let prober = Arc::new(SystemProber::new());
        if !prober.icmp_available() {
            let _ = ui.send(UiMessage::IcmpUnavailable);
        }
        let inspector = Arc::new(SystemInspector::new(&config.interfaces));

        let (events_tx, events) = mpsc::channel(EVENT_BUFFER);
        let scan = tokio::spawn(scanner::run_scan(
            config,
            prober,
            inspector,
            LinkLayer {
                neighbors: SystemNeighbors,
                arp: arp.as_ref().and_then(arp::system_sweeper),
            },
            Arc::clone(&OUI),
            events_tx,
            cancel,
        ));
        forward(events, &ui, keep_offline).await;

        let result = match scan.await {
            Ok(result) => result.map_err(|error| error.to_string()),
            Err(error) => {
                tracing::error!(%error, "arrêt anormal du scan");
                Err(error.to_string())
            }
        };
        let _ = ui.send(UiMessage::Finished(result));
    });
}

async fn forward(mut events: mpsc::Receiver<ScanEvent>, ui: &UiSender, keep_offline: bool) {
    let mut batcher = Batcher::new(keep_offline);
    let mut flush = tokio::time::interval(FLUSH_INTERVAL);
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Some(event) => batcher.push(event),
                None => break,
            },
            _ = flush.tick() => {
                if let Some(batch) = batcher.take() {
                    let _ = ui.send(UiMessage::Batch(batch));
                }
            }
        }
    }
    if let Some(batch) = batcher.take() {
        let _ = ui.send(UiMessage::Batch(batch));
    }
}

pub fn spawn_save_snapshot(handle: &Handle, dir: PathBuf, snapshot: Snapshot, ui: UiSender) {
    handle.spawn_blocking(move || {
        if let Err(error) = History::new(dir).save(&snapshot) {
            tracing::warn!(%error, "enregistrement de l'historique");
            let _ = ui.send(UiMessage::Notice(trf(
                "Historique non enregistré : {}",
                &[&error],
            )));
        }
    });
}

pub fn spawn_read_history(
    handle: &Handle,
    dir: PathBuf,
    request: u64,
    snapshot_id: Option<u64>,
    ui: UiSender,
) {
    handle.spawn_blocking(move || {
        let history = History::new(dir);
        let result = match snapshot_id {
            Some(id) => history.load(id).map(HistoryResult::Snapshot),
            None => history.list().map(HistoryResult::List),
        }
        .map_err(|error| error.to_string());
        let _ = ui.send(UiMessage::HistoryLoaded { request, result });
    });
}

/// Demande le fichier de destination au portail du bureau, puis écrit l'export.
pub fn spawn_export(handle: &Handle, rows: Vec<ExportRow>, title: String, ui: UiSender) {
    handle.spawn(async move {
        let file_name = format!(
            "netscout-{}.csv",
            netscout_core::history::now_millis() / 1000
        );
        let Some(file) = rfd::AsyncFileDialog::new()
            .set_title(tr("Exporter le tableau"))
            .set_file_name(file_name)
            .add_filter("CSV", &["csv"])
            .add_filter("JSON", &["json"])
            .add_filter("HTML", &["html"])
            .save_file()
            .await
        else {
            return;
        };
        let mut path = file.path().to_owned();
        if path.extension().is_none() {
            path.set_extension("csv");
        }
        let format = ExportFormat::from_path(&path);
        let hosts: Vec<ExportHost<'_>> = rows
            .iter()
            .map(|row| ExportHost {
                record: &row.record,
                label: row.label.as_deref(),
                note: row.note.as_deref(),
                known: row.known,
            })
            .collect();
        let message = match export::export(&hosts, format, &title) {
            Ok(bytes) => match tokio::fs::write(&path, bytes).await {
                Ok(()) => pluralf(
                    rows.len() as u64,
                    "{} hôte exporté vers {}",
                    "{} hôtes exportés vers {}",
                    &[&path.display()],
                ),
                Err(error) => trf("Export impossible vers {} : {}", &[&path.display(), &error]),
            },
            Err(error) => crate::app::capitalize(&error.to_string()),
        };
        let _ = ui.send(UiMessage::Notice(message));
    });
}

/// Rapport PDF à écrire, avec de quoi retrouver le scan de comparaison.
pub struct ReportJob {
    pub rows: Vec<ExportRow>,
    pub client: Option<String>,
    pub range: String,
    pub scanned_ms: u64,
    pub sheet: Option<NetworkSheet>,
    pub history_dir: Option<PathBuf>,
    /// Le scan de comparaison a commencé avant cet instant.
    pub compare_before: u64,
    /// Dossier des données : journal de la surveillance (même en tâche de fond).
    pub paths: Option<Paths>,
    /// Interface du réseau, pour chercher un second serveur DHCP.
    pub interface: Option<NetInterface>,
    pub helper: Option<PathBuf>,
    pub watch_settings: WatchSettings,
    /// Plage scannée, pour les adresses libres.
    pub scanned: Option<TargetSet>,
    pub interfaces: Vec<NetInterface>,
}

/// Demande le fichier de destination, retrouve le scan de comparaison, puis écrit le rapport.
pub fn spawn_report(handle: &Handle, job: ReportJob, ui: UiSender) {
    handle.spawn(async move {
        let stem = job
            .client
            .as_deref()
            .unwrap_or(tr("reseau"))
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '-' })
            .collect::<String>();
        let file_name = trf(
            "rapport-{}-{}.pdf",
            &[
                &stem,
                &netscout_core::history::format_file_date(job.scanned_ms),
            ],
        );
        let Some(file) = rfd::AsyncFileDialog::new()
            .set_title(tr("Rapport de réseau"))
            .set_file_name(file_name)
            .add_filter("PDF", &["pdf"])
            .add_filter(tr("Page web (HTML)"), &["html", "htm"])
            .add_filter(tr("Tableur (CSV)"), &["csv"])
            .save_file()
            .await
        else {
            return;
        };
        let mut path = file.path().to_owned();
        if path.extension().is_none() {
            path.set_extension("pdf");
        }
        let _ = ui.send(UiMessage::Report {
            text: dhcp::searching(),
            done: false,
        });
        let dhcp_text = match &job.interface {
            Some(interface) => {
                let result = dhcp::find_servers(interface, job.helper.as_deref()).await;
                let known = job.sheet.as_ref().map_or(Dhcp::Unknown, |sheet| sheet.dhcp);
                Some(dhcp::report(&result, known))
            }
            None => None,
        };
        let watch = match job.paths.clone() {
            Some(paths) => tokio::task::spawn_blocking(move || {
                report::recent_watch(&paths, netscout_core::history::now_millis())
            })
            .await
            .ok()
            .flatten(),
            None => None,
        };
        let criterion = summary::unstable_criterion(&job.watch_settings);
        let computer = report::computer_name();
        let free = job.scanned.as_ref().and_then(|scanned| {
            report::free_text(
                scanned,
                job.rows.iter().map(|row| &row.record),
                watch.as_ref(),
                &job.interfaces,
            )
        });
        let (range, before) = (job.range.clone(), job.compare_before);
        let previous = match job.history_dir.clone() {
            Some(dir) => tokio::task::spawn_blocking(move || {
                History::new(dir).before(&range, before).ok().flatten()
            })
            .await
            .ok()
            .flatten(),
            None => None,
        };
        let hosts: Vec<ExportHost<'_>> = job
            .rows
            .iter()
            .map(|row| ExportHost {
                record: &row.record,
                label: row.label.as_deref(),
                note: row.note.as_deref(),
                known: row.known,
            })
            .collect();
        let report = Report {
            client: job.client.as_deref(),
            range: &job.range,
            scanned_ms: job.scanned_ms,
            sheet: job.sheet.as_ref(),
            hosts: &hosts,
            previous: previous.as_ref(),
            computer: computer.as_deref(),
            watch: watch.as_ref(),
            criterion: watch.as_ref().map(|_| criterion.as_str()),
            dhcp: dhcp_text.as_deref(),
            free: free.as_deref(),
        };
        let mut bytes = Vec::new();
        let format = ReportFormat::from_path(&path);
        let message = match report::write_report(&report, format, &mut bytes) {
            Ok(()) => match tokio::fs::write(&path, bytes).await {
                Ok(()) => trf("Rapport enregistré : {}", &[&path.display()]),
                Err(error) => trf(
                    "Rapport impossible vers {} : {}",
                    &[&path.display(), &error],
                ),
            },
            Err(error) => trf("Rapport impossible : {}", &[&error]),
        };
        let _ = ui.send(UiMessage::Report {
            text: message,
            done: true,
        });
    });
}

/// Demande un fichier texte d'adresses et le lit.
pub fn spawn_import(handle: &Handle, ui: UiSender) {
    handle.spawn(async move {
        let Some(file) = rfd::AsyncFileDialog::new()
            .set_title(tr("Importer une liste d'adresses"))
            .add_filter(tr("Texte"), &["txt", "list", "csv"])
            .add_filter(tr("Tous les fichiers"), &["*"])
            .pick_file()
            .await
        else {
            return;
        };
        let path = file.path().to_owned();
        let result = match tokio::fs::metadata(&path).await {
            Ok(meta) if meta.len() > range::MAX_IMPORT_BYTES as u64 => {
                Err(tr("Fichier trop volumineux pour une liste d'adresses.").to_owned())
            }
            Ok(_) => match tokio::fs::read(&path).await {
                Ok(bytes) => range::import_list(&String::from_utf8_lossy(&bytes))
                    .map_err(|error| crate::app::capitalize(&error.to_string())),
                Err(error) => Err(trf("Lecture impossible : {}", &[&error])),
            },
            Err(error) => Err(trf("Lecture impossible : {}", &[&error])),
        };
        let _ = ui.send(UiMessage::Imported(result));
    });
}
