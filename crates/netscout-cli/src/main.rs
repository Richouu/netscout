//! Scanner réseau NetScout en ligne de commande.

mod debit;
mod monitor;
mod ports;
mod printer;
mod shares;
mod watch;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use netscout_core::arp;
use netscout_core::dhcp;
use netscout_core::export::ExportHost;
use netscout_core::favorites::Favorites;
use netscout_core::history::{self, History};
use netscout_core::host::{Detection, HostRecord, HostStatus, Presence};
use netscout_core::i18n::{self, Lang, plural, pluralf, tr, trf};
use netscout_core::iface::{self, NetInterface};
use netscout_core::inspect::SystemInspector;
use netscout_core::neighbor::SystemNeighbors;
use netscout_core::netinfo::{self, Dhcp, NetworkSheet};
use netscout_core::networks::Networks;
use netscout_core::osdetect::OsGuess;
use netscout_core::oui::OuiDb;
use netscout_core::probe::SystemProber;
use netscout_core::range::{FREE_LIST_MAX, LARGE_SCAN_THRESHOLD, TargetSet, free_caveat};
use netscout_core::report::{self, Report, ReportFormat};
use netscout_core::scanner::{self, LinkLayer, ScanConfig, ScanEvent, ScanSummary};
use netscout_core::services;
use netscout_core::settings::Settings;
use netscout_core::store::Paths;
use netscout_core::watch::summary;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

/// Code de sortie conventionnel d'un programme interrompu par Ctrl+C.
pub(crate) const EXIT_INTERRUPTED: u8 = 130;

#[derive(Parser)]
#[command(
    version,
    about = tr("Scanne un réseau local sans privilège root"),
    args_conflicts_with_subcommands = true
)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    #[arg(help = tr(
        "Plages à scanner : 192.168.1.0/24, 192.168.1.1-254, IP isolées, séparées par des \
         virgules. Par défaut : le réseau de l'interface active"
    ))]
    ranges: Vec<String>,

    #[arg(long, help = tr("Résultat au format JSON sur la sortie standard"))]
    json: bool,

    #[arg(
        long,
        default_value_t = scanner::DEFAULT_TIMEOUT.as_millis() as u64,
        help = tr("Délai de chaque sonde, en millisecondes")
    )]
    timeout_ms: u64,

    #[arg(
        long,
        default_value_t = scanner::DEFAULT_CONCURRENCY,
        help = tr("Hôtes sondés et connexions TCP simultanés")
    )]
    concurrency: usize,

    #[arg(long, value_delimiter = ',', help = tr("Ports du repli TCP, séparés par des virgules"))]
    ports: Option<Vec<u16>>,

    #[arg(
        long,
        value_delimiter = ',',
        conflicts_with = "no_services",
        help = tr("Ports testés pour détecter les services, séparés par des virgules")
    )]
    services: Option<Vec<u16>>,

    #[arg(long, help = tr("Ne cherche pas les services ouverts"))]
    no_services: bool,

    #[arg(long, help = tr("Ne cherche pas les noms d'hôte (DNS inverse, mDNS, NetBIOS)"))]
    no_names: bool,

    #[arg(long, help = tr(
        "N'utilise pas le balayage ARP, même si netscout-arp-helper a le privilège nécessaire"
    ))]
    no_arp: bool,

    #[arg(long, help = tr(
        "Ne cherche pas le système des hôtes (connexions SSH, SMB, RDP et web vers chacun)"
    ))]
    no_os: bool,

    #[arg(long, help = tr("Ne lit pas le titre de la page des appareils web"))]
    no_titles: bool,

    #[arg(long, help = tr(
        "Désactive le ping ICMP : restent les sondes TCP, la table des voisins et l'ARP s'il est \
         actif"
    ))]
    no_icmp: bool,

    #[arg(long, help = tr("Inclut aussi les hôtes hors ligne dans le résultat"))]
    all: bool,

    #[arg(long, help = tr("Lance le scan même au-delà de 65 536 adresses"))]
    yes: bool,

    #[arg(long, help = tr("Liste les interfaces réseau au lieu de scanner"))]
    interfaces: bool,

    #[arg(long, help = tr(
        "Liste aussi les adresses libres de la plage : sans réponse pendant ce scan"
    ))]
    free: bool,

    #[arg(long, conflicts_with = "interfaces", help = tr(
        "Affiche la fiche du réseau (passerelle, DNS, serveur DHCP, débit, Wi-Fi, et le nom du \
         réseau s'il est dans le carnet) au lieu de scanner"
    ))]
    network: bool,

    #[arg(long, requires = "network", help = tr(
        "Avec --network : ajoute l'IP publique, demandée par une requête DNS à OpenDNS (internet)"
    ))]
    public_ip: bool,

    #[arg(long, conflicts_with_all = ["interfaces", "network"], help = tr(
        "Cherche les serveurs DHCP du réseau au lieu de scanner : un seul DHCPDISCOVER, aucune \
         offre acceptée, aucun bail pris. Plus d'un serveur : un second serveur est branché"
    ))]
    dhcp: bool,

    #[arg(
        long,
        visible_alias = "pdf",
        value_name = tr("FICHIER"),
        value_parser = report_file,
        help = tr(
            "Écrit aussi le rapport de réseau (.pdf, .html, .htm ou .csv) : résumé, fiche du réseau et \
             second serveur DHCP, nouveautés depuis la dernière visite, bilan de la dernière \
             surveillance (journal, moins de 24 h), appareils instables, conflits, appareils et \
             adresses libres"
        )
    )]
    report: Option<PathBuf>,

    #[arg(
        long,
        global = true,
        value_name = "fr|en",
        value_parser = ["fr", "en"],
        ignore_case = true,
        help = tr(
            "Langue des messages et de l'aide : fr ou en (par défaut, celle choisie dans \
             NetScout, sinon celle du système)"
        )
    )]
    lang: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    #[command(about = tr(
        "Surveille le réseau : arrivées, départs et changements d'IP des appareils"
    ))]
    Watch(watch::WatchArgs),
    #[command(about = tr(
        "Diagnostic d'un appareil : une sonde à intervalle fixe, coupures et disponibilité"
    ))]
    Monitor(monitor::MonitorArgs),
    #[command(about = tr(
        "Scan de ports TCP d'un seul appareil (1-1024 par défaut), à faire sur votre réseau"
    ))]
    Ports(ports::PortsArgs),
    #[command(about = tr(
        "Encre ou toner et compteur de pages d'une imprimante, par SNMP en lecture seule"
    ))]
    Printer(printer::PrinterArgs),
    #[command(about = tr(
        "Test de débit entre deux PC du réseau local, dans les deux sens (à la demande)"
    ))]
    Debit(debit::DebitArgs),
    #[command(about = tr(
        "Partages disque de serveurs SMB, sans identifiants (inventaire avant une migration)"
    ))]
    Shares(shares::SharesArgs),
    #[command(about = tr(
        "Ouvre un partage dans ScanDisk : \\\\serveur\\partage sous Windows, son montage sous \
         Linux (monté par gio s'il ne l'est pas encore)"
    ))]
    Scandisk(shares::ScanDiskArgs),
}

fn main() -> ExitCode {
    // Avant le moindre fil : ensuite, l'heure locale ne peut plus être lue sous Linux.
    netscout_core::history::init_local_offset();
    let argv: Vec<OsString> = std::env::args_os().collect();
    let lang = language_arg(&argv);
    i18n::set(lang.unwrap_or_else(saved_language));
    if language_values(&argv).len() > 1 {
        Args::command()
            .error(
                ErrorKind::ArgumentConflict,
                tr("l'option --lang est donnée plusieurs fois : indiquez une seule langue"),
            )
            .exit();
    }
    let argv = if lang.is_some() {
        without_language(argv)
    } else {
        argv
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}",
                trf("Erreur : impossible de démarrer tokio : {}", &[&error])
            );
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(argv)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{}", trf("Erreur : {}", &[&format!("{error:#}")]));
            ExitCode::FAILURE
        }
    }
}

/// Langue demandée par `--lang fr|en` (ou `--lang=en`), lue avant clap pour que l'aide et
/// les erreurs d'arguments soient déjà dans cette langue. Mêmes valeurs que clap, casse
/// indifférente (« EN ») : une valeur absente ou refusée (« de », « -- ») ou une option répétée
/// donnent `None`, puis l'erreur est signalée.
fn language_arg(args: &[OsString]) -> Option<Lang> {
    match language_values(args)[..] {
        [Some(value)] => Lang::ALL
            .into_iter()
            .find(|lang| lang.code().eq_ignore_ascii_case(value)),
        _ => None,
    }
}

/// Valeur de chaque `--lang` avant `--`, `None` pour une option sans valeur. Une option
/// répétée est refusée, avant comme après la sous-commande.
fn language_values(args: &[OsString]) -> Vec<Option<&str>> {
    let mut args = args.iter().skip(1).map(|arg| arg.to_str().unwrap_or(""));
    let mut values = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        match arg.strip_prefix("--lang") {
            Some("") => values.push(args.next()),
            Some(rest) if rest.starts_with('=') => values.push(Some(&rest[1..])),
            _ => {}
        }
    }
    values
}

/// `args` sans leur `--lang` valide, déjà appliqué. Après une option de premier niveau, clap
/// ne reconnaît plus de sous-commande : `--lang en watch` lisait « watch » comme une adresse.
fn without_language(args: Vec<OsString>) -> Vec<OsString> {
    let mut args = args.into_iter();
    let mut kept: Vec<OsString> = args.next().into_iter().collect();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--") => {
                kept.push(arg);
                kept.extend(args.by_ref());
            }
            Some("--lang") => {
                args.next();
            }
            Some(text) if text.starts_with("--lang=") => {}
            _ => kept.push(arg),
        }
    }
    kept
}

/// Sans `--lang` : la langue choisie dans les réglages de NetScout, sinon celle de
/// l'installation, sinon celle du système.
fn saved_language() -> Lang {
    Paths::detect()
        .and_then(|paths| Settings::load(&paths.settings_file()).ok())
        .unwrap_or_default()
        .ui_language()
}

async fn run(argv: Vec<OsString>) -> Result<ExitCode> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut args = Args::parse_from(argv);
    if let Some(Command::Watch(watch)) = &args.command
        && let Some(argv) = watch.report_command()
    {
        args = Args::parse_from(argv);
    }
    match args.command {
        Some(Command::Watch(watch)) => return watch::run(watch).await,
        Some(Command::Monitor(monitor)) => return monitor::run(monitor).await,
        Some(Command::Ports(ports)) => return ports::run(ports).await,
        Some(Command::Printer(printer)) => return printer::run(printer).await,
        Some(Command::Debit(debit)) => return debit::run(debit).await,
        Some(Command::Shares(args)) => return shares::shares(args).await,
        Some(Command::Scandisk(args)) => return shares::scandisk(args).await,
        None => {}
    }
    let interfaces = iface::list_interfaces();
    if args.interfaces {
        print_interfaces(&interfaces, args.json)?;
        if !args.json {
            println!("\n{}", arp::detect().await.describe());
        }
        return Ok(ExitCode::SUCCESS);
    }
    if args.network {
        let interface = iface::pick_active(&interfaces).context(tr("Aucune interface active."))?;
        let sheet = netinfo::read(interface).await;
        let public_ip = if args.public_ip {
            Some(netinfo::public_ip().await)
        } else {
            None
        };
        let client = sheet.gateway_mac.and_then(|mac| {
            let paths = Paths::detect()?;
            let networks = Networks::load(&paths.networks_file()).ok()?;
            networks.get(mac).map(|network| network.name.clone())
        });
        print_network(&sheet, client.as_deref(), public_ip, args.json)?;
        return Ok(ExitCode::SUCCESS);
    }
    if args.dhcp {
        let interface = iface::pick_active(&interfaces).context(tr("Aucune interface active."))?;
        eprintln!("{}", dhcp::explanation());
        let status = arp::detect().await;
        let result = dhcp::find_servers(interface, status.helper()).await;
        if args.json {
            let document = match &result {
                Ok(servers) => serde_json::json!({ "servers": servers }),
                Err(error) => serde_json::json!({ "servers": [], "error": error }),
            };
            println!("{}", serde_json::to_string_pretty(&document)?);
        } else {
            let known = match &result {
                Ok(_) => Dhcp::Unknown,
                Err(_) => netinfo::read(interface).await.dhcp,
            };
            println!("{}", dhcp::report(&result, known));
        }
        return Ok(if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }

    let targets = resolve_targets(&args, &interfaces)?;
    if targets.len() > LARGE_SCAN_THRESHOLD && !args.yes {
        bail!(trf(
            "{} adresses à scanner, cela peut être très long. Ajoutez --yes pour confirmer.",
            &[&targets.len()]
        ));
    }

    if args.free && targets.len() > FREE_LIST_MAX {
        bail!(trf(
            "--free : {} adresses, la liste des adresses libres s'arrête à {}.",
            &[&targets.len(), &FREE_LIST_MAX]
        ));
    }
    let scanned = targets.clone();
    let mut config = ScanConfig::new(targets);
    config.timeout = Duration::from_millis(args.timeout_ms);
    config.concurrency = args.concurrency;
    config.interfaces = interfaces.clone();
    config.resolve_names = !args.no_names;
    config.detect_os = !args.no_os;
    config.web_titles = !args.no_titles;
    if args.no_services {
        config.service_ports.clear();
    } else if let Some(ports) = &args.services {
        config.service_ports.clone_from(ports);
    }
    if args.no_icmp {
        config.icmp_attempts = 0;
    }
    if let Some(ports) = &args.ports {
        config.tcp_ports.clone_from(ports);
    }

    let prober = Arc::new(SystemProber::new());
    let inspector = Arc::new(SystemInspector::new(&interfaces));
    // Repli silencieux : sans mode ARP disponible, le scan se fait sans.
    let arp = if args.no_arp {
        None
    } else {
        let status = arp::detect().await;
        let sweeper = arp::system_sweeper(&status);
        if sweeper.is_none() {
            tracing::info!(status = %status.describe(), "mode ARP indisponible");
        }
        sweeper
    };
    if !prober.icmp_available() && !args.no_icmp {
        eprintln!(
            "{}",
            tr("Ping ICMP indisponible : le scan continue sans ping.")
        );
    }

    let cancel = CancellationToken::new();
    tokio::spawn({
        let cancel = cancel.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel.cancel();
            }
        }
    });

    let started_ms = history::now_millis();
    let (events_tx, events) = mpsc::channel(256);
    let scan = tokio::spawn(scanner::run_scan(
        config,
        prober,
        inspector,
        LinkLayer {
            neighbors: SystemNeighbors,
            arp,
        },
        Arc::new(OuiDb::load_default()),
        events_tx,
        cancel,
    ));
    let hosts = collect_hosts(events, args.all).await;
    let summary = scan.await.context(tr("arrêt anormal du scan"))??;

    if !summary.neighbors_available {
        eprintln!(
            "{}",
            tr("Table des voisins illisible : adresses MAC indisponibles.")
        );
    }
    let free = args.free.then(|| {
        let taken = hosts
            .values()
            .filter(|host| host.status == HostStatus::Online)
            .map(|host| host.ip)
            .chain(
                interfaces
                    .iter()
                    .flat_map(|i| i.networks.iter().map(|n| n.addr())),
            );
        scanned.without(taken)
    });
    if args.free && summary.cancelled {
        eprintln!(
            "{}",
            tr("Scan interrompu : pas de liste des adresses libres.")
        );
    }
    let free = free.filter(|_| !summary.cancelled);
    if args.json {
        print_json(&hosts, &summary, free.as_ref())?;
    } else {
        print_table(&hosts, &summary)?;
        for note in hosts.values().filter_map(HostRecord::conflict_note) {
            println!("\n{}", trf("Alerte : {}", &[&note]));
        }
        if let Some(free) = &free {
            let list = if free.is_empty() {
                tr("aucune").to_owned()
            } else {
                free.to_text()
            };
            println!(
                "\n{}\n{}",
                pluralf(
                    free.len(),
                    "{} adresse libre : {}",
                    "{} adresses libres : {}",
                    &[&list]
                ),
                free_caveat()
            );
        }
    }
    if let Some(path) = &args.report {
        if summary.cancelled {
            eprintln!("{}", tr("Scan interrompu : pas de rapport."));
        } else {
            let range = if args.ranges.is_empty() {
                scanned.to_text()
            } else {
                args.ranges.join(", ")
            };
            write_report(path, &hosts, &interfaces, &range, &scanned, started_ms).await?;
        }
    }
    Ok(if summary.cancelled {
        ExitCode::from(EXIT_INTERRUPTED)
    } else {
        ExitCode::SUCCESS
    })
}

/// Rapport de réseau : le carnet, les favoris, l'historique et le journal de la surveillance
/// sont lus, jamais modifiés. Le second serveur DHCP est cherché par un DHCPDISCOVER.
async fn write_report(
    path: &Path,
    hosts: &BTreeMap<Ipv4Addr, HostRecord>,
    interfaces: &[NetInterface],
    range: &str,
    scanned: &TargetSet,
    started_ms: u64,
) -> Result<()> {
    let active = iface::pick_active(interfaces);
    let sheet = match active {
        Some(interface) => Some(netinfo::read(interface).await),
        None => None,
    };
    let dhcp_text = match active {
        Some(interface) => {
            let status = arp::detect().await;
            let result = dhcp::find_servers(interface, status.helper()).await;
            let known = sheet.as_ref().map_or(Dhcp::Unknown, |sheet| sheet.dhcp);
            Some(dhcp::report(&result, known))
        }
        None => None,
    };
    let paths = Paths::detect();
    let network = paths
        .as_ref()
        .zip(sheet.as_ref().and_then(|sheet| sheet.gateway_mac))
        .and_then(|(paths, mac)| {
            Networks::load(&paths.networks_file())
                .ok()?
                .get(mac)
                .cloned()
        });
    let mut favorites = paths
        .as_ref()
        .and_then(|paths| Favorites::load(&paths.favorites_file()).ok())
        .unwrap_or_default();
    favorites.set_network(network.as_ref().map(|network| network.gateway_mac));
    let before = network
        .as_ref()
        .and_then(|network| network.previous_visit)
        .map_or(started_ms, |visit| visit + 1);
    let previous = paths.as_ref().and_then(|paths| {
        History::new(paths.history_dir())
            .before(range, before)
            .ok()
            .flatten()
    });
    let online: Vec<&HostRecord> = hosts
        .values()
        .filter(|host| host.status == HostStatus::Online)
        .collect();
    let rows: Vec<ExportHost<'_>> = online
        .iter()
        .map(|record| {
            let favorite = favorites.get(record.ip);
            ExportHost {
                record,
                label: favorite.map(|f| f.label.as_str()).filter(|l| !l.is_empty()),
                note: favorite.map(|f| f.note.as_str()).filter(|n| !n.is_empty()),
                known: favorite.is_some(),
            }
        })
        .collect();
    let watch = paths
        .as_ref()
        .and_then(|paths| report::recent_watch(paths, history::now_millis()));
    let watch_settings = paths
        .as_ref()
        .and_then(|paths| Settings::load(&paths.settings_file()).ok())
        .unwrap_or_default()
        .watch;
    let criterion = summary::unstable_criterion(&watch_settings);
    let free = report::free_text(scanned, online.iter().copied(), watch.as_ref(), interfaces);
    let computer = report::computer_name();
    let report = Report {
        client: network.as_ref().map(|network| network.name.as_str()),
        range,
        scanned_ms: started_ms,
        sheet: sheet.as_ref(),
        hosts: &rows,
        previous: previous.as_ref(),
        computer: computer.as_deref(),
        watch: watch.as_ref(),
        criterion: watch.as_ref().map(|_| criterion.as_str()),
        dhcp: dhcp_text.as_deref(),
        free: free.as_deref(),
    };
    let mut bytes = Vec::new();
    report::write_report(&report, ReportFormat::from_path(path), &mut bytes)?;
    std::fs::write(path, bytes)
        .with_context(|| trf("écriture du rapport {}", &[&path.display()]))?;
    let saved = match previous {
        Some(previous) => trf(
            "Rapport enregistré : {} (comparé au scan du {})",
            &[
                &path.display(),
                &history::format_timestamp(previous.started_ms),
            ],
        ),
        None => trf("Rapport enregistré : {}", &[&path.display()]),
    };
    eprintln!("{saved}");
    Ok(())
}

/// Fichier du rapport : son extension choisit le format. Une autre extension est refusée tout de
/// suite, avant le scan, plutôt que d'écrire un PDF dans un fichier « .txt ».
fn report_file(value: &str) -> std::result::Result<PathBuf, String> {
    let path = PathBuf::from(value);
    match ReportFormat::from_extension(&path) {
        Some(_) => Ok(path),
        None => Err(trf(
            "extension « .{} » non reconnue : utilisez .pdf, .html, .htm ou .csv, ou aucune \
             extension pour un PDF",
            &[&path.extension().unwrap_or_default().to_string_lossy()],
        )),
    }
}

fn resolve_targets(args: &Args, interfaces: &[NetInterface]) -> Result<TargetSet> {
    if !args.ranges.is_empty() {
        return Ok(TargetSet::parse(&args.ranges.join(","))?);
    }
    let network = iface::pick_active(interfaces)
        .and_then(NetInterface::suggested_network)
        .context(tr(
            "Aucune interface active : indiquez une plage à scanner.",
        ))?;
    eprintln!("{}", trf("Réseau détecté : {}", &[&network]));
    Ok(TargetSet::from_network(network))
}

/// Reçoit les événements jusqu'à la fin du scan. La progression ne s'affiche que sur un terminal.
async fn collect_hosts(
    mut events: mpsc::Receiver<ScanEvent>,
    keep_offline: bool,
) -> BTreeMap<Ipv4Addr, HostRecord> {
    let show_progress = std::io::stderr().is_terminal();
    let mut hosts = BTreeMap::new();
    while let Some(event) = events.recv().await {
        match event {
            ScanEvent::Host(record) => {
                if keep_offline || record.status == HostStatus::Online {
                    hosts.insert(record.ip, *record);
                }
            }
            ScanEvent::Progress { done, total } if show_progress => {
                eprint!(
                    "\r{}, {}",
                    addresses(done, total, false),
                    plural(hosts.len() as u64, "{} hôte affiché", "{} hôtes affichés")
                );
                let _ = std::io::stderr().flush();
            }
            ScanEvent::Progress { .. } => {}
        }
    }
    if show_progress {
        eprintln!();
    }
    hosts
}

fn print_json(
    hosts: &BTreeMap<Ipv4Addr, HostRecord>,
    summary: &ScanSummary,
    free: Option<&TargetSet>,
) -> Result<()> {
    let hosts: Vec<_> = hosts.values().collect();
    let mut document = serde_json::json!({ "summary": summary, "hosts": hosts });
    if let Some(free) = free {
        document["free"] = serde_json::json!(free.to_text());
    }
    println!("{}", serde_json::to_string_pretty(&document)?);
    Ok(())
}

/// Colonne d'état sur 10 caractères ; « hors-ligne » en rouge dans un terminal.
fn status_cell(presence: Presence, color: bool) -> String {
    let cell = format!("{:<10}", presence.label().to_lowercase());
    match presence {
        Presence::Offline if color => format!("\x1b[1;31m{cell}\x1b[0m"),
        _ => cell,
    }
}

fn print_table(hosts: &BTreeMap<Ipv4Addr, HostRecord>, summary: &ScanSummary) -> Result<()> {
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{:<10} {:<16} {:<24} {:<18} {:<10} {:<16} {:<22} {:<28} {}",
        tr("STATUT"),
        "IP",
        tr("NOM"),
        "MAC",
        tr("TEMPS"),
        tr("DÉTECTION"),
        "SERVICES",
        tr("SYSTÈME"),
        tr("FABRICANT")
    )?;
    for host in hosts.values() {
        let status = status_cell(host.presence(false), color);
        let mac = host
            .mac
            .map_or_else(|| "-".to_owned(), |mac| mac.to_string());
        let rtt = host
            .rtt_ms
            .map_or_else(|| "-".to_owned(), |rtt| format!("{rtt:.1} ms"));
        let vendor = match (&host.vendor, host.mac, host.randomized_mac) {
            (Some(vendor), _, _) => vendor.as_str(),
            (None, Some(_), true) => tr("Inconnu (MAC aléatoire)"),
            (None, Some(_), false) => tr("Inconnu"),
            (None, None, _) => "-",
        };
        let name = host
            .hostname
            .as_deref()
            .or(host.web_title.as_deref())
            .map_or_else(|| "-".to_owned(), |name| fit(name, 24));
        let services = match services::summary(&host.services) {
            summary if summary.is_empty() => "-".to_owned(),
            summary => summary,
        };
        let os = host
            .os
            .as_ref()
            .map_or_else(|| "-".to_owned(), OsGuess::label);
        writeln!(
            out,
            "{status} {:<16} {name:<24} {mac:<18} {rtt:<10} {:<16} {services:<22} {os:<28} {vendor}",
            host.ip.to_string(),
            detection_label(host.detection),
        )?;
    }
    writeln!(
        out,
        "\n{}{}",
        trf(
            "{} en ligne, {} en {} s",
            &[
                &summary.online,
                &addresses(summary.probed, summary.total, true),
                &format!("{:.1}", summary.duration_ms as f64 / 1000.0),
            ]
        ),
        if summary.cancelled {
            tr(" (interrompu)")
        } else {
            ""
        },
    )?;
    Ok(())
}

/// « 0/1 adresse », « 3/254 adresses sondées » (`probed`) : l'accord suit le total.
fn addresses(done: u64, total: u64, probed: bool) -> String {
    let total = if probed {
        plural(total, "{} adresse sondée", "{} adresses sondées")
    } else {
        plural(total, "{} adresse", "{} adresses")
    };
    format!("{done}/{total}")
}

/// Coupe un texte trop long pour sa colonne, en le signalant par « … ».
fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(width.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

fn detection_label(detection: Option<Detection>) -> String {
    match detection {
        Some(Detection::Icmp) => "ICMP".to_owned(),
        Some(Detection::Tcp { port, open: true }) => format!("TCP {port}"),
        Some(Detection::Tcp { port, open: false }) => trf("TCP {} refusé", &[&port]),
        Some(Detection::Neighbor) => tr("ARP seul").to_owned(),
        Some(Detection::Arp) => "ARP".to_owned(),
        None => "-".to_owned(),
    }
}

fn print_network(
    sheet: &NetworkSheet,
    client: Option<&str>,
    public_ip: Option<Result<Ipv4Addr, String>>,
    json: bool,
) -> Result<()> {
    if json {
        let (address, error) = match &public_ip {
            Some(Ok(address)) => (Some(address.to_string()), None),
            Some(Err(error)) => (None, Some(error.as_str())),
            None => (None, None),
        };
        let document = serde_json::json!({
            "network": sheet,
            "client": client,
            "public_ip": address,
            "public_ip_error": error,
        });
        println!("{}", serde_json::to_string_pretty(&document)?);
        return Ok(());
    }
    let mut rows = sheet.rows();
    if let Some(client) = client {
        rows.insert(0, (tr("Réseau"), client.to_owned()));
    }
    if let Some(public_ip) = public_ip {
        rows.push((
            tr("IP publique"),
            public_ip.map_or_else(
                |error| trf("non disponible ({})", &[&error]),
                |address| address.to_string(),
            ),
        ));
    }
    for (label, value) in rows {
        println!("{label:<15} {value}");
    }
    Ok(())
}

fn print_interfaces(interfaces: &[NetInterface], json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(interfaces)?);
        return Ok(());
    }
    let active = iface::pick_active(interfaces).map(|interface| interface.index);
    for interface in interfaces {
        let networks: Vec<_> = interface.networks.iter().map(ToString::to_string).collect();
        println!(
            "{} {:<12} {:<9} {:<6} {:<18} {} {:<16} {}",
            if active == Some(interface.index) {
                "*"
            } else {
                " "
            },
            interface.name,
            format!("{:?}", interface.kind).to_lowercase(),
            if interface.is_up { tr("actif") } else { "—" },
            interface
                .mac
                .map_or_else(|| "-".to_owned(), |mac| mac.to_string()),
            tr("passerelle"),
            interface
                .gateway
                .map_or_else(|| "-".to_owned(), |gateway| gateway.to_string()),
            networks.join(", "),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn watch_is_a_subcommand_and_ranges_still_scan() {
        let args = Args::try_parse_from(["netscout-cli", "watch", "--mode", "rapide"]).unwrap();
        assert!(matches!(args.command, Some(Command::Watch(_))));
        let args = Args::try_parse_from(["netscout-cli", "192.168.1.0/24", "--json"]).unwrap();
        assert!(args.command.is_none());
        assert_eq!(args.ranges, ["192.168.1.0/24"]);
        assert!(Args::try_parse_from(["netscout-cli", "watch", "--mode", "turbo"]).is_err());
        assert!(
            Args::try_parse_from([
                "netscout-cli",
                "monitor",
                "192.0.2.20",
                "--interval",
                "500ms",
                "--duration",
                "10m"
            ])
            .is_ok()
        );
        assert!(
            Args::try_parse_from(["netscout-cli", "monitor", "192.0.2.20", "--interval", "20s"])
                .is_err()
        );
        assert!(Args::try_parse_from(["netscout-cli", "monitor", "nas.lan"]).is_err());
        assert!(
            Args::try_parse_from([
                "netscout-cli",
                "ports",
                "192.0.2.20",
                "--ports",
                "3389, 8080-8090"
            ])
            .is_ok()
        );
        assert!(Args::try_parse_from(["netscout-cli", "ports", "192.168.1.0/24"]).is_err());
        assert!(Args::try_parse_from(["netscout-cli", "watch", "--background", "on"]).is_ok());
        assert!(Args::try_parse_from(["netscout-cli", "watch", "--background", "jamais"]).is_err());
        assert!(
            Args::try_parse_from([
                "netscout-cli",
                "watch",
                "--mode",
                "rapide",
                "--interval",
                "30s"
            ])
            .is_err()
        );
    }

    #[test]
    fn addresses_agree_with_the_total() {
        let _french = i18n::scoped(Lang::Fr);
        assert_eq!(addresses(0, 1, false), "0/1 adresse");
        assert_eq!(addresses(1, 1, true), "1/1 adresse sondée");
        assert_eq!(addresses(1, 254, false), "1/254 adresses");
        assert_eq!(addresses(254, 254, true), "254/254 adresses sondées");
        let _english = i18n::scoped(Lang::En);
        assert_eq!(addresses(1, 1, true), "1/1 address probed");
        assert_eq!(addresses(254, 254, true), "254/254 addresses probed");
    }

    fn argv(args: &[&str]) -> Vec<OsString> {
        std::iter::once("netscout-cli")
            .chain(args.iter().copied())
            .map(OsString::from)
            .collect()
    }

    #[test]
    fn language_option_is_read_before_clap_and_accepted_by_it() {
        assert_eq!(language_arg(&argv(&["--lang", "en"])), Some(Lang::En));
        assert_eq!(language_arg(&argv(&["watch", "--lang=fr"])), Some(Lang::Fr));
        assert_eq!(
            language_arg(&argv(&["ports", "192.0.2.20", "--lang", "EN"])),
            Some(Lang::En)
        );
        assert_eq!(language_arg(&argv(&["--lang", "de"])), None);
        assert_eq!(language_arg(&argv(&["--", "--lang", "en"])), None);
        assert_eq!(language_arg(&argv(&["--language", "en"])), None);
        assert_eq!(language_arg(&argv(&["--lang", "fr", "--lang", "en"])), None);
        assert_eq!(language_arg(&argv(&["--lang"])), None);
        let twice = argv(&[
            "--lang",
            "en",
            "watch",
            "--lang",
            "en",
            "--background",
            "status",
        ]);
        assert_eq!(language_values(&twice), [Some("en"), Some("en")]);
        assert_eq!(language_arg(&twice), None);
        assert_eq!(language_values(&argv(&["watch", "--", "--lang", "en"])), []);
        assert!(Args::try_parse_from(argv(&["--lang", "fr", "--lang", "en"])).is_err());
        for args in [
            &["--lang", "en", "192.0.2.0/24"][..],
            &["watch", "--mode", "low-traffic", "--lang", "en"],
            &["monitor", "192.0.2.20", "--lang=fr"],
            &["debit", "recevoir", "--lang", "en"],
            &["--interfaces", "--lang", "FR"],
        ] {
            let parsed = Args::try_parse_from(argv(args)).unwrap();
            assert!(parsed.lang.is_some(), "{args:?}");
            assert!(language_arg(&argv(args)).is_some(), "{args:?}");
        }
        assert!(Args::try_parse_from(argv(&["--lang", "de"])).is_err());
    }

    /// Le `--lang` appliqué est retiré avant clap : une sous-commande qui le suit reste reconnue.
    #[test]
    fn language_before_a_subcommand_keeps_the_subcommand() {
        let before = argv(&["--lang", "en", "watch", "--background", "status"]);
        assert!(Args::try_parse_from(&before).is_err());
        let args = Args::try_parse_from(without_language(before)).unwrap();
        assert!(matches!(args.command, Some(Command::Watch(_))));
        assert_eq!(
            without_language(argv(&[
                "--lang=EN",
                "ports",
                "192.0.2.20",
                "--",
                "--lang=fr"
            ])),
            argv(&["ports", "192.0.2.20", "--", "--lang=fr"])
        );
        assert_eq!(
            without_language(argv(&["--interfaces", "--lang", "fr"])),
            argv(&["--interfaces"])
        );
    }

    /// Aides de la commande et de chaque sous-commande, telles que `--help` les affiche.
    fn all_help() -> String {
        let mut command = Args::command();
        let mut text = command.render_long_help().to_string();
        let mut pending: Vec<clap::Command> = command.get_subcommands().cloned().collect();
        while let Some(mut sub) = pending.pop() {
            pending.extend(sub.get_subcommands().cloned());
            text.push_str(&sub.render_long_help().to_string());
        }
        text
    }

    #[test]
    fn help_follows_the_language() {
        let english = {
            let _english = i18n::scoped(Lang::En);
            all_help()
        };
        let french = {
            let _french = i18n::scoped(Lang::Fr);
            all_help()
        };
        assert!(french.contains("Plages à scanner"), "{french}");
        assert!(french.contains("discret (toutes les 5 min)"), "{french}");
        assert!(english.contains("Ranges to scan"), "{english}");
        assert!(english.contains("low-traffic (every 5 min)"), "{english}");
        assert!(english.contains("<FILE>"), "{english}");
        for word in [
            " le ", " la ", " les ", " des ", " une ", " sans ", " pour ", " à ", "é",
        ] {
            assert!(
                !english.contains(word),
                "{word:?} reste en français :\n{english}"
            );
        }
    }

    #[test]
    fn fit_truncates_long_names() {
        assert_eq!(fit("nas.lan", 24), "nas.lan");
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(fit("éèàù", 4), "éèàù");
    }

    #[test]
    fn report_options_choose_the_format_and_watch_report_scans() {
        let args = Args::try_parse_from(["netscout-cli", "--pdf", "r.pdf"]).unwrap();
        assert_eq!(args.report, Some(PathBuf::from("r.pdf")));
        let args =
            Args::try_parse_from(["netscout-cli", "watch", "--report", "r.html", "10.0.0.0/24"])
                .unwrap();
        let Some(Command::Watch(watch)) = &args.command else {
            panic!("watch attendu");
        };
        let scan = Args::try_parse_from(watch.report_command().unwrap()).unwrap();
        assert!(scan.command.is_none());
        assert_eq!(scan.report, Some(PathBuf::from("r.html")));
        assert_eq!(scan.ranges, ["10.0.0.0/24"]);
        assert!(
            Args::try_parse_from(["netscout-cli", "watch", "--report", "r.csv", "--journal"])
                .is_err()
        );
    }

    #[test]
    fn report_with_an_unknown_extension_is_refused_before_scanning() {
        let _french = i18n::scoped(Lang::Fr);
        for argv in [
            &["netscout-cli", "10.0.0.0/24", "--report", "x.txt"][..],
            &["netscout-cli", "watch", "--report", "x.txt"],
        ] {
            let error = Args::try_parse_from(argv)
                .err()
                .expect("rapport .txt refusé")
                .to_string();
            assert!(error.contains("« .txt » non reconnue"), "{error}");
            assert!(error.contains(".pdf, .html, .htm ou .csv"), "{error}");
        }
        for file in ["r.HTML", "r.htm", "rapport"] {
            let args = Args::try_parse_from(["netscout-cli", "--report", file]).unwrap();
            assert_eq!(args.report, Some(PathBuf::from(file)));
        }
    }

    #[test]
    fn offline_status_is_red_and_keeps_its_width() {
        let _french = i18n::scoped(Lang::Fr);
        assert_eq!(status_cell(Presence::Online, true), "en ligne  ");
        assert_eq!(status_cell(Presence::Free, true), "libre     ");
        assert_eq!(status_cell(Presence::Offline, false), "hors-ligne");
        assert_eq!(
            status_cell(Presence::Offline, true),
            "\x1b[1;31mhors-ligne\x1b[0m"
        );
    }
}
