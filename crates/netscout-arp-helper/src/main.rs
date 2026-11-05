//! `netscout-arp-helper` : balayage ARP d'un réseau local.
//!
//! Seul binaire de NetScout à porter `cap_net_raw` (`setcap cap_net_raw+ep`). Il ouvre sa socket,
//! abandonne aussitôt tout privilège, puis envoie des requêtes ARP aux seules adresses des
//! réseaux de l'interface indiquée. Chaque réponse sort sur stdout, une ligne JSON par hôte :
//! `{"ip":"192.168.1.10","mac":"aa:bb:cc:dd:ee:ff","rtt_us":412}`.
//!
//! Usage :
//!   netscout-arp-helper --check
//!   netscout-arp-helper --interface enp6s0 [--timeout-ms 1000] 192.168.1.1-192.168.1.254 …
//!
//! Codes de sortie : 0 réussite, 1 erreur d'usage ou réseau, 2 privilège `CAP_NET_RAW` absent.

mod frame;
mod sys;
mod targets;

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use sys::ArpSocket;

const EXIT_ERROR: u8 = 1;
const EXIT_NO_PERMISSION: u8 = 2;
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);
const MAX_TIMEOUT: Duration = Duration::from_secs(10);
/// Une requête par milliseconde : un /24 en un quart de seconde sans inonder le lien.
const SEND_INTERVAL: Duration = Duration::from_millis(1);
/// Deux passages : le second ne vise que les adresses restées muettes.
const PASSES: usize = 2;

struct Request {
    interface: String,
    timeout: Duration,
    ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
}

enum Command {
    Check,
    Sweep(Request),
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_args(&args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("netscout-arp-helper : {error}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    match command {
        Command::Check => check(),
        Command::Sweep(request) => match sweep(&request) {
            Ok(()) => ExitCode::SUCCESS,
            Err(Failure::NoPermission) => {
                eprintln!("netscout-arp-helper : privilège CAP_NET_RAW absent");
                ExitCode::from(EXIT_NO_PERMISSION)
            }
            Err(Failure::Other(error)) => {
                eprintln!("netscout-arp-helper : {error}");
                ExitCode::from(EXIT_ERROR)
            }
        },
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args == ["--check"] {
        return Ok(Command::Check);
    }
    let mut interface = None;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut ranges = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--interface" => {
                interface = Some(args.next().ok_or("--interface attend un nom")?.clone());
            }
            "--timeout-ms" => {
                let millis: u64 = args
                    .next()
                    .and_then(|value| value.parse().ok())
                    .ok_or("--timeout-ms attend un nombre")?;
                timeout = Duration::from_millis(millis).min(MAX_TIMEOUT);
            }
            other if other.starts_with('-') && !other.starts_with("--") && other.len() > 1 => {
                return Err(format!("option inconnue : {other}"));
            }
            other if other.starts_with("--") => return Err(format!("option inconnue : {other}")),
            other => ranges.push(targets::parse_range(other)?),
        }
    }
    let interface = interface.ok_or("--interface est obligatoire")?;
    if ranges.is_empty() {
        return Err("aucune adresse à interroger".into());
    }
    Ok(Command::Sweep(Request {
        interface,
        timeout,
        ranges,
    }))
}

/// Indique si l'helper peut ouvrir une socket brute, sans rien envoyer.
fn check() -> ExitCode {
    match ArpSocket::open(None) {
        Ok(_) => {
            println!("ok");
            ExitCode::SUCCESS
        }
        Err(error) if sys::is_permission_error(&error) => {
            println!("no-permission");
            ExitCode::from(EXIT_NO_PERMISSION)
        }
        Err(error) => {
            println!("error {error}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

enum Failure {
    NoPermission,
    Other(String),
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self::Other(error)
    }
}

fn sweep(request: &Request) -> Result<(), Failure> {
    let interface = sys::interface(&request.interface)?;
    let socket = ArpSocket::open(Some(interface.index)).map_err(|error| {
        if sys::is_permission_error(&error) {
            Failure::NoPermission
        } else {
            Failure::Other(format!("socket ARP : {error}"))
        }
    })?;
    // Plus aucun privilège à partir d'ici : la suite ne lit que des données du réseau.
    sys::drop_privileges().map_err(|error| format!("abandon des privilèges : {error}"))?;
    let targets = targets::expand(&request.ranges, &interface.networks)?;

    let mut sources: Vec<Ipv4Addr> = targets.iter().map(|&(_, source)| source).collect();
    sources.sort_unstable();
    sources.dedup();

    let mut sent: HashMap<Ipv4Addr, Instant> = HashMap::new();
    let mut answered: HashSet<Ipv4Addr> = HashSet::new();
    let mut out = io::stdout().lock();
    let mut buffer = [0u8; 1514];
    for _ in 0..PASSES {
        for &(target, source) in &targets {
            if answered.contains(&target) {
                continue;
            }
            let frame = frame::request(interface.mac, source, target);
            socket
                .send(&frame)
                .map_err(|error| format!("envoi ARP : {error}"))?;
            sent.insert(target, Instant::now());
            drain(
                &socket,
                &mut buffer,
                &sources,
                &sent,
                &mut answered,
                &mut out,
            )?;
            std::thread::sleep(SEND_INTERVAL);
        }
        let deadline = Instant::now() + request.timeout;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if answered.len() == targets.len() {
                break;
            }
            socket
                .wait(left)
                .map_err(|error| format!("attente ARP : {error}"))?;
            drain(
                &socket,
                &mut buffer,
                &sources,
                &sent,
                &mut answered,
                &mut out,
            )?;
        }
    }
    Ok(())
}

/// Lit toutes les trames en attente et publie les réponses nouvelles aux requêtes envoyées.
fn drain(
    socket: &ArpSocket,
    buffer: &mut [u8],
    sources: &[Ipv4Addr],
    sent: &HashMap<Ipv4Addr, Instant>,
    answered: &mut HashSet<Ipv4Addr>,
    out: &mut impl Write,
) -> Result<(), Failure> {
    while let Some(len) = socket
        .receive(buffer)
        .map_err(|error| format!("réception ARP : {error}"))?
    {
        let frame = &buffer[..len.min(buffer.len())];
        let Some((ip, mac, sent_at)) = sources
            .iter()
            .find_map(|&source| frame::parse_reply(frame, source))
            .and_then(|(ip, mac)| sent.get(&ip).map(|&at| (ip, mac, at)))
        else {
            continue;
        };
        if !answered.insert(ip) {
            continue;
        }
        let rtt = sent_at.elapsed().as_micros();
        let [a, b, c, d, e, f] = mac;
        // Seuls des nombres sortent : rien de ce que le réseau envoie n'est recopié tel quel.
        let line = format!(
            "{{\"ip\":\"{ip}\",\"mac\":\"{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}\",\"rtt_us\":{rtt}}}\n"
        );
        if out
            .write_all(line.as_bytes())
            .and_then(|()| out.flush())
            .is_err()
        {
            // Plus personne n'écoute : inutile de continuer.
            return Err(Failure::Other("sortie fermée".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn parses_sweep_arguments() {
        let Ok(Command::Sweep(request)) = parse_args(&args(&[
            "--interface",
            "eth0",
            "--timeout-ms",
            "50000",
            "10.0.0.1-10.0.0.5",
            "10.0.0.9",
        ])) else {
            panic!("arguments refusés");
        };
        assert_eq!(request.interface, "eth0");
        assert_eq!(request.timeout, MAX_TIMEOUT);
        assert_eq!(request.ranges.len(), 2);
    }

    #[test]
    fn rejects_bad_arguments() {
        assert!(matches!(
            parse_args(&args(&["--check"])),
            Ok(Command::Check)
        ));
        assert!(parse_args(&args(&["10.0.0.1"])).is_err());
        assert!(parse_args(&args(&["--interface", "eth0"])).is_err());
        assert!(parse_args(&args(&["--interface", "eth0", "--evil", "10.0.0.1"])).is_err());
        assert!(parse_args(&args(&["--interface", "eth0", "nope"])).is_err());
    }
}
