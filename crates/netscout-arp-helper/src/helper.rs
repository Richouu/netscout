//! Balayage ARP sous Linux (voir `main.rs`).

#[path = "dhcp.rs"]
mod dhcp;
#[path = "frame.rs"]
mod frame;
#[path = "sys.rs"]
mod sys;
#[path = "targets.rs"]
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
/// Passages ARP : au moins trois, au plus huit tant que la perte mesurée laisse un doute.
const MIN_PASSES: u32 = 3;
const MAX_PASSES: u32 = 8;
/// Appareils présents restés muets à tous les passages, en espérance, en dessous de quoi le
/// balayage tranche : une chance sur mille d'en manquer un.
const MISSED_LIMIT: f64 = 0.001;
/// Dernière ligne d'un balayage qui tranche : ses adresses muettes sont vides.
const SETTLED_LINE: &str = "{\"settled\":true}\n";

struct Request {
    interface: String,
    timeout: Duration,
    ranges: Vec<(Ipv4Addr, Ipv4Addr)>,
}

/// Recherche des serveurs DHCP : un DHCPDISCOVER préparé par NetScout, jamais de DHCPREQUEST.
struct DhcpRequest {
    interface: String,
    timeout: Duration,
    message: Vec<u8>,
}

enum Command {
    Check,
    Sweep(Request),
    Dhcp(DhcpRequest),
}

pub fn main() -> ExitCode {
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
        Command::Sweep(request) => finish(sweep(&request)),
        Command::Dhcp(request) => finish(dhcp_discover(&request)),
    }
}

fn finish(result: Result<(), Failure>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::NoPermission) => {
            eprintln!("netscout-arp-helper : privilège CAP_NET_RAW absent");
            ExitCode::from(EXIT_NO_PERMISSION)
        }
        Err(Failure::Other(error)) => {
            eprintln!("netscout-arp-helper : {error}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn parse_args(args: &[String]) -> Result<Command, String> {
    if args == ["--check"] {
        return Ok(Command::Check);
    }
    let mut interface = None;
    let mut timeout = DEFAULT_TIMEOUT;
    let mut ranges = Vec::new();
    let mut dhcp = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--interface" => {
                interface = Some(args.next().ok_or("--interface attend un nom")?.clone());
            }
            "--dhcp" => {
                let message = args
                    .next()
                    .and_then(|hex| dhcp::from_hex(hex))
                    .ok_or("--dhcp attend un message en hexadécimal")?;
                dhcp = Some(message);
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
    if let Some(message) = dhcp {
        if !ranges.is_empty() {
            return Err("--dhcp ne prend pas d'adresses".into());
        }
        return Ok(Command::Dhcp(DhcpRequest {
            interface,
            timeout,
            message,
        }));
    }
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
    match ArpSocket::open(None, frame::ETH_P_ARP) {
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
    let socket = ArpSocket::open(Some(interface.index), frame::ETH_P_ARP).map_err(|error| {
        if sys::is_permission_error(&error) {
            Failure::NoPermission
        } else {
            Failure::Other(format!("socket ARP : {error}"))
        }
    })?;
    // Plus aucun privilège à partir d'ici : la suite ne lit que des données du réseau.
    sys::drop_privileges().map_err(|error| format!("abandon des privilèges : {error}"))?;
    let targets = targets::expand(&request.ranges, &interface.networks)?;
    sweep_targets(
        &socket,
        interface.mac,
        &targets,
        request.timeout,
        &mut io::stdout().lock(),
    )
}

/// Envoie les requêtes ARP de `targets` (adresse, source) et publie chaque réponse, par
/// passages suivis chacun d'une attente de la moitié de `timeout` ; à partir du deuxième, seules
/// les adresses restées muettes sont visées. Une réponse tardive à un passage précédent compte
/// toujours. Après le troisième passage, le balayage tranche si `expected_missed` est sous
/// `MISSED_LIMIT` : il écrit alors `SETTLED_LINE`, et NetScout tient ses adresses muettes pour
/// vides. Sinon il ajoute un passage, jusqu'au huitième ; s'il doute encore, il s'arrête sans
/// trancher et les sondes ping et TCP décident, comme sans ARP.
fn sweep_targets(
    socket: &impl FrameIo,
    mac: frame::Mac,
    targets: &[(Ipv4Addr, Ipv4Addr)],
    timeout: Duration,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut sources: Vec<Ipv4Addr> = targets.iter().map(|&(_, source)| source).collect();
    sources.sort_unstable();
    sources.dedup();

    let mut sent: HashMap<Ipv4Addr, (Instant, u32)> = HashMap::new();
    let mut answered: HashMap<Ipv4Addr, u32> = HashMap::new();
    let mut published: HashSet<(Ipv4Addr, frame::Mac)> = HashSet::new();
    let mut buffer = [0u8; 1514];
    for pass in 1..=MAX_PASSES {
        for &(target, source) in targets {
            if answered.contains_key(&target) {
                continue;
            }
            let frame = frame::request(mac, source, target);
            socket
                .send(&frame)
                .map_err(|error| format!("envoi ARP : {error}"))?;
            sent.insert(target, (Instant::now(), pass));
            drain(
                socket,
                &mut buffer,
                &sources,
                &sent,
                &mut answered,
                &mut published,
                out,
            )?;
            std::thread::sleep(SEND_INTERVAL);
        }
        let deadline = Instant::now() + timeout / 2;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if answered.len() == targets.len() {
                break;
            }
            socket
                .wait(left)
                .map_err(|error| format!("attente ARP : {error}"))?;
            drain(
                socket,
                &mut buffer,
                &sources,
                &sent,
                &mut answered,
                &mut published,
                out,
            )?;
        }
        let settled = answered.len() == targets.len()
            || (pass >= MIN_PASSES && expected_missed(answered.values(), pass) < MISSED_LIMIT);
        if settled {
            return out
                .write_all(SETTLED_LINE.as_bytes())
                .and_then(|()| out.flush())
                .map_err(|_| Failure::Other("sortie fermée".into()));
        }
    }
    Ok(())
}

/// Appareils présents qui ont pu rester muets aux `passes` passages, en espérance. `answers`
/// donne, pour chaque adresse qui a répondu, le passage de sa première réponse : les passages
/// d'avant sont des requêtes perdues, d'où la probabilité de perdre une requête, plus un
/// écart type par prudence (avec une perte comptée d'office, pour qu'un petit réseau sans perte
/// visible ne tranche pas trop tôt). Un appareil manqué a perdu les `passes` requêtes. Sans
/// aucune réponse, rien ne dit que le lien marche : le doute est entier.
fn expected_missed<'a>(answers: impl Iterator<Item = &'a u32>, passes: u32) -> f64 {
    let (found, lost) = answers.fold((0u32, 0u32), |(found, lost), &pass| {
        (found + 1, lost + pass - 1)
    });
    if found == 0 {
        return f64::INFINITY;
    }
    let requests = f64::from(found + lost + 1);
    let rate = f64::from(lost + 1) / requests;
    let rate = (rate + (rate * (1.0 - rate) / requests).sqrt()).min(0.999);
    let all_lost = rate.powf(f64::from(passes));
    f64::from(found) * all_lost / (1.0 - all_lost)
}

/// Diffuse le DHCPDISCOVER une seule fois et publie chaque réponse :
/// `{"dhcp":"<message en hexadécimal>"}`. Aucun bail n'est pris : l'helper n'envoie jamais de
/// DHCPREQUEST.
fn dhcp_discover(request: &DhcpRequest) -> Result<(), Failure> {
    let interface = sys::interface(&request.interface)?;
    let socket = ArpSocket::open(Some(interface.index), frame::ETH_P_IP).map_err(|error| {
        if sys::is_permission_error(&error) {
            Failure::NoPermission
        } else {
            Failure::Other(format!("socket DHCP : {error}"))
        }
    })?;
    sys::drop_privileges().map_err(|error| format!("abandon des privilèges : {error}"))?;
    let xid = dhcp::check_request(&request.message, interface.mac)?;
    let frame = dhcp::request_frame(interface.mac, &request.message);
    exchange_dhcp(
        &socket,
        &frame,
        xid,
        request.timeout,
        &mut io::stdout().lock(),
    )
}

/// Trames envoyées et reçues : la socket brute, ou une fausse dans les tests.
trait FrameIo {
    fn send(&self, frame: &[u8]) -> io::Result<()>;
    fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>>;
    fn wait(&self, timeout: Duration) -> io::Result<()>;
}

impl FrameIo for ArpSocket {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        ArpSocket::send(self, frame)
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        ArpSocket::receive(self, buffer)
    }

    fn wait(&self, timeout: Duration) -> io::Result<()> {
        ArpSocket::wait(self, timeout)
    }
}

fn exchange_dhcp(
    socket: &impl FrameIo,
    frame: &[u8],
    xid: u32,
    timeout: Duration,
    out: &mut impl Write,
) -> Result<(), Failure> {
    let mut buffer = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    socket
        .send(frame)
        .map_err(|error| format!("envoi DHCP : {error}"))?;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        socket
            .wait(left.min(Duration::from_millis(200)))
            .map_err(|error| format!("attente DHCP : {error}"))?;
        while let Some(len) = socket
            .receive(&mut buffer)
            .map_err(|error| format!("réception DHCP : {error}"))?
        {
            let Some(message) = dhcp::parse_reply(&buffer[..len.min(buffer.len())], xid) else {
                continue;
            };
            // De l'hexadécimal seulement : rien du réseau n'est recopié tel quel.
            let line = format!("{{\"dhcp\":\"{}\"}}\n", dhcp::to_hex(message));
            if out
                .write_all(line.as_bytes())
                .and_then(|()| out.flush())
                .is_err()
            {
                return Err(Failure::Other("sortie fermée".into()));
            }
        }
    }
    Ok(())
}

/// Lit toutes les trames en attente et publie les réponses nouvelles aux requêtes envoyées.
/// Une adresse qui répond avec deux MAC est publiée deux fois : c'est un conflit d'adresses.
fn drain(
    socket: &impl FrameIo,
    buffer: &mut [u8],
    sources: &[Ipv4Addr],
    sent: &HashMap<Ipv4Addr, (Instant, u32)>,
    answered: &mut HashMap<Ipv4Addr, u32>,
    published: &mut HashSet<(Ipv4Addr, frame::Mac)>,
    out: &mut impl Write,
) -> Result<(), Failure> {
    while let Some(len) = socket
        .receive(buffer)
        .map_err(|error| format!("réception ARP : {error}"))?
    {
        let frame = &buffer[..len.min(buffer.len())];
        let Some((ip, mac, (sent_at, requests))) = sources
            .iter()
            .find_map(|&source| frame::parse_reply(frame, source))
            .and_then(|(ip, mac)| sent.get(&ip).map(|&last| (ip, mac, last)))
        else {
            continue;
        };
        answered.entry(ip).or_insert(requests);
        if !published.insert((ip, mac)) {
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
    use std::cell::Cell;

    use super::*;

    /// Appareil qui ne répond qu'à sa troisième requête ARP (deux requêtes perdues).
    struct Shy {
        peer: Ipv4Addr,
        requests: Cell<usize>,
        reply: Cell<Option<[u8; frame::FRAME_LEN]>>,
    }

    impl FrameIo for Shy {
        fn send(&self, frame: &[u8]) -> io::Result<()> {
            if frame[38..42] != self.peer.octets() {
                return Ok(());
            }
            self.requests.set(self.requests.get() + 1);
            if self.requests.get() == 3 {
                let peer_mac = [0xAA, 0xBB, 0xCC, 0, 0, 2];
                let mut reply = [0u8; frame::FRAME_LEN];
                reply[..6].copy_from_slice(&frame[6..12]);
                reply[6..12].copy_from_slice(&peer_mac);
                reply[12..14].copy_from_slice(&frame::ETH_P_ARP.to_be_bytes());
                reply[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
                reply[22..28].copy_from_slice(&peer_mac);
                reply[28..32].copy_from_slice(&self.peer.octets());
                reply[32..38].copy_from_slice(&frame[22..28]);
                reply[38..42].copy_from_slice(&frame[28..32]);
                self.reply.set(Some(reply));
            }
            Ok(())
        }

        fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(self.reply.take().map(|reply| {
                buffer[..reply.len()].copy_from_slice(&reply);
                reply.len()
            }))
        }

        fn wait(&self, timeout: Duration) -> io::Result<()> {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            Ok(())
        }
    }

    #[test]
    fn a_third_pass_catches_a_twice_lost_request() {
        let peer = Ipv4Addr::new(10, 0, 0, 2);
        let shy = Shy {
            peer,
            requests: Cell::new(0),
            reply: Cell::new(None),
        };
        let mut out = Vec::new();
        sweep_targets(
            &shy,
            [2, 0, 0, 0, 0, 1],
            &[(peer, Ipv4Addr::new(10, 0, 0, 1))],
            Duration::from_millis(40),
            &mut out,
        )
        .unwrap_or_else(|_| panic!("balayage en échec"));
        assert_eq!(shy.requests.get(), 3);
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(r#""ip":"10.0.0.2","mac":"aa:bb:cc:00:00:02""#),
            "{out}"
        );
    }

    /// Réseau de `count` appareils (10.0.0.10 et suivants) : `answers(n, k)` dit si l'appareil
    /// `n` répond à sa requête `k` (à partir de 1).
    struct Network {
        count: u8,
        answers: fn(u8, usize) -> bool,
        requests: std::cell::RefCell<HashMap<Ipv4Addr, usize>>,
        replies: std::cell::RefCell<Vec<[u8; frame::FRAME_LEN]>>,
    }

    impl Network {
        fn new(count: u8, answers: fn(u8, usize) -> bool) -> Self {
            Self {
                count,
                answers,
                requests: std::cell::RefCell::new(HashMap::new()),
                replies: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn sweep(&self) -> (String, usize) {
            let targets: Vec<(Ipv4Addr, Ipv4Addr)> = (1..=254)
                .map(|n| (Ipv4Addr::new(10, 0, 0, n), Ipv4Addr::new(10, 0, 0, 1)))
                .collect();
            let mut out = Vec::new();
            sweep_targets(
                self,
                [2, 0, 0, 0, 0, 1],
                &targets,
                Duration::from_millis(4),
                &mut out,
            )
            .unwrap_or_else(|_| panic!("balayage en échec"));
            let out = String::from_utf8(out).unwrap();
            let found = out.matches("\"ip\"").count();
            (out, found)
        }
    }

    impl FrameIo for Network {
        fn send(&self, frame: &[u8]) -> io::Result<()> {
            let last = frame[41];
            let peer = Ipv4Addr::new(frame[38], frame[39], frame[40], last);
            let mut requests = self.requests.borrow_mut();
            let request = requests.entry(peer).or_insert(0);
            *request += 1;
            if last < 10 || last >= 10 + self.count || !(self.answers)(last - 10, *request) {
                return Ok(());
            }
            let peer_mac = [0xAA, 0xBB, 0xCC, 0, 0, last];
            let mut reply = [0u8; frame::FRAME_LEN];
            reply[..6].copy_from_slice(&frame[6..12]);
            reply[6..12].copy_from_slice(&peer_mac);
            reply[12..14].copy_from_slice(&frame::ETH_P_ARP.to_be_bytes());
            reply[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
            reply[22..28].copy_from_slice(&peer_mac);
            reply[28..32].copy_from_slice(&peer.octets());
            reply[32..38].copy_from_slice(&frame[22..28]);
            reply[38..42].copy_from_slice(&frame[28..32]);
            self.replies.borrow_mut().push(reply);
            Ok(())
        }

        fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(self.replies.borrow_mut().pop().map(|reply| {
                buffer[..reply.len()].copy_from_slice(&reply);
                reply.len()
            }))
        }

        fn wait(&self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_clean_link_settles_in_four_passes() {
        let network = Network::new(40, |_, _| true);
        let (out, found) = network.sweep();
        assert_eq!(found, 40);
        assert!(out.ends_with(SETTLED_LINE), "{out}");
        let requests = network.requests.borrow();
        assert_eq!(requests[&Ipv4Addr::new(10, 0, 0, 10)], 1);
        assert_eq!(requests[&Ipv4Addr::new(10, 0, 0, 200)], 4);
    }

    /// la recette (banc netem à 30 % dans chaque sens) : une requête sur deux se perdait et la 0.6.1
    /// tenait pour vides, après trois passages, des appareils que les sondes de la 0.6.0
    /// trouvaient. Ici, les appareils ne répondent qu'à leur requête 1, 2, 3 ou 4, et deux
    /// jamais à l'ARP : le balayage pousse jusqu'au huitième passage et ne tranche pas.
    #[test]
    fn heavy_loss_settles_nothing() {
        let network = Network::new(40, |n, request| n >= 2 && request == usize::from(n % 4) + 1);
        let (out, found) = network.sweep();
        assert_eq!(found, 38);
        assert!(!out.contains("settled"), "{out}");
        let requests = network.requests.borrow();
        assert_eq!(requests[&Ipv4Addr::new(10, 0, 0, 10)], MAX_PASSES as usize);
        assert_eq!(requests[&Ipv4Addr::new(10, 0, 0, 200)], MAX_PASSES as usize);
    }

    #[test]
    fn missed_devices_follow_the_measured_loss() {
        let clean = [1; 50];
        assert!(expected_missed(clean.iter(), 3) > MISSED_LIMIT);
        assert!(expected_missed(clean.iter(), 4) < MISSED_LIMIT);
        let lossy: Vec<u32> = [1; 25].into_iter().chain([2; 13]).chain([3; 7]).collect();
        assert!(expected_missed(lossy.iter(), 3) > 1.0);
        assert!(expected_missed(lossy.iter(), MAX_PASSES) > MISSED_LIMIT);
        assert!(expected_missed([].iter(), MAX_PASSES).is_infinite());
        assert!(expected_missed([1, 1].iter(), 3) > MISSED_LIMIT);
    }

    /// Fausse socket : compte les envois, ne reçoit rien.
    struct Counting(Cell<usize>);

    impl FrameIo for Counting {
        fn send(&self, _frame: &[u8]) -> io::Result<()> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }

        fn receive(&self, _buffer: &mut [u8]) -> io::Result<Option<usize>> {
            Ok(None)
        }

        fn wait(&self, timeout: Duration) -> io::Result<()> {
            std::thread::sleep(timeout.min(Duration::from_millis(20)));
            Ok(())
        }
    }

    /// Recette : le DISCOVER partait deux fois, alors que la fenêtre, la CLI et --help annoncent
    /// un seul message.
    #[test]
    fn dhcp_discover_is_sent_once() {
        let socket = Counting(Cell::new(0));
        let mut out = Vec::new();
        let result = exchange_dhcp(&socket, &[0; 300], 7, Duration::from_millis(1300), &mut out);
        assert!(result.is_ok());
        assert_eq!(socket.0.get(), 1);
        assert!(out.is_empty());
    }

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
