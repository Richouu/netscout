//! Test de débit entre deux PC du réseau local (R10), d'une copie de NetScout à l'autre.
//!
//! Un PC « reçoit » : à la demande seulement, il écoute sur le port TCP `PORT` de son adresse
//! locale (jamais sur toutes les interfaces), avec un code à 6 chiffres à saisir sur l'autre PC.
//! L'écoute s'arrête après un test, après `LISTEN_LIMIT`, ou après `MAX_FAILURES` codes faux ;
//! seules des adresses privées peuvent s'y connecter. Le code est comparé à temps constant.
//! Une connexion qui n'envoie pas le code dans `HELLO_WAIT` est fermée sans compter comme essai.
//! Les codes sont attendus en parallèle (`MAX_GREETINGS` connexions au plus, la plus ancienne
//! fermée au-delà) : des connexions muettes ne peuvent pas empêcher un test.
//!
//! Protocole : « NETSCOUT-DEBIT 1 <code> » puis « OK » ou « REFUS » ; l'émetteur envoie des
//! blocs (longueur sur 4 octets, puis les données) pendant `DURATION` et un bloc vide ; le
//! receveur répond « RECU <octets> <ms> », envoie à son tour, et l'émetteur répond de même.

use std::collections::VecDeque;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

use crate::i18n::{self, tr, trf};

/// Port fixe, ouvert par l'installeur Windows (profil Privé, netscout.exe seulement).
pub const PORT: u16 = 47123;
/// Durée de chaque sens.
pub const DURATION: Duration = Duration::from_secs(5);
/// L'écoute s'arrête d'elle-même après ce délai sans test.
pub const LISTEN_LIMIT: Duration = Duration::from_secs(120);
pub const MAX_FAILURES: u32 = 3;
const HELLO: &str = "NETSCOUT-DEBIT 1";
const BLOCK: usize = 64 * 1024;
const MAX_BLOCK: usize = 1024 * 1024;
const MAX_LINE: u64 = 64;
/// Marge au-delà de `DURATION` avant d'abandonner une phase.
const SLACK: Duration = Duration::from_secs(10);
/// Délai pour recevoir le code : un vrai client l'envoie dès la connexion.
const HELLO_WAIT: Duration = Duration::from_secs(2);
/// Connexions dont on attend le code en même temps.
const MAX_GREETINGS: usize = 16;

/// Quantité transmise dans un sens et le temps qu'elle a pris.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Rate {
    pub bytes: u64,
    pub millis: u64,
}

impl Rate {
    pub fn mbit_per_s(self) -> f64 {
        if self.millis == 0 {
            return 0.0;
        }
        self.bytes as f64 * 8.0 / self.millis as f64 / 1000.0
    }

    /// « 941 Mbit/s », « 87,5 Mbit/s », « 2,4 Gbit/s ».
    pub fn label(self) -> String {
        let rate = self.mbit_per_s();
        if rate >= 1000.0 {
            i18n::decimal(&format!("{:.1} Gbit/s", rate / 1000.0))
        } else if rate >= 100.0 {
            format!("{rate:.0} Mbit/s")
        } else {
            i18n::decimal(&format!("{rate:.1} Mbit/s"))
        }
    }
}

/// Résultat d'un test, vu depuis le PC qui l'a lancé : `sent` va vers l'autre PC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct SpeedResult {
    pub peer: Ipv4Addr,
    pub sent: Rate,
    pub received: Rate,
}

impl SpeedResult {
    pub fn summary(&self) -> String {
        trf(
            "Vers {} : {} ; depuis {} : {}.",
            &[
                &self.peer,
                &self.sent.label(),
                &self.peer,
                &self.received.label(),
            ],
        )
    }
}

/// Étapes de l'écoute, pour l'affichage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenEvent {
    Refused { peer: Ipv4Addr, left: u32 },
    Testing { peer: Ipv4Addr },
}

/// Code à 6 chiffres, tiré du hasard du système (clés de `RandomState`).
pub fn new_code() -> String {
    let value = RandomState::new().build_hasher().finish() % 1_000_000;
    format!("{value:06}")
}

/// Comparaison sans arrêt au premier caractère différent.
fn same_code(given: &str, expected: &str) -> bool {
    given.len() == expected.len()
        && given
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

/// Adresse du réseau local : privée, lien local ou boucle locale.
pub fn is_local(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local() || ip.is_loopback()
}

async fn read_line(stream: &mut BufReader<TcpStream>) -> Result<String, String> {
    let mut line = String::new();
    let read = timeout(SLACK, (&mut *stream).take(MAX_LINE).read_line(&mut line))
        .await
        .map_err(|_| tr("l'autre PC ne répond plus").to_owned())?
        .map_err(|error| trf("connexion coupée : {}", &[&error]))?;
    if read == 0 {
        return Err(tr("connexion fermée par l'autre PC").to_owned());
    }
    Ok(line
        .trim_end()
        .chars()
        .filter(|&c| !crate::names::is_unsafe(c))
        .collect())
}

/// Envoie des blocs pendant `duration`, puis le bloc vide de fin.
async fn send_for(stream: &mut BufReader<TcpStream>, duration: Duration) -> Result<(), String> {
    let block = vec![0u8; BLOCK];
    let header = u32::try_from(BLOCK).unwrap_or(u32::MAX).to_be_bytes();
    let end = Instant::now() + duration;
    let write = async {
        while Instant::now() < end {
            stream.get_mut().write_all(&header).await?;
            stream.get_mut().write_all(&block).await?;
        }
        stream.get_mut().write_all(&0u32.to_be_bytes()).await?;
        stream.get_mut().flush().await
    };
    timeout(duration + SLACK, write)
        .await
        .map_err(|_| tr("envoi bloqué").to_owned())?
        .map_err(|error| trf("envoi interrompu : {}", &[&error]))
}

/// Reçoit des blocs jusqu'au bloc vide ; mesure du premier octet à la fin.
async fn receive(stream: &mut BufReader<TcpStream>) -> Result<Rate, String> {
    let mut buffer = vec![0u8; BLOCK];
    let read = async {
        let mut bytes = 0u64;
        let mut started = None;
        loop {
            let mut header = [0u8; 4];
            stream.read_exact(&mut header).await?;
            started.get_or_insert_with(Instant::now);
            let len = u32::from_be_bytes(header) as usize;
            if len == 0 {
                let millis = started.map_or(0, |at| at.elapsed().as_millis());
                return Ok(Rate {
                    bytes,
                    millis: u64::try_from(millis).unwrap_or(u64::MAX),
                });
            }
            if len > MAX_BLOCK {
                return Err(std::io::Error::other(tr("bloc trop grand")));
            }
            if buffer.len() < len {
                buffer.resize(len, 0);
            }
            stream.read_exact(&mut buffer[..len]).await?;
            bytes += len as u64;
        }
    };
    timeout(DURATION + SLACK, read)
        .await
        .map_err(|_| tr("réception bloquée").to_owned())?
        .map_err(|error| trf("réception interrompue : {}", &[&error]))
}

fn parse_rate(line: &str) -> Result<Rate, String> {
    let mut words = line.split(' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("RECU"), Some(bytes), Some(millis), None) => Ok(Rate {
            bytes: bytes
                .parse()
                .map_err(|_| trf("réponse illisible : {}", &[&line]))?,
            millis: millis
                .parse()
                .map_err(|_| trf("réponse illisible : {}", &[&line]))?,
        }),
        _ => Err(trf("réponse illisible : {}", &[&line])),
    }
}

async fn send_rate(stream: &mut BufReader<TcpStream>, rate: Rate) -> Result<(), String> {
    stream
        .get_mut()
        .write_all(format!("RECU {} {}\n", rate.bytes, rate.millis).as_bytes())
        .await
        .map_err(|error| trf("connexion coupée : {}", &[&error]))
}

/// Lance un test vers `target`, qui écoute avec `code`.
pub async fn send(target: Ipv4Addr, code: &str) -> Result<SpeedResult, String> {
    send_to(target, PORT, code, DURATION).await
}

async fn send_to(
    target: Ipv4Addr,
    port: u16,
    code: &str,
    duration: Duration,
) -> Result<SpeedResult, String> {
    if !is_local(target) {
        return Err(trf(
            "{} n'est pas une adresse du réseau local : le test de débit reste sur le réseau local",
            &[&target],
        ));
    }
    let stream = timeout(
        Duration::from_secs(5),
        TcpStream::connect(SocketAddrV4::new(target, port)),
    )
    .await
    .map_err(|_| trf("{} ne répond pas sur le port {}", &[&target, &port]))?
    .map_err(|error| {
        trf(
            "connexion à {}:{} impossible ({}). Sur l'autre PC, vérifiez que « Test de \
             débit › Attendre un test » est actif et que le pare-feu autorise NetScout sur le réseau \
             privé.",
            &[&target, &port, &error],
        )
    })?;
    let _ = stream.set_nodelay(true);
    let mut stream = BufReader::new(stream);
    stream
        .get_mut()
        .write_all(format!("{HELLO} {}\n", code.trim()).as_bytes())
        .await
        .map_err(|error| trf("connexion coupée : {}", &[&error]))?;
    match read_line(&mut stream).await?.as_str() {
        "OK" => {}
        "REFUS" => return Err(tr("code refusé par l'autre PC").to_owned()),
        other => return Err(trf("réponse inattendue : {}", &[&other])),
    }
    send_for(&mut stream, duration).await?;
    let sent = parse_rate(&read_line(&mut stream).await?)?;
    let received = receive(&mut stream).await?;
    send_rate(&mut stream, received).await?;
    Ok(SpeedResult {
        peer: target,
        sent,
        received,
    })
}

/// Attend un test sur `address` (adresse locale de cet ordinateur). Renvoie le résultat vu
/// d'ici (`sent` : vers l'autre PC), ou l'arrêt : délai, codes faux, annulation.
pub async fn listen(
    address: Ipv4Addr,
    code: &str,
    events: tokio::sync::mpsc::UnboundedSender<ListenEvent>,
    cancel: CancellationToken,
) -> Result<SpeedResult, String> {
    listen_on(address, PORT, code, DURATION, LISTEN_LIMIT, events, cancel).await
}

async fn listen_on(
    address: Ipv4Addr,
    port: u16,
    code: &str,
    duration: Duration,
    limit: Duration,
    events: tokio::sync::mpsc::UnboundedSender<ListenEvent>,
    cancel: CancellationToken,
) -> Result<SpeedResult, String> {
    let listener = TcpListener::bind(SocketAddrV4::new(address, port))
        .await
        .map_err(|error| {
            trf(
                "écoute sur {}:{} impossible : {}",
                &[&address, &port, &error],
            )
        })?;
    let deadline = Instant::now() + limit;
    let mut failures = 0;
    let mut greetings = JoinSet::new();
    let mut oldest_first: VecDeque<AbortHandle> = VecDeque::new();
    loop {
        let greeted = tokio::select! {
            () = cancel.cancelled() => return Err(tr("écoute arrêtée").to_owned()),
            () = tokio::time::sleep_until(deadline) => {
                return Err(tr("aucun test en 2 minutes : écoute arrêtée").to_owned());
            }
            accepted = listener.accept() => {
                let Ok((stream, SocketAddr::V4(peer))) = accepted else {
                    continue;
                };
                let peer = *peer.ip();
                if !is_local(peer) {
                    continue;
                }
                oldest_first.retain(|task| !task.is_finished());
                if oldest_first.len() >= MAX_GREETINGS
                    && let Some(oldest) = oldest_first.pop_front()
                {
                    oldest.abort();
                }
                oldest_first.push_back(greetings.spawn(async move {
                    let _ = stream.set_nodelay(true);
                    let mut stream = BufReader::new(stream);
                    let hello = timeout(HELLO_WAIT, read_line(&mut stream)).await;
                    (stream, peer, hello.ok().and_then(Result::ok))
                }));
                continue;
            }
            Some(greeted) = greetings.join_next(), if !greetings.is_empty() => greeted,
        };
        let Ok((mut stream, peer, Some(hello))) = greeted else {
            continue;
        };
        let given = hello.strip_prefix(HELLO).map(str::trim);
        if !given.is_some_and(|given| same_code(given, code)) {
            let _ = stream.get_mut().write_all(b"REFUS\n").await;
            failures += 1;
            let _ = events.send(ListenEvent::Refused {
                peer,
                left: MAX_FAILURES - failures,
            });
            if failures >= MAX_FAILURES {
                return Err(trf("{} codes faux : écoute arrêtée", &[&MAX_FAILURES]));
            }
            continue;
        }
        greetings.abort_all();
        let _ = events.send(ListenEvent::Testing { peer });
        return tokio::select! {
            () = cancel.cancelled() => Err(tr("test arrêté").to_owned()),
            result = serve(&mut stream, peer, duration) => result,
        };
    }
}

async fn serve(
    stream: &mut BufReader<TcpStream>,
    peer: Ipv4Addr,
    duration: Duration,
) -> Result<SpeedResult, String> {
    stream
        .get_mut()
        .write_all(b"OK\n")
        .await
        .map_err(|error| trf("connexion coupée : {}", &[&error]))?;
    let received = receive(stream).await?;
    send_rate(stream, received).await?;
    send_for(stream, duration).await?;
    let sent = parse_rate(&read_line(stream).await?)?;
    Ok(SpeedResult {
        peer,
        sent,
        received,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_six_digits_and_compare_exactly() {
        for _ in 0..50 {
            let code = new_code();
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }
        assert_ne!(
            (0..20)
                .map(|_| new_code())
                .collect::<std::collections::HashSet<_>>()
                .len(),
            1
        );
        assert!(same_code("012345", "012345"));
        assert!(!same_code("012346", "012345"));
        assert!(!same_code("01234", "012345"));
        assert!(!same_code("0123456", "012345"));
    }

    #[test]
    fn rates_and_labels() {
        let rate = Rate {
            bytes: 588_000_000,
            millis: 5_000,
        };
        assert_eq!(rate.label(), "941 Mbit/s");
        assert_eq!(
            Rate {
                bytes: 54_687_500,
                millis: 5_000
            }
            .label(),
            "87,5 Mbit/s"
        );
        assert_eq!(
            Rate {
                bytes: 1_500_000_000,
                millis: 5_000
            }
            .label(),
            "2,4 Gbit/s"
        );
        assert_eq!(
            Rate {
                bytes: 1,
                millis: 0
            }
            .mbit_per_s(),
            0.0
        );
        assert_eq!(
            parse_rate("RECU 10 20"),
            Ok(Rate {
                bytes: 10,
                millis: 20
            })
        );
        assert!(parse_rate("RECU 10").is_err());
        assert!(parse_rate("RECU a 20").is_err());
    }

    #[test]
    fn only_local_addresses() {
        assert!(is_local(Ipv4Addr::new(192, 168, 100, 20)));
        assert!(is_local(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_local(Ipv4Addr::new(169, 254, 3, 4)));
        assert!(!is_local(Ipv4Addr::new(8, 8, 8, 8)));
    }

    const SHORT: Duration = Duration::from_millis(300);

    fn spawn_listener(
        port: u16,
        limit: Duration,
    ) -> (
        tokio::task::JoinHandle<Result<SpeedResult, String>>,
        tokio::sync::mpsc::UnboundedReceiver<ListenEvent>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            listen_on(
                Ipv4Addr::LOCALHOST,
                port,
                "042517",
                SHORT,
                limit,
                tx,
                CancellationToken::new(),
            )
            .await
        });
        (task, rx)
    }

    #[tokio::test]
    async fn both_directions_are_measured_on_both_sides() {
        let (task, mut events) = spawn_listener(47191, Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mine = send_to(Ipv4Addr::LOCALHOST, 47191, "042517", SHORT)
            .await
            .unwrap();
        let theirs = task.await.unwrap().unwrap();
        assert!(mine.sent.bytes > 0 && mine.received.bytes > 0);
        // Ce que l'un envoie, l'autre le reçoit, avec la même mesure.
        assert_eq!(mine.sent, theirs.received);
        assert_eq!(mine.received, theirs.sent);
        assert_eq!(
            events.recv().await,
            Some(ListenEvent::Testing {
                peer: Ipv4Addr::LOCALHOST
            })
        );
        // Une fois le test fait, l'écoute est fermée.
        assert!(
            send_to(Ipv4Addr::LOCALHOST, 47191, "042517", SHORT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn three_wrong_codes_stop_listening() {
        let (task, mut events) = spawn_listener(47192, Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for left in [2, 1, 0] {
            let error = send_to(Ipv4Addr::LOCALHOST, 47192, "999999", SHORT)
                .await
                .unwrap_err();
            assert_eq!(error, "code refusé par l'autre PC");
            assert_eq!(
                events.recv().await,
                Some(ListenEvent::Refused {
                    peer: Ipv4Addr::LOCALHOST,
                    left
                })
            );
        }
        assert_eq!(
            task.await.unwrap().unwrap_err(),
            "3 codes faux : écoute arrêtée"
        );
        assert!(
            send_to(Ipv4Addr::LOCALHOST, 47192, "042517", SHORT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn silent_connections_neither_block_nor_count() {
        let (task, mut events) = spawn_listener(47194, Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
        for _ in 0..MAX_FAILURES {
            drop(
                TcpStream::connect((Ipv4Addr::LOCALHOST, 47194))
                    .await
                    .unwrap(),
            );
        }
        let _silent = TcpStream::connect((Ipv4Addr::LOCALHOST, 47194))
            .await
            .unwrap();
        let started = Instant::now();
        let mine = timeout(
            Duration::from_secs(6),
            send_to(Ipv4Addr::LOCALHOST, 47194, "042517", SHORT),
        )
        .await
        .expect("une connexion muette bloque l'écoute")
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(6));
        assert!(mine.sent.bytes > 0);
        assert!(task.await.unwrap().is_ok());
        assert_eq!(
            events.recv().await,
            Some(ListenEvent::Testing {
                peer: Ipv4Addr::LOCALHOST
            })
        );
    }

    #[tokio::test]
    async fn many_silent_connections_cannot_prevent_a_test() {
        let (task, mut events) = spawn_listener(47196, Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut silent = Vec::new();
        for _ in 0..40 {
            silent.push(
                TcpStream::connect((Ipv4Addr::LOCALHOST, 47196))
                    .await
                    .unwrap(),
            );
        }
        let mine = timeout(
            Duration::from_secs(3),
            send_to(Ipv4Addr::LOCALHOST, 47196, "042517", SHORT),
        )
        .await
        .expect("des connexions muettes empêchent le test")
        .unwrap();
        assert!(mine.received.bytes > 0);
        assert!(task.await.unwrap().is_ok());
        assert_eq!(
            events.recv().await,
            Some(ListenEvent::Testing {
                peer: Ipv4Addr::LOCALHOST
            })
        );
        drop(silent);
    }

    #[tokio::test]
    async fn replies_lose_control_characters() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 47195))
            .await
            .unwrap();
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 24];
            let _ = stream.read(&mut hello).await;
            stream
                .write_all("\x1b]0;pwn\x07\u{202e}NON\n".as_bytes())
                .await
                .unwrap();
        });
        let error = send_to(Ipv4Addr::LOCALHOST, 47195, "042517", SHORT)
            .await
            .unwrap_err();
        peer.await.unwrap();
        assert_eq!(error, "réponse inattendue : ]0;pwnNON");
    }

    #[tokio::test]
    async fn listening_stops_by_itself() {
        let (task, _events) = spawn_listener(47193, Duration::from_millis(200));
        let error = task.await.unwrap().unwrap_err();
        assert!(error.contains("écoute arrêtée"), "{error}");
    }

    #[tokio::test]
    async fn refuses_non_local_targets() {
        let error = send(Ipv4Addr::new(8, 8, 8, 8), "123456").await.unwrap_err();
        assert!(error.contains("réseau local"), "{error}");
    }
}
