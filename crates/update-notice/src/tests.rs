//! Essais avec un serveur HTTP local et des avis signés par la clé d'essai. La requête passe par
//! le même client que dans un logiciel publié (curl, ou WinHTTP sous Windows).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, TcpListener};
use std::path::Path;
use std::sync::{Arc, Mutex};

use super::*;
use crate::fetch::Target;

const CONFIG: Config = Config {
    product: "essai",
    channel: "stable",
    repository: "exemple/essai",
    key: "",
};

const NOW: u64 = 1_800_000_000;
const NOTICE: &str = "/releases/latest/download/avis.json";
const SIGNATURE: &str = "/releases/latest/download/avis.json.minisig";

macro_rules! signed {
    ($name:literal) => {
        (
            include_bytes!(concat!("../testdata/", $name, ".json")).as_slice(),
            include_bytes!(concat!("../testdata/", $name, ".json.minisig")).as_slice(),
        )
    };
}

type Signed = (&'static [u8], &'static [u8]);

fn ok(body: &[u8]) -> Vec<u8> {
    let mut answer = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend_from_slice(body);
    answer
}

fn redirect(location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Serveur local : chaque chemin a ses réponses, la dernière se répète. Les requêtes reçues sont
/// gardées en entier.
struct Server {
    port: u16,
    answers: Arc<Mutex<HashMap<String, Vec<Vec<u8>>>>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answers: Arc<Mutex<HashMap<String, Vec<Vec<u8>>>>> = Arc::default();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let (shared, log) = (Arc::clone(&answers), Arc::clone(&requests));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                while reader.read_line(&mut request).unwrap_or(0) > 2 {}
                let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
                log.lock().unwrap().push(request);
                let answer = match shared.lock().unwrap().get_mut(&path) {
                    Some(list) if list.len() > 1 => list.remove(0),
                    Some(list) => list[0].clone(),
                    None => {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_vec()
                    }
                };
                let _ = stream.write_all(&answer);
                let _ = stream.shutdown(Shutdown::Write);
            }
        });
        Self {
            port,
            answers,
            requests,
        }
    }

    fn answer(&self, path: &str, answers: Vec<Vec<u8>>) {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), answers);
    }

    fn publish(&self, (notice, signature): Signed) {
        self.answer(NOTICE, vec![ok(notice)]);
        self.answer(SIGNATURE, vec![ok(signature)]);
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn policy(&self) -> Policy {
        Policy {
            secure: false,
            ports: vec![self.port, closed_port()].leak(),
            host: |host| host == "127.0.0.1",
        }
    }

    fn checker(&self, dir: &Path) -> Checker {
        self.checker_with(dir, "0.8.0", key_line(TEST_KEY))
    }

    fn checker_with(&self, dir: &Path, installed: &str, key: &'static str) -> Checker {
        Checker::with(
            Config { key, ..CONFIG },
            installed,
            dir.join("avis.json"),
            self.policy(),
            self.url(""),
        )
        .unwrap()
    }
}

/// Deuxième ligne d'un fichier `.pub` de minisign.
fn key_line(text: &'static str) -> &'static str {
    text.lines().nth(1).unwrap()
}

/// Port local où rien n'écoute.
fn closed_port() -> u16 {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    closed.local_addr().unwrap().port()
}

/// Clé qui a signé l'avis « other-key ».
const OTHER_KEY: &str = include_str!("../testdata/other-key.pub");
/// Une autre clé Ed25519, celle de la documentation de minisign.
const DOCUMENTATION_KEY: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";

fn version(text: &str) -> Version {
    Version::parse(text).unwrap()
}

fn setup() -> (Server, tempfile::TempDir) {
    (Server::start(), tempfile::tempdir().unwrap())
}

#[test]
fn a_signed_newer_version_is_announced_and_remembered() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    let checker = server.checker(dir.path());
    let status = checker.check(NOW, Trigger::Manual).unwrap();
    let notice = status.announced.clone().unwrap();
    assert_eq!(notice.version, version("0.9.0"));
    assert_eq!(
        notice.date,
        Date {
            year: 2027,
            month: 1,
            day: 12
        }
    );
    assert_eq!(status.checked_at, Some(NOW));
    // Au lancement suivant, sans aucune requête.
    assert_eq!(server.checker(dir.path()).status(), status);
    assert_eq!(server.count(), 2);
}

#[test]
fn the_installed_version_is_not_announced() {
    let (server, dir) = setup();
    server.publish(signed!("0.8.0"));
    let status = server
        .checker(dir.path())
        .check(NOW, Trigger::Manual)
        .unwrap();
    assert_eq!(status.announced, None);
    assert_eq!(status.latest.unwrap().version, version("0.8.0"));
}

#[test]
fn the_link_is_built_here_for_the_exact_version() {
    let (server, dir) = setup();
    assert_eq!(
        server.checker(dir.path()).page(version("0.9.0")),
        "https://github.com/exemple/essai/releases/tag/v0.9.0"
    );
}

#[test]
fn refused_notices_change_nothing() {
    let (server, dir) = setup();
    let checker = server.checker(dir.path());
    server.publish(signed!("0.9.0"));
    let before = checker.check(NOW, Trigger::Manual).unwrap();

    let (valid, valid_signature) = signed!("0.10.0");
    let mut altered = valid.to_vec();
    let at = altered.windows(4).position(|w| w == b"0.10").unwrap();
    altered[at + 2] = b'9';
    let altered: &'static [u8] = altered.leak();
    for (name, published, expected) in [
        ("modifié", (altered, valid_signature), Error::Signature),
        (
            "signature d'un autre avis",
            (valid, signed!("0.9.0").1),
            Error::Signature,
        ),
        (
            "signature illisible",
            (valid, b"non".as_slice()),
            Error::Signature,
        ),
        ("autre clé", signed!("other-key"), Error::Signature),
        ("ancien format", signed!("legacy"), Error::Signature),
        (
            "autre produit",
            signed!("other-product"),
            Error::Content("autre produit"),
        ),
        (
            "autre canal",
            signed!("other-channel"),
            Error::Content("autre canal"),
        ),
        (
            "champ de plus",
            signed!("extra-field"),
            Error::Content("format inattendu"),
        ),
        (
            "version",
            signed!("bad-version"),
            Error::Content("version invalide"),
        ),
        ("date", signed!("bad-date"), Error::Content("date invalide")),
        ("ancien", signed!("0.8.0"), Error::Older),
        (
            "autre contenu, même version",
            signed!("0.9.0-changed"),
            Error::Changed,
        ),
    ] {
        server.publish(published);
        assert_eq!(
            checker.check(NOW + 1, Trigger::Manual),
            Err(expected),
            "{name}"
        );
        assert_eq!(checker.status(), before, "{name}");
    }
}

#[test]
fn a_version_below_the_installed_one_is_refused_without_memory() {
    let (server, dir) = setup();
    server.publish(signed!("0.7.0"));
    let checker = server.checker(dir.path());
    assert_eq!(checker.check(NOW, Trigger::Manual), Err(Error::Older));
    assert_eq!(checker.status().latest, None);
}

/// Une publication entre les deux lectures : un second essai, et un seul.
#[test]
fn a_mismatched_pair_is_read_again_once() {
    let (server, dir) = setup();
    let (new, signature) = signed!("0.9.0");
    server.answer(NOTICE, vec![ok(signed!("0.8.0").0), ok(new)]);
    server.answer(SIGNATURE, vec![ok(signature)]);
    let checker = server.checker(dir.path());
    assert!(
        checker
            .check(NOW, Trigger::Manual)
            .unwrap()
            .announced
            .is_some()
    );
    assert_eq!(server.count(), 4);

    server.publish((new, signed!("0.8.0").1));
    assert_eq!(checker.check(NOW, Trigger::Manual), Err(Error::Signature));
    assert_eq!(server.count(), 8);
}

#[test]
fn an_oversized_answer_is_refused_with_or_without_its_length() {
    let (server, dir) = setup();
    let checker = server.checker(dir.path());
    let big = vec![b' '; MAX_BYTES + 1];
    let mut unannounced = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
    unannounced.extend_from_slice(&vec![b' '; 1024 * 1024]);
    for answer in [ok(&big), unannounced] {
        server.answer(NOTICE, vec![answer]);
        assert_eq!(
            checker.check(NOW, Trigger::Manual),
            Err(Error::Fetch("fichier trop gros".to_owned()))
        );
    }
}

#[test]
fn redirects_stay_on_the_expected_hosts() {
    let (server, dir) = setup();
    let checker = server.checker(dir.path());
    let (notice, signature) = signed!("0.9.0");
    server.answer(SIGNATURE, vec![ok(signature)]);
    server.answer("/fichier?jeton=1", vec![ok(notice)]);
    server.answer("/etape", vec![redirect(&server.url("/fichier?jeton=1"))]);
    server.answer(NOTICE, vec![redirect(&server.url("/etape"))]);
    assert!(
        checker
            .check(NOW, Trigger::Manual)
            .unwrap()
            .announced
            .is_some()
    );

    // Un autre nom pour la même machine : il répondrait, mais il n'est pas attendu.
    let elsewhere = format!("http://localhost:{}/fichier?jeton=1", server.port);
    let count = server.count();
    server.answer(NOTICE, vec![redirect(&elsewhere)]);
    assert_eq!(
        checker.check(NOW, Trigger::Manual),
        Err(Error::Fetch("adresse inattendue".to_owned()))
    );
    assert_eq!(server.count(), count + 1);

    server.answer(NOTICE, vec![redirect(&server.url(NOTICE))]);
    assert_eq!(
        checker.check(NOW, Trigger::Manual),
        Err(Error::Fetch("trop de redirections".to_owned()))
    );
}

#[test]
fn only_https_on_github_hosts_is_accepted() {
    let policy = Policy::github();
    for url in [
        "https://github.com/Richouu/netscout/releases/latest/download/avis.json",
        "https://github.com:443/a",
        "https://release-assets.githubusercontent.com/a?b=c",
    ] {
        assert!(Target::parse(url, &policy).is_some(), "{url}");
    }
    for url in [
        "",
        "http://github.com/a",
        "HTTPS://github.com/a",
        "https://github.com",
        "https://github.com:8443/a",
        "https://github.com.example.org/a",
        "https://example.org/github.com/a",
        "https://github.com@example.org/a",
        "https://example.org\\@github.com/a",
        "https://user:pass@github.com/a",
        "https://evilgithubusercontent.com/a",
        "https://github.com/a b",
        "https://github.com/a\nb",
        "file:///etc/passwd",
    ] {
        assert!(Target::parse(url, &policy).is_none(), "{url}");
    }
}

#[test]
fn a_missing_notice_is_an_error() {
    let (server, dir) = setup();
    assert_eq!(
        server.checker(dir.path()).check(NOW, Trigger::Manual),
        Err(Error::Fetch("code HTTP 404".to_owned()))
    );
}

/// Rien d'autre que le nom du produit : ni version, ni cookie, ni référent.
#[test]
fn the_request_says_nothing_about_the_user() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    server
        .checker(dir.path())
        .check(NOW, Trigger::Manual)
        .unwrap();
    for request in server.requests.lock().unwrap().iter() {
        let mut headers: Vec<String> = request
            .lines()
            .skip(1)
            .filter(|line| !line.is_empty())
            .map(str::to_lowercase)
            .collect();
        headers.retain(|line| !line.starts_with("host: 127.0.0.1:"));
        headers.sort();
        let expected: &[&str] = if cfg!(windows) {
            &["connection: keep-alive", "user-agent: essai"]
        } else {
            &["accept: */*", "user-agent: essai"]
        };
        assert_eq!(headers, expected, "{request}");
        assert!(!request.contains("0.8.0"));
    }
}

#[test]
fn nothing_leaves_by_itself_before_the_explanation() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    let checker = server.checker(dir.path());
    assert!(!checker.due(NOW));
    assert_eq!(
        checker.check(NOW, Trigger::Daily).unwrap(),
        checker.status()
    );
    assert_eq!(server.count(), 0);
    checker.set_explained().unwrap();
    assert!(checker.due(NOW));
}

#[test]
fn at_most_one_check_a_day_even_after_a_refusal() {
    let (server, dir) = setup();
    let checker = server.checker(dir.path());
    checker.set_explained().unwrap();
    assert_eq!(
        checker.check(NOW, Trigger::Daily),
        Err(Error::Fetch("code HTTP 404".to_owned()))
    );
    assert_eq!(server.count(), 1);
    server.publish(signed!("0.9.0"));
    // Autre lancement, le même jour.
    let checker = server.checker(dir.path());
    let later = NOW + DAY_SECONDS - 1;
    assert!(!checker.due(later));
    assert_eq!(
        checker.check(later, Trigger::Daily).unwrap().announced,
        None
    );
    assert_eq!(server.count(), 1);
    // L'utilisateur, lui, peut toujours demander.
    assert!(checker.check(later, Trigger::Manual).is_ok());
    assert!(!checker.due(NOW + DAY_SECONDS));
    assert!(checker.due(later + DAY_SECONDS));
    // Horloge remise en arrière.
    assert!(checker.due(NOW - DAY_SECONDS));
}

#[test]
fn a_try_without_network_does_not_count() {
    let (server, dir) = setup();
    let mut checker = server.checker(dir.path());
    checker.base = format!("http://127.0.0.1:{}", checker.policy.ports[1]);
    checker.set_explained().unwrap();
    assert_eq!(checker.check(NOW, Trigger::Daily), Err(Error::Unreachable));
    assert!(checker.due(NOW + 1));
    assert_eq!(checker.status().checked_at, None);
}

/// Une réponse de GitHub, même suivie d'un échec, compte pour la journée.
#[test]
fn an_answer_followed_by_a_dead_end_counts() {
    let (server, dir) = setup();
    let checker = server.checker(dir.path());
    checker.set_explained().unwrap();
    let dead_end = format!("http://127.0.0.1:{}/fichier", checker.policy.ports[1]);
    server.answer(NOTICE, vec![redirect(&dead_end)]);
    assert_eq!(checker.check(NOW, Trigger::Daily), Err(Error::Unreachable));
    assert!(!checker.due(NOW + 1));
}

/// Avant, curl attendait que l'on lise son résumé, et le module que curl ait fini.
#[test]
fn an_endless_redirect_is_refused_without_blocking() {
    let (server, dir) = setup();
    let long = server.url(&format!("/{}", "a".repeat(90_000)));
    server.answer(NOTICE, vec![redirect(&long)]);
    let result = server.checker(dir.path()).check(NOW, Trigger::Manual);
    assert!(matches!(result, Err(Error::Fetch(_))), "{result:?}");
}

/// Une seule échéance pour toute la vérification, même si le serveur ne répond jamais.
#[test]
fn a_silent_server_ends_with_the_time_limit() {
    let (server, dir) = setup();
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut checker = server.checker(dir.path());
    let port = silent.local_addr().unwrap().port();
    checker.policy.ports = vec![port].leak();
    checker.base = format!("http://127.0.0.1:{port}");
    checker.time_limit = Duration::from_millis(800);
    checker.set_explained().unwrap();
    let started = std::time::Instant::now();
    let result = checker.check(NOW, Trigger::Daily);
    assert!(matches!(result, Err(Error::Fetch(_))), "{result:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!checker.due(NOW + 1));
}

/// Plusieurs fenêtres ouvertes en même temps : une seule fait la vérification du jour.
#[test]
fn several_processes_share_one_daily_check() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    server.checker(dir.path()).set_explained().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let checker = server.checker(dir.path());
            scope.spawn(move || checker.check(NOW, Trigger::Daily).unwrap());
        }
    });
    assert_eq!(server.count(), 2);
}

#[test]
fn several_processes_keep_the_highest_version() {
    let (server, dir) = setup();
    for _ in 0..20 {
        let _ = std::fs::remove_file(dir.path().join("avis.json"));
        std::thread::scope(|scope| {
            for (notice, signature) in [signed!("0.9.0"), signed!("0.10.0"), signed!("0.8.0")] {
                let checker = server.checker(dir.path());
                scope.spawn(move || {
                    let signed = checker.open(notice, signature).unwrap();
                    let _ = checker.accept(signed, NOW);
                });
            }
        });
        let latest = server.checker(dir.path()).status().latest.unwrap();
        assert_eq!(latest.version, version("0.10.0"));
    }
}

/// Une tentative rendue ne rend pas celle d'un autre processus, même faite à la même seconde.
#[test]
fn releasing_a_try_leaves_the_other_ones() {
    let (server, dir) = setup();
    let (first, second) = (server.checker(dir.path()), server.checker(dir.path()));
    first.set_explained().unwrap();
    let reserve = |checker: &Checker, trigger| checker.reserve(NOW, trigger).unwrap().0.unwrap();
    let daily = reserve(&first, Trigger::Daily);
    let manual = reserve(&second, Trigger::Manual);
    first.release(daily).unwrap();
    assert!(!first.due(NOW + 1));
    second.release(manual).unwrap();
    // Aucune des deux n'a eu de réponse : la vérification du jour reste à faire.
    assert!(first.due(NOW + 1));
}

/// Ce qui n'a pas pu être écrit rejoint le disque sans effacer le travail d'un autre processus.
#[test]
fn unsaved_results_never_erase_what_others_wrote() {
    let (server, dir) = setup();
    let first = server.checker(dir.path());
    let open =
        |checker: &Checker, (notice, signature): Signed| checker.open(notice, signature).unwrap();
    first.set_explained().unwrap();
    first.accept(open(&first, signed!("0.9.0")), NOW).unwrap();
    // La suite de ce lancement n'a pas pu être écrite.
    let mut kept = Memory::load(&first.file);
    kept.attempts = vec![Attempt::new(NOW - DAY_SECONDS, first.id)];
    *first.lock() = Some(kept);

    let second = server.checker(dir.path());
    second.reserve(NOW, Trigger::Daily).unwrap().0.unwrap();
    second.ignore(version("0.9.0")).unwrap();
    let other = server.checker_with(dir.path(), "0.8.0", key_line(OTHER_KEY));
    other
        .accept(open(&other, signed!("other-key")), NOW)
        .unwrap();

    // Le disque accepte de nouveau l'écriture.
    first.set_explained().unwrap();
    assert!(first.lock().is_none());
    assert!(!second.due(NOW + 1));
    assert_eq!(second.status().announced, None);
    assert_eq!(second.status().latest.unwrap().version, version("0.9.0"));
    assert_eq!(other.status().latest.unwrap().version, version("0.10.0"));

    // Et dans l'autre sens : une version plus haute, connue de ce seul lancement, est gardée.
    let mut kept = Memory::load(&first.file);
    let slot = kept.slot_mut(&first.slot);
    let (notice, signature) = signed!("0.10.0");
    slot.notice = Some(String::from_utf8(notice.to_vec()).unwrap());
    slot.signature = Some(String::from_utf8(signature.to_vec()).unwrap());
    *first.lock() = Some(kept);
    first.set_explained().unwrap();
    assert_eq!(second.status().latest.unwrap().version, version("0.10.0"));
}

#[test]
fn a_time_limit_never_rounds_down_to_none() {
    let mut session = Session::new(Duration::from_micros(900));
    let url = "https://github.com/a";
    let result = fetch::get(url, &Policy::github(), "essai", MAX_BYTES, &mut session);
    assert_eq!(result, Err(Error::Fetch("délai dépassé".to_owned())));
    assert!(!session.contacted);
}

/// Sans trace possible de la vérification, la limite d'une fois par jour ne tiendrait pas.
#[test]
fn an_unwritable_memory_stops_the_daily_check_only() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    let checker = server.checker(dir.path());
    checker.set_explained().unwrap();
    let mut checker = server.checker(dir.path());
    // Un dossier à la place du fichier : illisible et impossible à remplacer.
    let blocked = dir.path().join("dossier");
    std::fs::create_dir_all(blocked.join("plein")).unwrap();
    checker.file = blocked;
    assert_eq!(checker.set_explained(), Err(Error::Memory));
    assert_eq!(checker.check(NOW, Trigger::Daily), Err(Error::Memory));
    assert_eq!(server.count(), 0);
    assert!(checker.due(NOW));
    let status = checker.check(NOW, Trigger::Manual).unwrap();
    assert!(status.announced.is_some());
    assert!(!status.saved);
    // Le résultat et le plancher valent jusqu'à la fin du lancement.
    assert_eq!(checker.status(), status);
    server.publish(signed!("0.8.0"));
    assert_eq!(checker.check(NOW, Trigger::Manual), Err(Error::Older));
}

#[test]
fn an_ignored_version_stays_quiet_until_the_next_one() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    let checker = server.checker(dir.path());
    checker.check(NOW, Trigger::Manual).unwrap();
    let status = checker.ignore(version("0.9.0")).unwrap();
    assert_eq!(status.announced, None);
    assert!(status.latest.is_some());
    assert_eq!(checker.check(NOW, Trigger::Manual).unwrap().announced, None);
    server.publish(signed!("0.10.0"));
    let status = checker.check(NOW, Trigger::Manual).unwrap();
    assert_eq!(status.announced.unwrap().version, version("0.10.0"));
}

/// Le maximum retenu sous une clé ne sert pas à une autre : la version installée est le plancher.
#[test]
fn the_highest_version_belongs_to_its_key() {
    let (server, dir) = setup();
    let other = server.checker_with(dir.path(), "0.8.0", key_line(OTHER_KEY));
    server.publish(signed!("other-key"));
    other.check(NOW, Trigger::Manual).unwrap();
    assert_eq!(other.status().latest.unwrap().version, version("0.10.0"));

    let checker = server.checker(dir.path());
    assert_eq!(checker.status().latest, None);
    server.publish(signed!("0.9.0"));
    assert!(checker.check(NOW, Trigger::Manual).is_ok());
    assert_eq!(other.status().latest.unwrap().version, version("0.10.0"));
}

#[test]
fn an_erased_or_damaged_memory_starts_from_the_installed_version() {
    let (server, dir) = setup();
    server.publish(signed!("0.10.0"));
    let checker = server.checker(dir.path());
    checker.check(NOW, Trigger::Manual).unwrap();
    server.publish(signed!("0.9.0"));
    assert_eq!(checker.check(NOW, Trigger::Manual), Err(Error::Older));
    let kept = std::fs::read_to_string(&checker.file).unwrap();
    // Version retouchée à la main : la signature gardée ne correspond plus.
    std::fs::write(&checker.file, kept.replace("0.10.0", "9.10.0")).unwrap();
    assert_eq!(checker.status().latest, None);
    std::fs::write(&checker.file, "abîmé").unwrap();
    assert!(checker.check(NOW, Trigger::Manual).is_ok());
}

#[test]
fn an_installed_update_is_no_longer_announced() {
    let (server, dir) = setup();
    server.publish(signed!("0.9.0"));
    server
        .checker(dir.path())
        .check(NOW, Trigger::Manual)
        .unwrap();
    let updated = server.checker_with(dir.path(), "0.9.0", key_line(TEST_KEY));
    assert_eq!(updated.status().announced, None);
    assert!(updated.status().latest.is_some());
}

/// Garantie des versions publiées : sans vraie clé, ou avec la clé d'essai, rien n'est actif.
#[test]
fn a_program_without_a_real_key_never_checks() {
    let dir = tempfile::tempdir().unwrap();
    let active = |line: String| {
        let program = Program {
            config: line.leak(),
            installed: "0.8.0",
        };
        Checker::new(program, dir.path().join("avis.json")).is_some()
    };
    let line = |key: &str| {
        format!(
            "# essai\r\nupdate-notice product=essai channel=stable repository=a/b key={key}\r\n"
        )
    };
    for key in ["", "illisible", key_line(TEST_KEY)] {
        assert!(!active(line(key)), "{key:?}");
    }
    let real = line(DOCUMENTATION_KEY);
    assert!(active(real.clone()));
    for config in [
        String::new(),
        real.replace("channel", "canal"),
        real.replace("product=essai ", ""),
        format!("{real}{real}"),
        format!("{} de=trop", real.trim_end()),
    ] {
        assert!(!active(config.clone()), "{config}");
    }
}

#[test]
fn versions_are_three_plain_numbers() {
    assert!(version("0.10.0") > version("0.9.9"));
    assert_eq!(version("1.2.3").to_string(), "1.2.3");
    for text in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "1.2.x",
        "01.2.3",
        "+1.2.3",
        "1.2.3-rc1",
        " 1.2.3",
        "1.2.99999999999",
    ] {
        assert_eq!(Version::parse(text), None, "{text}");
    }
}

/// Vraie requête vers GitHub, par HTTPS et ses redirections : à lancer à la main.
#[test]
#[ignore = "demande internet"]
fn github_answers_through_its_redirects() {
    let url = "https://github.com/Richouu/netscout/releases/latest/download/SHA256SUMS";
    let mut session = Session::new(TIME_LIMIT);
    let body = fetch::get(url, &Policy::github(), "netscout", MAX_BYTES, &mut session).unwrap();
    assert!(String::from_utf8(body).unwrap().contains("netscout"));
}
