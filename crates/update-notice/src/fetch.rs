//! Lecture bornée d'un petit fichier : HTTPS seulement, redirections suivies une à une et
//! limitées aux hôtes de GitHub, taille et délai limités, sans cookie, compte ni jeton.

#[cfg(not(windows))]
#[path = "fetch/curl.rs"]
mod system;
#[cfg(windows)]
#[path = "fetch/winhttp.rs"]
mod system;

use std::time::{Duration, Instant};

use crate::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// GitHub en fait deux : vers la version exacte, puis vers le serveur de fichiers.
const MAX_REDIRECTS: usize = 4;

/// Adresses acceptées, pour la première requête comme pour chaque redirection.
#[derive(Debug)]
pub(crate) struct Policy {
    pub(crate) secure: bool,
    pub(crate) ports: &'static [u16],
    pub(crate) host: fn(&str) -> bool,
}

impl Policy {
    pub(crate) fn github() -> Self {
        Self {
            secure: true,
            ports: &[443],
            host: |host| host == "github.com" || host.ends_with(".githubusercontent.com"),
        }
    }
}

/// Adresse contrôlée, prête pour la requête.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    url: String,
    secure: bool,
    host: String,
    port: u16,
    /// Chemin et paramètres, avec la barre du début.
    path: String,
}

impl Target {
    pub(crate) fn parse(url: &str, policy: &Policy) -> Option<Self> {
        let scheme = if policy.secure { "https://" } else { "http://" };
        let rest = url.strip_prefix(scheme)?;
        if !rest.bytes().all(|byte| byte.is_ascii_graphic()) || rest.contains(['\\', '#']) {
            return None;
        }
        let (authority, path) = rest.split_at(rest.find('/')?);
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (authority, if policy.secure { 443 } else { 80 }),
        };
        let plain = host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
        (plain && policy.ports.contains(&port) && (policy.host)(host)).then(|| Self {
            url: url.to_owned(),
            secure: policy.secure,
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        })
    }
}

/// Une vérification entière : son échéance, et si un serveur a répondu.
#[derive(Debug)]
pub(crate) struct Session {
    deadline: Instant,
    pub(crate) contacted: bool,
}

impl Session {
    pub(crate) fn new(limit: Duration) -> Self {
        Self {
            deadline: Instant::now() + limit,
            contacted: false,
        }
    }

    fn remaining(&self) -> Result<Duration, Error> {
        remaining(self.deadline)
    }
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    // Une milliseconde au moins : arrondi à zéro, un délai voudrait dire sans limite.
    if left < Duration::from_millis(1) {
        Err(Error::Fetch("délai dépassé".to_owned()))
    } else {
        Ok(left)
    }
}

/// Réponse à une seule requête, sans suivre de redirection.
struct Answer {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

/// Contenu de `url`, de `limit` octets au plus. `agent` est le seul nom envoyé.
pub(crate) fn get(
    url: &str,
    policy: &Policy,
    agent: &str,
    limit: usize,
    session: &mut Session,
) -> Result<Vec<u8>, Error> {
    let refused = || Error::Fetch("adresse inattendue".to_owned());
    let mut target = Target::parse(url, policy).ok_or_else(refused)?;
    for _ in 0..=MAX_REDIRECTS {
        session.remaining()?;
        let answer = system::get(&target, agent, limit, session.deadline);
        // Dans le doute (délai, réponse coupée), le serveur a été joint.
        session.contacted |= !matches!(answer, Err(Error::Unreachable | Error::NoClient));
        let answer = answer?;
        match answer.status {
            200 => return Ok(answer.body),
            301 | 302 | 303 | 307 | 308 => {
                let location = answer.location.unwrap_or_default();
                target = Target::parse(&location, policy).ok_or_else(refused)?;
            }
            status => return Err(Error::Fetch(format!("code HTTP {status}"))),
        }
    }
    Err(Error::Fetch("trop de redirections".to_owned()))
}

fn too_large() -> Error {
    Error::Fetch("fichier trop gros".to_owned())
}

fn long_redirect() -> Error {
    Error::Fetch("redirection trop longue".to_owned())
}
