//! Requête par le programme `curl` du système, appelé par son chemin et sans interpréteur.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

use super::{Answer, CONNECT_TIMEOUT, TOTAL_TIMEOUT, Target, too_large};
use crate::Error;

const PROGRAMS: [&str; 2] = ["/usr/bin/curl", "/bin/curl"];
/// Codes de sortie de curl : proxy ou hôte introuvable, connexion refusée ou sans route.
const UNREACHABLE: [i32; 3] = [5, 6, 7];
const TOO_LARGE: i32 = 63;

pub(super) fn get(target: &Target, agent: &str, limit: usize) -> Result<Answer, Error> {
    let program = PROGRAMS
        .iter()
        .find(|program| Path::new(program).is_file())
        .ok_or(Error::NoClient)?;
    let failed = |reason: String| Error::Fetch(reason);
    let mut child = Command::new(program)
        // En premier : ignore les réglages personnels de curl.
        .arg("-q")
        .args(["--silent", "--globoff", "--tlsv1.2"])
        .args(["--proto", if target.secure { "=https" } else { "=http" }])
        .args(["--connect-timeout", &CONNECT_TIMEOUT.as_secs().to_string()])
        .args(["--max-time", &TOTAL_TIMEOUT.as_secs().to_string()])
        .args(["--max-filesize", &limit.to_string()])
        .args(["--user-agent", agent])
        .args(["--write-out", "%{stderr}%{http_code}\n%{redirect_url}\n"])
        .args(["--url", &target.url])
        // Bibliothèques d'un paquet autonome (AppImage) : elles ne sont pas celles de curl.
        .env_remove("LD_LIBRARY_PATH")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| failed(error.to_string()))?;

    let mut body = Vec::new();
    let mut summary = String::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let read = child
        .stdout
        .take()
        .map_or(Ok(0), |stdout| stdout.take(cap).read_to_end(&mut body));
    let oversized = body.len() > limit;
    if oversized || read.is_err() {
        let _ = child.kill();
    } else if let Some(stderr) = child.stderr.take() {
        let _ = stderr.take(16 * 1024).read_to_string(&mut summary);
    }
    let status = child.wait().map_err(|error| failed(error.to_string()))?;
    if oversized {
        return Err(too_large());
    }
    read.map_err(|error| failed(error.to_string()))?;
    match status.code() {
        Some(0) => {}
        Some(TOO_LARGE) => return Err(too_large()),
        Some(code) if UNREACHABLE.contains(&code) => return Err(Error::Unreachable),
        Some(code) => return Err(failed(format!("curl {code}"))),
        None => return Err(failed("curl interrompu".to_owned())),
    }
    let mut lines = summary.lines();
    Ok(Answer {
        status: lines
            .next()
            .and_then(|line| line.parse().ok())
            .ok_or_else(|| failed("réponse de curl illisible".to_owned()))?,
        location: lines
            .next()
            .filter(|line| !line.is_empty())
            .map(str::to_owned),
        body,
    })
}
