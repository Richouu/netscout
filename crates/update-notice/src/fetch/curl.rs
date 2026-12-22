//! Requête par le programme `curl` du système, appelé par son chemin et sans interpréteur.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::{Answer, CONNECT_TIMEOUT, Target, long_redirect, remaining, too_large};
use crate::Error;

const PROGRAMS: [&str; 2] = ["/usr/bin/curl", "/bin/curl"];
/// Codes de sortie de curl : proxy ou hôte introuvable, connexion refusée ou sans route.
const UNREACHABLE: [i32; 3] = [5, 6, 7];
const TOO_LARGE: i32 = 63;
/// Code HTTP et adresse de redirection écrits par curl, en octets.
const MAX_SUMMARY: u64 = 8 * 1024;

pub(super) fn get(
    target: &Target,
    agent: &str,
    limit: usize,
    deadline: Instant,
) -> Result<Answer, Error> {
    let program = PROGRAMS
        .iter()
        .find(|program| Path::new(program).is_file())
        .ok_or(Error::NoClient)?;
    let failed = |reason: String| Error::Fetch(reason);
    let seconds = |duration: std::time::Duration| format!("{:.3}", duration.as_secs_f64());
    let left = remaining(deadline)?;
    let mut child = Command::new(program)
        // En premier : ignore les réglages personnels de curl.
        .arg("-q")
        .args(["--silent", "--globoff", "--tlsv1.2"])
        .args(["--proto", if target.secure { "=https" } else { "=http" }])
        .args(["--connect-timeout", &seconds(CONNECT_TIMEOUT.min(left))])
        .args(["--max-time", &seconds(left)])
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

    // Lu en même temps que la réponse, et jusqu'au bout : un tube plein bloquerait curl.
    let stderr = child.stderr.take();
    let summary = std::thread::spawn(move || {
        let mut text = Vec::new();
        if let Some(mut stderr) = stderr {
            let _ = stderr.by_ref().take(MAX_SUMMARY + 1).read_to_end(&mut text);
            let _ = io::copy(&mut stderr, &mut io::sink());
        }
        text
    });
    let mut body = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let read = child
        .stdout
        .take()
        .map_or(Ok(0), |stdout| stdout.take(cap).read_to_end(&mut body));
    let oversized = body.len() > limit;
    if oversized || read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|error| failed(error.to_string()))?;
    let summary = summary.join().unwrap_or_default();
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
    if summary.len() as u64 > MAX_SUMMARY {
        return Err(long_redirect());
    }
    let summary = String::from_utf8_lossy(&summary);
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
