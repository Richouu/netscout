//! Outils de diagnostic qui tournent jusqu'à annulation : ping continu et traceroute.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use surge_ping::{Client, Config, ICMP, PingIdentifier, PingSequence, SurgeError};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::names;

const PING_INTERVAL: Duration = Duration::from_secs(1);
const PING_TIMEOUT: Duration = Duration::from_secs(1);
const PING_PAYLOAD: [u8; 56] = [0; 56];

/// Une ligne de sortie d'un outil.
#[derive(Clone, Debug, PartialEq)]
pub enum MonitorLine {
    /// Réponse au ping de numéro `sequence`, ou `None` si le délai est dépassé.
    Ping {
        sequence: u16,
        rtt: Option<Duration>,
    },
    /// Ligne brute d'un programme externe, nettoyée.
    Text(String),
    /// L'outil s'est arrêté sur une erreur.
    Failed(String),
}

/// Pingue `ip` chaque seconde jusqu'à `cancel` ou fermeture du récepteur.
pub async fn ping(ip: Ipv4Addr, lines: mpsc::Sender<MonitorLine>, cancel: CancellationToken) {
    let config = Config::builder().kind(ICMP::V4).build();
    let client = match Client::new(&config) {
        Ok(client) => client,
        Err(error) => {
            let _ = lines
                .send(MonitorLine::Failed(format!(
                    "ping ICMP indisponible ({error}) : voir net.ipv4.ping_group_range"
                )))
                .await;
            return;
        }
    };
    let mut pinger = client
        .pinger(IpAddr::V4(ip), PingIdentifier(std::process::id() as u16))
        .await;
    pinger.timeout(PING_TIMEOUT);
    let mut ticks = tokio::time::interval(PING_INTERVAL);
    for sequence in 0..=u16::MAX {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticks.tick() => {}
        }
        let reply = tokio::select! {
            () = cancel.cancelled() => return,
            reply = pinger.ping(PingSequence(sequence), &PING_PAYLOAD) => reply,
        };
        let line = match reply {
            Ok((_, rtt)) => MonitorLine::Ping {
                sequence,
                rtt: Some(rtt),
            },
            Err(SurgeError::Timeout { .. }) => MonitorLine::Ping {
                sequence,
                rtt: None,
            },
            Err(error) => MonitorLine::Failed(error.to_string()),
        };
        let failed = matches!(line, MonitorLine::Failed(_));
        if lines.send(line).await.is_err() || failed {
            return;
        }
    }
}

/// Lance `traceroute` (ou `tracepath`) et transmet sa sortie ligne à ligne.
/// Annuler tue le programme.
pub async fn traceroute(
    program: &Path,
    ip: Ipv4Addr,
    lines: mpsc::Sender<MonitorLine>,
    cancel: CancellationToken,
) {
    let is_tracepath = program.file_name().is_some_and(|name| name == "tracepath");
    let mut command = tokio::process::Command::new(program);
    if is_tracepath {
        command.arg("-n");
    } else {
        command.args(["-n", "-q", "1", "-w", "2"]);
    }
    command
        .arg(ip.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = lines
                .send(MonitorLine::Failed(format!(
                    "impossible de lancer {} : {error}",
                    program.display()
                )))
                .await;
            return;
        }
    };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return;
    };
    let mut stdout = BufReader::new(stdout).lines();
    let mut stderr = BufReader::new(stderr).lines();
    let mut stdout_open = true;
    let mut stderr_open = true;
    while stdout_open || stderr_open {
        let line = tokio::select! {
            () = cancel.cancelled() => return,
            line = stdout.next_line(), if stdout_open => line.ok().flatten().or_else(|| {
                stdout_open = false;
                None
            }),
            line = stderr.next_line(), if stderr_open => line.ok().flatten().or_else(|| {
                stderr_open = false;
                None
            }),
        };
        if let Some(text) = line.as_deref().and_then(names::clean)
            && lines.send(MonitorLine::Text(text)).await.is_err()
        {
            return;
        }
    }
    let status = tokio::select! {
        () = cancel.cancelled() => return,
        status = child.wait() => status,
    };
    match status {
        Ok(status) if !status.success() => {
            let _ = lines
                .send(MonitorLine::Failed(format!("arrêt anormal ({status})")))
                .await;
        }
        Ok(_) => {}
        Err(error) => {
            let _ = lines.send(MonitorLine::Failed(error.to_string())).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn traceroute_streams_program_output() {
        // `echo` remplace traceroute : il avale `-n` et renvoie le reste de ses arguments.
        let (tx, mut rx) = mpsc::channel(8);
        traceroute(
            Path::new("/bin/echo"),
            Ipv4Addr::new(10, 0, 0, 1),
            tx,
            CancellationToken::new(),
        )
        .await;
        assert_eq!(
            rx.recv().await,
            Some(MonitorLine::Text("-q 1 -w 2 10.0.0.1".into()))
        );
        assert_eq!(rx.recv().await, None);
    }

    #[tokio::test]
    async fn traceroute_reports_spawn_failure() {
        let (tx, mut rx) = mpsc::channel(8);
        traceroute(
            Path::new("/nonexistent/traceroute"),
            Ipv4Addr::LOCALHOST,
            tx,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(rx.recv().await, Some(MonitorLine::Failed(_))));
    }

    #[tokio::test]
    async fn cancelled_ping_stops() {
        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let task = tokio::spawn(ping(Ipv4Addr::LOCALHOST, tx, cancel.clone()));
        // Selon `ping_group_range`, une réponse ou une erreur arrive : dans les deux cas l'outil parle.
        let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap();
        assert!(first.is_some());
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
    }
}
