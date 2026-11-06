//! Outils de diagnostic qui tournent jusqu'à annulation : ping continu et traceroute.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::icmp::IcmpClient;
use crate::names;

const PING_INTERVAL: Duration = Duration::from_secs(1);
const PING_TIMEOUT: Duration = Duration::from_secs(1);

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
    let client = match IcmpClient::new() {
        Ok(client) => client,
        Err(error) => {
            let _ = lines.send(MonitorLine::Failed(error.to_string())).await;
            return;
        }
    };
    let mut ticks = tokio::time::interval(PING_INTERVAL);
    for sequence in 0..=u16::MAX {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticks.tick() => {}
        }
        let reply = tokio::select! {
            () = cancel.cancelled() => return,
            reply = client.echo(ip, sequence, PING_TIMEOUT) => reply,
        };
        let line = match reply {
            Ok(rtt) => MonitorLine::Ping { sequence, rtt },
            Err(error) => MonitorLine::Failed(error.to_string()),
        };
        let failed = matches!(line, MonitorLine::Failed(_));
        if lines.send(line).await.is_err() || failed {
            return;
        }
    }
}

/// Sauts au plus, comme `tracert`.
#[cfg(windows)]
const MAX_HOPS: u8 = 30;

/// Traceroute fait par NetScout sous Windows : un écho par durée de vie croissante, plutôt que
/// la sortie de `tracert`, dont la langue et l'encodage changent selon le système.
#[cfg(windows)]
pub async fn traceroute_native(
    ip: Ipv4Addr,
    lines: mpsc::Sender<MonitorLine>,
    cancel: CancellationToken,
) {
    use crate::icmp::Hop;

    let client = match IcmpClient::new() {
        Ok(client) => client,
        Err(error) => {
            let _ = lines.send(MonitorLine::Failed(error.to_string())).await;
            return;
        }
    };
    if lines
        .send(MonitorLine::Text(format!(
            "Itinéraire vers {ip}, {MAX_HOPS} sauts au plus"
        )))
        .await
        .is_err()
    {
        return;
    }
    for ttl in 1..=MAX_HOPS {
        let hop = tokio::select! {
            () = cancel.cancelled() => return,
            hop = client.hop(ip, ttl, PING_TIMEOUT) => hop,
        };
        let (line, reached) = match hop {
            Ok(Hop::Reached(from, rtt)) => (hop_line(ttl, Some((from, rtt))), true),
            Ok(Hop::Router(from, rtt)) => (hop_line(ttl, Some((from, rtt))), false),
            Ok(Hop::Silent) => (hop_line(ttl, None), false),
            Err(error) => (MonitorLine::Failed(error.to_string()), true),
        };
        if lines.send(line).await.is_err() || reached {
            return;
        }
    }
}

#[cfg(windows)]
fn hop_line(ttl: u8, answer: Option<(Ipv4Addr, Duration)>) -> MonitorLine {
    MonitorLine::Text(match answer {
        Some((from, rtt)) => {
            let millis = format!("{:.1}", rtt.as_secs_f64() * 1000.0).replace('.', ",");
            format!("{ttl:>2}  {from:<15}  {millis} ms")
        }
        None => format!("{ttl:>2}  *"),
    })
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

    // Commandes Linux (terminal, `ssh`, `/bin/echo`) ; Windows a les siennes.
    #[cfg(unix)]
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
