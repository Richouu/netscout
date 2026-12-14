//! `netscout-cli monitor` : diagnostic d'un appareil, sonde après sonde.

use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;
use netscout_core::diagnose::{
    self, DiagnoseConfig, Method, OutageChange, Sample, Summary, SystemPinger, format_clock,
    format_length, format_ms, format_seconds,
};
use netscout_core::i18n::{plural, pluralf, tr, trf};
use netscout_core::scanner::DEFAULT_TCP_PORTS;
use netscout_core::watch::parse_duration;
use tokio::sync::mpsc;

use crate::watch::ctrl_c_token;

#[derive(Args, Debug)]
pub struct MonitorArgs {
    #[arg(help = tr("Adresse IP de l'appareil"))]
    ip: Ipv4Addr,
    #[arg(
        long,
        default_value = "1s",
        value_parser = diagnose::parse_interval,
        help = tr("Intervalle entre deux sondes, de 0,5 à 10 s (1s, 500ms, 2,5s)")
    )]
    interval: Duration,
    #[arg(long, value_parser = parse_duration, help = tr(
        "Durée du diagnostic (30s, 10m, 1h) ; sans elle, jusqu'à Ctrl+C"
    ))]
    duration: Option<Duration>,
    #[arg(long, help = tr("Enregistre toutes les sondes dans ce fichier CSV à la fin"))]
    csv: Option<PathBuf>,
    #[arg(long, help = tr("Une ligne JSON par sonde, puis le bilan en JSON"))]
    json: bool,
    #[arg(long, value_delimiter = ',', help = tr(
        "Ports TCP essayés si l'appareil ignore le ping (par défaut ceux du scan)"
    ))]
    ports: Vec<u16>,
}

pub async fn run(args: MonitorArgs) -> Result<ExitCode> {
    let cancel = ctrl_c_token();
    if let Some(duration) = args.duration {
        let cancel = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            cancel.cancel();
        });
    }
    let stop = if args.duration.is_some() {
        tr("Ctrl+C pour arrêter avant la fin.")
    } else {
        tr("Ctrl+C pour arrêter.")
    };
    eprintln!(
        "{}",
        trf(
            "Diagnostic de {} : une sonde toutes les {} (ICMP, repli TCP si l'appareil ignore le \
             ping). {}",
            &[&args.ip, &format_seconds(args.interval), &stop]
        )
    );
    let config = DiagnoseConfig {
        ip: args.ip,
        interval: args.interval,
        tcp_ports: if args.ports.is_empty() {
            DEFAULT_TCP_PORTS.to_vec()
        } else {
            args.ports.clone()
        },
    };
    let (samples_tx, mut samples_rx) = mpsc::channel(64);
    let task = tokio::spawn(diagnose::run(
        config,
        SystemPinger::new(),
        samples_tx,
        cancel,
    ));
    let live = !args.json && std::io::stderr().is_terminal();
    let mut summary = Summary::default();
    let mut kept = Vec::new();
    let mut method = Method::Icmp;
    while let Some(sample) = samples_rx.recv().await {
        let change = summary.record(&sample);
        if args.json {
            println!("{}", sample_json(&sample));
        } else {
            if live {
                eprint!("\r\x1b[K");
            }
            if sample.method != method {
                let why = match sample.method {
                    Method::Icmp => trf(
                        "l'appareil répond au ping : sondes en {}",
                        &[&sample.method],
                    ),
                    Method::Tcp(_) => trf(
                        "l'appareil ignore le ping : sondes en {}",
                        &[&sample.method],
                    ),
                };
                println!("{}  {why}", format_clock(sample.at_ms));
                method = sample.method;
            }
            print_change(change);
            if live {
                eprint!("  {}", status(&summary, &sample));
                let _ = std::io::stderr().flush();
            }
        }
        if args.csv.is_some() {
            kept.push(sample);
        }
    }
    task.await.context(tr("arrêt anormal du diagnostic"))?;
    if live {
        eprintln!("\r\x1b[K");
    }
    print_summary(&summary, args.json);
    if let Some(path) = &args.csv {
        let csv = diagnose::samples_csv(&kept).context(tr("CSV des sondes"))?;
        std::fs::write(path, csv)
            .with_context(|| trf("impossible d'écrire {}", &[&path.display()]))?;
        eprintln!(
            "{}",
            pluralf(
                kept.len() as u64,
                "{} sonde enregistrée dans {}",
                "{} sondes enregistrées dans {}",
                &[&path.display()]
            )
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn sample_json(sample: &Sample) -> serde_json::Value {
    serde_json::json!({
        "at_ms": sample.at_ms,
        "sequence": sample.sequence,
        "method": sample.method.to_string(),
        "rtt_ms": sample.rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
    })
}

fn print_change(change: Option<OutageChange>) {
    match change {
        Some(OutageChange::Started(outage)) => println!(
            "{}  {}",
            format_clock(outage.start_ms),
            tr("coupure : plus de réponse")
        ),
        Some(OutageChange::Ended(outage)) => println!(
            "{}  {}",
            format_clock(outage.end_ms.unwrap_or(outage.start_ms)),
            pluralf(
                u64::from(outage.lost),
                "de retour après {1} ({0} sonde perdue)",
                "de retour après {1} ({0} sondes perdues)",
                &[&format_length(outage.duration(0))]
            )
        ),
        None => {}
    }
}

/// Ligne d'état, réécrite à chaque sonde dans un terminal.
fn status(summary: &Summary, sample: &Sample) -> String {
    let last = sample.rtt.map_or_else(
        || tr("perdue").to_owned(),
        |rtt| format!("{} ms", format_ms(rtt)),
    );
    format!(
        "{}, {}, {}",
        plural(summary.sent, "{} sonde", "{} sondes"),
        plural(summary.sent - summary.answered, "{} perdue", "{} perdues"),
        trf("dernière : {}", &[&last])
    )
}

fn print_summary(summary: &Summary, json: bool) {
    let now_ms = netscout_core::history::now_millis();
    if json {
        let outages: Vec<serde_json::Value> = summary
            .outages
            .iter()
            .map(|outage| {
                serde_json::json!({
                    "start_ms": outage.start_ms,
                    "end_ms": outage.end_ms,
                    "duration_ms": u64::try_from(outage.duration(now_ms).as_millis()).unwrap_or(u64::MAX),
                    "lost": outage.lost,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({ "summary": {
                "sent": summary.sent,
                "answered": summary.answered,
                "availability_percent": summary.availability(),
                "rtt_min_ms": summary.rtt_min.map(|rtt| rtt.as_secs_f64() * 1000.0),
                "rtt_avg_ms": summary.rtt_average().map(|rtt| rtt.as_secs_f64() * 1000.0),
                "rtt_max_ms": summary.rtt_max.map(|rtt| rtt.as_secs_f64() * 1000.0),
                "outages": outages,
            } })
        );
        return;
    }
    println!("{}", trf("Bilan : {}", &[&summary.describe()]));
    for outage in &summary.outages {
        let ongoing = if outage.end_ms.is_none() {
            tr(" (en cours)")
        } else {
            ""
        };
        println!(
            "  {}",
            pluralf(
                u64::from(outage.lost),
                "coupure à {1} : {2}{3}, {0} sonde perdue",
                "coupure à {1} : {2}{3}, {0} sondes perdues",
                &[
                    &format_clock(outage.start_ms),
                    &format_length(outage.duration(now_ms)),
                    &ongoing,
                ]
            )
        );
    }
}
