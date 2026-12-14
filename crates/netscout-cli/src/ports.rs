//! `netscout-cli ports` : scan de ports à la demande sur un seul appareil.

use std::io::{IsTerminal, Write};
use std::net::Ipv4Addr;
use std::process::ExitCode;

use anyhow::Result;
use clap::Args;
use netscout_core::i18n::{plural, pluralf, tr, trf};
use netscout_core::iface;
use netscout_core::portscan::{self, PortEvent};
use tokio::sync::mpsc;

use crate::watch::ctrl_c_token;

#[derive(Args, Debug)]
pub struct PortsArgs {
    #[arg(help = tr("Adresse IP d'un seul appareil (jamais une plage)"))]
    ip: Ipv4Addr,
    #[arg(long, default_value = portscan::DEFAULT_PORTS, help = tr(
        "Ports à essayer : 1-1024, ou une liste comme « 3389, 8080-8090 »"
    ))]
    ports: String,
    #[arg(long, help = tr("Résultat en JSON"))]
    json: bool,
    #[arg(long, help = tr(
        "Accepte une adresse hors du réseau local (seulement sur un réseau sous votre \
         responsabilité). 0.0.0.0, la diffusion et la multidiffusion restent refusées"
    ))]
    outside_lan: bool,
}

pub async fn run(args: PortsArgs) -> Result<ExitCode> {
    let networks: Vec<_> = iface::list_interfaces()
        .into_iter()
        .flat_map(|interface| interface.networks)
        .collect();
    portscan::check_target(args.ip, &networks, args.outside_lan).map_err(anyhow::Error::msg)?;
    let ports = portscan::parse_ports(&args.ports).map_err(anyhow::Error::msg)?;
    let cancel = ctrl_c_token();
    eprintln!("{}", portscan::warning());
    eprintln!(
        "{}",
        pluralf(
            ports.len() as u64,
            "Scan de {} port sur {} (connexions TCP, {} à la fois). Ctrl+C pour arrêter.",
            "Scan de {} ports sur {} (connexions TCP, {} à la fois). Ctrl+C pour arrêter.",
            &[&args.ip, &portscan::CONCURRENCY]
        )
    );
    let show_progress = std::io::stderr().is_terminal();
    let (events_tx, mut events) = mpsc::channel(256);
    let tried = ports.len();
    let scan = tokio::spawn(async move {
        portscan::scan(
            args.ip,
            &ports,
            portscan::TIMEOUT,
            portscan::CONCURRENCY,
            events_tx,
            cancel,
        )
        .await
    });
    while let Some(event) = events.recv().await {
        match event {
            PortEvent::Open(port) if !args.json => {
                if show_progress {
                    eprint!("\r\x1b[K");
                }
                println!("{}  {}", tr("ouvert"), port.label());
            }
            PortEvent::Progress { done, total } if show_progress => {
                eprint!("\r{done}/{total}");
                let _ = std::io::stderr().flush();
            }
            _ => {}
        }
    }
    if show_progress {
        eprintln!();
    }
    let (open, complete) = scan.await?;
    if args.json {
        let document = serde_json::json!({
            "ip": args.ip,
            "ports_tried": tried,
            "complete": complete,
            "open": open,
        });
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        println!(
            "{}{}",
            trf(
                "{} sur {}",
                &[
                    &plural(open.len() as u64, "{} port ouvert", "{} ports ouverts"),
                    &plural(tried as u64, "{} port essayé", "{} ports essayés"),
                ]
            ),
            if complete { "" } else { tr(" (interrompu)") }
        );
    }
    Ok(if complete {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(crate::EXIT_INTERRUPTED)
    })
}
