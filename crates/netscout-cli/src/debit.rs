//! `netscout-cli debit` : test de débit entre deux PC du réseau local, dans les deux sens.

use std::net::Ipv4Addr;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use netscout_core::iface;
use netscout_core::speedtest::{self, ListenEvent};

use crate::watch::ctrl_c_token;

#[derive(Args, Debug)]
pub struct DebitArgs {
    #[command(subcommand)]
    action: DebitAction,
    /// Résultat en JSON
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum DebitAction {
    /// Attend un test (2 minutes au plus, un seul test) et affiche le code à donner
    Recevoir,
    /// Mesure le débit vers un PC qui attend, avec son code
    Envoyer {
        /// Adresse IP du PC qui attend
        ip: Ipv4Addr,
        /// Code à 6 chiffres affiché par ce PC
        #[arg(long)]
        code: String,
    },
}

pub async fn run(args: DebitArgs) -> Result<ExitCode> {
    let result = match args.action {
        DebitAction::Envoyer { ip, code } if speedtest::is_local(ip) => {
            eprintln!(
                "Test de débit vers {ip} : {} s dans chaque sens…",
                speedtest::DURATION.as_secs()
            );
            speedtest::send(ip, &code).await
        }
        DebitAction::Envoyer { ip, code } => speedtest::send(ip, &code).await,
        DebitAction::Recevoir => {
            let interfaces = iface::list_interfaces();
            let address = iface::pick_active(&interfaces)
                .and_then(|interface| interface.networks.first())
                .map(|network| network.addr())
                .context("Aucune interface active.")?;
            let code = speedtest::new_code();
            eprintln!(
                "En attente sur {address}, port TCP {}. Code : {code}\nSur l'autre PC : \
                 netscout-cli debit envoyer {address} --code {code}, ou Outils › Test de débit. \
                 Arrêt après un test, après 2 minutes ou après {} codes faux ; Ctrl+C pour \
                 arrêter.",
                speedtest::PORT,
                speedtest::MAX_FAILURES
            );
            let (events_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
            let printer = tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    match event {
                        ListenEvent::Refused { peer, left } => {
                            eprintln!("Code faux venant de {peer} ({left} essai(s) restant(s)).");
                        }
                        ListenEvent::Testing { peer } => eprintln!("Test en cours avec {peer}…"),
                    }
                }
            });
            let result = speedtest::listen(address, &code, events_tx, ctrl_c_token()).await;
            let _ = printer.await;
            result
        }
    };
    match result {
        Ok(result) => {
            if args.json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("{}", result.summary());
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            eprintln!("Test de débit : {error}");
            Ok(ExitCode::FAILURE)
        }
    }
}
