//! `netscout-cli debit` : test de débit entre deux PC du réseau local, dans les deux sens.

use std::net::Ipv4Addr;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use netscout_core::i18n::{pluralf, tr, trf};
use netscout_core::iface;
use netscout_core::speedtest::{self, ListenEvent};

use crate::watch::ctrl_c_token;

#[derive(Args, Debug)]
pub struct DebitArgs {
    #[command(subcommand)]
    action: DebitAction,
    #[arg(long, global = true, help = tr("Résultat en JSON"))]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum DebitAction {
    #[command(visible_alias = "receive", about = tr(
        "Attend un test (2 minutes au plus, un seul test) et affiche le code à donner"
    ))]
    Recevoir,
    #[command(visible_alias = "send", about = tr(
        "Mesure le débit vers un PC qui attend, avec son code"
    ))]
    Envoyer {
        #[arg(help = tr("Adresse IP du PC qui attend"))]
        ip: Ipv4Addr,
        #[arg(long, help = tr("Code à 6 chiffres affiché par ce PC"))]
        code: String,
    },
}

pub async fn run(args: DebitArgs) -> Result<ExitCode> {
    let result = match args.action {
        DebitAction::Envoyer { ip, code } if speedtest::is_local(ip) => {
            eprintln!(
                "{}",
                trf(
                    "Test de débit vers {} : {} s dans chaque sens…",
                    &[&ip, &speedtest::DURATION.as_secs()]
                )
            );
            speedtest::send(ip, &code).await
        }
        DebitAction::Envoyer { ip, code } => speedtest::send(ip, &code).await,
        DebitAction::Recevoir => {
            let interfaces = iface::list_interfaces();
            let address = iface::pick_active(&interfaces)
                .and_then(|interface| interface.networks.first())
                .map(|network| network.addr())
                .context(tr("Aucune interface active."))?;
            let code = speedtest::new_code();
            eprintln!(
                "{}",
                trf(
                    "En attente sur {0}, port TCP {1}. Code : {2}\nSur l'autre PC : \
                     netscout-cli debit envoyer {0} --code {2}, ou « Test de débit » dans NetScout. Arrêt \
                     après un test, après 2 minutes ou après {3} codes faux ; Ctrl+C pour \
                     arrêter.",
                    &[&address, &speedtest::PORT, &code, &speedtest::MAX_FAILURES]
                )
            );
            let (events_tx, mut events) = tokio::sync::mpsc::unbounded_channel();
            let printer = tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    match event {
                        ListenEvent::Refused { peer, left } => eprintln!(
                            "{}",
                            pluralf(
                                u64::from(left),
                                "Code faux venant de {1} ({0} essai restant).",
                                "Code faux venant de {1} ({0} essais restants).",
                                &[&peer]
                            )
                        ),
                        ListenEvent::Testing { peer } => {
                            eprintln!("{}", trf("Test en cours avec {}…", &[&peer]));
                        }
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
            eprintln!("{}", trf("Test de débit : {}", &[&error]));
            Ok(ExitCode::FAILURE)
        }
    }
}
