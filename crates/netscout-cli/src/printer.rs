//! `netscout-cli printer` : encre ou toner et compteur de pages d'une imprimante, par SNMP.

use std::net::Ipv4Addr;
use std::process::ExitCode;

use anyhow::Result;
use clap::Args;
use netscout_core::i18n::{tr, trf};
use netscout_core::settings::{self, DEFAULT_SNMP_COMMUNITY};
use netscout_core::snmp;

#[derive(Args, Debug)]
pub struct PrinterArgs {
    #[arg(help = tr("Adresse IP de l'imprimante"))]
    ip: Ipv4Addr,
    #[arg(long, default_value = DEFAULT_SNMP_COMMUNITY, help = tr("Communauté SNMP (lecture seule)"))]
    community: String,
    #[arg(long, help = tr("Résultat en JSON"))]
    json: bool,
}

pub async fn run(args: PrinterArgs) -> Result<ExitCode> {
    let community = settings::parse_community(&args.community)?;
    let result = snmp::read(args.ip, &community).await;
    if args.json {
        let document = match &result {
            Ok(report) => serde_json::json!({ "ip": args.ip, "printer": report }),
            Err(error) => serde_json::json!({ "ip": args.ip, "error": error }),
        };
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        match &result {
            Ok(report) => {
                for line in report.lines() {
                    println!("{line}");
                }
            }
            Err(error) => println!(
                "{}",
                trf("Encre et compteur de {} : {}", &[&args.ip, &error])
            ),
        }
    }
    Ok(if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
