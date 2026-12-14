//! `netscout-cli shares` : partages disque de serveurs SMB, sans identifiants ;
//! `netscout-cli scandisk` : ouvre un partage dans ScanDisk.

use std::net::Ipv4Addr;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::Args;
use netscout_core::actions::Missing;
use netscout_core::i18n::{tr, trf};
use netscout_core::scandisk;
use netscout_core::smb::{self, ShareLister};
use netscout_core::tools::Toolbox;

#[derive(Args, Debug)]
pub struct SharesArgs {
    #[arg(required = true, help = tr("Adresses IP des serveurs"))]
    ips: Vec<Ipv4Addr>,
    #[arg(long, help = tr("Résultat en JSON"))]
    json: bool,
}

#[derive(Args, Debug)]
pub struct ScanDiskArgs {
    #[arg(help = tr("Adresse IP du serveur"))]
    ip: Ipv4Addr,
    #[arg(help = tr("Nom du partage"))]
    share: String,
}

pub async fn shares(args: SharesArgs) -> Result<ExitCode> {
    let Some(lister) = ShareLister::detect(&Toolbox::detect()) else {
        bail!(trf(
            "Programme manquant : installez {}.",
            &[&Missing::Smbclient.packages()]
        ));
    };
    let inventory = smb::inventory(&lister, &args.ips).await;
    if args.json {
        let servers: Vec<_> = inventory
            .iter()
            .map(|(ip, result)| match result {
                Ok(shares) => serde_json::json!({
                    "ip": ip,
                    "shares": shares
                        .iter()
                        .map(|share| serde_json::json!({
                            "name": share.name,
                            "comment": share.comment,
                            "path": scandisk::unc(*ip, &share.name),
                        }))
                        .collect::<Vec<_>>(),
                }),
                Err(error) => serde_json::json!({ "ip": ip, "error": error.to_string() }),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&servers)?);
    } else {
        for (ip, result) in &inventory {
            match result {
                Ok(shares) if shares.is_empty() => {
                    println!("{}", trf("{} : aucun partage disque visible", &[ip]));
                }
                Ok(shares) => {
                    for share in shares {
                        println!("\\\\{ip}\\{}\t{}", share.name, share.comment);
                    }
                }
                Err(error) => println!("{}", trf("{} : {}", &[ip, error])),
            }
        }
    }
    Ok(if inventory.iter().all(|(_, result)| result.is_ok()) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

pub async fn scandisk(args: ScanDiskArgs) -> Result<ExitCode> {
    match scandisk::analyse(args.ip, &args.share).await {
        Ok(target) => {
            println!("{}", trf("ScanDisk analyse {}.", &[&target.display()]));
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            eprintln!("{}", trf("Erreur : {}", &[&error]));
            Ok(ExitCode::FAILURE)
        }
    }
}
