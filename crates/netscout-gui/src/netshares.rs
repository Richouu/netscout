//! Scan › Partages du réseau… : partages disque de tous les serveurs SMB du scan, à ouvrir ou à
//! analyser avec ScanDisk (aussi depuis les partages de la fiche d'un appareil).

use std::net::Ipv4Addr;
use std::rc::Rc;

use netscout_core::actions::{self, Missing};
use netscout_core::host::{HostRecord, HostStatus};
use netscout_core::i18n::{plural, tr, trf};
use netscout_core::services::ServiceKind;
use netscout_core::smb::{Share, ShareLister, SmbError};
use slint::{ModelRc, VecModel};

use crate::app::{UiState, capitalize};
use crate::engine;
use crate::ui::{AppWindow, NetShareRow};

/// Ouvre le dialogue et interroge les serveurs SMB en ligne, sans identifiants.
pub fn show(window: &AppWindow, state: &UiState) {
    let servers: Vec<Ipv4Addr> = state
        .table
        .scanned_records()
        .filter(|record| record.status == HostStatus::Online && is_smb(record))
        .map(|record| record.ip)
        .collect();
    set_rows(window, Vec::new(), String::new());
    window.set_net_shares_status("".into());
    window.set_net_shares_open(true);
    let summary = if servers.is_empty() {
        tr("Aucun serveur de fichiers (SMB) dans ce scan.").to_owned()
    } else if let Some(lister) = ShareLister::detect(&state.details.tools) {
        let summary = plural(
            servers.len() as u64,
            "Recherche des partages sur {} serveur…",
            "Recherche des partages sur {} serveurs…",
        );
        engine::spawn_net_shares(&state.handle, lister, servers, state.ui_tx.clone());
        summary
    } else {
        trf(
            "Programme manquant : installez {}.",
            &[&Missing::Smbclient.packages()],
        )
    };
    window.set_net_shares_summary(summary.into());
}

fn is_smb(record: &HostRecord) -> bool {
    record
        .services
        .iter()
        .any(|service| service.kind == Some(ServiceKind::Smb))
}

/// Inventaire reçu : un titre par serveur, puis ses partages ; le tableau à copier.
pub fn listed(
    window: &AppWindow,
    state: &UiState,
    inventory: Vec<(Ipv4Addr, Result<Vec<Share>, SmbError>)>,
) {
    let mut rows = Vec::new();
    let mut table = vec![tr("Serveur\tNom\tPartage\tCommentaire").to_owned()];
    let mut shares_total = 0u64;
    for (ip, result) in &inventory {
        let name = server_name(state, *ip);
        let title = if name.is_empty() {
            ip.to_string()
        } else {
            format!("{ip} — {name}")
        };
        let detail = match result {
            Ok(shares) if shares.is_empty() => tr("Aucun partage disque visible.").to_owned(),
            Ok(_) => String::new(),
            Err(error @ (SmbError::AccessDenied | SmbError::LogonFailure)) => trf(
                "{}. Ouvrez sa fiche, bouton « Lister les partages », pour vous connecter.",
                &[&capitalize(&error.to_string())],
            ),
            Err(error) => capitalize(&error.to_string()),
        };
        if !detail.is_empty() {
            table.push(format!("{ip}\t{name}\t\t{detail}"));
        }
        rows.push(NetShareRow {
            ip: ip.to_string().into(),
            share: "".into(),
            title: title.into(),
            detail: detail.into(),
        });
        for share in result.iter().flatten() {
            shares_total += 1;
            let path = format!(r"\\{ip}\{}", share.name);
            table.push(format!("{ip}\t{name}\t{path}\t{}", share.comment));
            rows.push(NetShareRow {
                ip: ip.to_string().into(),
                share: share.name.as_str().into(),
                title: path.into(),
                detail: share.comment.as_str().into(),
            });
        }
    }
    window.set_net_shares_summary(
        trf(
            "{} sur {}. Liste sans identifiants : un serveur qui en demande est signalé.",
            &[
                &plural(shares_total, "{} partage disque", "{} partages disque"),
                &plural(inventory.len() as u64, "{} serveur", "{} serveurs"),
            ],
        )
        .into(),
    );
    set_rows(window, rows, table.join("\n") + "\n");
}

/// Nom affiché dans le tableau des appareils.
fn server_name(state: &UiState, ip: Ipv4Addr) -> String {
    state
        .table
        .record(ip)
        .and_then(|record| state.table.display_name(record))
        .unwrap_or_default()
        .to_owned()
}

fn set_rows(window: &AppWindow, rows: Vec<NetShareRow>, table: String) {
    window.set_net_shares(ModelRc::from(Rc::new(VecModel::from(rows))));
    window.set_net_shares_table(table.into());
}

pub fn open(window: &AppWindow, state: &UiState, ip: &str, share: &str) {
    let Ok(ip) = ip.parse() else {
        return;
    };
    match actions::open_share(ip, share, &state.details.tools) {
        Ok(launch) => engine::spawn_launch(&state.handle, launch, state.ui_tx.clone()),
        Err(error) => window.set_net_shares_status(capitalize(&error.to_string()).into()),
    }
}

/// « Analyser avec ScanDisk » : le retour arrive par `UiMessage::ScanDisk`.
pub fn analyse(window: &AppWindow, state: &UiState, ip: &str, share: &str) {
    let Ok(ip) = ip.parse() else {
        return;
    };
    let status = trf("Ouverture de \\\\{}\\{} dans ScanDisk…", &[&ip, &share]);
    window.set_net_shares_status(status.as_str().into());
    window.set_action_status(status.into());
    engine::spawn_scandisk(&state.handle, ip, share.to_owned(), state.ui_tx.clone());
}

pub fn scandisk_status(window: &AppWindow, status: String) {
    window.set_net_shares_status(status.as_str().into());
    window.set_action_status(status.into());
}
