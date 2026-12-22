//! Panneau de détails : hôte sélectionné, actions, ping et traceroute, partages SMB.
//!
//! Tout se passe sur le thread UI ; le réseau et les programmes externes partent dans tokio
//! par `engine`, et leurs résultats reviennent en `UiMessage`.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::rc::Rc;

use netscout_core::actions::{self, Action, Missing, Offer};
use netscout_core::host::{HostRecord, HostStatus};
use netscout_core::i18n::{tr, trf};
use netscout_core::iface::NetInterface;
use netscout_core::monitor::MonitorLine;
use netscout_core::names::NameSource;
use netscout_core::nas;
use netscout_core::osdetect::OsGuess;
use netscout_core::services::{self, Service};
use netscout_core::smb::{Credentials, Share, ShareKind, ShareLister, SmbError};
use netscout_core::snmp::{self, PrinterReport};
use netscout_core::tools::Toolbox;
use netscout_core::wol;
use slint::{Model, ModelRc, SharedString, VecModel};
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize, format_decimal, host_row};
use crate::engine::{self, MonitorTool};
use crate::question;
use crate::ui::{
    ActionKind, ActionOffer, AppWindow, HostDetails, MonitorKind, NameRow, NameSourceKind,
    Question, ShareRow, SharesState,
};

/// Lignes gardées dans la sortie d'un outil : un ping de plusieurs heures ne doit pas tout remplir.
const MAX_MONITOR_LINES: usize = 500;

struct RunningMonitor {
    session: u64,
    cancel: CancellationToken,
}

pub struct DetailsState {
    pub selected: Option<Ipv4Addr>,
    pub tools: Toolbox,
    pub interfaces: Vec<NetInterface>,
    monitor: Option<RunningMonitor>,
    next_session: u64,
    monitor_lines: Rc<VecModel<SharedString>>,
    shares: Rc<VecModel<ShareRow>>,
}

impl DetailsState {
    pub fn new(window: &AppWindow) -> Self {
        let monitor_lines = Rc::new(VecModel::default());
        let shares = Rc::new(VecModel::default());
        window.set_monitor_lines(ModelRc::from(Rc::clone(&monitor_lines)));
        window.set_shares(ModelRc::from(Rc::clone(&shares)));
        Self {
            selected: None,
            tools: Toolbox::default(),
            interfaces: Vec::new(),
            monitor: None,
            next_session: 0,
            monitor_lines,
            shares,
        }
    }

    fn stop_monitor(&mut self) {
        if let Some(monitor) = self.monitor.take() {
            monitor.cancel.cancel();
        }
    }
}

/// Sélectionne un hôte et ouvre le panneau. Changer d'hôte arrête l'outil en cours.
pub fn select(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr) {
    if state.details.selected != Some(ip) {
        state.details.stop_monitor();
        window.set_monitor_kind(MonitorKind::None);
        window.set_monitor_running(false);
        state
            .details
            .monitor_lines
            .set_vec(Vec::<SharedString>::new());
        window.set_shares_state(SharesState::Idle);
        window.set_shares_error(SharedString::new());
        state.details.shares.set_vec(Vec::<ShareRow>::new());
        window.set_action_status(SharedString::new());
        question::cancel_power(window);
        window.set_printer_loading(false);
        window.set_printer_lines(SharedString::new());
        state.details.selected = Some(ip);
        load_favorite_fields(window, state);
        if state.table.record(ip).is_some_and(snmp::is_printer) {
            read_printer(window, state, ip);
        }
    }
    window.set_details_open(true);
    refresh(window, state);
}

/// Lit l'encre et le compteur par SNMP ; le résultat arrive par `UiMessage::Printer`.
fn read_printer(window: &AppWindow, state: &UiState, ip: Ipv4Addr) {
    window.set_printer_loading(true);
    engine::spawn_printer(
        &state.handle,
        ip,
        state.settings.snmp_community.clone(),
        state.ui_tx.clone(),
    );
}

pub fn printer_read(
    window: &AppWindow,
    state: &UiState,
    ip: Ipv4Addr,
    result: Result<PrinterReport, String>,
) {
    if state.details.selected != Some(ip) {
        return;
    }
    window.set_printer_loading(false);
    let text = match result {
        Ok(report) => report.lines().join("\n"),
        Err(error) => capitalize(&error),
    };
    window.set_printer_lines(text.into());
}

/// Recharge les champs nom et note du favori sélectionné.
pub fn load_favorite_fields(window: &AppWindow, state: &UiState) {
    let annotation = state
        .details
        .selected
        .and_then(|ip| state.table.annotation(ip))
        .cloned()
        .unwrap_or_default();
    window.set_favorite_label(annotation.label.into());
    window.set_favorite_note(annotation.note.into());
}

pub fn close(window: &AppWindow, state: &mut UiState) {
    state.details.stop_monitor();
    state.details.selected = None;
    window.set_details_open(false);
    window.set_monitor_kind(MonitorKind::None);
    question::cancel_power(window);
}

/// Recopie l'hôte sélectionné dans le panneau, après un scan ou une détection d'outils.
pub fn refresh(window: &AppWindow, state: &UiState) {
    let Some(ip) = state.details.selected else {
        return;
    };
    if let Some(record) = state.table.record(ip) {
        window.set_details(host_details(record, state));
    }
}

/// Exécute une action sur l'hôte sélectionné (le menu contextuel le sélectionne d'abord).
pub fn run(window: &AppWindow, state: &mut UiState, kind: ActionKind) {
    let Some(record) = state
        .details
        .selected
        .and_then(|ip| state.table.record(ip))
        .cloned()
    else {
        return;
    };
    let action = action_from(kind);
    window.set_action_status(SharedString::new());
    match action {
        Action::Reboot => question::ask(window, Question::Reboot, &record.ip.to_string()),
        Action::Shutdown => question::ask(window, Question::Shutdown, &record.ip.to_string()),
        Action::Ping => start_monitor(window, state, record.ip, MonitorTool::Ping),
        Action::Diagnose => crate::diagnose::open_on(window, state, record.ip),
        Action::PortScan => crate::ports::open_on(window, state, record.ip),
        Action::PrinterSupplies => read_printer(window, state, record.ip),
        Action::Traceroute => start_monitor(window, state, record.ip, MonitorTool::Traceroute),
        Action::WakeOnLan => {
            let Some(mac) = record.mac else { return };
            let port = state.settings.wol_port;
            let targets = match state.settings.wol_broadcast {
                Some(address) => vec![SocketAddrV4::new(address, port)],
                None => wol::targets(record.ip, &state.details.interfaces, port),
            };
            engine::spawn_wake(&state.handle, mac, targets, state.ui_tx.clone());
        }
        Action::ListShares => list_shares(window, state, record.ip, None),
        _ => launch(window, state, action, &record),
    }
}

/// Redémarre ou éteint l'appareil, une fois la question acceptée.
pub fn power(window: &AppWindow, state: &UiState, ip: Ipv4Addr, reboot: bool) {
    let Some(record) = state.table.record(ip) else {
        return;
    };
    let action = if reboot {
        Action::Reboot
    } else {
        Action::Shutdown
    };
    launch(window, state, action, record);
}

pub fn stop_monitor(window: &AppWindow, state: &mut UiState) {
    if state.details.monitor.is_some() {
        state.details.stop_monitor();
        window.set_monitor_running(false);
    } else {
        window.set_monitor_kind(MonitorKind::None);
    }
}

pub fn monitor_line(state: &UiState, session: u64, line: &MonitorLine) {
    let current = state
        .details
        .monitor
        .as_ref()
        .map(|monitor| monitor.session);
    let Some(ip) = state.details.selected else {
        return;
    };
    if current != Some(session) {
        return;
    }
    let lines = &state.details.monitor_lines;
    if lines.row_count() >= MAX_MONITOR_LINES {
        lines.remove(0);
    }
    lines.push(monitor_text(ip, line).into());
}

pub fn monitor_ended(window: &AppWindow, state: &mut UiState, session: u64) {
    if state
        .details
        .monitor
        .as_ref()
        .map(|monitor| monitor.session)
        == Some(session)
    {
        state.details.monitor = None;
        window.set_monitor_running(false);
    }
}

pub fn smb_login(window: &AppWindow, state: &mut UiState, user: &str, password: &str) {
    let Some(ip) = state.details.selected else {
        return;
    };
    let credentials = Credentials {
        user: user.trim().to_owned(),
        password: password.to_owned(),
    };
    list_shares(window, state, ip, Some(credentials));
}

pub fn shares_listed(
    window: &AppWindow,
    state: &UiState,
    ip: Ipv4Addr,
    result: Result<Vec<Share>, SmbError>,
) {
    if state.details.selected != Some(ip) {
        return;
    }
    match result {
        Ok(shares) => {
            let rows: Vec<ShareRow> = shares.iter().map(share_row).collect();
            state.details.shares.set_vec(rows);
            window.set_shares_error(SharedString::new());
            window.set_shares_state(SharesState::Loaded);
        }
        Err(error @ (SmbError::AccessDenied | SmbError::LogonFailure)) => {
            let message = match error {
                SmbError::LogonFailure => tr("Identifiants refusés, réessayez."),
                _ => "",
            };
            window.set_shares_error(message.into());
            window.set_shares_state(SharesState::NeedLogin);
        }
        Err(error) => {
            window.set_shares_error(crate::app::capitalize(&error.to_string()).into());
            window.set_shares_state(SharesState::Failed);
        }
    }
}

pub fn open_share(window: &AppWindow, state: &UiState, name: &str) {
    let Some(ip) = state.details.selected else {
        return;
    };
    match actions::open_share(ip, name, &state.details.tools) {
        Ok(launch) => engine::spawn_launch(&state.handle, launch, state.ui_tx.clone()),
        Err(error) => window.set_action_status(crate::app::capitalize(&error.to_string()).into()),
    }
}

fn launch(window: &AppWindow, state: &UiState, action: Action, record: &HostRecord) {
    match actions::launch(action, record, &state.details.tools) {
        Ok(launch) => engine::spawn_launch(&state.handle, launch, state.ui_tx.clone()),
        Err(error) => window.set_action_status(crate::app::capitalize(&error.to_string()).into()),
    }
}

fn start_monitor(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr, tool: MonitorTool) {
    state.details.stop_monitor();
    state.details.next_session += 1;
    let session = state.details.next_session;
    let cancel = CancellationToken::new();
    state.details.monitor = Some(RunningMonitor {
        session,
        cancel: cancel.clone(),
    });
    state
        .details
        .monitor_lines
        .set_vec(Vec::<SharedString>::new());
    window.set_monitor_ip(ip.to_string().into());
    window.set_monitor_kind(match tool {
        MonitorTool::Ping => MonitorKind::Ping,
        MonitorTool::Traceroute => MonitorKind::Traceroute,
    });
    window.set_monitor_running(true);
    let program = state
        .details
        .tools
        .first_of(&["traceroute", "tracepath"])
        .map(|(_, path)| path.to_owned());
    engine::spawn_monitor(
        &state.handle,
        tool,
        program,
        ip,
        session,
        cancel,
        state.ui_tx.clone(),
    );
}

fn list_shares(
    window: &AppWindow,
    state: &mut UiState,
    ip: Ipv4Addr,
    credentials: Option<Credentials>,
) {
    let Some(lister) = ShareLister::detect(&state.details.tools) else {
        window.set_shares_error(
            trf(
                "Programme manquant : installez {}.",
                &[&Missing::Smbclient.packages()],
            )
            .into(),
        );
        window.set_shares_state(SharesState::Failed);
        return;
    };
    window.set_shares_state(SharesState::Loading);
    engine::spawn_shares(&state.handle, lister, ip, credentials, state.ui_tx.clone());
}

pub fn host_details(record: &HostRecord, state: &UiState) -> HostDetails {
    let annotation = state
        .table
        .annotation(record.ip)
        .cloned()
        .unwrap_or_default();
    let names: Vec<NameRow> = record
        .names
        .iter()
        .map(|name| NameRow {
            name: name.name.as_str().into(),
            source: match name.source {
                NameSource::Dns => NameSourceKind::Dns,
                NameSource::Mdns => NameSourceKind::Mdns,
                NameSource::Netbios => NameSourceKind::Netbios,
            },
        })
        .collect();
    let (quick, others) = split_offers(
        actions::offers(record, &state.details.tools),
        record.status == HostStatus::Online,
    );
    HostDetails {
        row: host_row(record, &state.row_context()),
        quick: offer_model(quick),
        others: offer_model(others),
        label: annotation.label.into(),
        note: annotation.note.into(),
        workgroup: record.workgroup.clone().unwrap_or_default().into(),
        web_title: record.web_title.clone().unwrap_or_default().into(),
        conflict: record.conflict_note().unwrap_or_default().into(),
        names: ModelRc::new(VecModel::from(names)),
        services: service_lines(&record.services).into(),
        os_evidence: record
            .os
            .as_ref()
            .map(|os| os.evidence.label())
            .unwrap_or_default()
            .into(),
    }
}

pub fn offers(record: &HostRecord, tools: &Toolbox) -> ModelRc<ActionOffer> {
    offer_model(actions::offers(record, tools))
}

/// Actions mises en avant dans la fiche, les plus utiles d'abord ; l'accès web d'un NAS reste
/// sous « Autres », à côté de son interface. Un appareil éteint se réveille d'abord.
const QUICK: [Action; 10] = [
    Action::OpenNas,
    Action::OpenWeb,
    Action::OpenFiles,
    Action::Rdp,
    Action::Ssh,
    Action::Vnc,
    Action::PrinterSupplies,
    Action::Ftp,
    Action::Ping,
    Action::Diagnose,
];
const MAX_QUICK: usize = 3;

/// Sépare les actions possibles à montrer dans la fiche de toutes les autres.
fn split_offers(offers: Vec<Offer>, online: bool) -> (Vec<Offer>, Vec<Offer>) {
    let nas = offers.iter().any(|offer| offer.action == Action::OpenNas);
    let rank = |action: Action| match action {
        Action::WakeOnLan if !online => Some(0),
        Action::OpenWeb if nas => None,
        _ => QUICK
            .iter()
            .position(|quick| *quick == action)
            .map(|place| place + 1),
    };
    let mut ranked: Vec<(usize, Offer)> = offers
        .iter()
        .filter(|offer| offer.missing.is_none())
        .filter_map(|offer| Some((rank(offer.action)?, *offer)))
        .collect();
    ranked.sort_by_key(|(place, _)| *place);
    let quick: Vec<Offer> = ranked
        .into_iter()
        .take(MAX_QUICK)
        .map(|(_, offer)| offer)
        .collect();
    let others = offers
        .into_iter()
        .filter(|offer| !quick.contains(offer))
        .collect();
    (quick, others)
}

fn offer_model(offers: Vec<Offer>) -> ModelRc<ActionOffer> {
    let offers: Vec<ActionOffer> = offers
        .into_iter()
        .map(|offer| ActionOffer {
            action: action_kind(offer.action),
            missing: offer
                .missing
                .map(Missing::packages)
                .unwrap_or_default()
                .into(),
        })
        .collect();
    ModelRc::new(VecModel::from(offers))
}

/// Un service par ligne, ports regroupés : « SMB (139, 445) ».
fn service_lines(services: &[Service]) -> String {
    let mut lines: Vec<(String, Vec<u16>)> = Vec::new();
    for service in services {
        let label = service
            .kind
            .map_or_else(|| "TCP".to_owned(), |kind| kind.label().to_owned());
        match lines.iter_mut().find(|(known, _)| *known == label) {
            Some((_, ports)) => ports.push(service.port),
            None => lines.push((label, vec![service.port])),
        }
    }
    lines
        .iter()
        .map(|(label, ports)| {
            let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
            format!("{label} ({})", ports.join(", "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn share_row(share: &Share) -> ShareRow {
    ShareRow {
        name: share.name.as_str().into(),
        comment: share.comment.as_str().into(),
        printer: share.kind == ShareKind::Printer,
    }
}

fn monitor_text(ip: Ipv4Addr, line: &MonitorLine) -> String {
    match line {
        MonitorLine::Ping {
            sequence,
            rtt: Some(rtt),
        } => trf(
            "Réponse de {} : séq. {}, {} ms",
            &[&ip, sequence, &format_decimal(rtt.as_secs_f64() * 1000.0)],
        ),
        MonitorLine::Ping {
            sequence,
            rtt: None,
        } => trf("Pas de réponse (séq. {})", &[sequence]),
        MonitorLine::Text(text) => text.clone(),
        MonitorLine::Failed(error) => trf("Erreur : {}", &[error]),
    }
}

pub fn action_kind(action: Action) -> ActionKind {
    match action {
        Action::OpenNas => ActionKind::OpenNas,
        Action::OpenWeb => ActionKind::OpenWeb,
        Action::OpenFiles => ActionKind::OpenFiles,
        Action::ListShares => ActionKind::ListShares,
        Action::Ssh => ActionKind::Ssh,
        Action::Rdp => ActionKind::Rdp,
        Action::Vnc => ActionKind::Vnc,
        Action::Ftp => ActionKind::Ftp,
        Action::WakeOnLan => ActionKind::WakeOnLan,
        Action::Ping => ActionKind::Ping,
        Action::Diagnose => ActionKind::Diagnose,
        Action::PortScan => ActionKind::PortScan,
        Action::PrinterSupplies => ActionKind::PrinterSupplies,
        Action::Traceroute => ActionKind::Traceroute,
        Action::Reboot => ActionKind::Reboot,
        Action::Shutdown => ActionKind::Shutdown,
    }
}

fn action_from(kind: ActionKind) -> Action {
    match kind {
        ActionKind::OpenNas => Action::OpenNas,
        ActionKind::OpenWeb => Action::OpenWeb,
        ActionKind::OpenFiles => Action::OpenFiles,
        ActionKind::ListShares => Action::ListShares,
        ActionKind::Ssh => Action::Ssh,
        ActionKind::Rdp => Action::Rdp,
        ActionKind::Vnc => Action::Vnc,
        ActionKind::Ftp => Action::Ftp,
        ActionKind::WakeOnLan => Action::WakeOnLan,
        ActionKind::Ping => Action::Ping,
        ActionKind::Diagnose => Action::Diagnose,
        ActionKind::PortScan => Action::PortScan,
        ActionKind::PrinterSupplies => Action::PrinterSupplies,
        ActionKind::Traceroute => Action::Traceroute,
        ActionKind::Reboot => Action::Reboot,
        ActionKind::Shutdown => Action::Shutdown,
    }
}

/// Fiche d'un hôte en texte, une information par ligne, pour « Copier toutes les informations ».
pub(crate) fn host_info_text(record: &HostRecord, name: Option<&str>) -> String {
    let mut lines = Vec::new();
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            lines.push(trf("{} : {}", &[&label, &value]));
        }
    };
    add(tr("Nom"), name.map(str::to_owned));
    add(tr("Adresse IP"), Some(record.ip.to_string()));
    add(tr("Adresse MAC"), record.mac.map(|mac| mac.to_string()));
    add(tr("Fabricant"), record.vendor.clone());
    add(tr("Page web"), record.web_title.clone());
    add(tr("Alerte"), record.conflict_note());
    add(tr("Système"), record.os.as_ref().map(OsGuess::label));
    add(tr("Services"), Some(services::summary(&record.services)));
    match nas::link(record) {
        Some(link) => add(link.brand.label(), Some(link.url)),
        None => add(tr("Adresse web"), actions::web_url(record)),
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn host_info_lists_what_is_known() {
        let mut record = HostRecord::offline(Ipv4Addr::new(192, 168, 1, 5));
        record.vendor = Some("Synology Incorporated".into());
        record.services = [22, 5001].into_iter().map(Service::new).collect();
        assert_eq!(
            host_info_text(&record, Some("DiskStation")),
            "Nom : DiskStation\nAdresse IP : 192.168.1.5\nFabricant : Synology Incorporated\n\
             Services : SSH, 5001\nSynology DSM : https://192.168.1.5:5001/"
        );
    }

    #[test]
    fn services_are_grouped_by_kind() {
        let services: Vec<Service> = [22, 139, 445, 32400]
            .into_iter()
            .map(Service::new)
            .collect();
        assert_eq!(
            service_lines(&services),
            "SSH (22)\nSMB (139, 445)\nTCP (32400)"
        );
    }

    #[test]
    fn monitor_lines_are_readable() {
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let reply = MonitorLine::Ping {
            sequence: 3,
            rtt: Some(Duration::from_micros(1300)),
        };
        assert_eq!(
            monitor_text(ip, &reply),
            "Réponse de 10.0.0.1 : séq. 3, 1,3 ms"
        );
        let lost = MonitorLine::Ping {
            sequence: 4,
            rtt: None,
        };
        assert_eq!(monitor_text(ip, &lost), "Pas de réponse (séq. 4)");
    }

    #[test]
    fn the_sheet_shows_three_actions_and_keeps_the_others() {
        let offer = |action, missing| Offer { action, missing };
        let nas = vec![
            offer(Action::OpenNas, None),
            offer(Action::OpenWeb, None),
            offer(Action::OpenFiles, None),
            offer(Action::ListShares, None),
            offer(Action::Ssh, None),
            offer(Action::WakeOnLan, None),
            offer(Action::Ping, None),
            offer(Action::Shutdown, None),
        ];
        let actions =
            |offers: &[Offer]| -> Vec<Action> { offers.iter().map(|offer| offer.action).collect() };
        let (quick, others) = split_offers(nas.clone(), true);
        assert_eq!(
            actions(&quick),
            [Action::OpenNas, Action::OpenFiles, Action::Ssh]
        );
        assert_eq!(quick.len() + others.len(), nas.len());
        assert!(others.iter().all(|offer| !quick.contains(offer)));

        let (quick, _) = split_offers(nas, false);
        assert_eq!(quick[0].action, Action::WakeOnLan);

        let (quick, others) = split_offers(
            vec![
                offer(Action::Rdp, Some(Missing::RdpClient)),
                offer(Action::Ping, None),
            ],
            true,
        );
        assert_eq!(actions(&quick), [Action::Ping]);
        assert_eq!(
            others[0].missing,
            Some(Missing::RdpClient),
            "dit quoi installer"
        );
    }

    #[test]
    fn every_action_maps_both_ways() {
        let all = [
            Action::OpenNas,
            Action::OpenWeb,
            Action::OpenFiles,
            Action::ListShares,
            Action::Ssh,
            Action::Rdp,
            Action::Vnc,
            Action::Ftp,
            Action::WakeOnLan,
            Action::Ping,
            Action::Traceroute,
            Action::Reboot,
            Action::Shutdown,
        ];
        for action in all {
            assert_eq!(action_from(action_kind(action)), action);
        }
    }
}
