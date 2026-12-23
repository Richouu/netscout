//! Dialogue « Scan de ports d'un appareil » : connexions TCP sur les ports choisis d'une
//! seule adresse, jamais d'une plage.

use std::net::Ipv4Addr;

use netscout_core::i18n::{plural, tr, trf};
use netscout_core::portscan::{self, OpenPort, PortEvent};
use slint::SharedString;
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize, replace_rows};
use crate::engine;
use crate::ui::AppWindow;

#[derive(Default)]
pub(crate) struct PortsState {
    session: u64,
    cancel: Option<CancellationToken>,
    open: Vec<OpenPort>,
    tried: usize,
}

impl PortsState {
    fn stop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
    }
}

/// Ouvre le dialogue sur `ip` (clic droit, panneau de détails), sans lancer le scan.
pub fn open_on(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr) {
    if state.ports.cancel.is_none() {
        window.set_ports_ip(ip.to_string().into());
    }
    open(window);
}

/// Ouvre le dialogue (menu Outils) avec l'appareil sélectionné.
pub fn show(window: &AppWindow, state: &mut UiState) {
    if state.ports.cancel.is_none()
        && let Some(ip) = state.details.selected
    {
        window.set_ports_ip(ip.to_string().into());
    }
    open(window);
}

fn open(window: &AppWindow) {
    if window.get_ports_list().is_empty() {
        window.set_ports_list(portscan::DEFAULT_PORTS.into());
    }
    window.set_ports_warning(portscan::warning().into());
    window.set_ports_error(SharedString::new());
    window.set_ports_open(true);
}

pub fn close(window: &AppWindow, state: &mut UiState) {
    state.ports.stop();
    window.set_ports_running(false);
    window.set_ports_open(false);
}

pub fn start(window: &AppWindow, state: &mut UiState) {
    let ip_text = window.get_ports_ip();
    let Ok(ip) = ip_text.trim().parse::<Ipv4Addr>() else {
        window.set_ports_error(
            trf(
                "« {} » n'est pas l'adresse IPv4 d'un appareil : le scan de ports se fait sur \
                 une seule adresse, jamais sur une plage.",
                &[&ip_text.trim()],
            )
            .into(),
        );
        return;
    };
    let ports = match portscan::parse_ports(&window.get_ports_list()) {
        Ok(ports) => ports,
        Err(error) => {
            window.set_ports_error(capitalize(&error).into());
            return;
        }
    };
    window.set_ports_error(SharedString::new());
    let scan = &mut state.ports;
    scan.stop();
    scan.session += 1;
    scan.open.clear();
    scan.tried = ports.len();
    let cancel = CancellationToken::new();
    scan.cancel = Some(cancel.clone());
    window.set_ports_running(true);
    window.set_ports_progress(0.0);
    refresh(
        window,
        scan,
        &plural(
            ports.len() as u64,
            "{} port à essayer…",
            "{} ports à essayer…",
        ),
    );
    engine::spawn_port_scan(
        &state.handle,
        ip,
        ports,
        scan.session,
        cancel,
        state.ui_tx.clone(),
    );
}

pub fn stop(window: &AppWindow, state: &mut UiState) {
    state.ports.stop();
    window.set_ports_running(false);
}

pub fn event(window: &AppWindow, state: &mut UiState, session: u64, event: PortEvent) {
    let scan = &mut state.ports;
    if session != scan.session || scan.cancel.is_none() {
        return;
    }
    match event {
        PortEvent::Open(port) => {
            scan.open.push(port);
            scan.open.sort_unstable_by_key(|port| port.port);
            refresh(window, scan, &window.get_ports_info());
        }
        PortEvent::Progress { done, total } => {
            window.set_ports_progress(done as f32 / total.max(1) as f32);
            window.set_ports_info(trf("{}/{} ports essayés", &[&done, &total]).into());
        }
    }
}

pub fn ended(window: &AppWindow, state: &mut UiState, session: u64, complete: bool) {
    let scan = &mut state.ports;
    if session != scan.session {
        return;
    }
    scan.cancel = None;
    window.set_ports_running(false);
    let summary = format!(
        "{}{}",
        trf(
            "{} sur {}",
            &[
                &plural(scan.open.len() as u64, "{} port ouvert", "{} ports ouverts"),
                &plural(scan.tried as u64, "{} port essayé", "{} ports essayés"),
            ],
        ),
        if complete { "" } else { tr(" (interrompu)") }
    );
    refresh(window, scan, &summary);
}

/// Liste affichée, et en tête du texte copié le bilan.
fn refresh(window: &AppWindow, scan: &PortsState, info: &str) {
    let lines: Vec<SharedString> = scan.open.iter().map(|port| port.label().into()).collect();
    if let Some(list) = replace_rows(&window.get_ports_found(), lines) {
        window.set_ports_found(list);
    }
    window.set_ports_info(info.into());
    let mut text = vec![info.to_owned()];
    text.extend(scan.open.iter().map(OpenPort::label));
    window.set_ports_report(text.join("\n").into());
}
