//! Fenêtre « Diagnostic de l'appareil » : une sonde à intervalle fixe, graphique de latence et
//! de pertes, liste des coupures, disponibilité et export CSV.

use std::net::Ipv4Addr;
use std::time::Duration;

use netscout_core::diagnose::{
    self, DEFAULT_INTERVAL, DiagnoseConfig, Outage, Sample, Summary, format_clock, format_length,
    format_ms, format_percent,
};
use netscout_core::history;
use netscout_core::scanner::DEFAULT_TCP_PORTS;
use slint::{ModelRc, SharedString, VecModel};
use tokio_util::sync::CancellationToken;

use crate::app::{UiState, capitalize};
use crate::engine;
use crate::ui::{AppWindow, DiagnoseOutage, DiagnosePoint, DiagnoseStats};

/// Barres du graphique : les sondes les plus récentes.
pub(crate) const CHART_SAMPLES: usize = 120;
/// Sondes gardées pour l'export, environ 28 h à 0,5 s ; au-delà, les plus anciennes partent.
const MAX_KEPT: usize = 200_000;
/// Hauteur minimale d'une barre, pour qu'une latence très faible reste visible.
const MIN_BAR: f32 = 0.03;

pub(crate) struct DiagnoseState {
    session: u64,
    cancel: Option<CancellationToken>,
    ip: Option<Ipv4Addr>,
    interval: Duration,
    samples: Vec<Sample>,
    summary: Summary,
}

impl Default for DiagnoseState {
    fn default() -> Self {
        Self {
            session: 0,
            cancel: None,
            ip: None,
            interval: DEFAULT_INTERVAL,
            samples: Vec::new(),
            summary: Summary::default(),
        }
    }
}

impl DiagnoseState {
    fn stop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
        }
    }
}

/// Ouvre le dialogue sur `ip` et lance aussitôt le diagnostic (clic droit, panneau de détails).
pub fn open_on(window: &AppWindow, state: &mut UiState, ip: Ipv4Addr) {
    window.set_diagnose_ip(ip.to_string().into());
    open(window, state);
    start(window, state);
}

/// Ouvre le dialogue (menu Outils) : l'appareil sélectionné est proposé, sans démarrer.
pub fn show(window: &AppWindow, state: &mut UiState) {
    if state.diagnose.cancel.is_none()
        && let Some(ip) = state.details.selected
    {
        window.set_diagnose_ip(ip.to_string().into());
    }
    open(window, state);
}

fn open(window: &AppWindow, state: &UiState) {
    window.set_diagnose_capacity(i32::try_from(CHART_SAMPLES).unwrap_or(i32::MAX));
    window.set_diagnose_error(SharedString::new());
    window.set_diagnose_info(SharedString::new());
    refresh(window, &state.diagnose);
    window.set_diagnose_open(true);
}

pub fn close(window: &AppWindow, state: &mut UiState) {
    state.diagnose.stop();
    window.set_diagnose_running(false);
    window.set_diagnose_open(false);
}

pub fn start(window: &AppWindow, state: &mut UiState) {
    window.set_diagnose_info(SharedString::new());
    let ip_text = window.get_diagnose_ip();
    let Ok(ip) = ip_text.trim().parse::<Ipv4Addr>() else {
        window.set_diagnose_error(
            format!("« {} » n'est pas une adresse IPv4.", ip_text.trim()).into(),
        );
        return;
    };
    let interval = match diagnose::parse_interval(&window.get_diagnose_interval()) {
        Ok(interval) => interval,
        Err(error) => {
            window.set_diagnose_error(capitalize(&error).into());
            return;
        }
    };
    window.set_diagnose_error(SharedString::new());
    let diagnose = &mut state.diagnose;
    diagnose.stop();
    diagnose.session += 1;
    diagnose.ip = Some(ip);
    diagnose.interval = interval;
    diagnose.samples.clear();
    diagnose.summary = Summary::default();
    let cancel = CancellationToken::new();
    diagnose.cancel = Some(cancel.clone());
    window.set_diagnose_running(true);
    refresh(window, diagnose);
    let config = DiagnoseConfig {
        ip,
        interval,
        tcp_ports: tcp_ports(state, ip),
    };
    engine::spawn_diagnose(
        &state.handle,
        config,
        state.diagnose.session,
        cancel,
        state.ui_tx.clone(),
    );
}

/// Ports essayés si l'appareil ignore le ping : ses services connus d'abord, puis ceux du scan.
fn tcp_ports(state: &UiState, ip: Ipv4Addr) -> Vec<u16> {
    let mut ports: Vec<u16> = state
        .table
        .record(ip)
        .map(|record| record.services.iter().map(|service| service.port).collect())
        .unwrap_or_default();
    for port in DEFAULT_TCP_PORTS {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    ports
}

pub fn stop(window: &AppWindow, state: &mut UiState) {
    state.diagnose.stop();
    window.set_diagnose_running(false);
}

pub fn sample(window: &AppWindow, state: &mut UiState, session: u64, sample: Sample) {
    let diagnose = &mut state.diagnose;
    if session != diagnose.session || diagnose.cancel.is_none() {
        return;
    }
    diagnose.summary.record(&sample);
    if diagnose.samples.len() >= MAX_KEPT {
        diagnose.samples.drain(..MAX_KEPT / 10);
    }
    diagnose.samples.push(sample);
    refresh(window, diagnose);
}

pub fn ended(window: &AppWindow, state: &mut UiState, session: u64) {
    if session == state.diagnose.session {
        state.diagnose.cancel = None;
        window.set_diagnose_running(false);
    }
}

pub fn export(window: &AppWindow, state: &mut UiState) {
    let diagnose = &state.diagnose;
    let Some(ip) = diagnose.ip.filter(|_| !diagnose.samples.is_empty()) else {
        return;
    };
    window.set_diagnose_info(SharedString::new());
    engine::spawn_diagnose_export(
        &state.handle,
        ip,
        diagnose.samples.clone(),
        state.ui_tx.clone(),
    );
}

fn refresh(window: &AppWindow, diagnose: &DiagnoseState) {
    let now_ms = history::now_millis();
    window.set_diagnose_stats(stats(&diagnose.summary, diagnose.samples.last()));
    let (points, scale) = chart(&diagnose.samples);
    window.set_diagnose_points(ModelRc::new(VecModel::from(points)));
    window.set_diagnose_scale(format!("{} ms", format_scale(scale)).into());
    let outages: Vec<DiagnoseOutage> = diagnose
        .summary
        .outages
        .iter()
        .rev()
        .map(|outage| outage_row(outage, now_ms))
        .collect();
    window.set_diagnose_outages(ModelRc::new(VecModel::from(outages)));
    window.set_diagnose_can_export(!diagnose.samples.is_empty());
}

fn stats(summary: &Summary, last: Option<&Sample>) -> DiagnoseStats {
    let dash = || SharedString::from("—");
    let latency = match (summary.rtt_min, summary.rtt_average(), summary.rtt_max) {
        (Some(min), Some(average), Some(max)) => format!(
            "{} / {} / {} ms",
            format_ms(min),
            format_ms(average),
            format_ms(max)
        )
        .into(),
        _ => dash(),
    };
    DiagnoseStats {
        availability: summary
            .availability()
            .map_or_else(dash, |value| format_percent(value).into()),
        probes: if summary.sent == 0 {
            dash()
        } else {
            let lost = summary.sent - summary.answered;
            format!(
                "{} ({lost} perdue{})",
                summary.sent,
                if lost > 1 { "s" } else { "" }
            )
            .into()
        },
        latency,
        last: last.map_or_else(dash, |sample| match sample.rtt {
            Some(rtt) => format!("{} ms", format_ms(rtt)).into(),
            None => "perdue".into(),
        }),
        method: last.map_or_else(|| "ICMP".into(), |sample| sample.method.to_string().into()),
        outages: i32::try_from(summary.outages.len()).unwrap_or(i32::MAX),
    }
}

/// Barres des `CHART_SAMPLES` dernières sondes, et la latence du haut du graphique en
/// millisecondes : une valeur ronde au-dessus de la plus forte latence affichée.
fn chart(samples: &[Sample]) -> (Vec<DiagnosePoint>, f64) {
    let shown = &samples[samples.len().saturating_sub(CHART_SAMPLES)..];
    let highest = shown
        .iter()
        .filter_map(|sample| sample.rtt)
        .map(|rtt| rtt.as_secs_f64() * 1000.0)
        .fold(0.0, f64::max);
    let scale = nice_ceiling(highest);
    let points = shown
        .iter()
        .map(|sample| match sample.rtt {
            Some(rtt) => DiagnosePoint {
                height: ((rtt.as_secs_f64() * 1000.0 / scale) as f32).clamp(MIN_BAR, 1.0),
                lost: false,
            },
            None => DiagnosePoint {
                height: 1.0,
                lost: true,
            },
        })
        .collect();
    (points, scale)
}

/// Plus petite valeur de la suite 1, 2, 5, 10, 20, 50… qui atteint `value`, 1 ms au moins.
fn nice_ceiling(value: f64) -> f64 {
    let mut magnitude = 1.0;
    loop {
        for step in [1.0, 2.0, 5.0] {
            if step * magnitude >= value {
                return step * magnitude;
            }
        }
        magnitude *= 10.0;
    }
}

/// « 20 », « 1 000 ».
fn format_scale(scale: f64) -> String {
    let digits = format!("{scale:.0}");
    let mut grouped = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            grouped.push('\u{202f}');
        }
        grouped.push(digit);
    }
    grouped
}

fn outage_row(outage: &Outage, now_ms: u64) -> DiagnoseOutage {
    let ongoing = outage.end_ms.is_none();
    let length = format_length(outage.duration(now_ms));
    DiagnoseOutage {
        start: format_clock(outage.start_ms).into(),
        length: if ongoing {
            format!("{length} (en cours)").into()
        } else {
            length.into()
        },
        lost: format!(
            "{} sonde{} perdue{}",
            outage.lost,
            if outage.lost > 1 { "s" } else { "" },
            if outage.lost > 1 { "s" } else { "" }
        )
        .into(),
        ongoing,
    }
}

#[cfg(test)]
mod tests {
    use netscout_core::diagnose::Method;

    use super::*;

    fn sample(sequence: u64, rtt_ms: Option<u64>) -> Sample {
        Sample {
            at_ms: 1_000_000 + sequence * 1000,
            sequence,
            method: Method::Icmp,
            rtt: rtt_ms.map(Duration::from_millis),
        }
    }

    #[test]
    fn scale_is_a_round_value_above_the_highest_latency() {
        assert_eq!(nice_ceiling(0.0), 1.0);
        assert_eq!(nice_ceiling(0.4), 1.0);
        assert_eq!(nice_ceiling(1.0), 1.0);
        assert_eq!(nice_ceiling(1.2), 2.0);
        assert_eq!(nice_ceiling(3.0), 5.0);
        assert_eq!(nice_ceiling(12.0), 20.0);
        assert_eq!(nice_ceiling(480.0), 500.0);
        assert_eq!(nice_ceiling(1500.0), 2000.0);
        assert_eq!(format_scale(20.0), "20");
        assert_eq!(format_scale(2000.0), "2\u{202f}000");
    }

    #[test]
    fn chart_shows_the_latest_samples_and_full_bars_for_losses() {
        let samples: Vec<Sample> = (0..200)
            .map(|sequence| match sequence {
                150 | 151 => sample(sequence, None),
                199 => sample(sequence, Some(8)),
                _ => sample(sequence, Some(2)),
            })
            .collect();
        let (points, scale) = chart(&samples);
        assert_eq!(points.len(), CHART_SAMPLES);
        assert_eq!(scale, 10.0);
        let lost: Vec<usize> = points
            .iter()
            .enumerate()
            .filter(|(_, point)| point.lost)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(lost, [150 - 80, 151 - 80]);
        assert_eq!(points[70].height, 1.0);
        assert!((points[0].height - 0.2).abs() < 1e-6);
        assert!((points[CHART_SAMPLES - 1].height - 0.8).abs() < 1e-6);
    }

    #[test]
    fn tiny_latency_stays_visible_and_empty_chart_has_a_scale() {
        let (points, scale) = chart(&[sample(0, Some(0)), sample(1, Some(100))]);
        assert_eq!(scale, 100.0);
        assert_eq!(points[0].height, MIN_BAR);
        let (points, scale) = chart(&[]);
        assert!(points.is_empty());
        assert_eq!(scale, 1.0);
    }

    #[test]
    fn outage_rows_show_start_length_and_lost_probes() {
        let mut summary = Summary::default();
        let rtts = [Some(1), None, None, None, Some(1), None, None];
        for (sequence, rtt) in (0..).zip(rtts) {
            summary.record(&sample(sequence, rtt));
        }
        let rows: Vec<DiagnoseOutage> = summary
            .outages
            .iter()
            .rev()
            .map(|outage| outage_row(outage, 1_000_000 + 9_000))
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].ongoing);
        assert_eq!(rows[0].length, "4,0 s (en cours)");
        assert_eq!(rows[0].lost, "2 sondes perdues");
        assert!(!rows[1].ongoing);
        assert_eq!(rows[1].start, format_clock(1_001_000).as_str());
        assert_eq!(rows[1].length, "3,0 s");
        assert_eq!(rows[1].lost, "3 sondes perdues");
    }

    #[test]
    fn stats_are_dashes_before_the_first_probe() {
        let empty = stats(&Summary::default(), None);
        assert_eq!(empty.availability, "—");
        assert_eq!(empty.probes, "—");
        assert_eq!(empty.latency, "—");
        assert_eq!(empty.method, "ICMP");
        let mut summary = Summary::default();
        let lost = sample(1, None);
        summary.record(&sample(0, Some(2)));
        summary.record(&lost);
        let shown = stats(&summary, Some(&lost));
        assert_eq!(shown.availability, "50,0 %");
        assert_eq!(shown.probes, "2 (1 perdue)");
        assert_eq!(shown.latency, "2,0 / 2,0 / 2,0 ms");
        assert_eq!(shown.last, "perdue");
    }
}
