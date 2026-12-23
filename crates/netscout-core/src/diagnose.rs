//! Diagnostic d'un appareil : une sonde à intervalle fixe, latence, pertes, coupures et
//! disponibilité. Même principe que le ping continu de `monitor`, avec un repli TCP pour les
//! appareils qui ignorent le ping et un bilan tenu à jour sonde après sonde.

use std::fmt;
use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::history;
use crate::i18n::{self, plural, tr, trf};
use crate::icmp::{IcmpClient, IcmpError};
use crate::probe::{self, TcpVerdict};

/// Intervalle entre deux sondes, bornes comprises.
pub const INTERVAL_RANGE: (Duration, Duration) =
    (Duration::from_millis(500), Duration::from_secs(10));
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(1);
/// Sondes perdues d'affilée à partir desquelles on parle de coupure ; une perte isolée reste
/// une perte.
pub const OUTAGE_MIN_LOST: u32 = 2;
/// Pings perdus d'affilée avant de passer aux sondes TCP : une perte isolée ne suffit pas.
pub const ICMP_MISSES_BEFORE_TCP: u32 = 3;

/// Moyen par lequel l'appareil a été sondé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Icmp,
    /// Connexion TCP sur ce port : une connexion acceptée ou refusée prouve que l'appareil
    /// répond.
    Tcp(u16),
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Icmp => f.write_str("ICMP"),
            Self::Tcp(port) => write!(f, "TCP {port}"),
        }
    }
}

/// Une sonde et sa réponse, `None` si elle est perdue.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sample {
    /// Instant de l'envoi, en millisecondes Unix : celui de l'essai qui a reçu la réponse.
    pub at_ms: u64,
    pub sequence: u64,
    pub method: Method,
    pub rtt: Option<Duration>,
}

/// Coupure : au moins `OUTAGE_MIN_LOST` sondes perdues d'affilée. Elle dure de la première
/// sonde perdue à la première qui répond de nouveau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outage {
    pub start_ms: u64,
    /// `None` tant que l'appareil ne répond pas de nouveau.
    pub end_ms: Option<u64>,
    pub lost: u32,
}

impl Outage {
    /// Durée, jusqu'à `now_ms` si la coupure dure encore.
    pub fn duration(&self, now_ms: u64) -> Duration {
        Duration::from_millis(self.end_ms.unwrap_or(now_ms).saturating_sub(self.start_ms))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutageChange {
    Started(Outage),
    Ended(Outage),
}

/// Bilan du diagnostic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub sent: u64,
    pub answered: u64,
    pub rtt_min: Option<Duration>,
    pub rtt_max: Option<Duration>,
    rtt_total: Duration,
    pub outages: Vec<Outage>,
    /// Sondes perdues d'affilée, et instant de la première.
    streak: u32,
    streak_start_ms: u64,
}

impl Summary {
    /// Ajoute une sonde ; signale le début ou la fin d'une coupure.
    pub fn record(&mut self, sample: &Sample) -> Option<OutageChange> {
        self.sent += 1;
        let Some(rtt) = sample.rtt else {
            if self.streak == 0 {
                self.streak_start_ms = sample.at_ms;
            }
            self.streak += 1;
            if self.streak == OUTAGE_MIN_LOST {
                let outage = Outage {
                    start_ms: self.streak_start_ms,
                    end_ms: None,
                    lost: self.streak,
                };
                self.outages.push(outage);
                return Some(OutageChange::Started(outage));
            }
            if self.streak > OUTAGE_MIN_LOST
                && let Some(outage) = self.outages.last_mut()
            {
                outage.lost = self.streak;
            }
            return None;
        };
        self.answered += 1;
        self.rtt_total += rtt;
        self.rtt_min = Some(self.rtt_min.map_or(rtt, |min| min.min(rtt)));
        self.rtt_max = Some(self.rtt_max.map_or(rtt, |max| max.max(rtt)));
        let ended = self.streak >= OUTAGE_MIN_LOST;
        self.streak = 0;
        if !ended {
            return None;
        }
        let outage = self.outages.last_mut()?;
        outage.end_ms = Some(sample.at_ms);
        Some(OutageChange::Ended(*outage))
    }

    /// Part des sondes qui ont reçu une réponse, en pour cent.
    pub fn availability(&self) -> Option<f64> {
        (self.sent > 0).then(|| self.answered as f64 * 100.0 / self.sent as f64)
    }

    pub fn rtt_average(&self) -> Option<Duration> {
        u32::try_from(self.answered)
            .ok()
            .filter(|&answered| answered > 0)
            .map(|answered| self.rtt_total / answered)
    }

    /// « 120 sondes, 96 réponses : disponibilité 80,0 %, 2 coupures, latence 0,4 / 1,2 / 3,0 ms
    /// (min / moyenne / max). »
    pub fn describe(&self) -> String {
        let latency = match (self.rtt_min, self.rtt_average(), self.rtt_max) {
            (Some(min), Some(average), Some(max)) => trf(
                ", latence {} / {} / {} ms (min / moyenne / max)",
                &[&format_ms(min), &format_ms(average), &format_ms(max)],
            ),
            _ => String::new(),
        };
        trf(
            "{}, {} : disponibilité {}, {}{}.",
            &[
                &plural(self.sent, "{} sonde", "{} sondes"),
                &plural(self.answered, "{} réponse", "{} réponses"),
                &self
                    .availability()
                    .map_or_else(|| tr("inconnue").to_owned(), format_percent),
                &plural(self.outages.len() as u64, "{} coupure", "{} coupures"),
                &latency,
            ],
        )
    }
}

/// « 1 sonde », « 0 réponse », « 3 sondes perdues » : au-delà de 1, chaque mot prend un s.
pub fn count(n: u64, words: &str) -> String {
    if n <= 1 {
        return format!("{n} {words}");
    }
    let plural: Vec<String> = words.split(' ').map(|word| format!("{word}s")).collect();
    format!("{n} {}", plural.join(" "))
}

/// « 1,2 » : millisecondes avec une décimale et une virgule.
pub fn format_ms(duration: Duration) -> String {
    i18n::decimal(&format!("{:.1}", duration.as_secs_f64() * 1000.0))
}

/// « 99,5 % ».
pub fn format_percent(value: f64) -> String {
    i18n::decimal(&trf("{} %", &[&format!("{value:.1}")]))
}

/// Intervalle saisi : « 1s », « 500ms », « 0,5 s », « 2 » (secondes), dans les bornes.
pub fn parse_interval(text: &str) -> Result<Duration, String> {
    let text = text.trim().to_lowercase().replace(',', ".");
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let invalid = || {
        trf(
            "« {} » n'est pas un intervalle de {} à {} (exemples : 1s, 500ms, 2,5s)",
            &[
                &text,
                &format_seconds(INTERVAL_RANGE.0),
                &format_seconds(INTERVAL_RANGE.1),
            ],
        )
    };
    let number: f64 = number.parse().map_err(|_| invalid())?;
    let seconds = match unit.trim() {
        "" | "s" | "sec" => number,
        "ms" => number / 1000.0,
        _ => return Err(invalid()),
    };
    let interval = Duration::try_from_secs_f64(seconds).map_err(|_| invalid())?;
    if interval < INTERVAL_RANGE.0 || interval > INTERVAL_RANGE.1 {
        return Err(invalid());
    }
    Ok(interval)
}

/// « 0,5 s », « 10 s ».
pub fn format_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    if seconds.fract() == 0.0 {
        format!("{seconds:.0} s")
    } else {
        i18n::decimal(&format!("{seconds:.1} s"))
    }
}

/// Durée d'une coupure : « 12,0 s » sous la minute, « 2 min 05 s » au-delà.
pub fn format_length(duration: Duration) -> String {
    if duration < Duration::from_secs(60) {
        i18n::decimal(&format!("{:.1} s", duration.as_secs_f64()))
    } else {
        crate::watch::format_duration(duration)
    }
}

/// Heure d'une sonde, à la seconde : « 14:32:07 ».
pub fn format_clock(at_ms: u64) -> String {
    history::format_time_of_day(at_ms)
}

/// Sondes en CSV : heure, horodatage, numéro, méthode, latence en millisecondes (vide si
/// perdue), perdue (0 ou 1). Fichier lu par des scripts : en-têtes et format de l'heure
/// restent les mêmes dans les deux langues.
pub fn samples_csv(samples: &[Sample]) -> Result<Vec<u8>, csv::Error> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record([
        "heure",
        "horodatage_ms",
        "sonde",
        "methode",
        "latence_ms",
        "perdue",
    ])?;
    for sample in samples {
        writer.write_record([
            history::format_timestamp_seconds_in(i18n::Lang::Fr, sample.at_ms),
            sample.at_ms.to_string(),
            sample.sequence.to_string(),
            sample.method.to_string(),
            sample
                .rtt
                .map(|rtt| format!("{:.3}", rtt.as_secs_f64() * 1000.0))
                .unwrap_or_default(),
            u8::from(sample.rtt.is_none()).to_string(),
        ])?;
    }
    writer
        .into_inner()
        .map_err(|error| error.into_error().into())
}

/// Ce qui sonde l'appareil, remplaçable dans les tests.
pub trait Pinger: Send + Sync + 'static {
    /// Écho ICMP ; `Err` si le ping est indisponible sur ce système.
    fn icmp(
        &self,
        ip: Ipv4Addr,
        sequence: u16,
        timeout: Duration,
    ) -> impl Future<Output = Result<Option<Duration>, IcmpError>> + Send;

    /// Connexion TCP : la durée si l'appareil l'accepte ou la refuse.
    fn tcp(
        &self,
        ip: Ipv4Addr,
        port: u16,
        timeout: Duration,
    ) -> impl Future<Output = Option<Duration>> + Send;
}

/// Sondes réelles du système.
pub struct SystemPinger {
    icmp: Option<IcmpClient>,
}

impl SystemPinger {
    /// Doit être appelé depuis un runtime tokio.
    pub fn new() -> Self {
        Self {
            icmp: IcmpClient::new().ok(),
        }
    }
}

impl Default for SystemPinger {
    fn default() -> Self {
        Self::new()
    }
}

impl Pinger for SystemPinger {
    async fn icmp(
        &self,
        ip: Ipv4Addr,
        sequence: u16,
        timeout: Duration,
    ) -> Result<Option<Duration>, IcmpError> {
        match &self.icmp {
            Some(client) => client.echo(ip, sequence, timeout).await,
            None => Err(IcmpError::Unavailable(
                tr("ping interdit sur ce système").into(),
            )),
        }
    }

    async fn tcp(&self, ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<Duration> {
        let (verdict, rtt) = probe::try_port((ip, port).into(), timeout).await?;
        matches!(verdict, TcpVerdict::Open | TcpVerdict::Refused).then_some(rtt)
    }
}

pub struct DiagnoseConfig {
    pub ip: Ipv4Addr,
    pub interval: Duration,
    /// Ports essayés si l'appareil ignore le ping : ses services connus d'abord.
    pub tcp_ports: Vec<u16>,
}

impl DiagnoseConfig {
    /// Délai d'attente d'une réponse : l'intervalle, sans dépasser 2 s.
    fn timeout(&self) -> Duration {
        self.interval.min(Duration::from_secs(2))
    }
}

/// Sonde `config.ip` à intervalle fixe jusqu'à `cancel` ou fermeture du récepteur. ICMP d'abord.
/// Un ping perdu essaie aussi les ports TCP tant que l'appareil n'a jamais répondu au ping (pas
/// de fausse coupure au début), puis à partir de [`ICMP_MISSES_BEFORE_TCP`] pertes d'affilée ;
/// le port qui répond ne devient la méthode qu'après ces pertes d'affilée, ou si le ping est
/// indisponible. En TCP, le ping part en même temps : dès qu'il répond, on revient à ICMP.
pub async fn run<P: Pinger>(
    config: DiagnoseConfig,
    pinger: P,
    samples: mpsc::Sender<Sample>,
    cancel: CancellationToken,
) {
    let start_ms = history::now_millis();
    let started = Instant::now();
    let mut ticks = tokio::time::interval(config.interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut method = Method::Icmp;
    let mut icmp_answered = false;
    let mut icmp_usable = true;
    let mut icmp_misses = 0u32;
    let timeout = config.timeout();
    for sequence in 0u64.. {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = ticks.tick() => {}
        }
        let now_ms = || {
            start_ms + u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX - start_ms)
        };
        let sent_ms = now_ms();
        let ping = async {
            if !icmp_usable {
                return Err(());
            }
            pinger
                .icmp(config.ip, sequence as u16, timeout)
                .await
                .map_err(|_| ())
        };
        let probe = async {
            match method {
                Method::Tcp(port) => {
                    let (ping, tcp) = tokio::join!(ping, pinger.tcp(config.ip, port, timeout));
                    (ping, tcp.map(|rtt| (method, rtt, sent_ms)))
                }
                Method::Icmp => {
                    let ping = ping.await;
                    let try_tcp = !matches!(ping, Ok(Some(_)))
                        && (!icmp_answered || icmp_misses + 1 >= ICMP_MISSES_BEFORE_TCP);
                    if !try_tcp {
                        return (ping, None);
                    }
                    for &port in &config.tcp_ports {
                        // Chaque port muet prend un délai entier : sans l'heure de l'essai qui
                        // aboutit, la coupure finirait plusieurs secondes trop tôt.
                        let tried_ms = now_ms();
                        if let Some(rtt) = pinger.tcp(config.ip, port, timeout).await {
                            return (ping, Some((Method::Tcp(port), rtt, tried_ms)));
                        }
                    }
                    (ping, None)
                }
            }
        };
        let (ping, tcp) = tokio::select! {
            () = cancel.cancelled() => return,
            result = probe => result,
        };
        let ping = ping.unwrap_or_else(|()| {
            icmp_usable = false;
            None
        });
        if ping.is_some() {
            icmp_answered = true;
            icmp_misses = 0;
            method = Method::Icmp;
        } else {
            icmp_misses = icmp_misses.saturating_add(1);
        }
        let (used, rtt, at_ms) = match (ping, tcp) {
            (Some(rtt), _) => (Method::Icmp, Some(rtt), sent_ms),
            (None, Some((used, rtt, at_ms))) => (used, Some(rtt), at_ms),
            (None, None) => (method, None, sent_ms),
        };
        if icmp_misses >= ICMP_MISSES_BEFORE_TCP || !icmp_usable {
            method = used;
        }
        let sample = Sample {
            at_ms,
            sequence,
            method: used,
            rtt,
        };
        if samples.send(sample).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    fn sample(second: u64, rtt_ms: Option<u64>) -> Sample {
        Sample {
            at_ms: 1_000_000 + second * 1000,
            sequence: second,
            method: Method::Icmp,
            rtt: rtt_ms.map(Duration::from_millis),
        }
    }

    fn summary(pattern: &str) -> (Summary, Vec<OutageChange>) {
        let mut summary = Summary::default();
        let changes = pattern
            .chars()
            .enumerate()
            .filter_map(|(second, c)| {
                summary.record(&sample(second as u64, (c == 'o').then_some(2)))
            })
            .collect();
        (summary, changes)
    }

    #[test]
    fn an_isolated_loss_is_not_an_outage() {
        let (summary, changes) = summary("oo.oo.oo");
        assert!(changes.is_empty());
        assert!(summary.outages.is_empty());
        assert_eq!((summary.sent, summary.answered), (8, 6));
        assert_eq!(summary.availability(), Some(75.0));
    }

    #[test]
    fn outages_have_a_start_a_duration_and_a_lost_count() {
        let (summary, changes) = summary("oo...oooo....o..");
        let first = Outage {
            start_ms: 1_002_000,
            end_ms: Some(1_005_000),
            lost: 3,
        };
        assert_eq!(
            changes,
            [
                OutageChange::Started(Outage {
                    end_ms: None,
                    lost: 2,
                    ..first
                }),
                OutageChange::Ended(first),
                OutageChange::Started(Outage {
                    start_ms: 1_009_000,
                    end_ms: None,
                    lost: 2
                }),
                OutageChange::Ended(Outage {
                    start_ms: 1_009_000,
                    end_ms: Some(1_013_000),
                    lost: 4
                }),
                OutageChange::Started(Outage {
                    start_ms: 1_014_000,
                    end_ms: None,
                    lost: 2
                }),
            ]
        );
        assert_eq!(summary.outages[0].duration(0), Duration::from_secs(3));
        // La dernière coupure dure encore.
        assert_eq!(
            summary.outages[2].duration(1_020_000),
            Duration::from_secs(6)
        );
        assert_eq!(summary.availability(), Some(43.75));
    }

    #[test]
    fn latency_and_summary_text() {
        let mut summary = Summary::default();
        for (second, rtt) in [(0, Some(1)), (1, Some(3)), (2, None), (3, Some(2))] {
            summary.record(&sample(second, rtt));
        }
        assert_eq!(summary.rtt_average(), Some(Duration::from_millis(2)));
        assert_eq!(
            summary.describe(),
            "4 sondes, 3 réponses : disponibilité 75,0 %, 0 coupure, latence 1,0 / 2,0 / 3,0 ms \
             (min / moyenne / max)."
        );
        assert_eq!(
            Summary::default().describe(),
            "0 sonde, 0 réponse : disponibilité inconnue, 0 coupure."
        );
        let mut one = Summary::default();
        one.record(&sample(0, Some(2)));
        assert_eq!(
            one.describe(),
            "1 sonde, 1 réponse : disponibilité 100,0 %, 0 coupure, latence 2,0 / 2,0 / 2,0 ms \
             (min / moyenne / max)."
        );
        assert_eq!(count(2, "sonde perdue"), "2 sondes perdues");
        assert_eq!(count(1, "sonde perdue"), "1 sonde perdue");
    }

    #[test]
    fn intervals_are_parsed_and_bounded() {
        assert_eq!(parse_interval("1s"), Ok(Duration::from_secs(1)));
        assert_eq!(parse_interval(" 500ms "), Ok(Duration::from_millis(500)));
        assert_eq!(parse_interval("2,5 s"), Ok(Duration::from_millis(2500)));
        assert_eq!(parse_interval("10"), Ok(Duration::from_secs(10)));
        for wrong in ["0.2s", "11s", "vite", "1 min", ""] {
            assert!(parse_interval(wrong).is_err(), "{wrong}");
        }
        assert_eq!(format_seconds(Duration::from_millis(500)), "0,5 s");
        assert_eq!(format_seconds(Duration::from_secs(10)), "10 s");
        assert_eq!(format_length(Duration::from_millis(12_000)), "12,0 s");
        assert_eq!(format_length(Duration::from_secs(125)), "2 min 05 s");
    }

    #[test]
    fn csv_has_one_line_per_probe() {
        let mut lost = sample(1, None);
        lost.method = Method::Tcp(443);
        let csv = String::from_utf8(samples_csv(&[sample(0, Some(2)), lost]).unwrap()).unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines[0],
            "heure,horodatage_ms,sonde,methode,latence_ms,perdue"
        );
        assert!(
            lines[1].ends_with(",1000000,0,ICMP,2.000,0"),
            "{}",
            lines[1]
        );
        assert!(lines[2].ends_with(",1001000,1,TCP 443,,1"), "{}", lines[2]);
    }

    #[test]
    fn csv_keeps_its_format_in_english() {
        let french = {
            let _french = i18n::scoped(i18n::Lang::Fr);
            samples_csv(&[sample(0, Some(2))]).unwrap()
        };
        let _english = i18n::scoped(i18n::Lang::En);
        let english = samples_csv(&[sample(0, Some(2))]).unwrap();
        assert_eq!(english, french);
        let csv = String::from_utf8(english).unwrap();
        let hour = csv.lines().nth(1).unwrap().split(',').next().unwrap();
        assert!(
            hour.split(' ').next().unwrap().split('/').count() == 3,
            "{hour}"
        );
    }

    /// Appareil simulé : ignore le ping ou non, répond sur un port TCP, coupé à certaines
    /// sondes ; `ping_lost` : pings sans réponse alors que l'appareil est là.
    struct Device {
        answers_ping: bool,
        port: Option<u16>,
        down: Vec<u64>,
        ping_lost: Vec<u64>,
        sent: Mutex<u64>,
        tcp_tries: Arc<Mutex<Vec<u16>>>,
    }

    impl Device {
        fn new(answers_ping: bool, ping_lost: Vec<u64>) -> Self {
            Self {
                answers_ping,
                port: Some(443),
                down: Vec::new(),
                ping_lost,
                sent: Mutex::new(0),
                tcp_tries: Arc::default(),
            }
        }
    }

    impl Device {
        fn up(&self) -> bool {
            let sent = *self.sent.lock().unwrap();
            !self.down.contains(&sent)
        }
    }

    impl Pinger for Device {
        async fn icmp(
            &self,
            _ip: Ipv4Addr,
            _sequence: u16,
            _timeout: Duration,
        ) -> Result<Option<Duration>, IcmpError> {
            let sent = *self.sent.lock().unwrap();
            let answers = self.answers_ping && self.up() && !self.ping_lost.contains(&sent);
            *self.sent.lock().unwrap() += 1;
            let reply = answers.then_some(Duration::from_millis(1));
            Ok(reply)
        }

        async fn tcp(&self, _ip: Ipv4Addr, port: u16, _timeout: Duration) -> Option<Duration> {
            self.tcp_tries.lock().unwrap().push(port);
            let sent = *self.sent.lock().unwrap();
            let up = !self.down.contains(&sent.saturating_sub(1));
            (self.port == Some(port) && up).then_some(Duration::from_millis(3))
        }
    }

    async fn collect(device: Device, count: usize) -> Vec<Sample> {
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let config = DiagnoseConfig {
            ip: Ipv4Addr::new(10, 0, 0, 9),
            interval: Duration::from_secs(1),
            tcp_ports: vec![22, 443],
        };
        let task = tokio::spawn(run(config, device, tx, cancel.clone()));
        let mut samples = Vec::new();
        while samples.len() < count {
            samples.push(rx.recv().await.unwrap());
        }
        cancel.cancel();
        task.await.unwrap();
        samples
    }

    #[tokio::test(start_paused = true)]
    async fn pings_at_the_interval_and_reports_losses() {
        let device = Device {
            down: vec![2, 3],
            ..Device::new(true, Vec::new())
        };
        let tries = Arc::clone(&device.tcp_tries);
        let samples = collect(device, 6).await;
        let lost: Vec<u64> = samples
            .iter()
            .filter(|s| s.rtt.is_none())
            .map(|s| s.sequence)
            .collect();
        assert_eq!(lost, [2, 3]);
        assert!(samples.iter().all(|s| s.method == Method::Icmp));
        assert_eq!(samples[5].at_ms - samples[0].at_ms, 5000);
        // Deux pertes d'affilée seulement : pas d'essai TCP.
        assert!(tries.lock().unwrap().is_empty());
    }

    /// Appareil absent un moment, dont les essais perdus durent tout leur délai.
    struct Away {
        started: Instant,
        from: Duration,
        to: Duration,
    }

    impl Away {
        async fn reply(&self, timeout: Duration) -> Option<Duration> {
            let away = (self.from..self.to).contains(&self.started.elapsed());
            let wait = if away {
                timeout
            } else {
                Duration::from_millis(1)
            };
            tokio::time::sleep(wait).await;
            (!away).then_some(wait)
        }
    }

    impl Pinger for Away {
        async fn icmp(
            &self,
            _ip: Ipv4Addr,
            _sequence: u16,
            timeout: Duration,
        ) -> Result<Option<Duration>, IcmpError> {
            Ok(self.reply(timeout).await)
        }

        async fn tcp(&self, _ip: Ipv4Addr, _port: u16, timeout: Duration) -> Option<Duration> {
            self.reply(timeout).await
        }
    }

    /// L'appareil revenait pendant les essais TCP de la troisième sonde, et la coupure prenait
    /// fin au début de cette sonde : 1 s affichée pour 4 ou 5 s d'absence.
    #[tokio::test(start_paused = true)]
    async fn an_outage_lasts_until_the_try_that_answers() {
        for away in [4000, 4500, 5000] {
            let device = Away {
                started: Instant::now(),
                from: Duration::from_millis(1500),
                to: Duration::from_millis(1500 + away),
            };
            let (tx, mut rx) = mpsc::channel(16);
            let cancel = CancellationToken::new();
            let config = DiagnoseConfig {
                ip: Ipv4Addr::new(10, 0, 0, 9),
                interval: Duration::from_millis(500),
                tcp_ports: (1..=20).collect(),
            };
            let task = tokio::spawn(run(config, device, tx, cancel.clone()));
            let mut summary = Summary::default();
            let mut last = 0;
            let ended = loop {
                let sample = rx.recv().await.unwrap();
                assert!(sample.at_ms >= last, "les sondes restent dans l'ordre");
                last = sample.at_ms;
                if let Some(OutageChange::Ended(outage)) = summary.record(&sample) {
                    break outage;
                }
            };
            cancel.cancel();
            task.await.unwrap();
            let shown = u64::try_from(ended.duration(0).as_millis()).unwrap();
            assert!(
                (away..=away + 500).contains(&shown),
                "{shown} ms affichées pour {away} ms"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn falls_back_to_tcp_when_the_device_ignores_ping() {
        let device = Device::new(false, Vec::new());
        let tries = Arc::clone(&device.tcp_tries);
        let samples = collect(device, 5).await;
        let methods: Vec<Method> = samples.iter().map(|s| s.method).collect();
        assert!(methods.iter().all(|&method| method == Method::Tcp(443)));
        assert!(samples.iter().all(|s| s.rtt.is_some()));
        // Les ports dans l'ordre aux 3 premières sondes, puis 443 seul une fois la bascule faite.
        assert_eq!(
            *tries.lock().unwrap(),
            [22, 443, 22, 443, 22, 443, 443, 443]
        );
    }

    /// Avant, un premier ping perdu faisait passer en TCP pour toute la suite.
    #[tokio::test(start_paused = true)]
    async fn a_first_lost_ping_does_not_switch_to_tcp() {
        let samples = collect(Device::new(true, vec![0]), 5).await;
        let methods: Vec<Method> = samples.iter().map(|s| s.method).collect();
        assert_eq!(
            methods,
            [
                Method::Tcp(443),
                Method::Icmp,
                Method::Icmp,
                Method::Icmp,
                Method::Icmp
            ]
        );
        assert!(samples.iter().all(|s| s.rtt.is_some()));
    }

    #[tokio::test(start_paused = true)]
    async fn switches_to_tcp_after_three_lost_pings_and_back_to_icmp() {
        let samples = collect(Device::new(true, vec![2, 3, 4, 5, 6]), 9).await;
        let methods: Vec<Method> = samples.iter().map(|s| s.method).collect();
        let tcp = Method::Tcp(443);
        let icmp = Method::Icmp;
        assert_eq!(methods, [icmp, icmp, icmp, icmp, tcp, tcp, tcp, icmp, icmp]);
        let lost: Vec<u64> = samples
            .iter()
            .filter(|s| s.rtt.is_none())
            .map(|s| s.sequence)
            .collect();
        assert_eq!(lost, [2, 3]);
    }
}
