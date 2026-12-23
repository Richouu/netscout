//! Rapport de réseau (R8, étendu en 0.7.0) : au nom du client (réseau du carnet), résumé en
//! mots simples, fiche du réseau et second serveur DHCP, nouveautés depuis la dernière visite,
//! bilan de la surveillance (chronologie, appareils instables, hors ligne), alertes, appareils
//! en ligne et adresses libres. En PDF (même moteur et même style que les rapports de ScanDisk,
//! voir `pdf`), en HTML et en CSV.

use std::io::{self, Write};
use std::path::Path;

use crate::export::{ExportHost, UTF8_MARK, escape_html, neutralize_formula};
use crate::history::{Baseline, Snapshot, format_timestamp, format_timestamp_seconds, now_millis};
use crate::host::HostRecord;
use crate::i18n::{self, plural, pluralf, tr, trf};
use crate::iface::NetInterface;
use crate::netinfo::NetworkSheet;
use crate::osdetect::OsGuess;
use crate::pdf::{Document, Font, PAGE_HEIGHT, PAGE_WIDTH, Rgb, fit, text_width};
use crate::range::{FREE_LIST_MAX, TargetSet, free_caveat};
use crate::services;
use crate::store::Paths;
use crate::watch::summary::{DeviceHistory, WatchSummary};
use crate::watch::{JournalEntry, format_duration, is_running, journal_file, read_journal};

const LEFT: f32 = 40.0;
const RIGHT: f32 = PAGE_WIDTH - 40.0;
const TOP: f32 = 48.0;
/// Limite basse du contenu (le pied de page est en dessous).
const BOTTOM: f32 = PAGE_HEIGHT - 52.0;
const ROW: f32 = 11.0;
const SMALL: f32 = 7.5;
/// Hauteur de l'en-tête d'un tableau, d'une ligne de plus dans une cellule, et d'un titre.
const TABLE_HEADER: f32 = ROW + 3.0;
const LINE_STEP: f32 = 9.0;
const HEADING: f32 = 30.0;
/// Lignes de texte d'une cellule qui tiennent sur une page neuve, sous un titre et un en-tête.
const PAGE_LINES: usize =
    1 + ((BOTTOM - TOP - HEADING - 1.0 - TABLE_HEADER - ROW - 2.0) / LINE_STEP) as usize;

const INK: Rgb = [28, 33, 39];
const WEAK: Rgb = [90, 101, 112];
const LINE: Rgb = [215, 220, 226];
const CARD: Rgb = [242, 244, 247];
const STRIPE: Rgb = [247, 248, 250];
const ACCENT: Rgb = [42, 183, 169];
const ALERT: Rgb = [224, 75, 60];

type Label = fn() -> &'static str;

/// Colonnes de la liste des appareils : libellé, largeur dans le PDF.
const DEVICE_COLUMNS: [(Label, f32); 6] = [
    (|| "IP", 64.0),
    (|| tr("Nom"), 122.0),
    (|| "MAC", 80.0),
    (|| tr("Fabricant"), 90.0),
    (|| tr("Services"), 90.0),
    (|| tr("Système"), RIGHT - LEFT - 446.0),
];

/// Ce que montre le rapport.
pub struct Report<'a> {
    /// Nom du réseau dans le carnet (« Cabinet Dupont »).
    pub client: Option<&'a str>,
    pub range: &'a str,
    pub scanned_ms: u64,
    pub sheet: Option<&'a NetworkSheet>,
    /// Appareils en ligne, avec le nom et la note des favoris.
    pub hosts: &'a [ExportHost<'a>],
    /// Scan de référence : celui de la dernière visite, sinon le précédent de la plage.
    pub previous: Option<&'a Snapshot>,
    /// Nom de l'ordinateur qui a fait le rapport.
    pub computer: Option<&'a str>,
    /// Bilan de la dernière surveillance, lu dans son journal.
    pub watch: Option<&'a WatchSummary>,
    /// Critère d'instabilité, écrit tel quel.
    pub criterion: Option<&'a str>,
    /// Recherche des serveurs DHCP au moment du rapport (second serveur), ou pourquoi elle
    /// n'a pas été faite.
    pub dhcp: Option<&'a str>,
    /// Adresses libres de la plage, déjà mises en forme.
    pub free: Option<&'a str>,
}

impl Report<'_> {
    pub fn title(&self) -> String {
        match self.client {
            Some(client) => trf("Rapport réseau — {}", &[&client]),
            None => trf("Rapport réseau — {}", &[&self.range]),
        }
    }

    /// Ce qui a changé depuis le scan de référence : nouveaux et absents.
    fn changes(&self) -> (Vec<&ExportHost<'_>>, Vec<&HostRecord>) {
        let baseline = self
            .previous
            .map(|previous| Baseline::from_hosts(&previous.hosts));
        let new = self
            .hosts
            .iter()
            .filter(|host| baseline.as_ref().is_some_and(|b| b.is_new(host.record)))
            .collect();
        let gone = self
            .previous
            .map(|previous| {
                Baseline::missing(&previous.hosts, self.hosts.iter().map(|host| host.record))
            })
            .unwrap_or_default();
        (new, gone)
    }

    fn conflicts(&self) -> Vec<String> {
        self.hosts
            .iter()
            .filter_map(|host| host.record.conflict_note())
            .collect()
    }

    /// « Rapport du 07/12/2026 14:32 sur PC-ACCUEIL »
    fn made(&self) -> String {
        let at = format_timestamp(now_millis());
        match self.computer {
            Some(computer) => trf("Rapport établi le {} sur {}", &[&at, &computer]),
            None => trf("Rapport établi le {}", &[&at]),
        }
    }

    /// Période couverte : la surveillance si elle existe, sinon le scan.
    fn period(&self) -> String {
        match self.watch {
            Some(watch) => trf(
                "Surveillance du {} au {}{} ({}) — scan du {}",
                &[
                    &format_timestamp(watch.started_ms),
                    &format_timestamp(watch.ended_ms),
                    &still_running(watch.running),
                    &format_duration(watch.duration()),
                    &format_timestamp(self.scanned_ms),
                ],
            ),
            None => trf("Scan du {}", &[&format_timestamp(self.scanned_ms)]),
        }
    }

    /// Résumé en tête, en mots simples.
    pub fn plain_summary(&self) -> Vec<String> {
        let (new, gone) = self.changes();
        let conflicts = self.conflicts();
        let n = |count: usize| count as u64;
        let mut lines = vec![pluralf(
            n(self.hosts.len()),
            "{} appareil répond sur le réseau {} au moment du scan.",
            "{} appareils répondent sur le réseau {} au moment du scan.",
            &[&self.range],
        )];
        if self.previous.is_some() {
            lines.push(if new.is_empty() && gone.is_empty() {
                tr("Depuis la dernière visite, rien n'a changé.").to_owned()
            } else {
                trf(
                    "Depuis la dernière visite : {}, {}.",
                    &[
                        &plural(n(new.len()), "{} nouvel appareil", "{} nouveaux appareils"),
                        &plural(n(gone.len()), "{} appareil absent", "{} appareils absents"),
                    ],
                )
            });
        }
        if let Some(watch) = self.watch {
            let unstable = watch.unstable();
            let departures = watch
                .timeline
                .iter()
                .filter(|entry| matches!(entry.event, crate::watch::Event::Left { .. }))
                .count();
            lines.push(trf(
                "Surveillance pendant {} : {}, {}.",
                &[
                    &format_duration(watch.duration()),
                    &plural(
                        n(watch.new_devices.len()),
                        "{} appareil jamais vu avant",
                        "{} appareils jamais vus avant",
                    ),
                    &plural(
                        n(departures),
                        "{} passage hors ligne",
                        "{} passages hors ligne",
                    ),
                ],
            ));
            if unstable.is_empty() {
                lines.push(tr("Aucun appareil instable.").to_owned());
            } else {
                let names: Vec<String> = unstable
                    .iter()
                    .map(|history| {
                        pluralf(
                            u64::from(history.cuts()),
                            "{1} ({0} coupure)",
                            "{1} ({0} coupures)",
                            &[&history.device.label()],
                        )
                    })
                    .collect();
                lines.push(pluralf(
                    n(unstable.len()),
                    "Un appareil instable : {1}.",
                    "{0} appareils instables : {1}.",
                    &[&names.join(", ")],
                ));
            }
            let offline = watch.offline_now();
            if !offline.is_empty() {
                lines.push(plural(
                    n(offline.len()),
                    "{} appareil hors ligne à la fin de la période.",
                    "{} appareils hors ligne à la fin de la période.",
                ));
            }
        }
        lines.push(if conflicts.is_empty() {
            tr("Aucun conflit d'adresse IP.").to_owned()
        } else {
            plural(
                n(conflicts.len()),
                "{} conflit d'adresse IP : deux appareils se disputent une adresse.",
                "{} conflits d'adresses IP : deux appareils se disputent une adresse.",
            )
        });
        if let Some(dhcp) = self.dhcp {
            lines.push(dhcp.to_owned());
        }
        lines
    }
}

/// Format du rapport, d'après l'extension du fichier : .html, .csv, sinon PDF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportFormat {
    Pdf,
    Html,
    Csv,
}

impl ReportFormat {
    pub fn from_path(path: &Path) -> Self {
        Self::from_extension(path).unwrap_or(Self::Pdf)
    }

    /// Format désigné par l'extension du fichier, le PDF sans extension ; `None` pour une
    /// extension qui n'est pas celle d'un format de rapport.
    pub fn from_extension(path: &Path) -> Option<Self> {
        let Some(ext) = path.extension() else {
            return Some(Self::Pdf);
        };
        match ext.to_str().map(str::to_ascii_lowercase).as_deref() {
            Some("pdf") => Some(Self::Pdf),
            Some("html" | "htm") => Some(Self::Html),
            Some("csv") => Some(Self::Csv),
            _ => None,
        }
    }
}

/// Écrit le rapport dans le format demandé.
pub fn write_report(report: &Report<'_>, format: ReportFormat, w: impl Write) -> io::Result<()> {
    match format {
        ReportFormat::Pdf => write_pdf(report, w),
        ReportFormat::Html => write_html(report, w),
        ReportFormat::Csv => write_csv(report, w),
    }
}

/// Une surveillance plus ancienne que cela n'est plus jointe au rapport.
pub const WATCH_MAX_AGE_MS: u64 = 24 * 3600 * 1000;

/// Bilan de la dernière surveillance du journal, si elle tourne encore ou s'est arrêtée il y a
/// moins de 24 h. Le journal est lu sur le disque : une surveillance en tâche de fond compte.
pub fn recent_watch(paths: &Paths, now_ms: u64) -> Option<WatchSummary> {
    let entries = read_journal(&journal_file(paths)).ok()?;
    let mut summary = WatchSummary::from_journal(&entries, now_ms)?;
    if !summary.running && now_ms.saturating_sub(summary.ended_ms) > WATCH_MAX_AGE_MS {
        return None;
    }
    // Journal sans « arrêt » mais verrou libre : surveillance interrompue (coupure, plantage).
    if summary.running && !is_running(paths) {
        summary.running = false;
        summary.ended_ms = entries.last().map_or(summary.ended_ms, |entry| entry.at_ms);
    }
    Some(summary)
}

/// Adresses libres de la plage, mises en forme pour le rapport ; `None` au-delà de
/// `FREE_LIST_MAX` adresses. Un appareil que la surveillance dit hors ligne garde son adresse :
/// elle n'est pas libre.
pub fn free_text<'a>(
    scanned: &TargetSet,
    online: impl IntoIterator<Item = &'a HostRecord>,
    watch: Option<&WatchSummary>,
    interfaces: &[NetInterface],
) -> Option<String> {
    if scanned.len() > FREE_LIST_MAX {
        return None;
    }
    let offline = watch
        .map(WatchSummary::offline_now)
        .unwrap_or_default()
        .into_iter()
        .map(|history| history.device.ip);
    let taken = online.into_iter().map(|host| host.ip).chain(offline).chain(
        interfaces
            .iter()
            .flat_map(|interface| interface.networks.iter().map(|network| network.addr())),
    );
    let free = scanned.without(taken);
    Some(format!(
        "{} {}",
        pluralf(
            free.len(),
            "{} adresse libre : {}.",
            "{} adresses libres : {}.",
            &[&if free.is_empty() {
                tr("aucune").to_owned()
            } else {
                free.to_text()
            }],
        ),
        free_caveat()
    ))
}

/// Nom de cet ordinateur, pour l'en-tête du rapport.
pub fn computer_name() -> Option<String> {
    let from_env = ["COMPUTERNAME", "HOSTNAME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|name| name.to_string_lossy().trim().to_owned())
        .find(|name| !name.is_empty());
    from_env.or_else(|| {
        ["/proc/sys/kernel/hostname", "/etc/hostname"]
            .into_iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .map(|name| name.trim().to_owned())
            .find(|name| !name.is_empty())
    })
}

/// Une ligne de la chronologie : date à la seconde et phrase du journal.
fn timeline_row(entry: &JournalEntry) -> (String, String) {
    (
        format_timestamp_seconds(entry.at_ms),
        entry.event.describe(),
    )
}

/// Colonnes du tableau des appareils instables.
fn unstable_headers() -> [&'static str; 5] {
    [
        tr("Appareil"),
        tr("Coupures"),
        tr("Hors ligne"),
        tr("Pertes et réponse"),
        tr("État"),
    ]
}

/// « , toujours en cours » pour une surveillance qui n'est pas finie.
fn still_running(running: bool) -> &'static str {
    if running {
        tr(", toujours en cours")
    } else {
        ""
    }
}

fn unstable_cells(history: &DeviceHistory) -> [String; 5] {
    [
        history.device.label(),
        history.cuts().to_string(),
        format_duration(history.offline),
        history
            .quality
            .map_or_else(|| tr("non mesuré").to_owned(), |quality| quality.describe()),
        if history.offline_now {
            tr("Hors-ligne").to_owned()
        } else {
            tr("En ligne").to_owned()
        },
    ]
}

struct Layout {
    doc: Document,
    y: f32,
}

impl Layout {
    fn new_page(&mut self) {
        self.doc.add_page();
        self.y = TOP;
    }

    fn ensure(&mut self, height: f32) -> bool {
        if self.y + height > BOTTOM {
            self.new_page();
            true
        } else {
            false
        }
    }

    fn heading(&mut self, title: &str) {
        self.heading_above(title, 30.0);
    }

    /// Titre gardé sur la même page que les `next` points qui le suivent.
    fn heading_above(&mut self, title: &str, next: f32) {
        self.ensure(HEADING + next + 0.5);
        self.y += 20.0;
        self.doc.text(LEFT, self.y, 12.0, Font::Bold, INK, title);
        self.y += 6.0;
        self.doc.hline(LEFT, RIGHT, self.y, 0.6, LINE);
        self.y += 4.0;
    }

    fn note(&mut self, note: &str, color: Rgb) {
        self.ensure(ROW + 2.0);
        self.y += 11.0;
        let note = fit(note, RIGHT - LEFT, 8.5, Font::Regular);
        self.doc
            .text(LEFT, self.y, 8.5, Font::Regular, color, &note);
    }

    /// Texte sur plusieurs lignes, coupé aux espaces.
    fn paragraph(&mut self, text: &str, color: Rgb) {
        for line in wrap(text, RIGHT - LEFT, 8.5) {
            self.note(&line, color);
        }
    }

    /// Tableau simple : colonnes de largeurs données, en-tête répété à chaque page.
    fn table<const N: usize>(
        &mut self,
        headers: [&str; N],
        widths: [f32; N],
        rows: &[[String; N]],
    ) {
        self.ensure(table_start(widths, rows));
        let header = |layout: &mut Self| {
            layout.y += ROW;
            let mut x = LEFT;
            for (label, width) in headers.iter().zip(widths) {
                layout.doc.text(x, layout.y, SMALL, Font::Bold, WEAK, label);
                x += width;
            }
            layout.y += 3.0;
            layout.doc.hline(LEFT, RIGHT, layout.y, 0.4, LINE);
        };
        header(self);
        for (index, cells) in rows.iter().enumerate() {
            let wrapped = wrap_cells(cells, widths);
            let lines = line_count(&wrapped);
            let mut first = 0;
            // Une ligne plus haute qu'une page se poursuit sur la suivante.
            while first < lines {
                let left = lines - first;
                if self.ensure(row_height(left)) {
                    header(self);
                }
                self.y += ROW;
                let room = 1 + ((BOTTOM - self.y - 2.0) / LINE_STEP) as usize;
                let count = left.min(room);
                let extra = (count - 1) as f32 * LINE_STEP;
                if index % 2 == 1 {
                    self.doc.rect(
                        LEFT - 3.0,
                        self.y - 8.5,
                        RIGHT - LEFT + 6.0,
                        ROW + extra,
                        STRIPE,
                    );
                }
                let mut x = LEFT;
                for ((cell, width), lines) in cells.iter().zip(widths).zip(&wrapped) {
                    let color = if cell == "Hors-ligne" { ALERT } else { INK };
                    for (n, line) in lines.iter().skip(first).take(count).enumerate() {
                        let shown = fit(line, width - 4.0, SMALL, Font::Regular);
                        self.doc.text(
                            x,
                            self.y + n as f32 * LINE_STEP,
                            SMALL,
                            Font::Regular,
                            color,
                            &shown,
                        );
                    }
                    x += width;
                }
                self.y += extra;
                first += count;
            }
        }
    }

    fn devices(&mut self, rows: &[[String; 6]]) {
        self.table(
            DEVICE_COLUMNS.map(|(label, _)| label()),
            DEVICE_COLUMNS.map(|(_, width)| width),
            rows,
        );
    }
}

fn wrap_cells<const N: usize>(cells: &[String; N], widths: [f32; N]) -> Vec<Vec<String>> {
    cells
        .iter()
        .zip(widths)
        .map(|(cell, width)| wrap(cell, width - 4.0, SMALL))
        .collect()
}

fn line_count(wrapped: &[Vec<String>]) -> usize {
    wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1)
}

/// Place à trouver pour une ligne du tableau ; plus haute qu'une page, elle commence n'importe où.
fn row_height(lines: usize) -> f32 {
    let together = if lines <= PAGE_LINES { lines - 1 } else { 0 };
    ROW + together as f32 * LINE_STEP + 2.0
}

/// Place d'un tableau jusqu'à sa première ligne : l'en-tête ne reste pas seul en bas d'une page.
fn table_start<const N: usize>(widths: [f32; N], rows: &[[String; N]]) -> f32 {
    let first = rows.first().map_or(0.0, |cells| {
        row_height(line_count(&wrap_cells(cells, widths)))
    });
    TABLE_HEADER + first
}

fn devices_start(rows: &[[String; 6]]) -> f32 {
    table_start(DEVICE_COLUMNS.map(|(_, width)| width), rows)
}

/// Coupe `text` en lignes qui tiennent dans `width`, aux espaces ; un mot plus long qu'une ligne
/// se poursuit sur la suivante.
fn wrap(text: &str, width: f32, size: f32) -> Vec<String> {
    let too_wide = |text: &str| text_width(text, size, Font::Regular) > width;
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() {
            let candidate = format!("{line} {word}");
            if !too_wide(&candidate) {
                line = candidate;
                continue;
            }
            lines.push(std::mem::take(&mut line));
        }
        for c in word.chars() {
            line.push(c);
            if line.chars().count() > 1 && too_wide(&line) {
                line.pop();
                lines.push(std::mem::replace(&mut line, c.to_string()));
            }
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// Bilan de la surveillance : période, nouveaux appareils, appareils instables (avec le
/// critère), hors ligne en fin de période et chronologie.
fn watch_sections(layout: &mut Layout, report: &Report<'_>, watch: &WatchSummary) {
    layout.heading(tr("Surveillance"));
    layout.paragraph(&watch_period(watch), INK);
    if !watch.new_devices.is_empty() {
        layout.note(
            &trf(
                "Nouveaux appareils, jamais vus avant ({})",
                &[&watch.new_devices.len()],
            ),
            ACCENT,
        );
        for device in &watch.new_devices {
            layout.note(&format!("  {}", device.label()), INK);
        }
    }

    let unstable = watch.unstable();
    let rows: Vec<[String; 5]> = unstable.iter().map(|h| unstable_cells(h)).collect();
    let widths = [170.0, 45.0, 55.0, 205.0, RIGHT - LEFT - 475.0];
    let criterion = report.criterion.unwrap_or_default();
    let explained = wrap(criterion, RIGHT - LEFT, 8.5).len() as f32 * ROW;
    layout.heading_above(
        &trf("Appareils instables ({})", &[&unstable.len()]),
        explained + table_start(widths, &rows),
    );
    layout.paragraph(criterion, WEAK);
    if unstable.is_empty() {
        layout.note(tr("Aucun appareil instable pendant la période."), INK);
    } else {
        layout.table(unstable_headers(), widths, &rows);
    }

    let offline = watch.offline_now();
    if !offline.is_empty() {
        layout.heading(&trf("Hors-ligne en fin de période ({})", &[&offline.len()]));
        for history in offline {
            layout.note(&offline_line(history), ALERT);
        }
    }

    let rows: Vec<[String; 2]> = watch
        .timeline
        .iter()
        .map(|entry| {
            let (at, text) = timeline_row(entry);
            [at, text]
        })
        .collect();
    let widths = [90.0, RIGHT - LEFT - 90.0];
    layout.heading_above(
        &trf(
            "Chronologie des connexions et déconnexions ({})",
            &[&watch.timeline.len()],
        ),
        table_start(widths, &rows),
    );
    if rows.is_empty() {
        layout.note(tr("Aucun changement pendant la période."), INK);
    } else {
        layout.table([tr("Date"), tr("Événement")], widths, &rows);
    }
}

/// « Réseau … surveillé du … au … (durée), N appareils présents au départ. »
fn watch_period(watch: &WatchSummary) -> String {
    trf(
        "Réseau {} surveillé du {} au {}{} ({}), {} appareils présents au départ.",
        &[
            &watch.network,
            &format_timestamp(watch.started_ms),
            &format_timestamp(watch.ended_ms),
            &still_running(watch.running),
            &format_duration(watch.duration()),
            &watch.present_at_start,
        ],
    )
}

/// « Comparaison avec le scan du … (N appareils en ligne). »
fn compared_with(previous: &Snapshot) -> String {
    trf(
        "Comparaison avec le scan du {} ({} appareils en ligne).",
        &[
            &format_timestamp(previous.started_ms),
            &previous.hosts.len(),
        ],
    )
}

/// « appareil — hors ligne 3 min en tout »
fn offline_line(history: &DeviceHistory) -> String {
    trf(
        "{} — hors ligne {} en tout",
        &[&history.device.label(), &format_duration(history.offline)],
    )
}

fn name_of(record: &HostRecord, label: Option<&str>) -> String {
    label
        .or(record.hostname.as_deref())
        .or(record.web_title.as_deref())
        .unwrap_or("")
        .to_owned()
}

fn cells(record: &HostRecord, label: Option<&str>) -> [String; 6] {
    [
        record.ip.to_string(),
        name_of(record, label),
        record.mac.map(|mac| mac.to_string()).unwrap_or_default(),
        record.vendor.clone().unwrap_or_default(),
        services::summary(&record.services),
        record.os.as_ref().map(OsGuess::label).unwrap_or_default(),
    ]
}

/// Écrit le rapport complet.
pub fn write_pdf(report: &Report<'_>, w: impl Write) -> io::Result<()> {
    let mut layout = Layout {
        doc: Document::new(&report.title()),
        y: TOP,
    };
    layout.new_page();
    let (new, gone) = report.changes();
    let conflicts = report.conflicts();

    let alerts = conflicts.len() + report.watch.map_or(0, |watch| watch.unstable().len());
    header(&mut layout, report, new.len(), gone.len(), alerts);

    layout.heading(tr("En bref"));
    for line in report.plain_summary() {
        layout.paragraph(&line, INK);
    }

    if report.sheet.is_some() || report.dhcp.is_some() {
        layout.heading(tr("Fiche du réseau"));
        let mut rows = report.sheet.map(NetworkSheet::rows).unwrap_or_default();
        if let Some(dhcp) = report.dhcp {
            rows.push((tr("Second serveur DHCP"), dhcp.to_owned()));
        }
        for (label, value) in rows {
            layout.ensure(ROW + 2.0);
            layout.y += ROW;
            layout
                .doc
                .text(LEFT, layout.y, 8.5, Font::Regular, WEAK, label);
            for (n, line) in wrap(&value, RIGHT - LEFT - 110.0, 8.5).iter().enumerate() {
                if n > 0 {
                    layout.ensure(ROW + 2.0);
                    layout.y += ROW;
                }
                let line = fit(line, RIGHT - LEFT - 110.0, 8.5, Font::Regular);
                layout
                    .doc
                    .text(LEFT + 110.0, layout.y, 8.5, Font::Regular, INK, &line);
            }
        }
    }

    layout.heading(tr("Nouveautés depuis la dernière visite"));
    match report.previous {
        None => layout.note(
            tr("Première visite enregistrée pour cette plage : rien à comparer."),
            WEAK,
        ),
        Some(previous) => {
            layout.note(&compared_with(previous), WEAK);
            if new.is_empty() && gone.is_empty() {
                layout.note(
                    tr("Aucun changement : les mêmes appareils sont présents."),
                    INK,
                );
            }
            if !new.is_empty() {
                let rows: Vec<[String; 6]> = new
                    .iter()
                    .map(|host| cells(host.record, host.label))
                    .collect();
                layout.ensure(ROW + devices_start(&rows) + 0.5);
                layout.note(&trf("Nouveaux appareils ({})", &[&new.len()]), ACCENT);
                layout.devices(&rows);
            }
            if !gone.is_empty() {
                let rows: Vec<[String; 6]> =
                    gone.iter().map(|record| cells(record, None)).collect();
                layout.ensure(4.0 + ROW + devices_start(&rows) + 0.5);
                layout.y += 4.0;
                layout.note(&trf("Appareils absents ({})", &[&gone.len()]), ALERT);
                layout.devices(&rows);
            }
        }
    }

    if let Some(watch) = report.watch {
        watch_sections(&mut layout, report, watch);
    }

    if !conflicts.is_empty() {
        layout.heading(tr("Alertes"));
        for conflict in &conflicts {
            layout.paragraph(conflict, ALERT);
        }
    }

    let rows: Vec<[String; 6]> = report
        .hosts
        .iter()
        .map(|host| cells(host.record, host.label))
        .collect();
    layout.heading_above(
        &trf("Appareils en ligne ({})", &[&report.hosts.len()]),
        devices_start(&rows),
    );
    layout.devices(&rows);
    if let Some(free) = report.free {
        layout.heading(tr("Adresses IP libres"));
        layout.paragraph(free, INK);
    }
    let noted: Vec<&ExportHost<'_>> = report
        .hosts
        .iter()
        .filter(|host| host.note.is_some_and(|note| !note.is_empty()))
        .collect();
    if !noted.is_empty() {
        layout.heading(tr("Notes"));
        for host in noted {
            let name = name_of(host.record, host.label);
            layout.note(
                &trf(
                    "{} {} : {}",
                    &[&host.record.ip, &name, &host.note.unwrap_or_default()],
                ),
                INK,
            );
        }
    }

    footers(&mut layout.doc, report);
    layout.doc.write(w)
}

/// Titre, client, date et chiffres clés.
fn header(layout: &mut Layout, report: &Report<'_>, new: usize, gone: usize, alerts: usize) {
    let doc = &mut layout.doc;
    layout.y += 18.0;
    doc.text(LEFT, layout.y, 18.0, Font::Bold, INK, tr("Rapport réseau"));
    layout.y += 18.0;
    let client = fit(
        report.client.unwrap_or(report.range),
        RIGHT - LEFT,
        11.0,
        Font::Bold,
    );
    doc.text(LEFT, layout.y, 11.0, Font::Bold, INK, &client);
    layout.y += 13.0;
    let date = fit(&report.period(), RIGHT - LEFT, 8.5, Font::Regular);
    doc.text(LEFT, layout.y, 8.5, Font::Regular, WEAK, &date);
    layout.y += 11.0;
    let made = trf("Plage {} — {}", &[&report.range, &report.made()]);
    let made = fit(&made, RIGHT - LEFT, 8.5, Font::Regular);
    doc.text(LEFT, layout.y, 8.5, Font::Regular, WEAK, &made);
    layout.y += 12.0;

    let compared = report.previous.is_some();
    let cards = [
        (
            report.hosts.len().to_string(),
            tr("appareils en ligne"),
            false,
        ),
        (
            if compared {
                new.to_string()
            } else {
                "—".to_owned()
            },
            tr("nouveaux depuis la visite"),
            false,
        ),
        (
            if compared {
                gone.to_string()
            } else {
                "—".to_owned()
            },
            tr("absents depuis la visite"),
            gone > 0,
        ),
        (alerts.to_string(), tr("alertes"), alerts > 0),
    ];
    let gap = 6.0;
    let width = (RIGHT - LEFT - gap * (cards.len() as f32 - 1.0)) / cards.len() as f32;
    for (i, (value, label, alert)) in cards.iter().enumerate() {
        let x = LEFT + i as f32 * (width + gap);
        doc.rect(x, layout.y, width, 38.0, CARD);
        let color = if *alert { ALERT } else { INK };
        doc.text(x + 7.0, layout.y + 17.0, 12.0, Font::Bold, color, value);
        let label = fit(label, width - 12.0, SMALL, Font::Regular);
        doc.text(x + 7.0, layout.y + 30.0, SMALL, Font::Regular, WEAK, &label);
    }
    layout.y += 38.0;
}

fn footers(doc: &mut Document, report: &Report<'_>) {
    let total = doc.page_count();
    let left = trf(
        "NetScout {} — généré le {}{}",
        &[
            &env!("CARGO_PKG_VERSION"),
            &format_timestamp(now_millis()),
            &report
                .client
                .map(|client| format!(" · {client}"))
                .unwrap_or_default(),
        ],
    );
    let y = PAGE_HEIGHT - 28.0;
    for page in 0..total {
        doc.select_page(page);
        doc.hline(LEFT, RIGHT, y - 10.0, 0.4, LINE);
        let label = trf("Page {} / {}", &[&(page + 1), &total]);
        let room = RIGHT - LEFT - text_width(&label, 7.0, Font::Regular) - 20.0;
        let left = fit(
            &format!("{left} · {}", report.range),
            room,
            7.0,
            Font::Regular,
        );
        doc.text(LEFT, y, 7.0, Font::Regular, WEAK, &left);
        doc.text_right(RIGHT, y, 7.0, Font::Regular, WEAK, &label);
    }
}

/// Le même rapport en une page HTML autonome (sans script ni ressource externe).
pub fn write_html(report: &Report<'_>, mut w: impl Write) -> io::Result<()> {
    let (new, gone) = report.changes();
    let mut html = String::new();
    let mut push = |text: &str| html.push_str(text);
    push(&format!(
        "<!doctype html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n\
         <style>\n:root {{ color-scheme: light dark; }}\n\
         body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 70rem; \
         padding: 0 1rem; line-height: 1.45; }}\n\
         table {{ border-collapse: collapse; width: 100%; margin: .5rem 0 1rem; }}\n\
         th, td {{ text-align: left; padding: .3rem .5rem; border-bottom: 1px solid #8884; \
         vertical-align: top; }}\n\
         th {{ font-size: .85em; opacity: .75; }}\n\
         .weak {{ opacity: .7; }} .alert, .offline {{ color: #cf222e; font-weight: 600; }}\n\
         .new {{ color: #1a7f75; font-weight: 600; }}\n\
         .summary {{ border-left: 4px solid #2ab7a9; padding: .2rem 1rem; }}\n\
         </style>\n</head>\n<body>\n",
        i18n::current().code(),
        escape_html(&report.title())
    ));
    push(&format!(
        "<h1>{}</h1>\n<p><strong>{}</strong><br><span class=\"weak\">{}<br>{}</span></p>\n",
        tr("Rapport réseau"),
        escape_html(report.client.unwrap_or(report.range)),
        escape_html(&trf("{} — plage {}", &[&report.period(), &report.range])),
        escape_html(&report.made())
    ));
    push(&format!(
        "<h2>{}</h2>\n<div class=\"summary\">\n",
        tr("En bref")
    ));
    for line in report.plain_summary() {
        push(&format!("<p>{}</p>\n", escape_html(&line)));
    }
    push("</div>\n");
    let mut sheet = report.sheet.map(NetworkSheet::rows).unwrap_or_default();
    if let Some(dhcp) = report.dhcp {
        sheet.push((tr("Second serveur DHCP"), dhcp.to_owned()));
    }
    if !sheet.is_empty() {
        push(&format!("<h2>{}</h2>\n<table>\n", tr("Fiche du réseau")));
        for (label, value) in sheet {
            push(&format!(
                "<tr><th>{}</th><td>{}</td></tr>\n",
                escape_html(label),
                escape_html(&value)
            ));
        }
        push("</table>\n");
    }
    let device_table = |html: &mut String, rows: Vec<[String; 6]>| {
        html.push_str("<table>\n<tr>");
        for (label, _) in DEVICE_COLUMNS {
            html.push_str(&format!("<th>{}</th>", escape_html(label())));
        }
        html.push_str("</tr>\n");
        for cells in rows {
            html.push_str("<tr>");
            for cell in cells {
                html.push_str(&format!("<td>{}</td>", escape_html(&cell)));
            }
            html.push_str("</tr>\n");
        }
        html.push_str("</table>\n");
    };
    if let Some(previous) = report.previous {
        html.push_str(&format!(
            "<h2>{}</h2>\n<p class=\"weak\">{}</p>\n",
            tr("Nouveautés depuis la dernière visite"),
            escape_html(&compared_with(previous))
        ));
        if !new.is_empty() {
            html.push_str(&format!(
                "<p class=\"new\">{}</p>\n",
                trf("Nouveaux appareils ({})", &[&new.len()])
            ));
            device_table(
                &mut html,
                new.iter()
                    .map(|host| cells(host.record, host.label))
                    .collect(),
            );
        }
        if !gone.is_empty() {
            html.push_str(&format!(
                "<p class=\"alert\">{}</p>\n",
                trf("Appareils absents ({})", &[&gone.len()])
            ));
            device_table(
                &mut html,
                gone.iter().map(|record| cells(record, None)).collect(),
            );
        }
    }
    if let Some(watch) = report.watch {
        html.push_str(&format!(
            "<h2>{}</h2>\n<p>{}</p>\n",
            tr("Surveillance"),
            escape_html(&watch_period(watch))
        ));
        if !watch.new_devices.is_empty() {
            html.push_str(&format!(
                "<p class=\"new\">{}</p>\n<ul>\n",
                trf(
                    "Nouveaux appareils, jamais vus avant ({})",
                    &[&watch.new_devices.len()]
                )
            ));
            for device in &watch.new_devices {
                html.push_str(&format!("<li>{}</li>\n", escape_html(&device.label())));
            }
            html.push_str("</ul>\n");
        }
        let unstable = watch.unstable();
        html.push_str(&format!(
            "<h2>{}</h2>\n",
            trf("Appareils instables ({})", &[&unstable.len()])
        ));
        if let Some(criterion) = report.criterion {
            html.push_str(&format!(
                "<p class=\"weak\">{}</p>\n",
                escape_html(criterion)
            ));
        }
        if unstable.is_empty() {
            html.push_str(&format!(
                "<p>{}</p>\n",
                tr("Aucun appareil instable pendant la période.")
            ));
        } else {
            html.push_str("<table>\n<tr>");
            for label in unstable_headers() {
                html.push_str(&format!("<th>{}</th>", escape_html(label)));
            }
            html.push_str("</tr>\n");
            for history in unstable {
                html.push_str("<tr>");
                for cell in unstable_cells(history) {
                    let class = if cell == tr("Hors-ligne") {
                        " class=\"offline\""
                    } else {
                        ""
                    };
                    html.push_str(&format!("<td{class}>{}</td>", escape_html(&cell)));
                }
                html.push_str("</tr>\n");
            }
            html.push_str("</table>\n");
        }
        let offline = watch.offline_now();
        if !offline.is_empty() {
            html.push_str(&format!(
                "<h2>{}</h2>\n<ul>\n",
                trf("Hors-ligne en fin de période ({})", &[&offline.len()])
            ));
            for history in offline {
                html.push_str(&format!(
                    "<li class=\"offline\">{}</li>\n",
                    escape_html(&offline_line(history))
                ));
            }
            html.push_str("</ul>\n");
        }
        html.push_str(&format!(
            "<h2>{}</h2>\n<table>\n<tr><th>{}</th><th>{}</th></tr>\n",
            trf(
                "Chronologie des connexions et déconnexions ({})",
                &[&watch.timeline.len()]
            ),
            tr("Date"),
            tr("Événement")
        ));
        for entry in &watch.timeline {
            let (at, text) = timeline_row(entry);
            let class = if matches!(entry.event, crate::watch::Event::Left { .. }) {
                " class=\"offline\""
            } else {
                ""
            };
            html.push_str(&format!(
                "<tr><td>{}</td><td{class}>{}</td></tr>\n",
                escape_html(&at),
                escape_html(&text)
            ));
        }
        html.push_str("</table>\n");
    }
    let conflicts = report.conflicts();
    if !conflicts.is_empty() {
        html.push_str(&format!("<h2>{}</h2>\n", tr("Alertes")));
        for conflict in conflicts {
            html.push_str(&format!(
                "<p class=\"alert\">{}</p>\n",
                escape_html(&conflict)
            ));
        }
    }
    html.push_str(&format!(
        "<h2>{}</h2>\n",
        trf("Appareils en ligne ({})", &[&report.hosts.len()])
    ));
    device_table(
        &mut html,
        report
            .hosts
            .iter()
            .map(|host| cells(host.record, host.label))
            .collect(),
    );
    if let Some(free) = report.free {
        html.push_str(&format!(
            "<h2>{}</h2>\n<p>{}</p>\n",
            tr("Adresses IP libres"),
            escape_html(free)
        ));
    }
    let noted: Vec<&ExportHost<'_>> = report
        .hosts
        .iter()
        .filter(|host| host.note.is_some_and(|note| !note.is_empty()))
        .collect();
    if !noted.is_empty() {
        html.push_str(&format!("<h2>{}</h2>\n<ul>\n", tr("Notes")));
        for host in noted {
            html.push_str(&format!(
                "<li>{}</li>\n",
                escape_html(&trf(
                    "{} {} : {}",
                    &[
                        &host.record.ip,
                        &name_of(host.record, host.label),
                        &host.note.unwrap_or_default()
                    ]
                ))
            ));
        }
        html.push_str("</ul>\n");
    }
    html.push_str(&format!(
        "<p class=\"weak\">NetScout {}</p>\n</body>\n</html>\n",
        env!("CARGO_PKG_VERSION")
    ));
    w.write_all(html.as_bytes())
}

/// Le même rapport en CSV, une ligne par fait : section, puis les colonnes de la section.
/// Même format que l'export du tableau (virgules, formules neutralisées).
pub fn write_csv(report: &Report<'_>, mut w: impl Write) -> io::Result<()> {
    let mut writer = csv::WriterBuilder::new()
        .flexible(true)
        .from_writer(UTF8_MARK.as_bytes().to_vec());
    let mut row = |cells: &[&str]| {
        let cells: Vec<String> = cells.iter().map(|cell| neutralize_formula(cell)).collect();
        writer.write_record(&cells).map_err(io::Error::other)
    };
    row(&[tr("Section"), tr("Libellé"), tr("Valeur")])?;
    row(&[tr("Rapport"), tr("Titre"), &report.title()])?;
    row(&[tr("Rapport"), tr("Période"), &report.period()])?;
    row(&[tr("Rapport"), tr("Établi"), &report.made()])?;
    for line in report.plain_summary() {
        row(&[tr("En bref"), "", &line])?;
    }
    for (label, value) in report.sheet.map(NetworkSheet::rows).unwrap_or_default() {
        row(&[tr("Fiche du réseau"), label, &value])?;
    }
    if let Some(dhcp) = report.dhcp {
        row(&[tr("Fiche du réseau"), tr("Second serveur DHCP"), dhcp])?;
    }
    let (new, gone) = report.changes();
    let device = |section: &str, record: &HostRecord, label: Option<&str>| {
        let mut line = vec![section.to_owned()];
        line.extend(cells(record, label));
        line
    };
    let mut devices: Vec<Vec<String>> = Vec::new();
    for host in &new {
        devices.push(device(
            tr("Nouveau depuis la visite"),
            host.record,
            host.label,
        ));
    }
    for record in &gone {
        devices.push(device(tr("Absent depuis la visite"), record, None));
    }
    for host in report.hosts {
        devices.push(device(tr("En ligne"), host.record, host.label));
    }
    if let Some(watch) = report.watch {
        if let Some(criterion) = report.criterion {
            row(&[tr("Appareils instables"), tr("Critère"), criterion])?;
        }
        for history in watch.unstable() {
            let cells = unstable_cells(history);
            row(&[
                tr("Appareil instable"),
                &cells[0],
                &cells[1],
                &cells[2],
                &cells[3],
                &cells[4],
            ])?;
        }
        for device in &watch.new_devices {
            row(&[tr("Nouveau pendant la surveillance"), &device.label()])?;
        }
        for history in watch.offline_now() {
            row(&[
                tr("Hors-ligne en fin de période"),
                &history.device.label(),
                &format_duration(history.offline),
            ])?;
        }
        for entry in &watch.timeline {
            let (at, text) = timeline_row(entry);
            row(&[tr("Chronologie"), &at, &text])?;
        }
    }
    for conflict in report.conflicts() {
        row(&[tr("Alerte"), tr("Conflit d'adresse IP"), &conflict])?;
    }
    let mut header = vec![tr("Section").to_owned()];
    header.extend(DEVICE_COLUMNS.iter().map(|(label, _)| label().to_owned()));
    row(&header.iter().map(String::as_str).collect::<Vec<_>>())?;
    for cells in &devices {
        row(&cells.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    if let Some(free) = report.free {
        row(&[tr("Adresses IP libres"), "", free])?;
    }
    drop(row);
    let bytes = writer
        .into_inner()
        .map_err(|error| io::Error::other(error.to_string()))?;
    w.write_all(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Detection;
    use crate::mac::MacAddr;
    use crate::scanner::ScanSummary;
    use std::net::Ipv4Addr;

    fn host(last: u8) -> HostRecord {
        let mut record = HostRecord::online(Ipv4Addr::new(10, 0, 0, last), Detection::Icmp, None);
        record.mac = Some(MacAddr::new([2, 0, 0, 0, 0, last]));
        record
    }

    /// Texte tel qu'il est écrit dans le flux de la page (parenthèses échappées).
    fn contains(bytes: &[u8], needle: &str) -> bool {
        let needle = crate::pdf::encode(&needle.replace('(', "\\(").replace(')', "\\)"));
        bytes.windows(needle.len()).any(|window| window == needle)
    }

    #[test]
    fn report_names_the_client_and_the_changes() {
        let mut nas = host(5);
        nas.hostname = Some("nas".into());
        let printer = host(9);
        let mut shared = host(30);
        shared.conflict_macs = vec![MacAddr::new([2, 0, 0, 0, 0, 0x77])];
        let current = [nas, printer, shared];
        let hosts: Vec<ExportHost<'_>> = current
            .iter()
            .map(|record| ExportHost {
                record,
                label: (record.ip.octets()[3] == 5).then_some("NAS du cabinet"),
                note: (record.ip.octets()[3] == 5).then_some("sauvegarde chaque nuit"),
                known: false,
            })
            .collect();
        let summary = ScanSummary {
            total: 254,
            probed: 254,
            online: 2,
            cancelled: false,
            neighbors_available: true,
            duration_ms: 1000,
        };
        let previous = Snapshot::new(1_000, "10.0.0.0/24", summary, vec![host(5), host(7)]);
        let report = Report {
            client: Some("Cabinet Dupont"),
            range: "10.0.0.0/24",
            scanned_ms: 2_000,
            sheet: None,
            hosts: &hosts,
            previous: Some(&previous),
            computer: None,
            watch: None,
            criterion: None,
            dhcp: None,
            free: None,
        };
        let mut bytes = Vec::new();
        write_pdf(&report, &mut bytes).unwrap();
        assert!(bytes.starts_with(b"%PDF-1.4"));
        for text in [
            "Rapport réseau",
            "Cabinet Dupont",
            "Nouveautés depuis la dernière visite",
            "Nouveaux appareils (2)",
            "Appareils absents (1)",
            "10.0.0.7",
            "NAS du cabinet",
            "Appareils en ligne (3)",
            "10.0.0.5 NAS du cabinet : sauvegarde chaque nuit",
            "Alertes",
        ] {
            assert!(contains(&bytes, text), "{text}");
        }
        let first = Report {
            previous: None,
            client: None,
            ..report
        };
        let mut bytes = Vec::new();
        write_pdf(&first, &mut bytes).unwrap();
        assert!(contains(&bytes, "Première visite enregistrée"));
        assert_eq!(first.title(), "Rapport réseau — 10.0.0.0/24");
        assert!(!contains(&bytes, "Nouveaux appareils"));
    }

    /// Rapport complet après une surveillance, avec toutes ses sections, passé à `check`.
    fn with_full_report(dhcp: &str, check: impl FnOnce(&Report<'_>)) {
        use crate::watch::summary::{WatchSummary, unstable_criterion};
        use crate::watch::{Event, JournalEntry, LinkQuality, Sighting, WatchSettings};
        let phone = Sighting {
            ip: Ipv4Addr::new(10, 0, 0, 7),
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 7])),
            name: Some("telephone".into()),
            vendor: None,
        };
        let stranger = Sighting {
            ip: Ipv4Addr::new(10, 0, 0, 42),
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 42])),
            name: None,
            vendor: Some("Espressif".into()),
        };
        let at = |secs: u64, event| JournalEntry {
            at_ms: 1_000_000 + secs * 1000,
            event,
        };
        let journal = [
            at(
                0,
                Event::Started {
                    network: "10.0.0.0/24".into(),
                    present: 3,
                },
            ),
            at(
                30,
                Event::Left {
                    device: phone.clone(),
                    absent_secs: 10,
                },
            ),
            at(
                50,
                Event::Arrived {
                    device: phone.clone(),
                    unknown: false,
                },
            ),
            at(
                60,
                Event::Arrived {
                    device: stranger.clone(),
                    unknown: true,
                },
            ),
            at(
                90,
                Event::Left {
                    device: phone.clone(),
                    absent_secs: 10,
                },
            ),
            at(
                95,
                Event::Unstable {
                    device: phone.clone(),
                    outages: 3,
                    window_secs: 600,
                    quality: Some(LinkQuality {
                        probes: 19,
                        lost: 6,
                        rtt_avg_us: Some(3_200),
                        rtt_max_us: Some(41_000),
                    }),
                },
            ),
        ];
        let watch = WatchSummary::from_journal(&journal, 1_120_000).unwrap();
        let criterion = unstable_criterion(&WatchSettings::default());
        let mut shared = host(30);
        shared.conflict_macs = vec![MacAddr::new([2, 0, 0, 0, 0, 0x77])];
        let current = [host(1), host(42), shared];
        let hosts: Vec<ExportHost<'_>> = current
            .iter()
            .map(|record| ExportHost {
                record,
                label: None,
                note: None,
                known: false,
            })
            .collect();
        let report = Report {
            client: None,
            range: "10.0.0.0/24",
            scanned_ms: 1_100_000,
            sheet: None,
            hosts: &hosts,
            previous: None,
            computer: Some("PC-ACCUEIL"),
            watch: Some(&watch),
            criterion: Some(&criterion),
            dhcp: Some(dhcp),
            free: Some("10.0.0.2-29, 10.0.0.31-41"),
        };
        check(&report);
    }

    /// Rapport complet après une surveillance : toutes les sections demandées, dans les trois
    /// formats.
    #[test]
    fn full_report_covers_the_watch_in_pdf_html_and_csv() {
        with_full_report("Un seul serveur DHCP répond : 10.0.0.1.", |report| {
            let summary = report.plain_summary();
            assert!(
                summary[0].starts_with("3 appareils répondent"),
                "{summary:?}"
            );
            assert!(
                summary
                    .iter()
                    .any(|line| line.starts_with("Un appareil instable : telephone")),
                "{summary:?}"
            );
            let mut pdf = Vec::new();
            write_pdf(report, &mut pdf).unwrap();
            let mut html = Vec::new();
            write_html(report, &mut html).unwrap();
            let html = String::from_utf8(html).unwrap();
            let mut csv = Vec::new();
            write_csv(report, &mut csv).unwrap();
            let csv = String::from_utf8(csv).unwrap();
            assert!(csv.starts_with("\u{feff}Section,"), "marque UTF-8");
            for text in [
                "En bref",
                "PC-ACCUEIL",
                "Second serveur DHCP",
                "Surveillance",
                "Nouveaux appareils, jamais vus avant (1)",
                "Appareils instables (1)",
                "au moins 3 micro-coupures en 10 min",
                "pertes 6/19 (32 %)",
                "Hors-ligne en fin de période (1)",
                "Chronologie des connexions et déconnexions (5)",
                "Alertes",
                "Adresses IP libres",
                "10.0.0.2-29, 10.0.0.31-41",
            ] {
                assert!(contains(&pdf, text), "PDF : {text}");
                assert!(html.contains(text), "HTML : {text}");
            }
            for text in [
                "Appareil instable,\"telephone (10.0.0.7, 02:00:00:00:00:07)\",3,",
                "Nouveau pendant la surveillance,\"Espressif (10.0.0.42",
                "Chronologie,",
                "Hors-ligne en fin de période,\"telephone",
                "Fiche du réseau,Second serveur DHCP",
                "Adresses IP libres,,",
            ] {
                assert!(csv.contains(text), "CSV : {text}\n{csv}");
            }
            assert!(html.contains("class=\"offline\""));
            assert!(!html.contains("<script"));
        });
    }

    /// Traces de français : accents, guillemets et mots courants.
    const FRENCH_MARKERS: [&str; 18] = [
        "é",
        "è",
        "à",
        "ê",
        "ç",
        "«",
        " le ",
        " la ",
        " les ",
        " des ",
        " du ",
        " une ",
        " et ",
        " sur ",
        "appareil",
        "Rapport",
        "Surveillance",
        "coupure",
    ];

    /// Un rapport en anglais ne garde aucun texte français, en PDF, HTML et CSV.
    #[test]
    fn an_english_report_has_no_french_left() {
        let _en = crate::i18n::scoped(crate::i18n::Lang::En);
        with_full_report("Only one DHCP server: 10.0.0.1.", |report| {
            let mut pdf = Vec::new();
            write_pdf(report, &mut pdf).unwrap();
            let mut html = Vec::new();
            write_html(report, &mut html).unwrap();
            let html = String::from_utf8(html).unwrap();
            let mut csv = Vec::new();
            write_csv(report, &mut csv).unwrap();
            let csv = String::from_utf8(csv).unwrap();
            for text in [
                "Summary",
                "Unstable devices (1)",
                "at least 3 short outages in 10 min",
                "loss 6/19 (32%)",
                "Offline at the end of the period (1)",
                "Timeline of connections and disconnections (5)",
                "Available IP addresses",
            ] {
                assert!(contains(&pdf, text), "PDF : {text}");
                assert!(html.contains(text), "HTML : {text}");
            }
            assert!(html.contains("<html lang=\"en\""), "{html}");
            let french: Vec<&str> = FRENCH_MARKERS
                .into_iter()
                .filter(|marker| contains(&pdf, marker))
                .collect();
            assert!(french.is_empty(), "PDF : {french:?}");
            let summary = report.plain_summary().join("\n");
            let title = report.title();
            for (format, text) in [
                ("HTML", html.as_str()),
                ("CSV", csv.as_str()),
                ("résumé", summary.as_str()),
                ("titre", title.as_str()),
            ] {
                let french: Vec<&str> = FRENCH_MARKERS
                    .into_iter()
                    .filter(|marker| text.contains(marker))
                    .collect();
                assert!(french.is_empty(), "{format} : {french:?}\n{text}");
            }
        });
    }

    #[test]
    fn format_follows_the_extension() {
        assert_eq!(
            ReportFormat::from_path(Path::new("a.HTML")),
            ReportFormat::Html
        );
        assert_eq!(
            ReportFormat::from_path(Path::new("a.csv")),
            ReportFormat::Csv
        );
        assert_eq!(
            ReportFormat::from_path(Path::new("a.pdf")),
            ReportFormat::Pdf
        );
        assert_eq!(
            ReportFormat::from_path(Path::new("rapport")),
            ReportFormat::Pdf
        );
    }

    #[test]
    fn an_unknown_extension_names_no_format() {
        assert_eq!(ReportFormat::from_extension(Path::new("a.txt")), None);
        assert_eq!(ReportFormat::from_extension(Path::new("a.pdf.bak")), None);
        assert_eq!(
            ReportFormat::from_extension(Path::new("a.HTM")),
            Some(ReportFormat::Html)
        );
        assert_eq!(
            ReportFormat::from_extension(Path::new("rapport")),
            Some(ReportFormat::Pdf)
        );
    }

    #[test]
    fn free_addresses_leave_out_devices_and_stop_at_the_limit() {
        let scanned = TargetSet::parse("10.0.0.1-10").unwrap();
        let online = [host(2), host(5)];
        let text = free_text(&scanned, &online, None, &[]).unwrap();
        assert!(
            text.starts_with("8 adresses libres : 10.0.0.1, 10.0.0.3-4, 10.0.0.6-10."),
            "{text}"
        );
        use crate::watch::{Event, JournalEntry, Sighting};
        let gone = Sighting {
            ip: Ipv4Addr::new(10, 0, 0, 7),
            mac: Some(MacAddr::new([2, 0, 0, 0, 0, 7])),
            name: None,
            vendor: None,
        };
        let journal = [
            JournalEntry {
                at_ms: 0,
                event: Event::Started {
                    network: "10.0.0.0/24".into(),
                    present: 3,
                },
            },
            JournalEntry {
                at_ms: 20_000,
                event: Event::Left {
                    device: gone,
                    absent_secs: 10,
                },
            },
        ];
        let watch = WatchSummary::from_journal(&journal, 30_000).unwrap();
        let text = free_text(&scanned, &online, Some(&watch), &[]).unwrap();
        assert!(
            text.starts_with("7 adresses libres : 10.0.0.1, 10.0.0.3-4, 10.0.0.6, 10.0.0.8-10."),
            "{text}"
        );
        let large = TargetSet::parse("10.0.0.0/16").unwrap();
        assert!(free_text(&large, &online, None, &[]).is_none());
    }

    /// Le journal sur le disque suffit : surveillance d'une autre fenêtre ou en tâche de fond.
    #[test]
    fn recent_watch_reads_the_journal_and_ignores_old_ones() {
        use crate::store::testing::TempDir;
        use crate::watch::{Event, JournalEntry};
        let dir = TempDir::new("report-watch");
        let paths = Paths::under(&dir.0);
        assert!(recent_watch(&paths, 0).is_none());
        std::fs::create_dir_all(paths.watch_dir()).unwrap();
        let lines: Vec<String> = [
            JournalEntry {
                at_ms: 1_000,
                event: Event::Started {
                    network: "10.0.0.0/24".into(),
                    present: 2,
                },
            },
            JournalEntry {
                at_ms: 9_000,
                event: Event::Stopped,
            },
        ]
        .iter()
        .map(|entry| serde_json::to_string(entry).unwrap())
        .collect();
        std::fs::write(journal_file(&paths), lines.join("\n")).unwrap();
        let watch = recent_watch(&paths, 60_000).unwrap();
        assert_eq!((watch.started_ms, watch.ended_ms), (1_000, 9_000));
        assert!(recent_watch(&paths, 9_000 + WATCH_MAX_AGE_MS + 1).is_none());
    }

    /// Un fabricant ou un système un peu long finissait par « … ».
    #[test]
    fn the_device_list_keeps_long_texts_whole() {
        let mut record = host(5);
        record.hostname = Some(format!("{}-fin", "poste".repeat(12)));
        record.vendor = Some("Hewlett Packard Enterprise Development".into());
        record.os = Some(OsGuess {
            name: "Windows 10 ou Windows Server 2016".into(),
            certainty: crate::osdetect::OsCertainty::Likely,
            evidence: crate::osdetect::OsEvidence::Ttl,
        });
        let hosts = [ExportHost {
            record: &record,
            label: None,
            note: None,
            known: false,
        }];
        let report = Report {
            client: None,
            range: "10.0.0.0/24",
            scanned_ms: 2_000,
            sheet: None,
            hosts: &hosts,
            previous: None,
            computer: None,
            watch: None,
            criterion: None,
            dhcp: None,
            free: None,
        };
        let mut bytes = Vec::new();
        write_pdf(&report, &mut bytes).unwrap();
        assert!(!contains(&bytes, "…"));
        for word in ["Packard", "Development", "-fin", "Server", "(probable)"] {
            assert!(contains(&bytes, word), "{word}");
        }
    }

    /// Une ligne plus haute qu'une page sortait par le bas : le nom d'un favori n'a pas de limite.
    #[test]
    fn a_row_taller_than_a_page_goes_on_the_next_one() {
        let records = [host(5), host(6)];
        let name = "W".repeat(2000);
        let hosts = [None, Some(name.as_str())].map(|label| ExportHost {
            record: &records[usize::from(label.is_some())],
            label,
            note: None,
            known: label.is_some(),
        });
        let report = Report {
            client: None,
            range: "10.0.0.0/24",
            scanned_ms: 2_000,
            sheet: None,
            hosts: &hosts,
            previous: None,
            computer: None,
            watch: None,
            criterion: None,
            dhcp: None,
            free: None,
        };
        let mut bytes = Vec::new();
        write_pdf(&report, &mut bytes).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        let mut written = 0;
        // « x y Tm (texte) », y compté depuis le bas de la page.
        for item in text.split(" rg 1 0 0 1 ").skip(1) {
            let (place, rest) = item.split_once(" Tm (").unwrap();
            let shown = rest.split_once(')').unwrap().0;
            if shown.starts_with('W') && shown.trim_matches('W').is_empty() {
                written += shown.len();
                let y: f32 = place.split_once(' ').unwrap().1.parse().unwrap();
                assert!(y >= PAGE_HEIGHT - BOTTOM, "{y}");
            }
        }
        assert_eq!(written, name.len());
        assert!(text.matches("(Fabricant)").count() >= 2, "en-tête répété");
    }

    /// Un titre ou un en-tête de tableau restait parfois seul en bas d'une page.
    #[test]
    fn no_page_ends_with_a_title_or_a_table_header() {
        use crate::watch::summary::WatchSummary;
        use crate::watch::{Event, JournalEntry, Sighting};
        let mut current: Vec<HostRecord> = (1..=3).map(host).collect();
        current[0].hostname = Some("poste de l'accueil et du secretariat ".repeat(4));
        let hosts: Vec<ExportHost<'_>> = current
            .iter()
            .map(|record| ExportHost {
                record,
                label: None,
                note: None,
                known: false,
            })
            .collect();
        let summary = ScanSummary {
            total: 254,
            probed: 254,
            online: 1,
            cancelled: false,
            neighbors_available: true,
            duration_ms: 1000,
        };
        for size in 0..90u8 {
            let previous = Snapshot::new(1_000, "10.0.0.0/24", summary.clone(), {
                (100..100 + size / 2).map(host).collect()
            });
            let mut journal = vec![JournalEntry {
                at_ms: 1_000,
                event: Event::Started {
                    network: "10.0.0.0/24".into(),
                    present: 3,
                },
            }];
            journal.extend((0..size).map(|n| JournalEntry {
                at_ms: 2_000 + u64::from(n),
                event: Event::Arrived {
                    device: Sighting {
                        ip: Ipv4Addr::new(10, 0, 1, n),
                        mac: None,
                        name: None,
                        vendor: None,
                    },
                    unknown: false,
                },
            }));
            let watch = WatchSummary::from_journal(&journal, 9_000).unwrap();
            let report = Report {
                client: None,
                range: "10.0.0.0/24",
                scanned_ms: 2_000,
                sheet: None,
                hosts: &hosts,
                previous: Some(&previous),
                computer: None,
                watch: Some(&watch),
                criterion: Some("Critere sur une ligne."),
                dhcp: None,
                free: None,
            };
            let mut bytes = Vec::new();
            write_pdf(&report, &mut bytes).unwrap();
            let text = String::from_utf8_lossy(&bytes);
            for (page, stream) in text.split("endstream").enumerate() {
                // Les deux derniers textes d'une page sont son pied ; F2 est la police grasse.
                let last = stream.split("BT ").skip(1).collect::<Vec<_>>();
                if let Some(last) = last.len().checked_sub(3).map(|index| last[index]) {
                    assert!(
                        !last.starts_with("/F2 "),
                        "{size}, page {} : {last}",
                        page + 1
                    );
                }
            }
        }
    }

    #[test]
    fn long_lists_span_pages_with_footers() {
        let current: Vec<HostRecord> = (1..=200).map(host).collect();
        let hosts: Vec<ExportHost<'_>> = current
            .iter()
            .map(|record| ExportHost {
                record,
                label: None,
                note: None,
                known: false,
            })
            .collect();
        let report = Report {
            client: Some("Garage Martin"),
            range: "10.0.0.0/24",
            scanned_ms: 2_000,
            sheet: None,
            hosts: &hosts,
            previous: None,
            computer: None,
            watch: None,
            criterion: None,
            dhcp: None,
            free: None,
        };
        let mut bytes = Vec::new();
        write_pdf(&report, &mut bytes).unwrap();
        let pages = (1..10)
            .find(|n| contains(&bytes, &format!("Page 1 / {n}")))
            .unwrap();
        assert!(pages >= 3, "{pages} pages pour 200 appareils");
        assert!(contains(&bytes, &format!("Page {pages} / {pages}")));
        assert!(contains(&bytes, &format!("/Count {pages}")));
        assert!(contains(&bytes, "10.0.0.200"));
    }
}
