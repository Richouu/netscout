//! Rapport de réseau (R8, étendu en 0.7.0) : au nom du client (réseau du carnet), résumé en
//! mots simples, fiche du réseau et second serveur DHCP, nouveautés depuis la dernière visite,
//! bilan de la surveillance (chronologie, appareils instables, hors ligne), alertes, appareils
//! en ligne et adresses libres. En PDF (même moteur et même style que les rapports de ScanDisk,
//! voir `pdf`), en HTML et en CSV.

use std::io::{self, Write};
use std::path::Path;

use crate::export::{ExportHost, escape_html, neutralize_formula};
use crate::history::{Baseline, Snapshot, format_timestamp, format_timestamp_seconds, now_millis};
use crate::host::HostRecord;
use crate::iface::NetInterface;
use crate::netinfo::NetworkSheet;
use crate::osdetect::OsGuess;
use crate::pdf::{Document, Font, PAGE_HEIGHT, PAGE_WIDTH, Rgb, fit, text_width};
use crate::range::{FREE_CAVEAT, FREE_LIST_MAX, TargetSet};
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

const INK: Rgb = [28, 33, 39];
const WEAK: Rgb = [90, 101, 112];
const LINE: Rgb = [215, 220, 226];
const CARD: Rgb = [242, 244, 247];
const STRIPE: Rgb = [247, 248, 250];
const ACCENT: Rgb = [42, 183, 169];
const ALERT: Rgb = [224, 75, 60];

/// Colonnes de la liste des appareils : libellé, abscisse, largeur.
const DEVICE_COLUMNS: [(&str, f32, f32); 6] = [
    ("IP", LEFT, 60.0),
    ("Nom", 104.0, 118.0),
    ("MAC", 226.0, 76.0),
    ("Fabricant", 306.0, 86.0),
    ("Services", 396.0, 86.0),
    ("Système", 486.0, RIGHT - 486.0),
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
            Some(client) => format!("Rapport réseau — {client}"),
            None => format!("Rapport réseau — {}", self.range),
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
            Some(computer) => format!("Rapport établi le {at} sur {computer}"),
            None => format!("Rapport établi le {at}"),
        }
    }

    /// Période couverte : la surveillance si elle existe, sinon le scan.
    fn period(&self) -> String {
        match self.watch {
            Some(watch) => format!(
                "Surveillance du {} au {}{} ({}) — scan du {}",
                format_timestamp(watch.started_ms),
                format_timestamp(watch.ended_ms),
                if watch.running {
                    ", toujours en cours"
                } else {
                    ""
                },
                format_duration(watch.duration()),
                format_timestamp(self.scanned_ms)
            ),
            None => format!("Scan du {}", format_timestamp(self.scanned_ms)),
        }
    }

    /// Résumé en tête, en mots simples.
    pub fn plain_summary(&self) -> Vec<String> {
        let (new, gone) = self.changes();
        let conflicts = self.conflicts();
        let plural = |n: usize, one: &str, many: &str| {
            if n > 1 {
                format!("{n} {many}")
            } else {
                format!("{n} {one}")
            }
        };
        let mut lines = vec![format!(
            "{} sur le réseau {} au moment du scan.",
            plural(self.hosts.len(), "appareil répond", "appareils répondent"),
            self.range
        )];
        if self.previous.is_some() {
            lines.push(if new.is_empty() && gone.is_empty() {
                "Depuis la dernière visite, rien n'a changé.".to_owned()
            } else {
                format!(
                    "Depuis la dernière visite : {}, {}.",
                    plural(new.len(), "nouvel appareil", "nouveaux appareils"),
                    plural(gone.len(), "appareil absent", "appareils absents")
                )
            });
        }
        if let Some(watch) = self.watch {
            let unstable = watch.unstable();
            lines.push(format!(
                "Surveillance pendant {} : {} jamais {}, {}.",
                format_duration(watch.duration()),
                plural(watch.new_devices.len(), "appareil", "appareils"),
                if watch.new_devices.len() > 1 {
                    "vus avant"
                } else {
                    "vu avant"
                },
                plural(
                    watch
                        .timeline
                        .iter()
                        .filter(|entry| matches!(entry.event, crate::watch::Event::Left { .. }))
                        .count(),
                    "passage hors ligne",
                    "passages hors ligne"
                )
            ));
            if unstable.is_empty() {
                lines.push("Aucun appareil instable.".to_owned());
            } else {
                let names: Vec<String> = unstable
                    .iter()
                    .map(|history| {
                        format!("{} ({} coupures)", history.device.label(), history.cuts())
                    })
                    .collect();
                lines.push(format!(
                    "{} : {}.",
                    if unstable.len() > 1 {
                        format!("{} appareils instables", unstable.len())
                    } else {
                        "Un appareil instable".to_owned()
                    },
                    names.join(", ")
                ));
            }
            let offline = watch.offline_now();
            if !offline.is_empty() {
                lines.push(format!(
                    "{} à la fin de la période.",
                    plural(offline.len(), "appareil hors ligne", "appareils hors ligne")
                ));
            }
        }
        lines.push(if conflicts.is_empty() {
            "Aucun conflit d'adresse IP.".to_owned()
        } else {
            format!(
                "{} : deux appareils se disputent une adresse.",
                plural(
                    conflicts.len(),
                    "conflit d'adresse IP",
                    "conflits d'adresses IP"
                )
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
        "{} : {}. {FREE_CAVEAT}",
        crate::diagnose::count(free.len(), "adresse libre"),
        if free.is_empty() {
            "aucune".to_owned()
        } else {
            free.to_text()
        }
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
const UNSTABLE_HEADERS: [&str; 5] = [
    "Appareil",
    "Coupures",
    "Hors ligne",
    "Pertes et réponse",
    "État",
];

fn unstable_cells(history: &DeviceHistory) -> [String; 5] {
    [
        history.device.label(),
        history.cuts().to_string(),
        format_duration(history.offline),
        history
            .quality
            .map_or_else(|| "non mesuré".to_owned(), |quality| quality.describe()),
        if history.offline_now {
            "Hors-ligne".to_owned()
        } else {
            "En ligne".to_owned()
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
        self.ensure(60.0);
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
        const LINE_STEP: f32 = 9.0;
        for (index, cells) in rows.iter().enumerate() {
            let wrapped: Vec<Vec<String>> = cells
                .iter()
                .zip(widths)
                .map(|(cell, width)| wrap(cell, width - 4.0, SMALL))
                .collect();
            let lines = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
            let extra = (lines - 1) as f32 * LINE_STEP;
            if self.ensure(ROW + extra + 2.0) {
                header(self);
            }
            self.y += ROW;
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
                for (n, line) in lines.iter().enumerate() {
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
        }
    }

    fn stripe(&mut self, index: usize) {
        if index % 2 == 1 {
            self.doc
                .rect(LEFT - 3.0, self.y - 8.5, RIGHT - LEFT + 6.0, ROW, STRIPE);
        }
    }

    fn table_header(&mut self) {
        self.y += ROW;
        for (label, x, _) in DEVICE_COLUMNS {
            self.doc.text(x, self.y, SMALL, Font::Bold, WEAK, label);
        }
        self.y += 3.0;
        self.doc.hline(LEFT, RIGHT, self.y, 0.4, LINE);
    }

    /// Une ligne par appareil, en-tête répété à chaque page.
    fn devices(&mut self, rows: &[[String; 6]]) {
        self.table_header();
        for (index, cells) in rows.iter().enumerate() {
            if self.ensure(ROW + 2.0) {
                self.table_header();
            }
            self.y += ROW;
            self.stripe(index);
            for ((_, x, width), cell) in DEVICE_COLUMNS.iter().zip(cells) {
                let shown = fit(cell, width - 4.0, SMALL, Font::Regular);
                self.doc.text(*x, self.y, SMALL, Font::Regular, INK, &shown);
            }
        }
    }
}

/// Coupe `text` en lignes qui tiennent dans `width`.
fn wrap(text: &str, width: f32, size: f32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_owned()
        } else {
            format!("{line} {word}")
        };
        if !line.is_empty() && text_width(&candidate, size, Font::Regular) > width {
            lines.push(std::mem::replace(&mut line, word.to_owned()));
        } else {
            line = candidate;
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
    layout.heading("Surveillance");
    layout.paragraph(
        &format!(
            "Réseau {} surveillé du {} au {}{} ({}), {} appareils présents au départ.",
            watch.network,
            format_timestamp(watch.started_ms),
            format_timestamp(watch.ended_ms),
            if watch.running {
                ", toujours en cours"
            } else {
                ""
            },
            format_duration(watch.duration()),
            watch.present_at_start
        ),
        INK,
    );
    if !watch.new_devices.is_empty() {
        layout.note(
            &format!(
                "Nouveaux appareils, jamais vus avant ({})",
                watch.new_devices.len()
            ),
            ACCENT,
        );
        for device in &watch.new_devices {
            layout.note(&format!("  {}", device.label()), INK);
        }
    }

    let unstable = watch.unstable();
    layout.heading(&format!("Appareils instables ({})", unstable.len()));
    if let Some(criterion) = report.criterion {
        layout.paragraph(criterion, WEAK);
    }
    if unstable.is_empty() {
        layout.note("Aucun appareil instable pendant la période.", INK);
    } else {
        let rows: Vec<[String; 5]> = unstable.iter().map(|h| unstable_cells(h)).collect();
        layout.table(
            UNSTABLE_HEADERS,
            [170.0, 45.0, 55.0, 205.0, RIGHT - LEFT - 475.0],
            &rows,
        );
    }

    let offline = watch.offline_now();
    if !offline.is_empty() {
        layout.heading(&format!("Hors-ligne en fin de période ({})", offline.len()));
        for history in offline {
            layout.note(
                &format!(
                    "{} — hors ligne {} en tout",
                    history.device.label(),
                    format_duration(history.offline)
                ),
                ALERT,
            );
        }
    }

    layout.heading(&format!(
        "Chronologie des connexions et déconnexions ({})",
        watch.timeline.len()
    ));
    if watch.timeline.is_empty() {
        layout.note("Aucun changement pendant la période.", INK);
    }
    let rows: Vec<[String; 2]> = watch
        .timeline
        .iter()
        .map(|entry| {
            let (at, text) = timeline_row(entry);
            [at, text]
        })
        .collect();
    if !rows.is_empty() {
        layout.table(["Date", "Événement"], [90.0, RIGHT - LEFT - 90.0], &rows);
    }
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

    layout.heading("En bref");
    for line in report.plain_summary() {
        layout.paragraph(&line, INK);
    }

    if report.sheet.is_some() || report.dhcp.is_some() {
        layout.heading("Fiche du réseau");
        let mut rows = report.sheet.map(NetworkSheet::rows).unwrap_or_default();
        if let Some(dhcp) = report.dhcp {
            rows.push(("Second serveur DHCP", dhcp.to_owned()));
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

    layout.heading("Nouveautés depuis la dernière visite");
    match report.previous {
        None => layout.note(
            "Première visite enregistrée pour cette plage : rien à comparer.",
            WEAK,
        ),
        Some(previous) => {
            layout.note(
                &format!(
                    "Comparaison avec le scan du {} ({} appareils en ligne).",
                    format_timestamp(previous.started_ms),
                    previous.hosts.len()
                ),
                WEAK,
            );
            if new.is_empty() && gone.is_empty() {
                layout.note("Aucun changement : les mêmes appareils sont présents.", INK);
            }
            if !new.is_empty() {
                layout.ensure(40.0);
                layout.note(&format!("Nouveaux appareils ({})", new.len()), ACCENT);
                let rows: Vec<[String; 6]> = new
                    .iter()
                    .map(|host| cells(host.record, host.label))
                    .collect();
                layout.devices(&rows);
            }
            if !gone.is_empty() {
                layout.ensure(40.0);
                layout.y += 4.0;
                layout.note(&format!("Appareils absents ({})", gone.len()), ALERT);
                let rows: Vec<[String; 6]> =
                    gone.iter().map(|record| cells(record, None)).collect();
                layout.devices(&rows);
            }
        }
    }

    if let Some(watch) = report.watch {
        watch_sections(&mut layout, report, watch);
    }

    if !conflicts.is_empty() {
        layout.heading("Alertes");
        for conflict in &conflicts {
            layout.paragraph(conflict, ALERT);
        }
    }

    layout.heading(&format!("Appareils en ligne ({})", report.hosts.len()));
    let rows: Vec<[String; 6]> = report
        .hosts
        .iter()
        .map(|host| cells(host.record, host.label))
        .collect();
    layout.devices(&rows);
    if let Some(free) = report.free {
        layout.heading("Adresses IP libres");
        layout.paragraph(free, INK);
    }
    let noted: Vec<&ExportHost<'_>> = report
        .hosts
        .iter()
        .filter(|host| host.note.is_some_and(|note| !note.is_empty()))
        .collect();
    if !noted.is_empty() {
        layout.heading("Notes");
        for host in noted {
            let name = name_of(host.record, host.label);
            layout.note(
                &format!(
                    "{} {name} : {}",
                    host.record.ip,
                    host.note.unwrap_or_default()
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
    doc.text(LEFT, layout.y, 18.0, Font::Bold, INK, "Rapport réseau");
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
    let made = format!("Plage {} — {}", report.range, report.made());
    let made = fit(&made, RIGHT - LEFT, 8.5, Font::Regular);
    doc.text(LEFT, layout.y, 8.5, Font::Regular, WEAK, &made);
    layout.y += 12.0;

    let compared = report.previous.is_some();
    let cards = [
        (report.hosts.len().to_string(), "appareils en ligne", false),
        (
            if compared {
                new.to_string()
            } else {
                "—".to_owned()
            },
            "nouveaux depuis la visite",
            false,
        ),
        (
            if compared {
                gone.to_string()
            } else {
                "—".to_owned()
            },
            "absents depuis la visite",
            gone > 0,
        ),
        (alerts.to_string(), "alertes", alerts > 0),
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
    let left = format!(
        "NetScout {} — généré le {}{}",
        env!("CARGO_PKG_VERSION"),
        format_timestamp(now_millis()),
        report
            .client
            .map(|client| format!(" · {client}"))
            .unwrap_or_default()
    );
    let y = PAGE_HEIGHT - 28.0;
    for page in 0..total {
        doc.select_page(page);
        doc.hline(LEFT, RIGHT, y - 10.0, 0.4, LINE);
        let label = format!("Page {} / {}", page + 1, total);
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
        "<!doctype html>\n<html lang=\"fr\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n\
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
        escape_html(&report.title())
    ));
    push(&format!(
        "<h1>Rapport réseau</h1>\n<p><strong>{}</strong><br><span class=\"weak\">{} — plage {}<br>{}</span></p>\n",
        escape_html(report.client.unwrap_or(report.range)),
        escape_html(&report.period()),
        escape_html(report.range),
        escape_html(&report.made())
    ));
    push("<h2>En bref</h2>\n<div class=\"summary\">\n");
    for line in report.plain_summary() {
        push(&format!("<p>{}</p>\n", escape_html(&line)));
    }
    push("</div>\n");
    let mut sheet = report.sheet.map(NetworkSheet::rows).unwrap_or_default();
    if let Some(dhcp) = report.dhcp {
        sheet.push(("Second serveur DHCP", dhcp.to_owned()));
    }
    if !sheet.is_empty() {
        push("<h2>Fiche du réseau</h2>\n<table>\n");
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
        for (label, _, _) in DEVICE_COLUMNS {
            html.push_str(&format!("<th>{}</th>", escape_html(label)));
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
            "<h2>Nouveautés depuis la dernière visite</h2>\n<p class=\"weak\">Comparaison avec le scan du {} ({} appareils en ligne).</p>\n",
            escape_html(&format_timestamp(previous.started_ms)),
            previous.hosts.len()
        ));
        if !new.is_empty() {
            html.push_str(&format!(
                "<p class=\"new\">Nouveaux appareils ({})</p>\n",
                new.len()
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
                "<p class=\"alert\">Appareils absents ({})</p>\n",
                gone.len()
            ));
            device_table(
                &mut html,
                gone.iter().map(|record| cells(record, None)).collect(),
            );
        }
    }
    if let Some(watch) = report.watch {
        html.push_str(&format!(
            "<h2>Surveillance</h2>\n<p>Réseau {} surveillé du {} au {}{} ({}), {} appareils présents au départ.</p>\n",
            escape_html(&watch.network),
            escape_html(&format_timestamp(watch.started_ms)),
            escape_html(&format_timestamp(watch.ended_ms)),
            if watch.running { ", toujours en cours" } else { "" },
            escape_html(&format_duration(watch.duration())),
            watch.present_at_start
        ));
        if !watch.new_devices.is_empty() {
            html.push_str(&format!(
                "<p class=\"new\">Nouveaux appareils, jamais vus avant ({})</p>\n<ul>\n",
                watch.new_devices.len()
            ));
            for device in &watch.new_devices {
                html.push_str(&format!("<li>{}</li>\n", escape_html(&device.label())));
            }
            html.push_str("</ul>\n");
        }
        let unstable = watch.unstable();
        html.push_str(&format!(
            "<h2>Appareils instables ({})</h2>\n",
            unstable.len()
        ));
        if let Some(criterion) = report.criterion {
            html.push_str(&format!(
                "<p class=\"weak\">{}</p>\n",
                escape_html(criterion)
            ));
        }
        if unstable.is_empty() {
            html.push_str("<p>Aucun appareil instable pendant la période.</p>\n");
        } else {
            html.push_str("<table>\n<tr>");
            for label in UNSTABLE_HEADERS {
                html.push_str(&format!("<th>{}</th>", escape_html(label)));
            }
            html.push_str("</tr>\n");
            for history in unstable {
                html.push_str("<tr>");
                for cell in unstable_cells(history) {
                    let class = if cell == "Hors-ligne" {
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
                "<h2>Hors-ligne en fin de période ({})</h2>\n<ul>\n",
                offline.len()
            ));
            for history in offline {
                html.push_str(&format!(
                    "<li class=\"offline\">{} — hors ligne {} en tout</li>\n",
                    escape_html(&history.device.label()),
                    escape_html(&format_duration(history.offline))
                ));
            }
            html.push_str("</ul>\n");
        }
        html.push_str(&format!(
            "<h2>Chronologie des connexions et déconnexions ({})</h2>\n<table>\n<tr><th>Date</th><th>Événement</th></tr>\n",
            watch.timeline.len()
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
        html.push_str("<h2>Alertes</h2>\n");
        for conflict in conflicts {
            html.push_str(&format!(
                "<p class=\"alert\">{}</p>\n",
                escape_html(&conflict)
            ));
        }
    }
    html.push_str(&format!(
        "<h2>Appareils en ligne ({})</h2>\n",
        report.hosts.len()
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
            "<h2>Adresses IP libres</h2>\n<p>{}</p>\n",
            escape_html(free)
        ));
    }
    let noted: Vec<&ExportHost<'_>> = report
        .hosts
        .iter()
        .filter(|host| host.note.is_some_and(|note| !note.is_empty()))
        .collect();
    if !noted.is_empty() {
        html.push_str("<h2>Notes</h2>\n<ul>\n");
        for host in noted {
            html.push_str(&format!(
                "<li>{} {} : {}</li>\n",
                host.record.ip,
                escape_html(&name_of(host.record, host.label)),
                escape_html(host.note.unwrap_or_default())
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
        .from_writer(Vec::new());
    let mut row = |cells: &[&str]| {
        let cells: Vec<String> = cells.iter().map(|cell| neutralize_formula(cell)).collect();
        writer.write_record(&cells).map_err(io::Error::other)
    };
    row(&["Section", "Libellé", "Valeur"])?;
    row(&["Rapport", "Titre", &report.title()])?;
    row(&["Rapport", "Période", &report.period()])?;
    row(&["Rapport", "Établi", &report.made()])?;
    for line in report.plain_summary() {
        row(&["En bref", "", &line])?;
    }
    for (label, value) in report.sheet.map(NetworkSheet::rows).unwrap_or_default() {
        row(&["Fiche du réseau", label, &value])?;
    }
    if let Some(dhcp) = report.dhcp {
        row(&["Fiche du réseau", "Second serveur DHCP", dhcp])?;
    }
    let (new, gone) = report.changes();
    let device = |section: &str, record: &HostRecord, label: Option<&str>| {
        let mut line = vec![section.to_owned()];
        line.extend(cells(record, label));
        line
    };
    let mut devices: Vec<Vec<String>> = Vec::new();
    for host in &new {
        devices.push(device("Nouveau depuis la visite", host.record, host.label));
    }
    for record in &gone {
        devices.push(device("Absent depuis la visite", record, None));
    }
    for host in report.hosts {
        devices.push(device("En ligne", host.record, host.label));
    }
    if let Some(watch) = report.watch {
        if let Some(criterion) = report.criterion {
            row(&["Appareils instables", "Critère", criterion])?;
        }
        for history in watch.unstable() {
            let cells = unstable_cells(history);
            row(&[
                "Appareil instable",
                &cells[0],
                &cells[1],
                &cells[2],
                &cells[3],
                &cells[4],
            ])?;
        }
        for device in &watch.new_devices {
            row(&["Nouveau pendant la surveillance", &device.label()])?;
        }
        for history in watch.offline_now() {
            row(&[
                "Hors-ligne en fin de période",
                &history.device.label(),
                &format_duration(history.offline),
            ])?;
        }
        for entry in &watch.timeline {
            let (at, text) = timeline_row(entry);
            row(&["Chronologie", &at, &text])?;
        }
    }
    for conflict in report.conflicts() {
        row(&["Alerte", "Conflit d'adresse IP", &conflict])?;
    }
    let mut header = vec!["Section".to_owned()];
    header.extend(
        DEVICE_COLUMNS
            .iter()
            .map(|(label, _, _)| (*label).to_owned()),
    );
    row(&header.iter().map(String::as_str).collect::<Vec<_>>())?;
    for cells in &devices {
        row(&cells.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    if let Some(free) = report.free {
        row(&["Adresses IP libres", "", free])?;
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

    /// Rapport complet après une surveillance : toutes les sections demandées, dans les trois
    /// formats.
    #[test]
    fn full_report_covers_the_watch_in_pdf_html_and_csv() {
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
            dhcp: Some("Un seul serveur DHCP répond : 10.0.0.1."),
            free: Some("10.0.0.2-29, 10.0.0.31-41"),
        };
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
        write_pdf(&report, &mut pdf).unwrap();
        let mut html = Vec::new();
        write_html(&report, &mut html).unwrap();
        let html = String::from_utf8(html).unwrap();
        let mut csv = Vec::new();
        write_csv(&report, &mut csv).unwrap();
        let csv = String::from_utf8(csv).unwrap();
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
