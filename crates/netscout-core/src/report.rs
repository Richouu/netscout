//! Rapport PDF d'intervention (R8) : au nom du client (réseau du carnet), fiche du réseau,
//! nouveautés depuis la dernière visite, alertes et liste des appareils. Même moteur et même
//! style que les rapports de ScanDisk (voir `pdf`).

use std::io::{self, Write};

use crate::export::ExportHost;
use crate::history::{Baseline, Snapshot, format_timestamp, now_millis};
use crate::host::HostRecord;
use crate::netinfo::NetworkSheet;
use crate::osdetect::OsGuess;
use crate::pdf::{Document, Font, PAGE_HEIGHT, PAGE_WIDTH, Rgb, fit, text_width};
use crate::services;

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
}

impl Report<'_> {
    pub fn title(&self) -> String {
        match self.client {
            Some(client) => format!("Rapport réseau — {client}"),
            None => format!("Rapport réseau — {}", self.range),
        }
    }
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
    let baseline = report
        .previous
        .map(|previous| Baseline::from_hosts(&previous.hosts));
    let new: Vec<&ExportHost<'_>> = report
        .hosts
        .iter()
        .filter(|host| baseline.as_ref().is_some_and(|b| b.is_new(host.record)))
        .collect();
    let gone: Vec<&HostRecord> = report
        .previous
        .map(|previous| {
            Baseline::missing(&previous.hosts, report.hosts.iter().map(|host| host.record))
        })
        .unwrap_or_default();
    let conflicts: Vec<String> = report
        .hosts
        .iter()
        .filter_map(|host| host.record.conflict_note())
        .collect();

    header(&mut layout, report, new.len(), gone.len(), conflicts.len());

    if let Some(sheet) = report.sheet {
        layout.heading("Fiche du réseau");
        for (label, value) in sheet.rows() {
            layout.ensure(ROW + 2.0);
            layout.y += ROW;
            layout
                .doc
                .text(LEFT, layout.y, 8.5, Font::Regular, WEAK, label);
            let value = fit(&value, RIGHT - LEFT - 110.0, 8.5, Font::Regular);
            layout
                .doc
                .text(LEFT + 110.0, layout.y, 8.5, Font::Regular, INK, &value);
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

    if !conflicts.is_empty() {
        layout.heading("Alertes");
        for conflict in &conflicts {
            layout.note(conflict, ALERT);
        }
    }

    layout.heading(&format!("Appareils en ligne ({})", report.hosts.len()));
    let rows: Vec<[String; 6]> = report
        .hosts
        .iter()
        .map(|host| cells(host.record, host.label))
        .collect();
    layout.devices(&rows);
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
    let date = format!(
        "Scan du {} — plage {}",
        format_timestamp(report.scanned_ms),
        report.range
    );
    let date = fit(&date, RIGHT - LEFT, 8.5, Font::Regular);
    doc.text(LEFT, layout.y, 8.5, Font::Regular, WEAK, &date);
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
