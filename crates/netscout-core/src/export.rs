//! Export des hôtes en CSV, JSON ou HTML.
//!
//! Les noms viennent du réseau : ils sont échappés en HTML, et une cellule CSV qui commence par
//! `=`, `+`, `-` ou `@` est préfixée d'une apostrophe pour qu'un tableur ne l'exécute pas.

use std::path::Path;

use serde::Serialize;
use thiserror::Error;

use crate::host::{Detection, HostRecord, Presence};
use crate::i18n::{self, tr, trf};
use crate::osdetect::OsGuess;
use crate::services;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
    Html,
}

impl ExportFormat {
    /// Format déduit de l'extension du fichier choisi ; CSV par défaut.
    pub fn from_path(path: &Path) -> Self {
        match path
            .extension()
            .and_then(|extension| extension.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("json") => Self::Json,
            Some("html" | "htm") => Self::Html,
            _ => Self::Csv,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Html => "html",
        }
    }
}

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("{}", trf("export CSV impossible : {}", &[.0]))]
    Csv(#[from] csv::Error),
    #[error("{}", trf("export JSON impossible : {}", &[.0]))]
    Json(#[from] serde_json::Error),
}

/// Un hôte à exporter, avec ce que l'utilisateur en a dit s'il est favori.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct ExportHost<'a> {
    #[serde(flatten)]
    pub record: &'a HostRecord,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'a str>,
    /// Appareil connu (favori, départ pendant la surveillance) : hors ligne, l'adresse n'est
    /// pas « libre ».
    #[serde(skip)]
    pub known: bool,
}

impl ExportHost<'_> {
    pub fn presence(&self) -> Presence {
        self.record.presence(self.known)
    }
}

/// `title` : sous-titre du document HTML (date, plage).
pub fn export(
    hosts: &[ExportHost<'_>],
    format: ExportFormat,
    title: &str,
) -> Result<Vec<u8>, ExportError> {
    match format {
        ExportFormat::Csv => csv_document(hosts),
        ExportFormat::Json => Ok(serde_json::to_vec_pretty(hosts)?),
        ExportFormat::Html => Ok(html_document(hosts, title).into_bytes()),
    }
}

/// En-têtes du CSV, les mêmes dans toutes les langues pour les tableurs et les scripts.
const HEADERS: [&str; 12] = [
    "Statut",
    "IP",
    "Nom",
    "Nom personnalisé",
    "MAC",
    "Fabricant",
    "Temps (ms)",
    "Détection",
    "Services",
    "Système",
    "Groupe",
    "Note",
];

/// En-têtes de la page HTML, dans la langue de l'interface.
fn html_headers() -> [&'static str; 12] {
    [
        tr("Statut"),
        "IP",
        tr("Nom"),
        tr("Nom personnalisé"),
        "MAC",
        tr("Fabricant"),
        tr("Temps (ms)"),
        tr("Détection"),
        tr("Services"),
        tr("Système"),
        tr("Groupe"),
        tr("Note"),
    ]
}

fn cells(host: &ExportHost<'_>) -> [String; 12] {
    let record = host.record;
    [
        host.presence().label().to_owned(),
        record.ip.to_string(),
        record.hostname.clone().unwrap_or_default(),
        host.label.unwrap_or_default().to_owned(),
        record.mac.map(|mac| mac.to_string()).unwrap_or_default(),
        match (&record.vendor, record.mac, record.randomized_mac) {
            (Some(vendor), _, _) => vendor.clone(),
            (None, Some(_), true) => tr("Inconnu (MAC aléatoire)").to_owned(),
            (None, Some(_), false) => tr("Inconnu").to_owned(),
            (None, None, _) => String::new(),
        },
        record
            .rtt_ms
            .map(|rtt| format!("{rtt:.1}"))
            .unwrap_or_default(),
        detection_label(record.detection),
        services::summary(&record.services),
        record.os.as_ref().map(OsGuess::label).unwrap_or_default(),
        record.workgroup.clone().unwrap_or_default(),
        host.note.unwrap_or_default().to_owned(),
    ]
}

pub fn detection_label(detection: Option<Detection>) -> String {
    match detection {
        Some(Detection::Icmp) => "Ping".to_owned(),
        Some(Detection::Tcp { port, open: true }) => format!("TCP {port}"),
        Some(Detection::Tcp { port, open: false }) => trf("TCP {} refusé", &[&port]),
        Some(Detection::Neighbor) => tr("ARP seul").to_owned(),
        Some(Detection::Arp) => "ARP".to_owned(),
        None => String::new(),
    }
}

/// Marque UTF-8 au début d'un CSV : sans elle, Excel lit mal les accents.
pub(crate) const UTF8_MARK: &str = "\u{feff}";

fn csv_document(hosts: &[ExportHost<'_>]) -> Result<Vec<u8>, ExportError> {
    let mut writer = csv::Writer::from_writer(UTF8_MARK.as_bytes().to_vec());
    writer.write_record(HEADERS)?;
    for host in hosts {
        writer.write_record(cells(host).iter().map(|cell| neutralize_formula(cell)))?;
    }
    writer
        .into_inner()
        .map_err(|error| ExportError::Csv(error.into_error().into()))
}

pub(crate) fn neutralize_formula(cell: &str) -> String {
    match cell.chars().next() {
        // Un temps ou une IP ne commencent jamais par ces caractères : seul le texte libre est visé.
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{cell}"),
        _ => cell.to_owned(),
    }
}

pub(crate) fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}

fn html_document(hosts: &[ExportHost<'_>], title: &str) -> String {
    let mut html = format!(
        "<!doctype html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>NetScout</title>\n<style>\n\
         :root {{ color-scheme: light dark; }}\n\
         body {{ font-family: system-ui, sans-serif; margin: 2rem; }}\n\
         table {{ border-collapse: collapse; width: 100%; }}\n\
         th, td {{ text-align: left; padding: .4rem .6rem; border-bottom: 1px solid #8884; }}\n\
         th {{ position: sticky; top: 0; background: Canvas; }}\n\
         .online {{ color: #2ea043; }} .offline {{ color: #cf222e; font-weight: 600; }}\n\
         .free {{ color: #8b949e; }}\n\
         </style>\n</head>\n<body>\n<h1>NetScout</h1>\n",
        i18n::current().code()
    );
    html.push_str(&format!(
        "<p>{}</p>\n<table>\n<thead><tr>",
        escape_html(&format!(
            "{} — {}",
            title,
            i18n::plural(hosts.len() as u64, "{} hôte", "{} hôtes")
        ))
    ));
    for header in html_headers() {
        html.push_str(&format!("<th>{}</th>", escape_html(header)));
    }
    html.push_str("</tr></thead>\n<tbody>\n");
    for host in hosts {
        let class = match host.presence() {
            Presence::Online => "online",
            Presence::Offline => "offline",
            Presence::Free => "free",
        };
        html.push_str("<tr>");
        for (index, cell) in cells(host).iter().enumerate() {
            if index == 0 {
                html.push_str(&format!("<td class=\"{class}\">{}</td>", escape_html(cell)));
            } else {
                html.push_str(&format!("<td>{}</td>", escape_html(cell)));
            }
        }
        html.push_str("</tr>\n");
    }
    html.push_str("</tbody>\n</table>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::MacAddr;
    use crate::services::Service;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    fn record() -> HostRecord {
        let mut record = HostRecord::online(
            Ipv4Addr::new(10, 0, 0, 5),
            Detection::Icmp,
            Some(Duration::from_micros(1500)),
        );
        record.mac = Some(MacAddr::new([0xAA, 0, 0, 0, 0, 1]));
        record.hostname = Some("<script>alert(1)</script>".into());
        record.services = vec![Service::new(22), Service::new(445)];
        record
    }

    fn hosts(record: &HostRecord) -> Vec<ExportHost<'_>> {
        vec![ExportHost {
            record,
            label: Some("=HYPERLINK(\"x\")"),
            note: Some("salon, étage"),
            known: false,
        }]
    }

    #[test]
    fn csv_quotes_and_neutralizes_formulas() {
        let record = record();
        let text =
            String::from_utf8(export(&hosts(&record), ExportFormat::Csv, "").unwrap()).unwrap();
        let mut lines = text.lines();
        assert!(
            lines.next().unwrap().starts_with("\u{feff}Statut,IP,Nom,"),
            "marque UTF-8 pour Excel"
        );
        let row = lines.next().unwrap();
        assert!(row.starts_with("En ligne,10.0.0.5,<script>alert(1)</script>,"));
        assert!(row.contains("\"'=HYPERLINK(\"\"x\"\")\""));
        assert!(row.contains(",1.5,Ping,\"SSH, SMB\","));
        assert!(row.ends_with("\"salon, étage\""));
    }

    #[test]
    fn html_escapes_network_names() {
        let record = record();
        let html = String::from_utf8(
            export(&hosts(&record), ExportFormat::Html, "Scan du 05/11 <test>").unwrap(),
        )
        .unwrap();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Scan du 05/11 &lt;test&gt;"));
    }

    #[test]
    fn json_keeps_record_fields_and_label() {
        let record = record();
        let value: serde_json::Value =
            serde_json::from_slice(&export(&hosts(&record), ExportFormat::Json, "").unwrap())
                .unwrap();
        assert_eq!(value[0]["ip"], "10.0.0.5");
        assert_eq!(value[0]["mac"], "AA:00:00:00:00:01");
        assert_eq!(value[0]["label"], "=HYPERLINK(\"x\")");
        assert_eq!(value[0]["services"][1]["kind"], "smb");
    }

    #[test]
    fn format_follows_extension() {
        assert_eq!(
            ExportFormat::from_path(Path::new("a.JSON")),
            ExportFormat::Json
        );
        assert_eq!(
            ExportFormat::from_path(Path::new("a.htm")),
            ExportFormat::Html
        );
        assert_eq!(ExportFormat::from_path(Path::new("a")), ExportFormat::Csv);
    }

    #[test]
    fn system_is_exported_with_its_certainty() {
        let mut record = record();
        record.os = Some(crate::osdetect::OsGuess {
            name: "Windows".into(),
            certainty: crate::osdetect::OsCertainty::Likely,
            evidence: crate::osdetect::OsEvidence::Ttl,
        });
        let hosts = hosts(&record);
        let text = String::from_utf8(export(&hosts, ExportFormat::Csv, "").unwrap()).unwrap();
        assert!(text.lines().next().unwrap().contains(",Services,Système,"));
        assert!(text.contains("Windows (probable)"));
        let json: serde_json::Value =
            serde_json::from_slice(&export(&hosts, ExportFormat::Json, "").unwrap()).unwrap();
        assert_eq!(json[0]["os"]["evidence"], "ttl");
    }
}
