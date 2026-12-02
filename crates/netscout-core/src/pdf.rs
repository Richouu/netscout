// Copie de ScanDisk/crates/scandisk-core/src/pdf.rs au commit 1e4af4b, sans modification : les
// deux outils écrivent leurs rapports avec le même moteur. Corriger l'original d'abord.

//! Écriture d'un PDF minimal, sans dépendance : pages A4, texte en Helvetica (normale et
//! grasse, polices standard présentes dans tous les lecteurs PDF, rien à embarquer),
//! rectangles pleins et traits. Suffit pour un rapport en tableaux.
//!
//! Le texte est encodé en WinAnsi (Windows-1252) : tout le français passe (accents, « »,
//! œ, €, …). Un caractère hors de ce jeu (idéogrammes, emoji) est remplacé par « ? ».
//! Les flux de pages ne sont pas compressés (pas de bibliothèque de compression
//! autorisée) : un rapport de milliers de lignes reste de quelques mégaoctets.

use std::io::{self, Write};

/// Format A4 en points (1/72 de pouce).
pub const PAGE_WIDTH: f32 = 595.28;
pub const PAGE_HEIGHT: f32 = 841.89;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Font {
    Regular,
    Bold,
}

impl Font {
    fn resource(self) -> &'static str {
        match self {
            Font::Regular => "F1",
            Font::Bold => "F2",
        }
    }
}

/// Couleur RVB 0–255.
pub type Rgb = [u8; 3];

/// Document en construction : une liste de pages, chacune un flux d'instructions PDF.
/// Les ordonnées passées aux méthodes partent du **haut** de la page.
#[derive(Debug, Default)]
pub struct Document {
    pages: Vec<Vec<u8>>,
    /// Page qui reçoit les dessins.
    current: usize,
    title: String,
}

impl Document {
    pub fn new(title: &str) -> Document {
        Document {
            pages: Vec::new(),
            current: 0,
            title: title.to_string(),
        }
    }

    /// Commence une nouvelle page (les dessins suivants s'y ajoutent).
    pub fn add_page(&mut self) {
        self.pages.push(Vec::new());
        self.current = self.pages.len() - 1;
    }

    /// Revient dessiner sur la page `index` (pieds de page, une fois le total connu).
    pub fn select_page(&mut self, index: usize) {
        if index < self.pages.len() {
            self.current = index;
        }
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Page courante (en crée une si aucune).
    fn current(&mut self) -> &mut Vec<u8> {
        if self.pages.is_empty() {
            self.pages.push(Vec::new());
            self.current = 0;
        }
        &mut self.pages[self.current]
    }

    /// Texte dont la ligne de base est à `y` (depuis le haut), aligné à gauche sur `x`.
    pub fn text(&mut self, x: f32, y: f32, size: f32, font: Font, color: Rgb, text: &str) {
        let mut op = format!(
            "BT /{} {} Tf {} rg 1 0 0 1 {} {} Tm (",
            font.resource(),
            num(size),
            rgb(color),
            num(x),
            num(PAGE_HEIGHT - y),
        )
        .into_bytes();
        op.extend_from_slice(&escape(&encode(text)));
        op.extend_from_slice(b") Tj ET\n");
        self.current().extend_from_slice(&op);
    }

    /// Texte aligné à droite sur `right`.
    pub fn text_right(
        &mut self,
        right: f32,
        y: f32,
        size: f32,
        font: Font,
        color: Rgb,
        text: &str,
    ) {
        let x = right - text_width(text, size, font);
        self.text(x, y, size, font, color, text);
    }

    /// Rectangle plein ; (`x`, `y`) est le coin haut gauche.
    pub fn rect(&mut self, x: f32, y: f32, width: f32, height: f32, color: Rgb) {
        if width <= 0.0 || height <= 0.0 {
            return;
        }
        let op = format!(
            "{} rg {} {} {} {} re f\n",
            rgb(color),
            num(x),
            num(PAGE_HEIGHT - y - height),
            num(width),
            num(height)
        );
        self.current().extend_from_slice(op.as_bytes());
    }

    /// Trait horizontal d'épaisseur `width`.
    pub fn hline(&mut self, x1: f32, x2: f32, y: f32, width: f32, color: Rgb) {
        let y = PAGE_HEIGHT - y;
        let op = format!(
            "{} RG {} w {} {} m {} {} l S\n",
            rgb(color),
            num(width),
            num(x1),
            num(y),
            num(x2),
            num(y)
        );
        self.current().extend_from_slice(op.as_bytes());
    }

    /// Écrit le fichier PDF complet.
    pub fn write(&self, mut w: impl Write) -> io::Result<()> {
        let mut out: Vec<u8> = Vec::new();
        let mut offsets: Vec<usize> = Vec::new();
        // En-tête ; la ligne de commentaire binaire signale un fichier non texte.
        out.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");

        let pages = if self.pages.is_empty() {
            vec![Vec::new()]
        } else {
            self.pages.clone()
        };
        // Objets : 1 catalogue, 2 arbre des pages, 3–4 polices, 5 infos, puis pour chaque
        // page : l'objet page et son flux.
        let page_ids: Vec<usize> = (0..pages.len()).map(|i| 6 + 2 * i).collect();
        let mut object = |out: &mut Vec<u8>, body: &[u8]| {
            offsets.push(out.len());
            let id = offsets.len();
            out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        };
        object(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
        let kids: Vec<String> = page_ids.iter().map(|id| format!("{id} 0 R")).collect();
        object(
            &mut out,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {} >>",
                kids.join(" "),
                pages.len()
            )
            .as_bytes(),
        );
        for name in ["Helvetica", "Helvetica-Bold"] {
            object(
                &mut out,
                format!(
                    "<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>"
                )
                .as_bytes(),
            );
        }
        // Les métadonnées ne sont pas en WinAnsi : UTF-16 (avec marque d'ordre) en hexadécimal.
        let title: String = std::iter::once(0xfeff_u16)
            .chain(self.title.encode_utf16())
            .map(|unit| format!("{unit:04X}"))
            .collect();
        let info = format!("<< /Producer (ScanDisk) /Title <{title}> >>").into_bytes();
        object(&mut out, &info);
        for (i, content) in pages.iter().enumerate() {
            let page_id = page_ids[i];
            object(
                &mut out,
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                    num(PAGE_WIDTH),
                    num(PAGE_HEIGHT),
                    page_id + 1
                )
                .as_bytes(),
            );
            let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
            stream.extend_from_slice(content);
            stream.extend_from_slice(b"\nendstream");
            object(&mut out, &stream);
        }

        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", offsets.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                offsets.len() + 1
            )
            .as_bytes(),
        );
        w.write_all(&out)?;
        w.flush()
    }
}

/// Nombre au format PDF (point décimal, deux décimales au plus).
fn num(value: f32) -> String {
    let s = format!("{value:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s.is_empty() || s == "-" || s == "-0" {
        "0".to_string()
    } else {
        s.to_string()
    }
}

fn rgb(color: Rgb) -> String {
    let c = |v: u8| num(f32::from(v) / 255.0);
    format!("{} {} {}", c(color[0]), c(color[1]), c(color[2]))
}

/// Échappe une chaîne littérale PDF : `(`, `)` et `\`.
fn escape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if matches!(b, b'(' | b')' | b'\\') {
            out.push(b'\\');
        }
        out.push(b);
    }
    out
}

/// Code WinAnsi d'un caractère, s'il en a un.
fn winansi(c: char) -> Option<u8> {
    let code = u32::from(c);
    match code {
        0x20..=0x7e | 0xa0..=0xff => u8::try_from(code).ok(),
        _ => {
            let byte = match c {
                '€' => 0x80,
                '‚' => 0x82,
                'ƒ' => 0x83,
                '„' => 0x84,
                '…' => 0x85,
                '†' => 0x86,
                '‡' => 0x87,
                'ˆ' => 0x88,
                '‰' => 0x89,
                'Š' => 0x8a,
                '‹' => 0x8b,
                'Œ' => 0x8c,
                'Ž' => 0x8e,
                '‘' => 0x91,
                '’' => 0x92,
                '“' => 0x93,
                '”' => 0x94,
                '•' => 0x95,
                '–' => 0x96,
                '—' => 0x97,
                '˜' => 0x98,
                '™' => 0x99,
                'š' => 0x9a,
                '›' => 0x9b,
                'œ' => 0x9c,
                'ž' => 0x9e,
                'Ÿ' => 0x9f,
                // Espaces fines insécables (séparateur de milliers) : espace insécable.
                '\u{202f}' | '\u{2009}' => 0xa0,
                _ => return None,
            };
            Some(byte)
        }
    }
}

/// Texte encodé en WinAnsi (caractères inconnus remplacés par `?`).
pub fn encode(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => b' ',
            c => winansi(c).unwrap_or(b'?'),
        })
        .collect()
}

/// Chasses Helvetica (millièmes de corps) des caractères 32 à 126.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, // 32–47
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, // 48–63
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722,
    778, // 64–79
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, // 80–95
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556,
    556, // 96–111
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584, // 112–126
];
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, // 32–47
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, // 48–63
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, // 64–79
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, // 80–95
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611,
    611, // 96–111
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584, // 112–126
];

/// Chasse d'un octet WinAnsi : table pour l'ASCII, lettre de base pour les lettres
/// accentuées, valeur courante pour le reste.
fn byte_width(byte: u8, font: Font) -> u16 {
    let table = match font {
        Font::Regular => &HELVETICA,
        Font::Bold => &HELVETICA_BOLD,
    };
    let ascii = |c: u8| table[usize::from(c - 32)];
    match byte {
        32..=126 => ascii(byte),
        0xc0..=0xc5 => ascii(b'A'),
        0xc7 => ascii(b'C'),
        0xc8..=0xcb => ascii(b'E'),
        0xcc..=0xcf => ascii(b'I'),
        0xd1 => ascii(b'N'),
        0xd2..=0xd6 | 0xd8 => ascii(b'O'),
        0xd9..=0xdc => ascii(b'U'),
        0xdd | 0x9f => ascii(b'Y'),
        0xe0..=0xe5 => ascii(b'a'),
        0xe7 => ascii(b'c'),
        0xe8..=0xeb => ascii(b'e'),
        // Les i accentués sont plus larges que le i simple (pas de point à loger).
        0xec..=0xef => 278,
        0xf1 => ascii(b'n'),
        0xf2..=0xf6 => ascii(b'o'),
        0xf9..=0xfc => ascii(b'u'),
        0xfd | 0xff => ascii(b'y'),
        0xa0 | 0xb7 | 0x82 | 0x91 | 0x92 => 278,
        0x85 | 0x89 | 0x97 | 0x8c | 0xc6 | 0x99 => 1000,
        0x9c | 0xe6 => 944,
        _ => 556,
    }
}

/// Largeur d'un texte en points.
pub fn text_width(text: &str, size: f32, font: Font) -> f32 {
    let units: u32 = encode(text)
        .iter()
        .map(|&b| u32::from(byte_width(b, font)))
        .sum();
    units as f32 * size / 1000.0
}

/// Raccourcit `text` avec « … » pour qu'il tienne dans `max` points.
pub fn fit(text: &str, max: f32, size: f32, font: Font) -> String {
    if text_width(text, size, font) <= max {
        return text.to_string();
    }
    let ellipsis = text_width("…", size, font);
    let mut out = String::new();
    let mut width = 0.0;
    for c in text.chars() {
        let w = text_width(c.encode_utf8(&mut [0; 4]), size, font);
        if width + w + ellipsis > max {
            break;
        }
        out.push(c);
        width += w;
    }
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_and_escaping() {
        assert_eq!(encode("Été œuvre …"), b"\xc9t\xe9 \x9cuvre \x85");
        assert_eq!(encode("日本"), b"??");
        assert_eq!(escape(b"a(b)\\"), b"a\\(b\\)\\\\");
        assert_eq!(num(12.0), "12");
        assert_eq!(num(0.5), "0.5");
        assert_eq!(num(-0.001), "0");
    }

    #[test]
    fn widths_and_fitting() {
        // « 0 » : 556 millièmes ; à 10 pt, 5,56 pt.
        assert!((text_width("00", 10.0, Font::Regular) - 11.12).abs() < 1e-3);
        assert!(text_width("Mm", 10.0, Font::Bold) > text_width("ii", 10.0, Font::Bold));
        assert_eq!(
            text_width("é", 10.0, Font::Regular),
            text_width("e", 10.0, Font::Regular)
        );
        let fitted = fit("Un nom de dossier très long", 50.0, 10.0, Font::Regular);
        assert!(fitted.ends_with('…'));
        assert!(text_width(&fitted, 10.0, Font::Regular) <= 50.0);
        assert_eq!(fit("court", 50.0, 10.0, Font::Regular), "court");
    }

    #[test]
    fn document_structure() {
        let mut doc = Document::new("Essai (1)");
        doc.add_page();
        doc.text(40.0, 60.0, 12.0, Font::Bold, [0, 0, 0], "Bonjour é");
        doc.rect(40.0, 70.0, 100.0, 10.0, [42, 183, 169]);
        doc.add_page();
        doc.hline(40.0, 200.0, 80.0, 0.5, [200, 200, 200]);
        let mut bytes = Vec::new();
        doc.write(&mut bytes).expect("écriture");
        assert!(bytes.starts_with(b"%PDF-1.4"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        assert!(contains(b"/Count 2"));
        assert!(contains(
            b"/Title <FEFF004500730073006100690020002800310029>"
        ));
        assert!(contains(b"(Bonjour \xe9) Tj"), "texte encodé en WinAnsi");
        // Table des renvois : chaque décalage pointe bien sur le début d'un objet.
        let marker = b"startxref\n";
        let at = bytes
            .windows(marker.len())
            .rposition(|w| w == marker)
            .expect("startxref");
        let tail = String::from_utf8_lossy(&bytes[at + marker.len()..]);
        let xref_at: usize = tail
            .lines()
            .next()
            .and_then(|l| l.parse().ok())
            .expect("décalage");
        let table = String::from_utf8_lossy(&bytes[xref_at..]);
        assert!(table.starts_with("xref\n0 10\n"), "1 + 9 objets");
        for (i, line) in table.lines().skip(3).take(9).enumerate() {
            let offset: usize = line[..10].parse().expect("décalage");
            let expected = format!("{} 0 obj", i + 1);
            assert!(
                bytes[offset..].starts_with(expected.as_bytes()),
                "objet {}",
                i + 1
            );
        }
    }
}
