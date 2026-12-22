//! Contenu de l'avis : produit, canal, version et date, rien d'autre.

use std::fmt;

use serde::Deserialize;

/// Version « 0.9.0 » : trois nombres, sans suffixe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version([u32; 3]);

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let mut numbers = [0; 3];
        let mut parts = text.split('.');
        for number in &mut numbers {
            let part = parts.next()?;
            if !is_digits(part) || (part.len() > 1 && part.starts_with('0')) {
                return None;
            }
            *number = part.parse().ok()?;
        }
        parts.next().is_none().then_some(Self(numbers))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(f, "{major}.{minor}.{patch}")
    }
}

/// Jour de l'annonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl Date {
    /// « 2027-01-12 » ; un jour qui n'existe pas est refusé.
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('-');
        let mut part = |length: usize| {
            parts
                .next()
                .filter(|part| part.len() == length && is_digits(part))
        };
        let (year, month, day) = (part(4)?, part(2)?, part(2)?);
        if parts.next().is_some() {
            return None;
        }
        let year: u16 = year.parse().ok()?;
        let month: u8 = month.parse().ok()?;
        let day: u8 = day.parse().ok()?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        (1..=days)
            .contains(&day)
            .then_some(Self { year, month, day })
    }
}

/// Avis lu. Deux avis sont égaux si leur texte l'est, à l'octet près.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub version: Version,
    pub date: Date,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    produit: String,
    canal: String,
    version: String,
    date: String,
}

impl Notice {
    /// À n'appeler qu'une fois la signature de `bytes` vérifiée.
    pub(crate) fn read(bytes: &[u8], product: &str, channel: &str) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "texte illisible")?;
        let fields: Fields = serde_json::from_str(text).map_err(|_| "format inattendu")?;
        if fields.produit != product {
            return Err("autre produit");
        }
        if fields.canal != channel {
            return Err("autre canal");
        }
        Ok(Self {
            version: Version::parse(&fields.version).ok_or("version invalide")?,
            date: Date::parse(&fields.date).ok_or("date invalide")?,
            text: text.to_owned(),
        })
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}
