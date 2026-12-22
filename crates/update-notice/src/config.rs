//! Réglages d'annonce d'un logiciel : une ligne de texte intégrée au binaire, que l'outil de
//! signature lit aussi et recherche dans les paquets avant de publier.

const MARKER: &str = "update-notice";

/// « update-notice product=netscout channel=stable repository=Richouu/netscout key=RW… ». La clé
/// est la deuxième ligne du fichier `.pub` de minisign ; vide, la fonction est inactive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Config {
    /// Nom du produit dans l'avis, et seul nom envoyé avec la requête.
    pub product: &'static str,
    pub channel: &'static str,
    /// Dépôt GitHub : « propriétaire/nom ».
    pub repository: &'static str,
    pub key: &'static str,
}

impl Config {
    pub fn parse(text: &'static str) -> Option<Self> {
        let mut lines = text.lines().filter(|line| line.starts_with(MARKER));
        let mut words = lines.next()?.split_whitespace();
        if lines.next().is_some() || words.next() != Some(MARKER) {
            return None;
        }
        let mut value = |name: &str| words.next()?.strip_prefix(name)?.strip_prefix('=');
        let config = Self {
            product: value("product")?,
            channel: value("channel")?,
            repository: value("repository")?,
            key: value("key")?,
        };
        words.next().is_none().then_some(config)
    }
}
