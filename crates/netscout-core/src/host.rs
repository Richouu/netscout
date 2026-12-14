//! Résultat d'un scan pour un hôte.

use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::i18n::{tr, trf};
use crate::inspect::Inspection;
use crate::mac::MacAddr;
use crate::names::HostName;
use crate::osdetect::OsGuess;
use crate::oui::OuiDb;
use crate::services::Service;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostStatus {
    Online,
    Offline,
}

/// Ce que dit la pastille d'état d'un hôte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    Online,
    /// Un appareil connu (MAC relevée, favori, départ pendant la surveillance) qui ne répond plus.
    Offline,
    /// Une adresse où rien ne répond et où aucun appareil n'est connu.
    Free,
}

impl Presence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Online => tr("En ligne"),
            Self::Offline => tr("Hors-ligne"),
            Self::Free => tr("Libre"),
        }
    }
}

/// Comment l'hôte a été détecté.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum Detection {
    Icmp,
    /// `open` : la connexion a abouti. Sinon le port a refusé, ce qui prouve seulement que
    /// l'hôte existe.
    Tcp {
        port: u16,
        open: bool,
    },
    /// Seule la table des voisins le connaît : l'hôte bloque ICMP et TCP mais répond à l'ARP.
    Neighbor,
    /// Réponse au balayage ARP du mode privilégié.
    Arp,
}

/// Identité d'un appareil d'un scan à l'autre : la MAC suit un appareil dont l'IP change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceKey {
    Mac(MacAddr),
    Ip(Ipv4Addr),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HostRecord {
    pub ip: Ipv4Addr,
    pub status: HostStatus,
    pub detection: Option<Detection>,
    pub rtt_ms: Option<f64>,
    pub mac: Option<MacAddr>,
    pub vendor: Option<String>,
    /// MAC aléatoire probable (téléphones notamment), d'où l'absence de fabricant.
    pub randomized_mac: bool,
    /// Meilleur nom connu, repris de `names`.
    pub hostname: Option<String>,
    /// Tous les noms trouvés, par ordre de préférence de la source.
    pub names: Vec<HostName>,
    /// Groupe de travail ou domaine NetBIOS.
    pub workgroup: Option<String>,
    pub services: Vec<Service>,
    /// Système deviné, avec ce qui l'a révélé.
    pub os: Option<OsGuess>,
    /// Titre de la page web de l'appareil (« TP-Link Archer C6 »).
    pub web_title: Option<String>,
    /// Autres MAC qui ont répondu pour cette adresse pendant le balayage ARP : deux appareils
    /// se disputent l'adresse (conflit d'adresses IP).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflict_macs: Vec<MacAddr>,
    /// Noms et services ont été cherchés : sans eux, une colonne vide veut dire « en cours ».
    #[serde(skip)]
    pub inspected: bool,
}

impl Default for HostRecord {
    fn default() -> Self {
        Self::offline(Ipv4Addr::UNSPECIFIED)
    }
}

impl HostRecord {
    /// État affiché : `known` dit que l'adresse représente un appareil connu (favori, départ
    /// pendant la surveillance) ; une MAC relevée suffit aussi.
    pub fn presence(&self, known: bool) -> Presence {
        match self.status {
            HostStatus::Online => Presence::Online,
            HostStatus::Offline if known || self.mac.is_some() => Presence::Offline,
            HostStatus::Offline => Presence::Free,
        }
    }

    /// Clé d'appareil pour comparer deux scans : la MAC si elle est connue, sinon l'IP.
    pub fn device_key(&self) -> DeviceKey {
        match self.mac {
            Some(mac) => DeviceKey::Mac(mac),
            None => DeviceKey::Ip(self.ip),
        }
    }

    pub fn offline(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            status: HostStatus::Offline,
            detection: None,
            rtt_ms: None,
            mac: None,
            vendor: None,
            randomized_mac: false,
            hostname: None,
            names: Vec::new(),
            workgroup: None,
            services: Vec::new(),
            os: None,
            web_title: None,
            conflict_macs: Vec::new(),
            inspected: false,
        }
    }

    pub fn online(ip: Ipv4Addr, detection: Detection, rtt: Option<Duration>) -> Self {
        Self {
            status: HostStatus::Online,
            detection: Some(detection),
            rtt_ms: rtt.map(|rtt| rtt.as_secs_f64() * 1000.0),
            ..Self::offline(ip)
        }
    }

    /// Enregistre la MAC et en déduit le fabricant. Renvoie `true` si elle a changé.
    /// Alerte de conflit d'adresses, si une autre carte a répondu pour cette IP.
    pub fn conflict_note(&self) -> Option<String> {
        if self.conflict_macs.is_empty() {
            return None;
        }
        let mut macs: Vec<String> = self.mac.iter().map(ToString::to_string).collect();
        macs.extend(self.conflict_macs.iter().map(ToString::to_string));
        Some(trf(
            "Conflit d'adresses : {} cartes répondent pour {} ({}). Deux appareils ont la même \
             adresse IP et se coupent l'un l'autre : vérifiez les adresses fixes, ou cherchez un \
             second serveur DHCP.",
            &[&macs.len(), &self.ip, &macs.join(", ")],
        ))
    }

    pub fn set_mac(&mut self, mac: MacAddr, oui: &OuiDb) -> bool {
        if self.mac == Some(mac) {
            return false;
        }
        self.mac = Some(mac);
        self.vendor = oui.lookup(mac).map(str::to_owned);
        self.randomized_mac = self.vendor.is_none() && mac.is_locally_administered();
        true
    }

    /// Intègre les noms et services trouvés. La MAC annoncée par NetBIOS ne sert qu'à défaut
    /// de celle de la table des voisins, plus sûre.
    pub fn apply_inspection(&mut self, inspection: Inspection, oui: &OuiDb) {
        let Inspection {
            names,
            open_ports,
            os,
            web_title,
        } = inspection;
        self.os = os;
        self.web_title = web_title;
        if self.mac.is_none()
            && let Some(mac) = names.mac
        {
            self.set_mac(mac, oui);
        }
        let mut found = names.names;
        found.sort_by_key(|name| name.source);
        self.hostname = found.first().map(|name| name.name.clone());
        self.names = found;
        self.workgroup = names.workgroup;
        self.services = open_ports.into_iter().map(Service::new).collect();
        self.inspected = true;
    }
}
