//! NAS reconnus et lien vers leur interface d'administration.
//!
//! La marque vient du fabricant de la carte réseau (base OUI) ou du nom de l'hôte ; le port,
//! des services trouvés ouverts. Rien n'est envoyé au NAS pour le reconnaître.

use crate::host::HostRecord;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NasBrand {
    Synology,
    Ugreen,
    Qnap,
}

/// Interface d'administration d'un NAS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasLink {
    pub brand: NasBrand,
    pub url: String,
}

impl NasBrand {
    /// Nom du système, tel que l'utilisateur le connaît.
    pub fn label(self) -> &'static str {
        match self {
            Self::Synology => "Synology DSM",
            Self::Ugreen => "Ugreen UGOS",
            Self::Qnap => "QNAP QTS",
        }
    }

    /// Ports de l'interface, le préféré d'abord (HTTPS : le NAS y redirige de toute façon).
    fn ports(self) -> &'static [(u16, &'static str)] {
        match self {
            Self::Synology => &[(5001, "https"), (5000, "http")],
            Self::Ugreen => &[(9443, "https"), (9999, "http")],
            Self::Qnap => &[(443, "https"), (8080, "http")],
        }
    }

    /// Sans port ouvert connu, ne proposer le lien que si la marque ne fabrique que des NAS
    /// (ou presque) : Ugreen vend aussi des adaptateurs réseau USB.
    fn link_without_open_port(self) -> bool {
        !matches!(self, Self::Ugreen)
    }
}

/// Marque du NAS, d'après le fabricant puis le nom.
pub fn brand(record: &HostRecord) -> Option<NasBrand> {
    let vendor = record.vendor.as_deref().unwrap_or_default().to_lowercase();
    if vendor.contains("synology") {
        return Some(NasBrand::Synology);
    }
    if vendor.contains("ugreen") {
        return Some(NasBrand::Ugreen);
    }
    if vendor.contains("qnap") {
        return Some(NasBrand::Qnap);
    }
    // Noms par défaut des Synology : « DiskStation », « RackStation ».
    let named = |needle: &str| {
        record
            .hostname
            .iter()
            .chain(record.names.iter().map(|name| &name.name))
            .any(|name| name.to_lowercase().contains(needle))
    };
    if named("synology") || named("diskstation") || named("rackstation") {
        return Some(NasBrand::Synology);
    }
    None
}

/// Lien vers l'interface du NAS : sur un port trouvé ouvert, sinon sur le port par défaut.
pub fn link(record: &HostRecord) -> Option<NasLink> {
    let brand = brand(record)?;
    let open = |port: u16| record.services.iter().any(|service| service.port == port);
    let ports = brand.ports();
    let (port, scheme) = match ports.iter().find(|(port, _)| open(*port)) {
        Some(&found) => found,
        None if brand.link_without_open_port() => *ports.first()?,
        None => return None,
    };
    let ip = record.ip;
    let url = match port {
        443 => format!("https://{ip}/"),
        _ => format!("{scheme}://{ip}:{port}/"),
    };
    Some(NasLink { brand, url })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::host::HostStatus;
    use crate::names::{HostName, NameSource};
    use crate::services::Service;

    fn host(vendor: Option<&str>, ports: &[u16]) -> HostRecord {
        let mut record = HostRecord::offline(Ipv4Addr::new(192, 168, 1, 20));
        record.status = HostStatus::Online;
        record.vendor = vendor.map(str::to_owned);
        record.services = ports.iter().copied().map(Service::new).collect();
        record
    }

    #[test]
    fn synology_prefers_https_and_falls_back_to_default() {
        let nas = host(Some("Synology Incorporated"), &[22, 5000, 5001]);
        assert_eq!(
            link(&nas),
            Some(NasLink {
                brand: NasBrand::Synology,
                url: "https://192.168.1.20:5001/".into(),
            })
        );
        let http_only = host(Some("Synology Incorporated"), &[5000]);
        assert_eq!(
            link(&http_only).map(|link| link.url),
            Some("http://192.168.1.20:5000/".into())
        );
        // Ports des services non testés (réglages personnalisés) : port par défaut de DSM.
        let unknown = host(Some("Synology Incorporated"), &[]);
        assert_eq!(
            link(&unknown).map(|link| link.url),
            Some("https://192.168.1.20:5001/".into())
        );
    }

    #[test]
    fn ugreen_needs_its_interface_open() {
        let nas = host(Some("Ugreen Group Limited"), &[22, 80, 443, 9443, 9999]);
        assert_eq!(
            link(&nas).map(|link| link.url),
            Some("https://192.168.1.20:9443/".into())
        );
        // Adaptateur USB Ugreen sur un portable : pas un NAS.
        assert_eq!(link(&host(Some("Ugreen Group Limited"), &[22])), None);
    }

    #[test]
    fn brand_from_default_hostname() {
        let mut record = host(None, &[5001]);
        record.names.push(HostName {
            name: "DiskStation.local".into(),
            source: NameSource::Mdns,
        });
        assert_eq!(brand(&record), Some(NasBrand::Synology));
        assert_eq!(link(&host(Some("Apple, Inc."), &[5000])), None);
        assert_eq!(
            link(&host(Some("QNAP Systems, Inc."), &[443])).map(|link| link.url),
            Some("https://192.168.1.20/".into())
        );
    }
}
