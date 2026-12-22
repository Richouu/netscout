//! Système d'un hôte, deviné d'après ce qu'il annonce. Une estimation : le pare-feu d'un hôte
//! peut tout masquer, et chaque indice dit si son résultat est précis ou seulement probable.
//!
//! Du plus au moins précis : version NTLM de SMB puis de RDP (Windows 7, 11…), bannière SSH
//! (Debian 13, Ubuntu 24.04), modèle mDNS, en-tête web, nom d'hôte et ports, Samba, TTL du ping.

mod banner;
mod ntlm;
pub(crate) mod rdp;
mod smb2;

use std::future::Future;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::i18n::{tr, trf};
use crate::icmp;
use crate::inspect::InspectContext;
use crate::mdns;
use crate::names::HostName;
use banner::BannerOs;
use ntlm::NtlmVersion;

/// Une connexion, négociation comprise, a au moins ce temps pour aboutir.
const MIN_PROBE_TIME: Duration = Duration::from_secs(2);
/// Service de synchronisation des iPhone et iPad, souvent seul ouvert.
const APPLE_SYNC_PORT: u16 = 62078;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsCertainty {
    /// Annoncé par l'hôte lui-même, version comprise.
    Exact,
    Likely,
}

/// Ce qui a révélé le système.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsEvidence {
    Smb,
    Rdp,
    Ssh,
    Mdns,
    Http,
    Name,
    Port,
    Ttl,
}

impl OsEvidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::Smb => tr("partage de fichiers (SMB)"),
            Self::Rdp => tr("Bureau à distance (RDP)"),
            Self::Ssh => tr("bannière SSH"),
            Self::Mdns => tr("annonce mDNS"),
            Self::Http => tr("serveur web"),
            Self::Name => tr("nom de l'hôte"),
            Self::Port => tr("port ouvert"),
            Self::Ttl => tr("durée de vie du ping (TTL)"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsGuess {
    pub name: String,
    pub certainty: OsCertainty,
    pub evidence: OsEvidence,
}

impl OsGuess {
    fn exact(name: impl Into<String>, evidence: OsEvidence) -> Self {
        Self {
            name: name.into(),
            certainty: OsCertainty::Exact,
            evidence,
        }
    }

    fn likely(name: impl Into<String>, evidence: OsEvidence) -> Self {
        Self {
            name: name.into(),
            certainty: OsCertainty::Likely,
            evidence,
        }
    }

    /// Texte à afficher ; une simple probabilité est signalée.
    pub fn label(&self) -> String {
        match self.certainty {
            OsCertainty::Exact => self.name.clone(),
            OsCertainty::Likely => trf("{} (probable)", &[&self.name]),
        }
    }

    /// Texte abrégé pour une colonne étroite, quand seule la famille la plus large est devinée.
    /// Un scan de l'historique garde la langue dans laquelle il a été fait.
    pub fn short_label(&self) -> Option<&'static str> {
        (self.evidence == OsEvidence::Ttl
            && matches!(
                self.name.as_str(),
                "Linux, macOS ou mobile" | "Linux, macOS or mobile"
            ))
        .then(|| tr("Linux, macOS, mobile ?"))
    }
}

/// Réponses des sondes réseau d'un hôte.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Findings {
    smb: Option<NtlmVersion>,
    rdp: Option<NtlmVersion>,
    ssh: Option<BannerOs>,
    model: Option<String>,
    http: Option<BannerOs>,
}

/// Interroge l'hôte. Un port déjà testé et trouvé fermé n'est pas réessayé ; un port hors de la
/// liste des services l'est quand même, l'utilisateur ne réglant pas cette liste pour l'OS.
pub async fn detect(
    ip: Ipv4Addr,
    names: &[HostName],
    open_ports: &[u16],
    ctx: &InspectContext,
) -> Option<OsGuess> {
    let time = ctx.timeout.max(MIN_PROBE_TIME);
    let may_answer = |port: u16| open_ports.contains(&port) || !ctx.service_ports.contains(&port);
    let (smb, rdp, ssh, http, model) = tokio::join!(
        attempt(may_answer(smb2::PORT), time, ctx, smb2::probe(ip)),
        attempt(may_answer(rdp::PORT), time, ctx, rdp::probe(ip)),
        attempt(may_answer(banner::SSH_PORT), time, ctx, banner::ssh(ip)),
        attempt(
            open_ports.contains(&banner::HTTP_PORT),
            time,
            ctx,
            banner::http(ip)
        ),
        mdns::device_model(ip, ctx.timeout),
    );
    let findings = Findings {
        smb,
        rdp,
        ssh,
        model,
        http,
    };
    if let Some(guess) = strong_guess(&findings) {
        return Some(guess);
    }
    if let Some(guess) = name_hint(names) {
        return Some(guess);
    }
    if apple_sync_open(ip, ctx.timeout).await {
        return Some(OsGuess::likely("iOS ou iPadOS", OsEvidence::Port));
    }
    if let Some(guess) = weak_guess(&findings) {
        return Some(guess);
    }
    icmp::reply_ttl(ip, ctx.timeout).await.map(ttl_guess)
}

async fn attempt<T>(
    allowed: bool,
    time: Duration,
    ctx: &InspectContext,
    probe: impl Future<Output = Option<T>>,
) -> Option<T> {
    if !allowed {
        return None;
    }
    let _socket = ctx.sockets.acquire().await.ok()?;
    tokio::time::timeout(time, probe).await.ok().flatten()
}

async fn apple_sync_open(ip: Ipv4Addr, timeout: Duration) -> bool {
    let connect = TcpStream::connect((ip, APPLE_SYNC_PORT));
    matches!(tokio::time::timeout(timeout, connect).await, Ok(Ok(_)))
}

/// Ce que l'hôte annonce lui-même, du plus précis au moins précis.
fn strong_guess(findings: &Findings) -> Option<OsGuess> {
    let windows = |version: Option<NtlmVersion>, evidence| {
        ntlm::windows_name(version?).map(|name| OsGuess::exact(name, evidence))
    };
    windows(findings.smb, OsEvidence::Smb)
        .or_else(|| windows(findings.rdp, OsEvidence::Rdp))
        .or_else(|| {
            let ssh = findings.ssh.as_ref().filter(|ssh| ssh.exact)?;
            Some(OsGuess::exact(ssh.name.clone(), OsEvidence::Ssh))
        })
        .or_else(|| {
            let os = model_os(findings.model.as_deref()?)?;
            Some(OsGuess::likely(os, OsEvidence::Mdns))
        })
        .or_else(|| {
            let http = findings.http.as_ref()?;
            Some(OsGuess::likely(http.name.clone(), OsEvidence::Http))
        })
        .or_else(|| {
            let ssh = findings
                .ssh
                .as_ref()
                .filter(|ssh| ssh.name != generic_unix())?;
            Some(OsGuess::likely(ssh.name.clone(), OsEvidence::Ssh))
        })
}

/// Bannière OpenSSH sans distribution : moins parlante qu'un nom ou un port.
pub(crate) fn generic_unix() -> &'static str {
    tr("Linux ou Unix")
}

fn weak_guess(findings: &Findings) -> Option<OsGuess> {
    // Une version NTLM sans numéro de build n'est pas Windows : c'est Samba qui répond.
    let samba = findings.smb.is_some_and(|version| version.build == 0);
    if samba {
        return Some(OsGuess::likely(tr("Linux ou NAS (Samba)"), OsEvidence::Smb));
    }
    let ssh = findings.ssh.as_ref()?;
    Some(OsGuess::likely(ssh.name.clone(), OsEvidence::Ssh))
}

/// Modèle annoncé en mDNS : `iPhone14,2`, `MacBookPro18,3`, `AppleTV11,1`…
fn model_os(model: &str) -> Option<String> {
    let lower = model.to_ascii_lowercase();
    if lower.starts_with("iphone") {
        Some("iOS".to_owned())
    } else if lower.starts_with("ipad") {
        Some("iPadOS".to_owned())
    } else if lower.starts_with("appletv") {
        Some("tvOS".to_owned())
    } else if lower.starts_with("mac") || lower.starts_with("imac") {
        Some(format!("macOS ({model})"))
    } else {
        None
    }
}

/// Noms donnés par défaut par les systèmes.
fn name_hint(names: &[HostName]) -> Option<OsGuess> {
    names.iter().find_map(|name| {
        let lower = name.name.to_ascii_lowercase();
        let os = if lower.starts_with("desktop-") || lower.starts_with("laptop-") {
            "Windows"
        } else if lower.contains("iphone") {
            "iOS"
        } else if lower.contains("ipad") {
            "iPadOS"
        } else if lower.contains("macbook") || lower.contains("imac") {
            "macOS"
        } else if lower.contains("android") {
            "Android"
        } else {
            return None;
        };
        Some(OsGuess::likely(os, OsEvidence::Name))
    })
}

/// Valeurs de départ courantes, diminuées d'un par routeur traversé.
fn ttl_guess(ttl: u8) -> OsGuess {
    let family = match ttl {
        0..=64 => tr("Linux, macOS ou mobile"),
        65..=128 => "Windows",
        _ => tr("Équipement réseau"),
    };
    OsGuess::likely(family, OsEvidence::Ttl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::NameSource;

    const WINDOWS_11: NtlmVersion = NtlmVersion {
        major: 10,
        minor: 0,
        build: 22631,
    };
    const SAMBA: NtlmVersion = NtlmVersion {
        major: 6,
        minor: 1,
        build: 0,
    };

    fn ssh(name: &str, exact: bool) -> Option<BannerOs> {
        Some(BannerOs {
            name: name.into(),
            exact,
        })
    }

    #[test]
    fn windows_version_wins_over_everything() {
        let findings = Findings {
            smb: Some(WINDOWS_11),
            ssh: ssh("Debian 13", true),
            ..Findings::default()
        };
        let guess = strong_guess(&findings).unwrap();
        assert_eq!(guess.label(), "Windows 11 23H2");
        assert_eq!(guess.evidence, OsEvidence::Smb);
    }

    #[test]
    fn rdp_gives_the_version_when_smb_is_closed() {
        let findings = Findings {
            rdp: Some(WINDOWS_11),
            ..Findings::default()
        };
        assert_eq!(strong_guess(&findings).unwrap().evidence, OsEvidence::Rdp);
    }

    #[test]
    fn samba_is_not_windows() {
        let findings = Findings {
            smb: Some(SAMBA),
            ..Findings::default()
        };
        assert_eq!(strong_guess(&findings), None);
        assert_eq!(
            weak_guess(&findings).unwrap().label(),
            "Linux ou NAS (Samba) (probable)"
        );
    }

    #[test]
    fn ssh_distribution_beats_samba() {
        let findings = Findings {
            smb: Some(SAMBA),
            ssh: ssh("Debian 12", true),
            ..Findings::default()
        };
        assert_eq!(strong_guess(&findings).unwrap().label(), "Debian 12");
    }

    #[test]
    fn generic_ssh_banner_is_a_last_resort() {
        let findings = Findings {
            ssh: ssh(generic_unix(), false),
            ..Findings::default()
        };
        assert_eq!(strong_guess(&findings), None);
        assert_eq!(weak_guess(&findings).unwrap().evidence, OsEvidence::Ssh);
    }

    #[test]
    fn apple_models_are_recognized() {
        assert_eq!(model_os("iPhone14,2").as_deref(), Some("iOS"));
        assert_eq!(model_os("iPad13,1").as_deref(), Some("iPadOS"));
        assert_eq!(
            model_os("MacBookPro18,3").as_deref(),
            Some("macOS (MacBookPro18,3)")
        );
        assert_eq!(model_os("DS920+"), None);
    }

    #[test]
    fn default_host_names_are_hints() {
        let hint = |name: &str| {
            name_hint(&[HostName {
                name: name.into(),
                source: NameSource::Dns,
            }])
            .map(|guess| guess.name)
        };
        assert_eq!(hint("DESKTOP-AB12CD.lan").as_deref(), Some("Windows"));
        assert_eq!(hint("iPad.lan").as_deref(), Some("iPadOS"));
        assert_eq!(hint("MacBook-de-Pat.local").as_deref(), Some("macOS"));
        assert_eq!(hint("nas.lan"), None);
    }

    #[test]
    fn ttl_gives_a_family() {
        assert_eq!(ttl_guess(64).short_label(), Some("Linux, macOS, mobile ?"));
        assert_eq!(ttl_guess(128).short_label(), None);
        assert_eq!(ttl_guess(64).name, "Linux, macOS ou mobile");
        assert_eq!(ttl_guess(63).name, "Linux, macOS ou mobile");
        assert_eq!(ttl_guess(128).name, "Windows");
        assert_eq!(ttl_guess(255).name, "Équipement réseau");
    }
}
