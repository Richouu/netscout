//! Liste des partages SMB d'un hôte avec `smbclient -L`.

use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use thiserror::Error;

use crate::names;

const LIST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    Disk,
    Printer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub kind: ShareKind,
    pub comment: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SmbError {
    #[error("accès refusé : identifiants requis")]
    AccessDenied,
    #[error("identifiants refusés")]
    LogonFailure,
    #[error("serveur SMB injoignable")]
    Unreachable,
    #[error("smbclient ne répond pas")]
    Timeout,
    #[error("échec de smbclient : {0}")]
    Failed(String),
}

/// Identifiants pour un serveur qui refuse l'accès anonyme. Le mot de passe passe par
/// l'environnement de `smbclient`, jamais par sa ligne de commande (visible dans `ps`).
#[derive(Clone)]
pub struct Credentials {
    pub user: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// Partages disque et imprimantes, sans les partages administratifs (`IPC$`, `C$`…).
pub async fn list_shares(
    smbclient: &Path,
    ip: Ipv4Addr,
    credentials: Option<&Credentials>,
) -> Result<Vec<Share>, SmbError> {
    let mut command = tokio::process::Command::new(smbclient);
    command
        .arg("-L")
        .arg(format!("//{ip}"))
        .arg("-g")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    match credentials {
        Some(credentials) => {
            // `--user=` en un seul argument : un nom commençant par « - » reste un nom.
            command
                .arg(format!("--user={}", credentials.user))
                .env("PASSWD", &credentials.password);
        }
        None => {
            command.arg("-N");
        }
    }
    let output = tokio::time::timeout(LIST_TIMEOUT, command.output())
        .await
        .map_err(|_| SmbError::Timeout)?
        .map_err(|error| SmbError::Failed(error.to_string()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if let Some(error) = classify_error(&stdout).or_else(|| classify_error(&stderr)) {
        return Err(error);
    }
    if !output.status.success() {
        let detail = stderr
            .lines()
            .chain(stdout.lines())
            .find(|line| !line.trim().is_empty() && !line.contains("smb.conf"))
            .unwrap_or("erreur inconnue");
        return Err(SmbError::Failed(names::clean(detail).unwrap_or_default()));
    }
    Ok(parse_shares(&stdout))
}

/// Sortie `-g` : une ligne `Disk|nom|commentaire` par partage.
pub fn parse_shares(output: &str) -> Vec<Share> {
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, '|');
            let kind = match fields.next()? {
                "Disk" => ShareKind::Disk,
                "Printer" => ShareKind::Printer,
                _ => return None,
            };
            let name = names::clean(fields.next()?)?;
            if name.ends_with('$') {
                return None;
            }
            let comment = fields.next().and_then(names::clean).unwrap_or_default();
            Some(Share {
                name,
                kind,
                comment,
            })
        })
        .collect()
}

fn classify_error(output: &str) -> Option<SmbError> {
    if output.contains("NT_STATUS_ACCESS_DENIED") {
        Some(SmbError::AccessDenied)
    } else if output.contains("NT_STATUS_LOGON_FAILURE")
        || output.contains("NT_STATUS_WRONG_PASSWORD")
    {
        Some(SmbError::LogonFailure)
    } else if [
        "NT_STATUS_CONNECTION_REFUSED",
        "NT_STATUS_HOST_UNREACHABLE",
        "NT_STATUS_IO_TIMEOUT",
        "NT_STATUS_NETWORK_UNREACHABLE",
    ]
    .iter()
    .any(|status| output.contains(status))
    {
        Some(SmbError::Unreachable)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "\
Can't load /etc/samba/smb.conf - run testparm to debug it
Disk|Photos|Photos de famille
Disk|homes|
IPC|IPC$|IPC Service (NAS)
Disk|C$|Partage par défaut
Printer|HP|Imprimante du bureau
Server|NAS|
Workgroup|WORKGROUP|NAS
";

    #[test]
    fn parses_grepable_listing() {
        let shares = parse_shares(LISTING);
        let names: Vec<_> = shares.iter().map(|share| share.name.as_str()).collect();
        assert_eq!(names, ["Photos", "homes", "HP"]);
        assert_eq!(shares[0].comment, "Photos de famille");
        assert_eq!(shares[1].comment, "");
        assert_eq!(shares[2].kind, ShareKind::Printer);
    }

    #[test]
    fn classifies_smbclient_errors() {
        assert_eq!(
            classify_error("tree connect failed: NT_STATUS_ACCESS_DENIED"),
            Some(SmbError::AccessDenied)
        );
        assert_eq!(
            classify_error("session setup failed: NT_STATUS_LOGON_FAILURE"),
            Some(SmbError::LogonFailure)
        );
        assert_eq!(
            classify_error(
                "do_connect: Connection to x failed (Error NT_STATUS_CONNECTION_REFUSED)"
            ),
            Some(SmbError::Unreachable)
        );
        assert_eq!(classify_error("Anonymous login successful"), None);
    }

    #[test]
    fn credentials_hide_password_in_debug() {
        let credentials = Credentials {
            user: "raphael".into(),
            password: "secret".into(),
        };
        assert!(!format!("{credentials:?}").contains("secret"));
    }
}
