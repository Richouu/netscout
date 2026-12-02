//! Liste des partages SMB d'un hôte : `smbclient -L` sous Linux, `NetShareEnum` sous Windows.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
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

/// Moyen de lister les partages sur cette machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareLister {
    Smbclient(PathBuf),
    /// Windows : `NetShareEnum`, avec la session de l'utilisateur ou les identifiants saisis.
    #[cfg(windows)]
    Native,
}

impl ShareLister {
    #[cfg(windows)]
    pub fn detect(_tools: &crate::tools::Toolbox) -> Option<Self> {
        Some(Self::Native)
    }

    #[cfg(not(windows))]
    pub fn detect(tools: &crate::tools::Toolbox) -> Option<Self> {
        tools
            .program("smbclient")
            .map(|path| Self::Smbclient(path.to_owned()))
    }

    pub async fn list(
        &self,
        ip: Ipv4Addr,
        credentials: Option<&Credentials>,
    ) -> Result<Vec<Share>, SmbError> {
        match self {
            Self::Smbclient(path) => list_shares(path, ip, credentials).await,
            #[cfg(windows)]
            Self::Native => {
                let credentials = credentials.cloned();
                let listing = tokio::task::spawn_blocking(move || {
                    native::list_shares(ip, credentials.as_ref())
                });
                tokio::time::timeout(LIST_TIMEOUT, listing)
                    .await
                    .map_err(|_| SmbError::Timeout)?
                    .map_err(|error| SmbError::Failed(error.to_string()))?
            }
        }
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

/// Serveurs interrogés en même temps pour l'inventaire des partages.
const INVENTORY_CONCURRENCY: usize = 4;

/// Partages disque de chaque serveur, sans identifiants, dans l'ordre des adresses données.
pub async fn inventory(
    lister: &ShareLister,
    ips: &[Ipv4Addr],
) -> Vec<(Ipv4Addr, Result<Vec<Share>, SmbError>)> {
    use futures::StreamExt;
    futures::stream::iter(ips.iter().copied())
        .map(|ip| async move {
            let shares = lister.list(ip, None).await.map(|shares| {
                shares
                    .into_iter()
                    .filter(|share| share.kind == ShareKind::Disk)
                    .collect()
            });
            (ip, shares)
        })
        .buffered(INVENTORY_CONCURRENCY)
        .collect()
        .await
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

#[cfg(windows)]
mod native {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        MAX_PREFERRED_LENGTH, NERR_Success, NetApiBufferFree,
    };
    use windows_sys::Win32::NetworkManagement::WNet::{
        CONNECT_TEMPORARY, NETRESOURCEW, RESOURCETYPE_ANY, WNetAddConnection2W,
        WNetCancelConnection2W,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        NetShareEnum, SHARE_INFO_1, STYPE_DISKTREE, STYPE_PRINTQ, STYPE_SPECIAL,
    };

    use super::{Credentials, Share, ShareKind, SmbError};
    use crate::names;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const ERROR_BAD_NETPATH: u32 = 53;
    const ERROR_LOGON_FAILURE: u32 = 1326;
    const ERROR_NETWORK_UNREACHABLE: u32 = 1231;
    const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn classify(code: u32) -> SmbError {
        match code {
            ERROR_ACCESS_DENIED => SmbError::AccessDenied,
            ERROR_LOGON_FAILURE => SmbError::LogonFailure,
            ERROR_BAD_NETPATH | ERROR_NETWORK_UNREACHABLE | RPC_S_SERVER_UNAVAILABLE => {
                SmbError::Unreachable
            }
            // Wine, notamment, ne sait pas interroger une machine distante.
            ERROR_NOT_SUPPORTED => {
                SmbError::Failed("liste des partages non prise en charge par ce système".into())
            }
            other => SmbError::Failed(format!("code Windows {other}")),
        }
    }

    /// Connexion à `IPC$` avec des identifiants, refermée à la fin de la liste.
    struct IpcSession(Vec<u16>);

    impl IpcSession {
        fn open(ip: Ipv4Addr, credentials: &Credentials) -> Result<Self, SmbError> {
            let mut remote = wide(&format!(r"\\{ip}\IPC$"));
            let user = wide(&credentials.user);
            let password = wide(&credentials.password);
            // SAFETY: `NETRESOURCEW` accepte des zéros pour les champs inutiles.
            let mut resource: NETRESOURCEW = unsafe { std::mem::zeroed() };
            resource.dwType = RESOURCETYPE_ANY;
            resource.lpRemoteName = remote.as_mut_ptr();
            // SAFETY: les chaînes UTF-16 terminées par zéro vivent pendant l'appel.
            let status = unsafe {
                WNetAddConnection2W(
                    &raw const resource,
                    password.as_ptr(),
                    user.as_ptr(),
                    CONNECT_TEMPORARY,
                )
            };
            if status != NO_ERROR {
                return Err(classify(status));
            }
            Ok(Self(remote))
        }
    }

    impl Drop for IpcSession {
        fn drop(&mut self) {
            // SAFETY: `self.0` est le nom UTF-16 de la connexion ouverte par `open`.
            unsafe { WNetCancelConnection2W(self.0.as_ptr(), 0, 1) };
        }
    }

    /// Bloque le thread : à lancer avec `spawn_blocking`.
    pub(super) fn list_shares(
        ip: Ipv4Addr,
        credentials: Option<&Credentials>,
    ) -> Result<Vec<Share>, SmbError> {
        let _session = credentials
            .map(|credentials| IpcSession::open(ip, credentials))
            .transpose()?;
        let server = wide(&format!(r"\\{ip}"));
        let mut buffer: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: `server` est une chaîne UTF-16 terminée ; `buffer` reçoit un tableau alloué
        // par l'API, libéré plus bas par `NetApiBufferFree`.
        let status = unsafe {
            NetShareEnum(
                server.as_ptr(),
                1,
                &raw mut buffer,
                MAX_PREFERRED_LENGTH,
                &raw mut read,
                &raw mut total,
                std::ptr::null_mut(),
            )
        };
        if status != NERR_Success && status != ERROR_MORE_DATA {
            if !buffer.is_null() {
                // SAFETY: tampon alloué par `NetShareEnum`.
                unsafe { NetApiBufferFree(buffer.cast()) };
            }
            return Err(classify(status));
        }
        let mut shares = Vec::new();
        if !buffer.is_null() {
            // SAFETY: au niveau 1, le tampon contient `read` structures `SHARE_INFO_1`.
            let entries =
                unsafe { std::slice::from_raw_parts(buffer.cast::<SHARE_INFO_1>(), read as usize) };
            shares = entries.iter().filter_map(share).collect();
            // SAFETY: tampon alloué par `NetShareEnum`, plus lu après.
            unsafe { NetApiBufferFree(buffer.cast()) };
        }
        Ok(shares)
    }

    fn share(entry: &SHARE_INFO_1) -> Option<Share> {
        if entry.shi1_type & STYPE_SPECIAL != 0 {
            return None;
        }
        let kind = match entry.shi1_type & 0xFF {
            STYPE_DISKTREE => ShareKind::Disk,
            STYPE_PRINTQ => ShareKind::Printer,
            _ => return None,
        };
        let name = names::clean(&read_wide(entry.shi1_netname)?)?;
        if name.ends_with('$') {
            return None;
        }
        let comment = read_wide(entry.shi1_remark)
            .and_then(|text| names::clean(&text))
            .unwrap_or_default();
        Some(Share {
            name,
            kind,
            comment,
        })
    }

    /// Chaîne UTF-16 terminée par zéro renvoyée par l'API.
    fn read_wide(text: *const u16) -> Option<String> {
        if text.is_null() {
            return None;
        }
        // SAFETY: l'API renvoie des chaînes terminées par zéro, valides tant que le tampon
        // n'est pas libéré ; la lecture s'arrête au zéro, bornée par sécurité.
        let length = (0..1024)
            .take_while(|&i| unsafe { *text.add(i) } != 0)
            .count();
        // SAFETY: les `length` caractères précédant le zéro sont lisibles.
        let units = unsafe { std::slice::from_raw_parts(text, length) };
        Some(String::from_utf16_lossy(units))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn classifies_windows_errors() {
            assert_eq!(classify(5), SmbError::AccessDenied);
            assert_eq!(classify(1326), SmbError::LogonFailure);
            assert_eq!(classify(53), SmbError::Unreachable);
            assert!(matches!(classify(87), SmbError::Failed(_)));
        }

        #[test]
        fn keeps_disks_and_printers_only() {
            let mut name = wide("Photos");
            let mut admin = wide("C$");
            let mut remark = wide("Famille");
            let disk = SHARE_INFO_1 {
                shi1_netname: name.as_mut_ptr(),
                shi1_type: STYPE_DISKTREE,
                shi1_remark: remark.as_mut_ptr(),
            };
            let shared = share(&disk).unwrap();
            assert_eq!(
                (shared.name.as_str(), shared.comment.as_str()),
                ("Photos", "Famille")
            );
            let hidden = SHARE_INFO_1 {
                shi1_netname: admin.as_mut_ptr(),
                shi1_type: STYPE_DISKTREE | STYPE_SPECIAL,
                shi1_remark: std::ptr::null_mut(),
            };
            assert!(share(&hidden).is_none());
        }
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

    /// Faux `smbclient` : .5 refuse l'accès anonyme, les autres donnent la liste ci-dessus.
    #[cfg(unix)]
    #[tokio::test]
    async fn inventory_keeps_disk_shares_and_errors_per_server() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let smbclient = dir.path().join("smbclient");
        std::fs::write(
            &smbclient,
            format!(
                "#!/bin/sh\ncase \"$2\" in //10.0.0.5) echo NT_STATUS_ACCESS_DENIED; exit 1;; esac\n\
                 cat <<'EOF'\n{LISTING}EOF\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&smbclient, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ips: Vec<Ipv4Addr> = ["10.0.0.9", "10.0.0.5", "10.0.0.2"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        let inventory = inventory(&ShareLister::Smbclient(smbclient), &ips).await;
        let order: Vec<_> = inventory.iter().map(|(ip, _)| ip.to_string()).collect();
        assert_eq!(order, ["10.0.0.9", "10.0.0.5", "10.0.0.2"]);
        assert_eq!(inventory[1].1, Err(SmbError::AccessDenied));
        for (_, shares) in [&inventory[0], &inventory[2]] {
            let names: Vec<_> = shares
                .as_ref()
                .unwrap()
                .iter()
                .map(|share| share.name.as_str())
                .collect();
            assert_eq!(names, ["Photos", "homes"]);
        }
    }
}
