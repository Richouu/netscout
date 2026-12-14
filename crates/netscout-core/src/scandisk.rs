//! « Analyser avec ScanDisk » : ouvre un partage SMB dans ScanDisk, l'analyseur d'occupation
//! disque de la même boîte à outils, qui prend le dossier à analyser en argument.
//!
//! Sous Windows, ScanDisk reçoit le chemin `\\serveur\partage`. Sous Linux, il reçoit le dossier
//! d'un montage existant (cifs, ou gvfs du gestionnaire de fichiers) ; sinon le partage est
//! monté par `gio mount`, comme le ferait le gestionnaire de fichiers, sans droits root.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::i18n::{tr, trf};

/// ScanDisk absent, avec la façon de l'installer sur ce système.
fn missing() -> &'static str {
    if cfg!(windows) {
        tr(
            "ScanDisk est introuvable : installez-le avec son programme d'installation (dossier \
            Program Files\\ScanDisk), puis relancez l'analyse",
        )
    } else {
        tr(
            "ScanDisk est introuvable : installez le paquet scandisk (commande scandisk), puis \
            relancez l'analyse",
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScanDiskError {
    #[error("{}", missing())]
    Missing,
    #[error("{}", trf("nom de partage invalide : « {} »", &[.0]))]
    InvalidShare(String),
    #[error(
        "{}",
        tr(
            "le partage n'est pas monté et gio est absent : ouvrez-le d'abord dans le \
            gestionnaire de fichiers, puis relancez l'analyse"
        )
    )]
    NoGio,
    #[error(
        "{}",
        trf(
            "montage du partage impossible ({}) : ouvrez-le dans le gestionnaire de fichiers \
             pour saisir vos identifiants, puis relancez l'analyse",
            &[.0]
        )
    )]
    Mount(String),
    #[error(
        "{}",
        tr("partage monté, mais sans dossier local : le service gvfsd-fuse ne tourne pas")
    )]
    NoLocalPath,
    #[error("{}", trf("lancement de ScanDisk impossible : {}", &[.0]))]
    Start(String),
}

/// Programme ScanDisk : dans le `PATH`, puis, sous Windows, dans les dossiers d'installation
/// (`{autopf}\ScanDisk` : Program Files pour une installation administrateur,
/// `%LOCALAPPDATA%\Programs` pour une installation personnelle).
pub fn locate() -> Option<PathBuf> {
    which::which("scandisk").ok().or_else(installed)
}

#[cfg(windows)]
fn installed() -> Option<PathBuf> {
    ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(std::env::var_os("LOCALAPPDATA").map(|dir| PathBuf::from(dir).join("Programs")))
        .map(|dir| dir.join("ScanDisk").join("scandisk.exe"))
        .find(|path| path.is_file())
}

#[cfg(not(windows))]
fn installed() -> Option<PathBuf> {
    None
}

/// Chemin `\\ip\partage`. Le nom vient du réseau : il est refusé s'il contient un caractère
/// qu'un vrai partage ne peut pas porter.
pub fn unc(ip: Ipv4Addr, share: &str) -> Option<String> {
    const FORBIDDEN: &[char] = &['\\', '/', ':', '*', '?', '"', '<', '>', '|', ','];
    let valid =
        !share.is_empty() && !share.contains(FORBIDDEN) && !share.contains(char::is_control);
    valid.then(|| format!(r"\\{ip}\{share}"))
}

/// Trouve ScanDisk, prépare le dossier du partage et lance ScanDisk dessus. Renvoie le dossier
/// donné à ScanDisk. ScanDisk est cherché d'abord : sans lui, rien n'est monté.
pub async fn analyse(ip: Ipv4Addr, share: &str) -> Result<PathBuf, ScanDiskError> {
    let program = locate().ok_or(ScanDiskError::Missing)?;
    let target = target(ip, share).await?;
    start(&program, &target).await?;
    Ok(target)
}

#[cfg(windows)]
async fn target(ip: Ipv4Addr, share: &str) -> Result<PathBuf, ScanDiskError> {
    unc(ip, share)
        .map(PathBuf::from)
        .ok_or_else(|| ScanDiskError::InvalidShare(share.to_owned()))
}

#[cfg(not(windows))]
async fn target(ip: Ipv4Addr, share: &str) -> Result<PathBuf, ScanDiskError> {
    if unc(ip, share).is_none() {
        return Err(ScanDiskError::InvalidShare(share.to_owned()));
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let gvfs = std::env::var_os("XDG_RUNTIME_DIR").map(|dir| PathBuf::from(dir).join("gvfs"));
    let gio = which::which("gio").ok();
    local_path(&mountinfo, gvfs.as_deref(), gio.as_deref(), ip, share).await
}

/// Dossier local du partage : montage cifs, montage gvfs, sinon montage par `gio`.
#[cfg(not(windows))]
async fn local_path(
    mountinfo: &str,
    gvfs: Option<&Path>,
    gio: Option<&Path>,
    ip: Ipv4Addr,
    share: &str,
) -> Result<PathBuf, ScanDiskError> {
    let gvfs_path = || gvfs.and_then(|root| gvfs_mount(root, ip, share));
    if let Some(path) = cifs_mount(mountinfo, ip, share).or_else(gvfs_path) {
        return Ok(path);
    }
    let gio = gio.ok_or(ScanDiskError::NoGio)?;
    let result = gio_mount(gio, ip, share).await;
    // `gio` peut échouer en disant que le partage est déjà monté : le dossier compte.
    match (gvfs_path(), result) {
        (Some(path), _) => Ok(path),
        (None, Err(error)) => Err(error),
        (None, Ok(())) => Err(ScanDiskError::NoLocalPath),
    }
}

/// Montage cifs de `//ip/partage` dans `/proc/self/mountinfo` (le partage entier, pas un
/// sous-dossier).
#[cfg(not(windows))]
fn cifs_mount(mountinfo: &str, ip: Ipv4Addr, share: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let wanted = format!("//{ip}/{share}");
    mountinfo.lines().find_map(|line| {
        let (left, right) = line.split_once(" - ")?;
        let mut fields = left.split(' ');
        let root = fields.nth(3)?;
        let mount_point = fields.next()?;
        let mut right = right.split(' ');
        let kind = right.next()?;
        let source = unescape(right.next()?);
        let source = source.strip_suffix(b"/").unwrap_or(&source);
        let matches = matches!(kind, "cifs" | "smb3")
            && root == "/"
            && source.eq_ignore_ascii_case(wanted.as_bytes());
        matches.then(|| PathBuf::from(std::ffi::OsString::from_vec(unescape(mount_point))))
    })
}

/// `mountinfo` écrit l'espace `\040`, la tabulation `\011`, le saut de ligne `\012` et la barre
/// oblique inverse `\134`.
#[cfg(not(windows))]
fn unescape(field: &str) -> Vec<u8> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let octal = bytes
            .get(index + 1..index + 4)
            .filter(|digits| bytes[index] == b'\\' && digits.iter().all(u8::is_ascii_digit))
            .filter(|digits| digits.iter().all(|digit| *digit < b'8'))
            .map(|digits| {
                digits
                    .iter()
                    .fold(0u32, |value, digit| value * 8 + u32::from(digit - b'0'))
            })
            .and_then(|value| u8::try_from(value).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                index += 4;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    out
}

/// Dossier `smb-share:server=ip,share=nom` de gvfsd-fuse (valeurs encodées en `%XX`, casse
/// ignorée comme le fait SMB).
#[cfg(not(windows))]
fn gvfs_mount(root: &Path, ip: Ipv4Addr, share: &str) -> Option<PathBuf> {
    std::fs::read_dir(root).ok()?.flatten().find_map(|entry| {
        let name = entry.file_name();
        let spec = name.to_str()?.strip_prefix("smb-share:")?;
        let value = |key: &str| {
            spec.split(',')
                .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))
                .map(|value| percent_encoding::percent_decode_str(value).decode_utf8_lossy())
        };
        let matches = value("server")?.eq_ignore_ascii_case(&ip.to_string())
            && value("share")?.to_lowercase() == share.to_lowercase();
        let path = entry.path();
        (matches && path.is_dir()).then_some(path)
    })
}

/// Délai laissé à `gio mount` : au-delà, il attend sans doute des identifiants.
#[cfg(not(windows))]
const MOUNT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// `gio mount smb://ip/partage/`, sans entrée : si le serveur demande des identifiants, `gio`
/// les demande sur la sortie standard (« Authentication Required ») puis échoue au lieu
/// d'attendre une saisie.
#[cfg(not(windows))]
async fn gio_mount(gio: &Path, ip: Ipv4Addr, share: &str) -> Result<(), ScanDiskError> {
    use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
    let url = format!(
        "smb://{ip}/{}/",
        utf8_percent_encode(share, NON_ALPHANUMERIC)
    );
    let output = tokio::process::Command::new(gio)
        .arg("mount")
        .arg(&url)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(MOUNT_TIMEOUT, output)
        .await
        .map_err(|_| ScanDiskError::Mount(tr("gio ne répond pas").into()))?
        .map_err(|error| ScanDiskError::Mount(error.to_string()))?;
    if output.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains("Authentication Required") {
        return Err(ScanDiskError::Mount(
            tr("le serveur demande des identifiants").into(),
        ));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr
        .lines()
        .chain(stdout.lines())
        .filter_map(crate::names::clean)
        .next_back()
        .unwrap_or_else(|| "erreur inconnue".into());
    Err(ScanDiskError::Mount(detail))
}

/// Lance ScanDisk détaché ; une tâche le récupère à sa fin pour ne pas laisser de zombie.
#[cfg(not(windows))]
async fn start(program: &Path, target: &Path) -> Result<(), ScanDiskError> {
    use std::process::Stdio;
    let mut child = tokio::process::Command::new(program)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| ScanDiskError::Start(error.to_string()))?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    Ok(())
}

/// `ShellExecuteW` et non `CreateProcess` : ScanDisk demande les droits administrateur
/// (manifeste `highestAvailable`), que `CreateProcess` refuse depuis un programme non élevé.
#[cfg(windows)]
async fn start(program: &Path, target: &Path) -> Result<(), ScanDiskError> {
    let (program, target) = (program.to_owned(), target.to_owned());
    tokio::task::spawn_blocking(move || shell_execute(&program, &target))
        .await
        .map_err(|error| ScanDiskError::Start(error.to_string()))?
}

#[cfg(windows)]
fn shell_execute(program: &Path, target: &Path) -> Result<(), ScanDiskError> {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    /// `ShellExecuteW` renvoie une valeur supérieure à 32 en cas de succès.
    const SE_ERR_ACCESSDENIED: isize = 5;

    let wide =
        |text: &OsStr| -> Vec<u16> { text.encode_wide().chain(std::iter::once(0)).collect() };
    // Le chemin vient de `unc` : ni guillemet ni barre oblique inverse finale.
    let mut parameters = OsString::from("\"");
    parameters.push(target);
    parameters.push("\"");
    let (verb, file, parameters) = (
        wide(OsStr::new("open")),
        wide(program.as_os_str()),
        wide(&parameters),
    );
    // SAFETY: chaînes UTF-16 terminées par zéro, vivantes pendant l'appel ; pas de fenêtre
    // parente ni de dossier de travail.
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            parameters.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    match result {
        code if code > 32 => Ok(()),
        SE_ERR_ACCESSDENIED => Err(ScanDiskError::Start(
            tr("Windows a refusé le lancement (invite d'administrateur refusée ?)").into(),
        )),
        code => Err(ScanDiskError::Start(trf("code Windows {}", &[&code]))),
    }
}

#[cfg(all(test, not(windows)))]
mod tests {

    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 89, 9, 5);

    const MOUNTINFO: &str = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
91 22 0:61 / /mnt/sous\\040dossier rw,relatime shared:50 - cifs //10.89.9.5/Docs/Archives rw
92 22 0:62 / /mnt/compta\\040cabinet rw,relatime shared:51 - cifs //10.89.9.5/Compta rw
93 22 0:63 /photos /mnt/lien rw,relatime shared:52 - cifs //10.89.9.5/Photos rw
94 22 0:64 / /mnt/photos rw,relatime shared:53 - smb3 //10.89.9.5/Photos/ rw
";

    #[test]
    fn unc_rejects_names_a_share_cannot_carry() {
        assert_eq!(unc(IP, "Docs").as_deref(), Some(r"\\10.89.9.5\Docs"));
        assert_eq!(
            unc(IP, "Mes documents").as_deref(),
            Some(r"\\10.89.9.5\Mes documents")
        );
        for bad in ["", "a\\b", "a/b", "x\"y", "x\ny", "c:"] {
            assert_eq!(unc(IP, bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cifs_mount_matches_the_whole_share_only() {
        assert_eq!(
            cifs_mount(MOUNTINFO, IP, "compta"),
            Some(PathBuf::from("/mnt/compta cabinet"))
        );
        // `Docs` n'est monté que par un sous-dossier ; `Photos` par une racine `/photos`
        // (ignorée) puis entièrement, en smb3.
        assert_eq!(cifs_mount(MOUNTINFO, IP, "Docs"), None);
        assert_eq!(
            cifs_mount(MOUNTINFO, IP, "Photos"),
            Some(PathBuf::from("/mnt/photos"))
        );
        assert_eq!(
            cifs_mount(MOUNTINFO, Ipv4Addr::new(10, 89, 9, 6), "Compta"),
            None
        );
    }

    #[test]
    fn unescape_decodes_octal_only() {
        assert_eq!(unescape(r"a\040b\134c\12\9999"), b"a b\\c\\12\\9999");
    }

    #[test]
    fn gvfs_mount_decodes_and_ignores_case() {
        let root = tempfile::tempdir().unwrap();
        let docs = root
            .path()
            .join("smb-share:server=10.89.9.5,share=mes%20docs");
        std::fs::create_dir(&docs).unwrap();
        std::fs::create_dir(root.path().join("smb-share:server=10.89.9.50,share=compta")).unwrap();
        std::fs::create_dir(root.path().join("sftp:host=10.89.9.5")).unwrap();
        assert_eq!(gvfs_mount(root.path(), IP, "Mes Docs"), Some(docs));
        assert_eq!(gvfs_mount(root.path(), IP, "compta"), None);
        assert_eq!(gvfs_mount(Path::new("/absent"), IP, "compta"), None);
    }

    /// Faux `gio` : un script shell à la place du vrai.
    fn fake_gio(dir: &Path, script: &str) -> std::io::Result<PathBuf> {
        let path = dir.join("gio");
        crate::test_support::write_script(&path, &format!("#!/bin/sh\n{script}\n"))?;
        Ok(path)
    }

    #[tokio::test]
    async fn existing_mount_is_used_without_gio() {
        let path = local_path(MOUNTINFO, None, None, IP, "Compta").await;
        assert_eq!(path, Ok(PathBuf::from("/mnt/compta cabinet")));
    }

    #[tokio::test]
    async fn gio_mounts_the_share_when_nothing_is_mounted() {
        let dir = tempfile::tempdir().unwrap();
        let gvfs = dir.path().join("gvfs");
        std::fs::create_dir(&gvfs).unwrap();
        let mounted = gvfs.join("smb-share:server=10.89.9.5,share=mes%20docs");
        let gio = fake_gio(
            dir.path(),
            &format!(
                "echo \"$@\" > '{}'\nmkdir '{}'",
                dir.path().join("args").display(),
                mounted.display()
            ),
        )
        .unwrap();
        let path = local_path("", Some(&gvfs), Some(&gio), IP, "Mes docs").await;
        assert_eq!(path, Ok(mounted));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("args")).unwrap(),
            "mount smb://10.89.9.5/Mes%20docs/\n"
        );
    }

    #[tokio::test]
    async fn mount_failures_are_explained() {
        let dir = tempfile::tempdir().unwrap();
        let gvfs = dir.path().join("gvfs");
        std::fs::create_dir(&gvfs).unwrap();
        let denied =
            "gio: smb://10.89.9.5/Compta/: Failed to mount Windows share: Permission denied";
        let refused = fake_gio(dir.path(), &format!("echo '{denied}' >&2\nexit 2")).unwrap();
        assert_eq!(
            local_path("", Some(&gvfs), Some(&refused), IP, "Compta").await,
            Err(ScanDiskError::Mount(denied.into()))
        );
        assert_eq!(
            local_path("", Some(&gvfs), None, IP, "Compta").await,
            Err(ScanDiskError::NoGio)
        );
        std::fs::remove_file(dir.path().join("gio")).unwrap();
        // Sortie réelle de gio 2.90 devant un serveur qui refuse l'accès anonyme.
        let login = fake_gio(
            dir.path(),
            "printf 'Authentication Required\nEnter user and password for share \"prive\":\nUser [guest]: '\nexit 2",
        )
        .unwrap();
        assert_eq!(
            local_path("", Some(&gvfs), Some(&login), IP, "Prive").await,
            Err(ScanDiskError::Mount(
                "le serveur demande des identifiants".into()
            ))
        );
        std::fs::remove_file(dir.path().join("gio")).unwrap();
        let silent = fake_gio(dir.path(), "exit 0").unwrap();
        assert_eq!(
            local_path("", Some(&gvfs), Some(&silent), IP, "Compta").await,
            Err(ScanDiskError::NoLocalPath)
        );
    }

    #[test]
    fn missing_scandisk_says_what_to_install() {
        let message = ScanDiskError::Missing.to_string();
        assert!(message.starts_with("ScanDisk est introuvable"), "{message}");
        assert!(message.contains("paquet scandisk"), "{message}");
    }
}
