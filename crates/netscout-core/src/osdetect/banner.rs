//! Système deviné d'après ce que les services annoncent d'eux-mêmes : bannière SSH, en-tête web.

use std::net::{Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::i18n::tr;
use crate::names;

pub const SSH_PORT: u16 = 22;
pub const HTTP_PORT: u16 = 80;
const MAX_REPLY: usize = 4096;

/// Système lu dans une bannière, et s'il est précis (version comprise) ou seulement probable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannerOs {
    pub name: String,
    pub exact: bool,
}

impl BannerOs {
    fn exact(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            exact: true,
        }
    }

    fn likely(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            exact: false,
        }
    }
}

pub async fn ssh(ip: Ipv4Addr) -> Option<BannerOs> {
    let mut stream = TcpStream::connect(SocketAddr::from((ip, SSH_PORT)))
        .await
        .ok()?;
    let mut buffer = vec![0; 512];
    let length = stream.read(&mut buffer).await.ok()?;
    parse_ssh(&String::from_utf8_lossy(buffer.get(..length)?))
}

pub async fn http(ip: Ipv4Addr) -> Option<BannerOs> {
    let mut stream = TcpStream::connect(SocketAddr::from((ip, HTTP_PORT)))
        .await
        .ok()?;
    let request = format!("HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetScout\r\n\r\n");
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut reply = Vec::new();
    stream
        .take(MAX_REPLY as u64)
        .read_to_end(&mut reply)
        .await
        .ok()?;
    parse_http(&String::from_utf8_lossy(&reply))
}

/// `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13` : le commentaire donne souvent la distribution.
pub fn parse_ssh(banner: &str) -> Option<BannerOs> {
    let line = banner.lines().find(|line| line.starts_with("SSH-"))?;
    let software = line.splitn(3, '-').nth(2)?;
    let lower = software.to_ascii_lowercase();
    if lower.contains("for_windows") {
        return Some(BannerOs::likely("Windows"));
    }
    if lower.contains("debian") {
        return Some(debian(&lower));
    }
    if lower.contains("ubuntu") {
        return Some(ubuntu(&lower));
    }
    if lower.contains("raspbian") {
        return Some(BannerOs::likely("Raspberry Pi OS"));
    }
    for (needle, name) in [
        ("freebsd", "FreeBSD"),
        ("netbsd", "NetBSD"),
        ("openbsd", "OpenBSD"),
    ] {
        if lower.contains(needle) {
            return Some(BannerOs::likely(name));
        }
    }
    if lower.starts_with("rosssh") {
        return Some(BannerOs::likely("MikroTik RouterOS"));
    }
    if lower.starts_with("cisco") {
        return Some(BannerOs::likely("Cisco IOS"));
    }
    if lower.starts_with("dropbear") {
        return Some(BannerOs::likely(tr("Linux embarqué")));
    }
    if lower.starts_with("openssh") {
        // OpenSSH sans commentaire : Fedora, Arch, macOS… rien ne les distingue ici.
        return Some(BannerOs::likely(super::generic_unix()));
    }
    None
}

/// `Debian-2+deb12u6` : la révision du paquet porte le numéro de Debian.
fn debian(software: &str) -> BannerOs {
    let release = ["+deb", "~deb"]
        .iter()
        .find_map(|marker| software.split(marker).nth(1))
        .map(|rest| {
            rest.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .filter(|digits| !digits.is_empty());
    match release {
        Some(release) => BannerOs::exact(format!("Debian {release}")),
        None => BannerOs::likely("Debian"),
    }
}

/// Le paquet d'Ubuntu ne dit pas sa version, mais chaque version a son OpenSSH.
fn ubuntu(software: &str) -> BannerOs {
    const RELEASES: [(&str, &str); 9] = [
        ("openssh_7.6p1", "18.04"),
        ("openssh_8.2p1", "20.04"),
        ("openssh_8.9p1", "22.04"),
        ("openssh_9.0p1", "22.10"),
        ("openssh_9.3p1", "23.10"),
        ("openssh_9.6p1", "24.04"),
        ("openssh_9.7p1", "24.10"),
        ("openssh_9.9p1", "25.04"),
        ("openssh_10.0p", "25.10"),
    ];
    match RELEASES
        .iter()
        .find(|(prefix, _)| software.starts_with(prefix))
    {
        Some((_, release)) => BannerOs::exact(format!("Ubuntu {release}")),
        None => BannerOs::likely("Ubuntu"),
    }
}

/// `Server: Apache/2.4.58 (Ubuntu)`, `Server: Microsoft-IIS/10.0`.
pub fn parse_http(reply: &str) -> Option<BannerOs> {
    let server = reply.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("server").then(|| value.trim())
    })?;
    let server = names::clean(server)?.to_ascii_lowercase();
    for (needle, name) in [
        ("microsoft-iis", "Windows"),
        ("(win64)", "Windows"),
        ("(win32)", "Windows"),
        ("(ubuntu)", "Ubuntu"),
        ("(debian)", "Debian"),
        ("(raspbian)", "Raspberry Pi OS"),
        ("(fedora)", "Fedora"),
        ("(red hat", "Red Hat Enterprise Linux"),
        ("(centos)", "CentOS"),
        ("(rocky", "Rocky Linux"),
        ("(almalinux)", "AlmaLinux"),
        ("(freebsd)", "FreeBSD"),
    ] {
        if server.contains(needle) {
            return Some(BannerOs::likely(name));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_name(banner: &str) -> Option<(String, bool)> {
        parse_ssh(banner).map(|os| (os.name, os.exact))
    }

    #[test]
    fn reads_debian_release() {
        assert_eq!(
            ssh_name("SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4\r\n"),
            Some(("Debian 13".into(), true))
        );
        assert_eq!(
            ssh_name("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u6\r\n"),
            Some(("Debian 12".into(), true))
        );
        assert_eq!(
            ssh_name("SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n"),
            Some(("Debian".into(), false))
        );
    }

    #[test]
    fn reads_ubuntu_from_openssh_version() {
        assert_eq!(
            ssh_name("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"),
            Some(("Ubuntu 24.04".into(), true))
        );
        assert_eq!(
            ssh_name("SSH-2.0-OpenSSH_6.6p1 Ubuntu-2\r\n"),
            Some(("Ubuntu".into(), false))
        );
    }

    #[test]
    fn reads_other_ssh_servers() {
        let name = |banner| ssh_name(banner).map(|(name, _)| name);
        assert_eq!(
            name("SSH-2.0-OpenSSH_for_Windows_9.5\r\n").as_deref(),
            Some("Windows")
        );
        assert_eq!(
            name("SSH-2.0-dropbear_2022.83\r\n").as_deref(),
            Some("Linux embarqué")
        );
        assert_eq!(
            name("SSH-2.0-OpenSSH_9.9\r\n").as_deref(),
            Some("Linux ou Unix")
        );
        assert_eq!(
            name("SSH-2.0-OpenSSH_9.3 FreeBSD-20230316\r\n").as_deref(),
            Some("FreeBSD")
        );
        assert_eq!(name("SSH-2.0-AsyncSSH_2.1\r\n"), None);
        assert_eq!(name("bonjour\r\n"), None);
    }

    #[test]
    fn reads_http_server_header() {
        let name = |reply: &str| parse_http(reply).map(|os| os.name);
        assert_eq!(
            name("HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Ubuntu)\r\n\r\n").as_deref(),
            Some("Ubuntu")
        );
        assert_eq!(
            name("HTTP/1.1 200 OK\r\nserver: Microsoft-IIS/10.0\r\n\r\n").as_deref(),
            Some("Windows")
        );
        assert_eq!(name("HTTP/1.1 200 OK\r\nServer: Lighttpd\r\n\r\n"), None);
        assert_eq!(name("HTTP/1.1 200 OK\r\n\r\n"), None);
    }
}
