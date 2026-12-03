//! Titre de la page d'administration des appareils web (`<title>` de « / »), pour reconnaître
//! un appareil sans nom : « TP-Link Archer C6 », « HP LaserJet ».
//!
//! Une requête GET par port, sans identifiant ni cookie, avec un délai court et 64 Ko lus au
//! plus. En HTTPS, le certificat n'est pas vérifié : ceux des appareils sont auto-signés, et
//! rien de secret ne passe. Une seule redirection est suivie, et seulement vers le même appareil.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Délai de chaque page, connexion comprise.
pub const PAGE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PAGE: u64 = 64 * 1024;
const MAX_TITLE: usize = 80;

/// Ports web dans l'ordre d'essai, avec `true` pour HTTPS.
const WEB_PORTS: [(u16, bool); 9] = [
    (80, false),
    (443, true),
    (8080, false),
    (8443, true),
    (5000, false),
    (5001, true),
    (8000, false),
    (8081, false),
    (9443, true),
];

/// Titre de la première page web trouvée parmi les ports ouverts (deux essais au plus).
pub async fn title(ip: Ipv4Addr, open_ports: &[u16]) -> Option<String> {
    let candidates = WEB_PORTS
        .iter()
        .filter(|(port, _)| open_ports.contains(port))
        .take(2);
    for &(port, tls) in candidates {
        if let Some(title) = page_title(ip, port, tls).await {
            return Some(title);
        }
    }
    None
}

async fn page_title(ip: Ipv4Addr, port: u16, tls: bool) -> Option<String> {
    let first = tokio::time::timeout(PAGE_TIMEOUT, fetch(ip, port, tls, "/"))
        .await
        .ok()??;
    let page = match parse_page(&first) {
        Page::Title(title) => return Some(title),
        Page::Nothing => return None,
        Page::Redirect(location) => {
            let (port, tls, path) = same_host(&location, ip, port, tls)?;
            tokio::time::timeout(PAGE_TIMEOUT, fetch(ip, port, tls, &path))
                .await
                .ok()??
        }
    };
    match parse_page(&page) {
        Page::Title(title) => Some(title),
        _ => None,
    }
}

async fn fetch(ip: Ipv4Addr, port: u16, tls: bool, path: &str) -> Option<Vec<u8>> {
    let stream = TcpStream::connect(SocketAddr::from((ip, port)))
        .await
        .ok()?;
    if !tls {
        return exchange(stream, ip, path).await;
    }
    let config = crate::osdetect::rdp::tls_config()?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(ServerName::IpAddress(IpAddr::V4(ip).into()), stream)
        .await
        .ok()?;
    exchange(stream, ip, path).await
}

/// HTTP/1.0 : la réponse arrive d'un bloc, jamais découpée en morceaux (« chunked »).
async fn exchange(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ip: Ipv4Addr,
    path: &str,
) -> Option<Vec<u8>> {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetScout\r\nAccept: text/html\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.ok()?;
    let mut reply = Vec::new();
    // Une coupure TLS sans close_notify est courante : on garde ce qui est arrivé.
    let _ = (&mut stream).take(MAX_PAGE).read_to_end(&mut reply).await;
    (!reply.is_empty()).then_some(reply)
}

#[derive(Debug, PartialEq, Eq)]
enum Page {
    Title(String),
    Redirect(String),
    Nothing,
}

/// Lit une réponse : titre de la page, sinon redirection (en-tête Location ou balise
/// `<meta http-equiv="refresh">`), sinon le « realm » d'une page protégée.
fn parse_page(reply: &[u8]) -> Page {
    let text = decode(reply);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    if let Some(title) = html_title(body) {
        return Page::Title(title);
    }
    if (300..400).contains(&status)
        && let Some(location) = header("Location")
    {
        return Page::Redirect(location);
    }
    if let Some(location) = meta_refresh(body) {
        return Page::Redirect(location);
    }
    if status == 401
        && let Some(realm) = header("WWW-Authenticate").and_then(|value| realm(&value))
    {
        return Page::Title(realm);
    }
    Page::Nothing
}

/// UTF-8, sinon Latin-1 (vieilles interfaces d'imprimantes).
fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(error) if error.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned()
        }
        Err(_) => bytes.iter().map(|&byte| char::from(byte)).collect(),
    }
}

fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let open = lower.find("<title")?;
    let start = open + lower[open..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let title = clean(&body[start..end]);
    let generic = [
        "",
        "index",
        "document",
        "untitled",
        "home",
        "login",
        "redirect",
        "loading...",
        "web server",
    ];
    let lowered = title.to_lowercase();
    if generic.contains(&lowered.as_str())
        || lowered.starts_with("40")
        || lowered.starts_with("50")
        || lowered.starts_with("index of")
    {
        return None;
    }
    Some(title)
}

fn meta_refresh(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let at = lower
        .find("http-equiv=\"refresh\"")
        .or_else(|| lower.find("http-equiv=refresh"))?;
    let tag_start = lower[..at].rfind('<')?;
    let tag_end = at + lower[at..].find('>')?;
    let tag = &body[tag_start..tag_end];
    let url = tag.to_ascii_lowercase().find("url=")? + 4;
    let location = tag[url..]
        .trim_start_matches(['\'', '"'])
        .split(['\'', '"', ' ', '>'])
        .next()?;
    (!location.is_empty()).then(|| location.to_owned())
}

/// `Basic realm="TP-LINK Wireless Router"`.
fn realm(value: &str) -> Option<String> {
    let start = value.to_ascii_lowercase().find("realm=")? + 6;
    let realm = value[start..].trim_start_matches('"');
    let realm = clean(realm.split('"').next()?);
    (!realm.is_empty()).then_some(realm)
}

/// Port, protocole et chemin d'une redirection, si elle reste sur le même appareil.
fn same_host(location: &str, ip: Ipv4Addr, port: u16, tls: bool) -> Option<(u16, bool, String)> {
    if location.starts_with('/') && !location.starts_with("//") {
        return Some((port, tls, location.to_owned()));
    }
    let (tls, rest) = if let Some(rest) = location.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = location.strip_prefix("http://") {
        (false, rest)
    } else if location.starts_with("//") || location.contains("://") {
        return None;
    } else {
        return Some((port, tls, format!("/{location}")));
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, explicit) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse().ok()?)),
        None => (authority, None),
    };
    if host.parse::<Ipv4Addr>().ok()? != ip {
        return None;
    }
    let port = explicit.unwrap_or(if tls { 443 } else { 80 });
    let path = if path.is_empty() { "/" } else { path };
    Some((port, tls, path.to_owned()))
}

/// Entités HTML courantes décodées, espaces regroupés, longueur bornée.
fn clean(raw: &str) -> String {
    let mut text = String::new();
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        text.push_str(&rest[..at]);
        rest = &rest[at..];
        // Dix octets au plus, coupés sur une limite de caractère : le titre vient du réseau.
        let Some(end) = rest
            .char_indices()
            .take_while(|&(at, _)| at < 10)
            .find_map(|(at, character)| (character == ';').then_some(at))
        else {
            text.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|dec| dec.parse().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(character) => {
                text.push(character);
                rest = &rest[end + 1..];
            }
            None => {
                text.push('&');
                rest = &rest[1..];
            }
        }
    }
    text.push_str(rest);
    // Après le décodage : « &#27; » donne un ESC, à retirer comme les autres.
    let words: Vec<&str> = text.split_whitespace().collect();
    let joined: String = words
        .join(" ")
        .chars()
        .filter(|&c| !crate::names::is_unsafe(c))
        .collect();
    if joined.chars().count() <= MAX_TITLE {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_TITLE - 1).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recette : « &éééééééé » coupait le texte au milieu d'un « é » et faisait paniquer l'examen.
    #[test]
    fn entity_search_cuts_on_character_boundaries() {
        assert_eq!(clean("&éééééééé"), "&éééééééé");
        assert_eq!(clean("&ééé;"), "&ééé;");
        assert_eq!(clean("Caf&eacute; &amp; thé"), "Caf&eacute; & thé");
        assert_eq!(
            html_title("<title>Imprimante &€€€€ bureau</title>").as_deref(),
            Some("Imprimante &€€€€ bureau")
        );
    }

    /// Recette : un titre gardait ses séquences de terminal, que la CLI écrivait telles quelles.
    #[test]
    fn titles_lose_control_and_bidirectional_characters() {
        let title =
            html_title("<title>Box\u{1b}]0;pwn\u{7} &#27;[2J\u{202E}Fibre\u{2067}&#x202e;</title>")
                .unwrap();
        assert_eq!(title, "Box]0;pwn [2JFibre");
        assert!(!title.chars().any(crate::names::is_unsafe));
    }

    fn reply(head: &str, body: &str) -> Vec<u8> {
        format!("{head}\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn reads_the_title() {
        let page = reply(
            "HTTP/1.0 200 OK\r\nContent-Type: text/html",
            "<html><head><TITLE id=\"t\">\n  TP-Link   Archer&nbsp;C6 &amp; co\n</TITLE></head>",
        );
        assert_eq!(
            parse_page(&page),
            Page::Title("TP-Link Archer C6 & co".into())
        );
        let latin1 =
            [b"HTTP/1.0 200 OK\r\n\r\n<title>Imprimante \xe9tage</title>".as_slice()].concat();
        assert_eq!(parse_page(&latin1), Page::Title("Imprimante étage".into()));
        let numeric = reply("HTTP/1.0 200 OK", "<title>Caf&#233; &#x2014; NAS</title>");
        assert_eq!(parse_page(&numeric), Page::Title("Café — NAS".into()));
    }

    #[test]
    fn skips_generic_titles() {
        for title in ["", "Login", "404 Not Found", "Index of /", "Document"] {
            let page = reply("HTTP/1.0 200 OK", &format!("<title>{title}</title>"));
            assert_eq!(parse_page(&page), Page::Nothing, "{title}");
        }
        let long = "x".repeat(200);
        let page = reply("HTTP/1.0 200 OK", &format!("<title>{long}</title>"));
        let Page::Title(title) = parse_page(&page) else {
            panic!("titre attendu")
        };
        assert_eq!(title.chars().count(), MAX_TITLE);
        assert!(title.ends_with('…'));
    }

    #[test]
    fn follows_redirects_and_realms() {
        let moved = reply("HTTP/1.1 302 Found\r\nlocation: /webpages/login.html", "");
        assert_eq!(
            parse_page(&moved),
            Page::Redirect("/webpages/login.html".into())
        );
        let meta = reply(
            "HTTP/1.0 200 OK",
            "<meta http-equiv=\"refresh\" content=\"0; URL='/cgi-bin/luci'\">",
        );
        assert_eq!(parse_page(&meta), Page::Redirect("/cgi-bin/luci".into()));
        let protected = reply(
            "HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"TP-LINK Wireless Router WR841N\"",
            "",
        );
        assert_eq!(
            parse_page(&protected),
            Page::Title("TP-LINK Wireless Router WR841N".into())
        );
        assert_eq!(parse_page(b"garbage"), Page::Nothing);
    }

    #[test]
    fn redirects_stay_on_the_same_device() {
        let ip = Ipv4Addr::new(192, 168, 1, 1);
        assert_eq!(
            same_host("/login", ip, 80, false),
            Some((80, false, "/login".into()))
        );
        assert_eq!(
            same_host("https://192.168.1.1/", ip, 80, false),
            Some((443, true, "/".into()))
        );
        assert_eq!(
            same_host("http://192.168.1.1:8080", ip, 80, false),
            Some((8080, false, "/".into()))
        );
        assert_eq!(
            same_host("login.html", ip, 8443, true),
            Some((8443, true, "/login.html".into()))
        );
        assert_eq!(same_host("https://tplinkwifi.net/", ip, 80, false), None);
        assert_eq!(same_host("http://192.168.1.2/", ip, 80, false), None);
        assert_eq!(same_host("//evil.example/", ip, 80, false), None);
    }
}
