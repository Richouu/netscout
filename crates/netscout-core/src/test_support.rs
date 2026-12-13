//! Aides communes aux tests.

/// Port TCP fermé de 127.0.0.1, réservé tant que la socket rendue vit : elle est liée sans
/// écouter, donc une connexion y est refusée et aucun autre test ne peut reprendre le port. Un
/// port libéré juste après sa réservation pouvait être repris par un test voisin et répondre.
pub(crate) fn closed_port() -> (tokio::net::TcpSocket, u16) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket
        .bind((std::net::Ipv4Addr::LOCALHOST, 0).into())
        .unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// Écrit un script exécutable par un shell enfant. Écrit par ce processus, le fichier restait
/// ouvert en écriture le temps d'un `fork` lancé par un autre test, dans l'enfant de ce dernier
/// jusqu'à son `exec` : lancer le script échouait alors avec « Text file busy ». Ici, seul le
/// shell enfant ouvre le fichier, et il l'a fermé en rendant la main.
#[cfg(unix)]
pub(crate) fn write_script(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    use std::io::{self, Write};
    use std::process::{Command, Stdio};
    let mut child = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("entrée du shell")
        .write_all(content.as_bytes());
    let status = child.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "écriture de {} : {status}",
            path.display()
        )))
    }
}
