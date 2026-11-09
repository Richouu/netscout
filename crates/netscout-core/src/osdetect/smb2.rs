//! Interroge un serveur SMB2 : négociation, puis début de session NTLM anonyme. La réponse
//! contient la version du système ; la session n'est jamais terminée.

use std::net::{Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::ntlm::{self, NtlmVersion, der};

pub const PORT: u16 = 445;
const COMMAND_NEGOTIATE: u16 = 0;
const COMMAND_SESSION_SETUP: u16 = 1;
const HEADER_LEN: usize = 64;
/// Une réponse de négociation ou de défi tient largement là-dedans.
const MAX_FRAME: usize = 64 * 1024;
/// SMB 2.0.2 à 3.0.2 : la 3.1.1 imposerait des contextes de négociation inutiles ici.
const DIALECTS: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
/// OID SPNEGO et NTLM, en DER.
const OID_SPNEGO: [u8; 6] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
const OID_NTLM: [u8; 10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];

pub async fn probe(ip: Ipv4Addr) -> Option<NtlmVersion> {
    let mut stream = TcpStream::connect(SocketAddr::from((ip, PORT)))
        .await
        .ok()?;
    exchange(&mut stream, &negotiate_request()).await?;
    let reply = exchange(&mut stream, &session_setup_request()).await?;
    ntlm::challenge_version(&reply)
}

async fn exchange(stream: &mut TcpStream, request: &[u8]) -> Option<Vec<u8>> {
    stream.write_all(request).await.ok()?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.ok()?;
    let length = u32::from_be_bytes(header) as usize & 0x00FF_FFFF;
    if length > MAX_FRAME {
        return None;
    }
    let mut reply = vec![0; length];
    stream.read_exact(&mut reply).await.ok()?;
    reply.starts_with(b"\xFESMB").then_some(reply)
}

fn smb2_header(command: u16, message_id: u64) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(b"\xFESMB");
    header.extend_from_slice(&(HEADER_LEN as u16).to_le_bytes());
    header.extend_from_slice(&[0; 6]); // Crédits consommés, statut.
    header.extend_from_slice(&command.to_le_bytes());
    header.extend_from_slice(&1u16.to_le_bytes()); // Crédits demandés.
    header.extend_from_slice(&[0; 8]); // Drapeaux, commande suivante.
    header.extend_from_slice(&message_id.to_le_bytes());
    header.resize(HEADER_LEN, 0); // Réservé, arbre, session, signature.
    header
}

/// Trame NetBIOS : un zéro puis la longueur sur 24 bits.
fn frame(mut message: Vec<u8>) -> Vec<u8> {
    let length = (message.len() as u32).to_be_bytes();
    let mut framed = Vec::with_capacity(message.len() + 4);
    framed.extend_from_slice(&length);
    framed.append(&mut message);
    framed
}

fn negotiate_request() -> Vec<u8> {
    let mut message = smb2_header(COMMAND_NEGOTIATE, 0);
    message.extend_from_slice(&36u16.to_le_bytes());
    message.extend_from_slice(&(DIALECTS.len() as u16).to_le_bytes());
    message.extend_from_slice(&1u16.to_le_bytes()); // Signature possible, pas exigée.
    message.extend_from_slice(&[0; 2 + 4 + 16 + 8]); // Réservé, capacités, GUID, heure.
    for dialect in DIALECTS {
        message.extend_from_slice(&dialect.to_le_bytes());
    }
    frame(message)
}

fn session_setup_request() -> Vec<u8> {
    let token = spnego_token();
    let mut message = smb2_header(COMMAND_SESSION_SETUP, 1);
    message.extend_from_slice(&25u16.to_le_bytes());
    message.extend_from_slice(&[0, 1]); // Drapeaux, mode de sécurité.
    message.extend_from_slice(&[0; 8]); // Capacités, canal.
    message.extend_from_slice(&((HEADER_LEN + 24) as u16).to_le_bytes());
    message.extend_from_slice(&(token.len() as u16).to_le_bytes());
    message.extend_from_slice(&[0; 8]); // Session précédente.
    message.extend_from_slice(&token);
    frame(message)
}

/// `NegTokenInit` SPNEGO : NTLM comme seul mécanisme, avec le message de négociation.
fn spnego_token() -> Vec<u8> {
    let mechanisms = der(0xA0, &der(0x30, &der(0x06, &OID_NTLM)));
    let token = der(0xA2, &der(0x04, &ntlm::negotiate_message()));
    let init = der(0xA0, &der(0x30, &[mechanisms, token].concat()));
    der(0x60, &[der(0x06, &OID_SPNEGO), init].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osdetect::ntlm::tests::challenge;
    use tokio::net::TcpListener;

    #[test]
    fn requests_have_expected_layout() {
        let negotiate = negotiate_request();
        assert_eq!(&negotiate[4..8], b"\xFESMB");
        assert_eq!(negotiate.len(), 4 + HEADER_LEN + 36 + 8);
        assert_eq!(negotiate[3] as usize, negotiate.len() - 4);
        let setup = session_setup_request();
        assert_eq!(setup[4 + 12], COMMAND_SESSION_SETUP as u8);
        let offset = u16::from_le_bytes([setup[4 + HEADER_LEN + 12], setup[4 + HEADER_LEN + 13]]);
        assert_eq!(setup[4 + offset as usize], 0x60);
    }

    /// Serveur minimal sur un port de test : répond à la négociation puis envoie le défi.
    #[tokio::test]
    async fn exchange_reads_challenge_from_a_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            for reply in [vec![0u8; 8], challenge(10, 0, 22631)] {
                let _ = socket.read(&mut buffer).await.unwrap();
                let mut message = b"\xFESMB".to_vec();
                message.extend_from_slice(&reply);
                socket.write_all(&frame(message)).await.unwrap();
            }
        });
        let mut stream = TcpStream::connect(address).await.unwrap();
        exchange(&mut stream, &negotiate_request()).await.unwrap();
        let reply = exchange(&mut stream, &session_setup_request())
            .await
            .unwrap();
        assert_eq!(ntlm::challenge_version(&reply).unwrap().build, 22631);
        server.await.unwrap();
    }
}
