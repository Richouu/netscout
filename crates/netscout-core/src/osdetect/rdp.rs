//! Interroge un Bureau à distance : négociation X.224, TLS, puis CredSSP avec un message NTLM
//! anonyme. Le défi renvoyé contient la version du système ; rien d'autre n'est échangé.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::ntlm::{self, NtlmVersion, der};

pub const PORT: u16 = 3389;
/// TPKT + X.224 + `RDP_NEG_REQ` demandant TLS et CredSSP.
const CONNECTION_REQUEST: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03,
    0x00, 0x00, 0x00,
];
const NEGOTIATION_RESPONSE: u8 = 0x02;
const PROTOCOL_HYBRID: u32 = 0x02;

pub async fn probe(ip: Ipv4Addr) -> Option<NtlmVersion> {
    let mut stream = TcpStream::connect(SocketAddr::from((ip, PORT)))
        .await
        .ok()?;
    stream.write_all(&CONNECTION_REQUEST).await.ok()?;
    let mut reply = [0u8; 64];
    let length = stream.read(&mut reply).await.ok()?;
    if !offers_credssp(reply.get(..length)?) {
        return None;
    }
    let connector = TlsConnector::from(Arc::new(tls_config()?));
    let name = ServerName::IpAddress(IpAddr::V4(ip).into());
    let mut tls = connector.connect(name, stream).await.ok()?;
    tls.write_all(&ts_request()).await.ok()?;
    tls.flush().await.ok()?;
    let mut answer = vec![0u8; 4096];
    let length = tls.read(&mut answer).await.ok()?;
    ntlm::challenge_version(answer.get(..length)?)
}

/// Réponse X.224 : le serveur a-t-il retenu CredSSP ?
fn offers_credssp(reply: &[u8]) -> bool {
    if reply.get(11) != Some(&NEGOTIATION_RESPONSE) {
        return false;
    }
    reply
        .get(15..19)
        .and_then(|bytes| bytes.try_into().ok())
        .is_some_and(|bytes| u32::from_le_bytes(bytes) & PROTOCOL_HYBRID != 0)
}

/// `TSRequest` CredSSP version 6 portant le message de négociation NTLM.
fn ts_request() -> Vec<u8> {
    let version = der(0xA0, &der(0x02, &[6]));
    let token = der(0xA0, &der(0x04, &ntlm::negotiate_message()));
    let tokens = der(0xA1, &der(0x30, &der(0x30, &token)));
    der(0x30, &[version, tokens].concat())
}

pub(crate) fn tls_config() -> Option<ClientConfig> {
    let provider = Arc::new(ring::default_provider());
    let config = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    Some(config)
}

/// Accepte tout certificat : ceux de RDP sont auto-signés, et aucun secret ne passe par cette
/// connexion. On y lit seulement un numéro de version, qui reste une simple indication.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_credssp_selection() {
        let reply = |kind: u8, protocol: u32| {
            let mut reply = vec![0u8; 15];
            reply[11] = kind;
            reply.extend_from_slice(&protocol.to_le_bytes());
            reply
        };
        assert!(offers_credssp(&reply(NEGOTIATION_RESPONSE, 2)));
        assert!(!offers_credssp(&reply(NEGOTIATION_RESPONSE, 1)));
        assert!(!offers_credssp(&reply(0x03, 2)));
        assert!(!offers_credssp(&[0; 5]));
    }

    #[test]
    fn ts_request_carries_ntlm() {
        let request = ts_request();
        assert_eq!(request[0], 0x30);
        assert!(request.windows(8).any(|window| window == b"NTLMSSP\0"));
    }

    #[test]
    fn tls_configuration_builds() {
        assert!(tls_config().is_some());
    }
}
