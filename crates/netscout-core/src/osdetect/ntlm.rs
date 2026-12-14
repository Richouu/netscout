//! Version de Windows annoncée dans le défi NTLM, avant toute authentification.

use crate::i18n::tr;

/// Drapeau `NTLMSSP_NEGOTIATE_VERSION` : le message contient la version du système.
const NEGOTIATE_VERSION: u32 = 0x0200_0000;
/// Unicode, NTLM, signature, cible demandée, sécurité étendue, 128 et 56 bits, version.
const NEGOTIATE_FLAGS: u32 = 0xE208_8297;
const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const MESSAGE_CHALLENGE: u32 = 2;
/// Position de la version dans le défi : après signature, type, nom, drapeaux, défi, réservé
/// et informations de cible.
const VERSION_OFFSET: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtlmVersion {
    pub major: u8,
    pub minor: u8,
    pub build: u16,
}

/// Message de négociation (type 1) anonyme.
pub fn negotiate_message() -> Vec<u8> {
    let mut message = Vec::with_capacity(40);
    message.extend_from_slice(SIGNATURE);
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&NEGOTIATE_FLAGS.to_le_bytes());
    // Domaine et poste vides, puis une version nulle.
    message.extend_from_slice(&[0; 24]);
    message
}

/// Cherche un défi NTLM (type 2) dans une réponse et en lit la version.
pub fn challenge_version(data: &[u8]) -> Option<NtlmVersion> {
    let start = data.windows(SIGNATURE.len()).position(|w| w == SIGNATURE)?;
    let message = &data[start..];
    let u32_at = |at: usize| {
        let bytes = message.get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    if u32_at(8)? != MESSAGE_CHALLENGE || u32_at(20)? & NEGOTIATE_VERSION == 0 {
        return None;
    }
    let version = message.get(VERSION_OFFSET..VERSION_OFFSET + 4)?;
    Some(NtlmVersion {
        major: version[0],
        minor: version[1],
        build: u16::from_le_bytes([version[2], version[3]]),
    })
}

/// Nom du système pour une version NTLM ; `None` si ce n'est pas un vrai numéro de Windows
/// (Samba annonce une version sans numéro de build).
pub fn windows_name(version: NtlmVersion) -> Option<String> {
    let NtlmVersion {
        major,
        minor,
        build,
    } = version;
    if build == 0 {
        return None;
    }
    let name = match (major, minor) {
        (5, 1) => "Windows XP".to_owned(),
        (5, 2) => tr("Windows XP x64 ou Server 2003").to_owned(),
        (6, 0) => tr("Windows Vista ou Server 2008").to_owned(),
        (6, 1) => tr("Windows 7 ou Server 2008 R2").to_owned(),
        (6, 2) => tr("Windows 8 ou Server 2012").to_owned(),
        (6, 3) => tr("Windows 8.1 ou Server 2012 R2").to_owned(),
        (10, 0) => windows_10_or_later(build),
        _ => return None,
    };
    Some(name)
}

/// Certains numéros sont communs à un Windows de bureau et à un serveur : on cite les deux.
fn windows_10_or_later(build: u16) -> String {
    match build {
        10240 => "Windows 10 1507".to_owned(),
        10586 => "Windows 10 1511".to_owned(),
        14393 => tr("Windows 10 1607 ou Server 2016").to_owned(),
        15063 => "Windows 10 1703".to_owned(),
        16299 => "Windows 10 1709".to_owned(),
        17134 => "Windows 10 1803".to_owned(),
        17763 => tr("Windows 10 1809 ou Server 2019").to_owned(),
        18362 => "Windows 10 1903".to_owned(),
        18363 => "Windows 10 1909".to_owned(),
        19041 => "Windows 10 2004".to_owned(),
        19042 => "Windows 10 20H2".to_owned(),
        19043 => "Windows 10 21H1".to_owned(),
        19044 => "Windows 10 21H2".to_owned(),
        19045 => "Windows 10 22H2".to_owned(),
        20348 => "Windows Server 2022".to_owned(),
        22000 => "Windows 11 21H2".to_owned(),
        22621 => "Windows 11 22H2".to_owned(),
        22631 => "Windows 11 23H2".to_owned(),
        25398 => "Windows Server 23H2".to_owned(),
        26100 => tr("Windows 11 24H2 ou Server 2025").to_owned(),
        26200 => "Windows 11 25H2".to_owned(),
        // Numéro inconnu de cette table : la famille reste sûre, le numéro renseigne le reste.
        build if build >= 22000 => format!("Windows 11 (build {build})"),
        build => format!("Windows 10 (build {build})"),
    }
}

/// Longueur DER, puis élément DER : assez pour SPNEGO et CredSSP, aux structures fixes.
pub(super) fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut element = vec![tag];
    match content.len() {
        len @ 0..=0x7F => element.push(len as u8),
        len @ 0x80..=0xFF => element.extend_from_slice(&[0x81, len as u8]),
        len => {
            element.push(0x82);
            element.extend_from_slice(&(len as u16).to_be_bytes());
        }
    }
    element.extend_from_slice(content);
    element
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Défi tel que l'enverrait un serveur de cette version.
    pub fn challenge(major: u8, minor: u8, build: u16) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend_from_slice(SIGNATURE);
        message.extend_from_slice(&MESSAGE_CHALLENGE.to_le_bytes());
        message.extend_from_slice(&[0; 8]);
        message.extend_from_slice(&NEGOTIATE_FLAGS.to_le_bytes());
        message.extend_from_slice(&[0; 24]);
        message.extend_from_slice(&[major, minor]);
        message.extend_from_slice(&build.to_le_bytes());
        message.extend_from_slice(&[0, 0, 0, 15]);
        message
    }

    #[test]
    fn negotiate_message_layout() {
        let message = negotiate_message();
        assert_eq!(message.len(), 40);
        assert_eq!(&message[..8], SIGNATURE);
        assert_eq!(message[8], 1);
    }

    #[test]
    fn reads_version_inside_a_larger_reply() {
        let mut reply = vec![0xA1, 0x82, 0x01];
        reply.extend_from_slice(&challenge(10, 0, 26100));
        assert_eq!(
            challenge_version(&reply),
            Some(NtlmVersion {
                major: 10,
                minor: 0,
                build: 26100
            })
        );
    }

    #[test]
    fn refuses_other_messages() {
        assert_eq!(challenge_version(&negotiate_message()), None);
        assert_eq!(challenge_version(b"bonjour"), None);
        assert_eq!(challenge_version(&challenge(10, 0, 1)[..30]), None);
        let mut without_version = challenge(10, 0, 26100);
        without_version[23] = 0;
        assert_eq!(challenge_version(&without_version), None);
    }

    #[test]
    fn names_windows_versions() {
        let name = |major, minor, build| {
            windows_name(NtlmVersion {
                major,
                minor,
                build,
            })
        };
        assert_eq!(
            name(6, 1, 7601).as_deref(),
            Some("Windows 7 ou Server 2008 R2")
        );
        assert_eq!(name(10, 0, 19045).as_deref(), Some("Windows 10 22H2"));
        assert_eq!(name(10, 0, 22631).as_deref(), Some("Windows 11 23H2"));
        assert_eq!(
            name(10, 0, 27000).as_deref(),
            Some("Windows 11 (build 27000)")
        );
        assert_eq!(
            name(10, 0, 19999).as_deref(),
            Some("Windows 10 (build 19999)")
        );
        assert_eq!(name(6, 1, 0), None);
        assert_eq!(name(4, 0, 1381), None);
    }

    #[test]
    fn der_lengths() {
        assert_eq!(der(0x04, &[1, 2]), [0x04, 2, 1, 2]);
        assert_eq!(&der(0x04, &[0; 200])[..3], &[0x04, 0x81, 200]);
        assert_eq!(&der(0x04, &[0; 300])[..4], &[0x04, 0x82, 0x01, 0x2C]);
    }
}
