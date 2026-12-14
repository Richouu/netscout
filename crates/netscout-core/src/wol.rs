//! Wake-on-LAN : paquet magique envoyé en diffusion UDP.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::net::UdpSocket;

use crate::iface::NetInterface;
use crate::mac::MacAddr;

/// Port habituel ; certaines cartes n'écoutent que le 7.
pub const DEFAULT_WOL_PORT: u16 = 9;

/// Six octets 0xFF puis seize fois la MAC.
pub fn magic_packet(mac: MacAddr) -> [u8; 102] {
    let mut packet = [0xFF; 102];
    for chunk in packet[6..].as_chunks_mut::<6>().0 {
        chunk.copy_from_slice(&mac.octets());
    }
    packet
}

/// Destinations : la diffusion dirigée du réseau local qui contient `ip` (elle passe par la bonne
/// interface), puis la diffusion générale.
pub fn targets(ip: Ipv4Addr, interfaces: &[NetInterface], port: u16) -> Vec<SocketAddrV4> {
    let mut targets: Vec<SocketAddrV4> = interfaces
        .iter()
        .filter(|interface| interface.is_up)
        .flat_map(|interface| &interface.networks)
        .filter(|network| network.prefix_len() < 31 && network.contains(&ip))
        .map(|network| SocketAddrV4::new(network.broadcast(), port))
        .collect();
    targets.push(SocketAddrV4::new(Ipv4Addr::BROADCAST, port));
    targets.dedup();
    targets
}

/// Envoie le paquet vers chaque destination ; réussit si au moins un envoi passe.
pub async fn wake(mac: MacAddr, targets: &[SocketAddrV4]) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.set_broadcast(true)?;
    let packet = magic_packet(mac);
    let mut last_error = None;
    let mut sent = false;
    for target in targets {
        match socket.send_to(&packet, target).await {
            Ok(_) => sent = true,
            Err(error) => {
                tracing::debug!(%target, %error, "envoi Wake-on-LAN");
                last_error = Some(error);
            }
        }
    }
    match (sent, last_error) {
        (true, _) => Ok(()),
        (false, Some(error)) => Err(error),
        (false, None) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            crate::i18n::tr("aucune destination"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::InterfaceKind;
    use std::net::SocketAddr;

    #[test]
    fn packet_repeats_mac_sixteen_times() {
        let mac = MacAddr::new([1, 2, 3, 4, 5, 6]);
        let packet = magic_packet(mac);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        assert!(
            packet[6..]
                .chunks(6)
                .all(|chunk| chunk == [1, 2, 3, 4, 5, 6])
        );
    }

    #[test]
    fn targets_use_directed_broadcast_first() {
        let interface = NetInterface {
            name: "eth0".into(),
            index: 2,
            kind: InterfaceKind::Ethernet,
            mac: None,
            networks: vec!["192.168.1.73/24".parse().unwrap()],
            gateway: None,
            is_up: true,
            is_default: true,
        };
        let inside = targets(
            Ipv4Addr::new(192, 168, 1, 30),
            std::slice::from_ref(&interface),
            9,
        );
        assert_eq!(
            inside,
            [
                "192.168.1.255:9".parse().unwrap(),
                "255.255.255.255:9".parse().unwrap()
            ]
        );
        let outside = targets(Ipv4Addr::new(10, 0, 0, 1), &[interface], 7);
        assert_eq!(outside, ["255.255.255.255:7".parse().unwrap()]);
    }

    #[tokio::test]
    async fn sends_to_a_local_listener() {
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let mac = MacAddr::new([1, 2, 3, 4, 5, 6]);
        wake(mac, &[address]).await.unwrap();
        let mut buffer = [0; 200];
        let len = listener.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], &magic_packet(mac));
    }
}
