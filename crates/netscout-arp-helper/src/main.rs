//! `netscout-arp-helper` : balayage ARP d'un réseau local.
//!
//! Seul binaire de NetScout à porter `cap_net_raw` (`setcap cap_net_raw+ep`). Il ouvre sa socket,
//! abandonne aussitôt tout privilège, puis envoie des requêtes ARP aux seules adresses des
//! réseaux de l'interface indiquée. Chaque réponse sort sur stdout, une ligne JSON par hôte :
//! `{"ip":"192.168.1.10","mac":"aa:bb:cc:dd:ee:ff","rtt_us":412}`.
//!
//! Une adresse qui répond avec deux MAC sort deux fois : c'est un conflit d'adresses.
//!
//! Le balayage fait de trois à huit passages, selon la perte de requêtes qu'il mesure. Quand le
//! risque d'avoir manqué un appareil est sous un sur mille, il finit par `{"settled":true}` :
//! ses adresses muettes sont vides. Sans cette ligne, il n'a rien tranché.
//!
//! Avec `--dhcp`, il diffuse le DHCPDISCOVER préparé par NetScout (vérifié : un DISCOVER au
//! nom de l'interface, rien d'autre) et publie chaque réponse de serveur en hexadécimal :
//! `{"dhcp":"0201060…"}`. Il n'envoie jamais de DHCPREQUEST : aucun bail n'est pris.
//!
//! Usage :
//!   netscout-arp-helper --check
//!   netscout-arp-helper --interface enp6s0 [--timeout-ms 1000] 192.168.1.1-192.168.1.254 …
//!   netscout-arp-helper --interface enp6s0 [--timeout-ms 3000] --dhcp <hexadécimal>
//!
//! Codes de sortie : 0 réussite, 1 erreur d'usage ou réseau, 2 privilège `CAP_NET_RAW` absent.

#[cfg(target_os = "linux")]
mod helper;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    helper::main()
}

/// Ailleurs que sous Linux, le mode ARP passe par le système (`SendARP` sous Windows).
#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("netscout-arp-helper ne sert que sous Linux.");
    std::process::ExitCode::FAILURE
}
