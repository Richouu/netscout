//! Cas limites de la saisie des plages d'adresses.

#![allow(clippy::unwrap_used)]

use std::net::Ipv4Addr;

use netscout_core::range::{RangeError, TargetSet, import_list};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

#[test]
fn whole_ipv4_space_does_not_overflow() {
    let all = TargetSet::parse("0.0.0.0-255.255.255.255").unwrap();
    assert_eq!(all.len(), 1 << 32);
    assert!(all.contains(ip(0, 0, 0, 0)) && all.contains(ip(255, 255, 255, 255)));
    assert_eq!(all.iter().next(), Some(ip(0, 0, 0, 0)));

    let everything = TargetSet::parse("0.0.0.0/0").unwrap();
    assert_eq!(everything.len(), (1 << 32) - 2, "sans réseau ni diffusion");
    assert!(
        everything.contains(ip(255, 255, 255, 254)) && !everything.contains(ip(255, 255, 255, 255))
    );
    assert!(everything.contains(ip(0, 0, 0, 1)) && !everything.contains(ip(0, 0, 0, 0)));
}

#[test]
fn point_to_point_and_host_networks_keep_every_address() {
    assert_eq!(TargetSet::parse("10.0.0.0/31").unwrap().len(), 2);
    assert_eq!(TargetSet::parse("10.0.0.7/32").unwrap().len(), 1);
    assert_eq!(TargetSet::parse("10.0.0.0/30").unwrap().len(), 2);
}

#[test]
fn network_with_host_bits_is_normalised() {
    let set = TargetSet::parse("192.168.1.77/24").unwrap();
    assert_eq!(set.len(), 254);
    assert!(set.contains(ip(192, 168, 1, 1)) && set.contains(ip(192, 168, 1, 254)));
    assert!(!set.contains(ip(192, 168, 1, 0)) && !set.contains(ip(192, 168, 1, 255)));
}

#[test]
fn overlapping_and_adjacent_ranges_are_merged_without_duplicates() {
    let set = TargetSet::parse("10.0.0.1-10, 10.0.0.5-20, 10.0.0.21-30, 10.0.0.8").unwrap();
    assert_eq!(set.len(), 30);
    let all: Vec<_> = set.iter().collect();
    assert!(all.windows(2).all(|w| w[0] < w[1]), "triées, sans doublon");
}

#[test]
fn ranges_merge_across_the_top_of_the_address_space() {
    let set = TargetSet::parse("255.255.255.250-255.255.255.255, 255.255.255.255").unwrap();
    assert_eq!(set.len(), 6);
}

#[test]
fn separators_and_spacing_are_tolerated() {
    let set = TargetSet::parse("  10.0.0.1 ,\n\n 10.0.0.3 - 10.0.0.4 \n,,").unwrap();
    assert_eq!(set.len(), 3);
}

#[test]
fn invalid_inputs_give_the_right_error() {
    let err = |s: &str| TargetSet::parse(s).unwrap_err();
    assert_eq!(err(""), RangeError::Empty);
    assert_eq!(err(" , \n "), RangeError::Empty);
    assert!(matches!(err("10.0.0.1-"), RangeError::InvalidAddress(_)));
    assert!(matches!(err("10.0.0.1-300"), RangeError::InvalidAddress(_)));
    assert!(matches!(err("10.0.0.256"), RangeError::InvalidAddress(_)));
    assert!(matches!(err("010.0.0.1"), RangeError::InvalidAddress(_)));
    assert!(matches!(err("10.0.0"), RangeError::InvalidAddress(_)));
    assert!(matches!(err("10.0.0.0/33"), RangeError::InvalidCidr(_)));
    assert!(matches!(err("10.0.0.0/"), RangeError::InvalidCidr(_)));
    assert!(matches!(err("10.0.0.9-10.0.0.1"), RangeError::Reversed(_)));
    assert!(matches!(err("10.0.0.9-1"), RangeError::Reversed(_)));
    assert!(matches!(err("::1"), RangeError::Ipv6(_)));
    assert!(matches!(err("fe80::1/64"), RangeError::Ipv6(_)));
    assert!(matches!(
        err("10.0.0.1, bidon"),
        RangeError::InvalidAddress(_)
    ));
}

#[test]
fn intersect_clips_to_the_window() {
    let set = TargetSet::parse("10.0.0.1-10, 10.0.0.50-60").unwrap();
    assert_eq!(
        set.intersect(ip(10, 0, 0, 5), ip(10, 0, 0, 55)),
        [
            (ip(10, 0, 0, 5), ip(10, 0, 0, 10)),
            (ip(10, 0, 0, 50), ip(10, 0, 0, 55))
        ]
    );
    assert!(set.intersect(ip(10, 0, 0, 20), ip(10, 0, 0, 40)).is_empty());
    assert!(
        set.intersect(ip(10, 0, 0, 10), ip(10, 0, 0, 1)).is_empty(),
        "fenêtre inversée"
    );
}

#[test]
fn import_list_reads_comments_and_mixed_separators() {
    let text = "# réseau du bureau\n10.0.0.1-5  # le haut\n\n10.0.1.0/30; 10.0.2.9\t10.0.2.10,10.0.2.11\r\n";
    let joined = import_list(text).unwrap();
    assert_eq!(
        joined,
        "10.0.0.1-5, 10.0.1.0/30, 10.0.2.9, 10.0.2.10, 10.0.2.11"
    );
    assert_eq!(TargetSet::parse(&joined).unwrap().len(), 5 + 2 + 3);
}

#[test]
fn import_list_rejects_garbage_and_empty_files() {
    assert_eq!(import_list("").unwrap_err(), RangeError::Empty);
    assert_eq!(
        import_list("# rien que des commentaires\n\n").unwrap_err(),
        RangeError::Empty
    );
    assert!(import_list("10.0.0.1\nnot an ip").is_err());
}
