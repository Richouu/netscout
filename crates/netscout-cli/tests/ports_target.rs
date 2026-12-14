//! `ports` refuse ce qui n'est pas un appareil du réseau local, avant toute connexion.

#![cfg(unix)]

use std::process::Command;

#[test]
fn ports_refuses_what_is_not_a_local_device() {
    let home = std::env::temp_dir().join(format!("netscout-ports-target-{}", std::process::id()));
    let ports = |ip: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_netscout-cli"))
            .args(["ports", ip, "--ports", "1", "--lang", "fr"])
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_DATA_HOME", home.join("data"))
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    for (ip, reason) in [
        ("0.0.0.0", "aucun appareil"),
        ("255.255.255.255", "diffusion"),
        ("224.0.0.251", "multidiffusion"),
        ("8.8.8.8", "--outside-lan"),
    ] {
        let (success, stderr) = ports(ip);
        assert!(!success, "{ip} accepté : {stderr}");
        assert!(stderr.contains(reason), "{ip} : {stderr}");
        assert!(!stderr.contains("Scan de"), "{ip} scanné : {stderr}");
    }
    let (success, stderr) = ports("127.0.0.1");
    let _ = std::fs::remove_dir_all(&home);
    assert!(success, "{stderr}");
}
