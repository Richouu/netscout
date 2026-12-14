//! La version du programme est écrite à plusieurs endroits du paquetage : tous suivent
//! Cargo.toml. Le manifeste Windows est resté à 0.3.1.0 pendant quatre versions.

#![allow(clippy::unwrap_used)]

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fichier du projet, intégré à la compilation : le test tourne aussi là où les sources ne
/// sont pas (VM Windows).
macro_rules! project_file {
    ($path:literal) => {
        include_str!(concat!("../../../", $path))
    };
}

/// Valeur entre guillemets qui suit `key` sur la première ligne qui la contient.
fn quoted_after<'a>(text: &'a str, key: &str) -> &'a str {
    let line = text
        .lines()
        .find(|line| line.contains(key))
        .unwrap_or_else(|| panic!("{key} absent"));
    let rest = &line[line.find(key).unwrap() + key.len()..];
    let start = rest.find('"').unwrap() + 1;
    let end = start + rest[start..].find('"').unwrap();
    &rest[start..end]
}

#[test]
fn every_packaging_file_carries_the_cargo_version() {
    let numbers = format!("{},0", VERSION.replace('.', ","));
    let pkgbuild = project_file!("packaging/arch/PKGBUILD");
    assert!(
        pkgbuild.lines().any(|l| l == format!("pkgver={VERSION}")),
        "PKGBUILD"
    );
    let spec = project_file!("packaging/fedora/netscout.spec");
    assert!(
        spec.lines()
            .any(|l| l.starts_with("Version:") && l.split_whitespace().nth(1) == Some(VERSION)),
        "netscout.spec"
    );
    let changelog_entry = spec
        .lines()
        .skip_while(|l| *l != "%changelog")
        .nth(1)
        .unwrap();
    assert!(
        changelog_entry.ends_with(&format!("- {VERSION}-1")),
        "{changelog_entry}"
    );
    let metainfo = project_file!("packaging/org.netscout.NetScout.metainfo.xml");
    assert_eq!(
        quoted_after(metainfo, "<release version="),
        VERSION,
        "metainfo"
    );
    let iss = project_file!("packaging/windows/netscout.iss");
    assert_eq!(
        quoted_after(iss, "#define AppVersion"),
        VERSION,
        "netscout.iss"
    );
    let rc = project_file!("packaging/windows/netscout.rc");
    assert_eq!(quoted_after(rc, "\"FileVersion\","), VERSION, "FileVersion");
    assert_eq!(
        quoted_after(rc, "\"ProductVersion\","),
        VERSION,
        "ProductVersion"
    );
    assert!(
        rc.lines().any(|l| l == format!("FILEVERSION {numbers}")),
        "FILEVERSION"
    );
    assert!(
        rc.lines().any(|l| l == format!("PRODUCTVERSION {numbers}")),
        "PRODUCTVERSION"
    );
    let manifest = project_file!("packaging/windows/netscout.exe.manifest");
    assert_eq!(
        quoted_after(manifest, "name=\"NetScout\" version="),
        format!("{VERSION}.0"),
        "netscout.exe.manifest"
    );
    for changelog in [
        project_file!("CHANGELOG.md"),
        project_file!("CHANGELOG.fr.md"),
    ] {
        let latest = changelog.lines().find(|l| l.starts_with("## ")).unwrap();
        assert!(
            latest.starts_with(&format!("## {VERSION} ")),
            "CHANGELOG : {latest}"
        );
    }
}
