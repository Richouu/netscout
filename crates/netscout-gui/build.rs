fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fluent suit le thème clair ou sombre du système, sans dépendre de Qt.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config)?;
    // Icône, manifeste et version de netscout.exe ; sans effet pour une autre cible.
    println!("cargo:rerun-if-changed=../../packaging/windows");
    embed_resource::compile("../../packaging/windows/netscout.rc", embed_resource::NONE)
        .manifest_optional()?;
    Ok(())
}
