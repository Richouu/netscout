fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fluent suit le thème clair ou sombre du système, sans dépendre de Qt. Traductions
    // intégrées (i18n/en), un texte source valant une traduction quel que soit le composant.
    // En construction de développement, les tests retrouvent les éléments de la fenêtre.
    let config = slint_build::CompilerConfiguration::new()
        .with_debug_info(std::env::var("PROFILE").is_ok_and(|profile| profile == "debug"))
        .with_style("fluent".into())
        .with_bundled_translations("i18n")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config)?;
    // Icône, manifeste et version de netscout.exe ; sans effet pour une autre cible.
    println!("cargo:rerun-if-changed=../../packaging/windows");
    embed_resource::compile("../../packaging/windows/netscout.rc", embed_resource::NONE)
        .manifest_optional()?;
    Ok(())
}
