fn main() -> Result<(), slint_build::CompileError> {
    // Fluent suit le thème clair ou sombre du système, sans dépendre de Qt.
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    slint_build::compile_with_config("ui/app.slint", config)
}
