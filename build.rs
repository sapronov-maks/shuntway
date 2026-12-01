// Сборка: интерфейс Slint и (в Windows) манифест с правами администратора (только для shuntway.exe — у тестов библиотеки
// его нет, они идут без прав).
fn main() {
    // Переводы: исходный язык — английский, русский — translations/ru/LC_MESSAGES/shuntway.po, зашивается в exe.
    // Без контекста по умолчанию: одна и та же строка в разных компонентах переводится одинаково.
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent-dark".into())
        .with_bundled_translations("translations")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config).expect("ui/app.slint");
    println!("cargo:rerun-if-changed=translations");
    // Значок и манифест exe — только для Windows.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for("res/app.rc", ["shuntway"], embed_resource::NONE)
            .manifest_required()
            .expect("res/app.rc");
    }
}
