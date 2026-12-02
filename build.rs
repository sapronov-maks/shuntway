// Сборка: интерфейс Slint и манифест (только для shuntway.exe — у тестов библиотеки и у консоли его нет). Без окна
// (`--no-default-features`, сервер без графики) собирать нечего.
fn main() {
    #[cfg(feature = "gui")]
    gui();
}

#[cfg(feature = "gui")]
fn gui() {
    // Переводы: исходный язык — английский, русский — translations/ru/LC_MESSAGES/shuntway.po, зашивается в exe.
    // Без контекста по умолчанию: одна и та же строка в разных компонентах переводится одинаково.
    let linux = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux");
    let (ui, translations) = if linux { linux_ui() } else { ("ui/app.slint".into(), "translations".into()) };
    let config = slint_build::CompilerConfiguration::new()
        .with_style("fluent-dark".into())
        .with_bundled_translations(translations)
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config(ui, config).expect("ui/app.slint");
    println!("cargo:rerun-if-changed=ui");
    println!("cargo:rerun-if-changed=translations");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for("res/app.rc", ["shuntway"], embed_resource::NONE)
            .manifest_required()
            .expect("res/app.rc");
    }
}

/// Linux: тексты окна про Windows — свои (английский, русский): `(было, стало)`. Меняются и в окне, и в переводе.
/// В Windows-сборку не идут: окно Windows собирается из `ui/app.slint` как есть.
#[cfg(feature = "gui")]
const LINUX_TEXT: [(&str, &str); 14] = [
    ("\"As in Windows\"", "\"As in system\""),
    ("\"Как в Windows\"", "\"Как в системе\""),
    ("\"Start at Windows sign-in\"", "\"Start at sign-in\""),
    ("\"Запускать при входе в Windows\"", "\"Запускать при входе в систему\""),
    ("From Windows ID", "From the machine ID"),
    ("Из ID Windows", "Из ID компьютера"),
    ("Windows routes traffic by address", "the system routes traffic by address"),
    ("Windows направляет трафик по адресу", "система направляет трафик по адресу"),
    // Прямые соединения при сбоях подвисают на 15 с — это про Windows (TCP_MAXRT); в Linux так не бывает.
    (" direct connections sometimes stall for 15 s when the ISP drops them,", ""),
    (" прямые соединения при сбоях провайдера иногда подвисают на 15 с,", ""),
    // Временная защита в Linux — свои правила nftables: исчезают с Shuntway и после перезагрузки.
    (
        "Windows removes it by itself when Shuntway exits or crashes, after a restart or a power failure.",
        "The system removes it by itself when Shuntway exits or crashes, and after a restart or a power failure.",
    ),
    (
        "Windows снимает её сама, когда Shuntway закрылась или упала, после перезагрузки или сбоя питания.",
        "Система снимает её сама, когда Shuntway закрылась или упала, после перезагрузки или сбоя питания.",
    ),
    (
        "Both use Windows filters (WFP); the Windows firewall rules are not changed.",
        "Both are Shuntway's own nftables rules; the system firewall settings are not changed. To remove it without Shuntway: shuntway --unblock.",
    ),
    (
        "Обе защиты сделаны фильтрами Windows (WFP), правила брандмауэра Windows не меняются.",
        "Обе защиты — отдельные правила nftables Shuntway, настройки брандмауэра системы не меняются. Снять без Shuntway: shuntway --unblock.",
    ),
];

/// Linux: чего в окне нет — «Указать окно» (клик по окну другой программы: в Wayland так нельзя) и «Как пускать»
/// (ярлыки Windows). `(было, стало)` — только в окне.
#[cfg(feature = "gui")]
const LINUX_UI: [(&str, &str); 2] = [
    (
        "                        Rectangle {\n                            height: 28px;\n                            width: pw-row.preferred-width + 20px;",
        "                        if false: Rectangle {\n                            height: 28px;\n                            width: pw-row.preferred-width + 20px;",
    ),
    // Весь блок «Как пускать» (перехват / ярлык с прокси, описание, «меню Пуск») — в Linux выбора нет.
    (
        "                            // Как пускать: перехват или ярлык с прокси.\n                            VerticalLayout {",
        "                            // Как пускать: перехват или ярлык с прокси.\n                            if false: VerticalLayout {",
    ),
];

/// Окно и перевод для Linux — копии с заменами в `OUT_DIR`. Замена не нашлась (окно поменялось) — сборка
/// останавливается: иначе в Linux молча остался бы текст про Windows.
#[cfg(feature = "gui")]
fn linux_ui() -> (std::path::PathBuf, std::path::PathBuf) {
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let replace = |text: String, pairs: &[(&str, &str)], file: &str, required: bool| -> String {
        pairs.iter().fold(text, |t, (from, to)| {
            if required && !t.contains(from) {
                panic!("{file}: для Linux не найдено «{from}» — окно поменялось, поправьте LINUX_TEXT / LINUX_UI в build.rs");
            }
            t.replace(from, to)
        })
    };
    let ui = std::fs::read_to_string("ui/app.slint").expect("ui/app.slint");
    // Тексты: в окне — английские (первая строка каждой пары), в переводе — обе.
    let english: Vec<(&str, &str)> = LINUX_TEXT.iter().step_by(2).copied().collect();
    let ui = replace(ui, &english, "ui/app.slint", true);
    let ui = replace(ui, &LINUX_UI, "ui/app.slint", true);
    // Копия лежит в OUT_DIR: картинки — по полному пути (в окне они относительно ui/).
    let ui_dir = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR")).join("ui");
    let ui = ui.replace("@image-url(\"", &format!("@image-url(\"{}/", ui_dir.display()));
    let ui_out = out.join("app.slint");
    std::fs::write(&ui_out, ui).expect("app.slint");
    let po_dir = out.join("translations/ru/LC_MESSAGES");
    std::fs::create_dir_all(&po_dir).expect("translations");
    let po = std::fs::read_to_string("translations/ru/LC_MESSAGES/shuntway.po").expect("shuntway.po");
    let po = replace(po, &LINUX_TEXT, "translations/ru/LC_MESSAGES/shuntway.po", true);
    std::fs::write(po_dir.join("shuntway.po"), po).expect("shuntway.po");
    (ui_out, out.join("translations"))
}
