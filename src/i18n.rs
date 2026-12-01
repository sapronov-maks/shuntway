//! Язык интерфейса: английский (исходный) и русский.
//!
//! Строки окна (`ui/app.slint`) — `@tr("English")`, русский перевод — `translations/ru/LC_MESSAGES/shuntway.po`
//! (зашит в exe при сборке). Строки из Rust — макросы `t!("English", "Русский")` и `tf!("… {x}", "… {x}", …)`:
//! пара рядом в коде, без ключей и файлов. Язык один на процесс, переключается на лету (`set`).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::model::Language;

static RU: AtomicBool = AtomicBool::new(false);

/// Сейчас русский.
pub fn ru() -> bool {
    RU.load(Ordering::Relaxed)
}

/// Выбрать язык строк из Rust. Окну язык выставляет `main` (`slint::select_bundled_translation`).
pub fn set(lang: Language) {
    RU.store(resolve(lang) == Language::Ru, Ordering::Relaxed);
}

/// «Как в Windows» → английский или русский по языку интерфейса Windows.
pub fn resolve(lang: Language) -> Language {
    match lang {
        Language::Auto => {
            if system_is_russian() {
                Language::Ru
            } else {
                Language::En
            }
        }
        l => l,
    }
}

#[cfg(windows)]
fn system_is_russian() -> bool {
    // Младшие 10 бит LANGID — основной язык; 0x19 — LANG_RUSSIAN.
    let id = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    id & 0x3ff == 0x19
}

/// Язык сообщений по правилам POSIX/gettext: первая непустая из `LANGUAGE` («ru:en»), `LC_ALL`, `LC_MESSAGES`, `LANG`.
#[cfg(not(windows))]
fn system_is_russian() -> bool {
    ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()))
        .is_some_and(|l| l.starts_with("ru"))
}

/// Строка на текущем языке: `t!("Saved", "Сохранено")` → `&'static str`.
#[macro_export]
macro_rules! t {
    ($en:literal, $ru:literal $(,)?) => {
        if $crate::i18n::ru() { $ru } else { $en }
    };
}

/// `format!` на текущем языке: `tf!("Port {} is busy", "Порт {} занят", n)` → `String`.
/// Подстановки в обеих строках — одни и те же (порядок `{}` или имена `{x}`).
#[macro_export]
macro_rules! tf {
    ($en:literal, $ru:literal $(, $arg:expr)* $(,)?) => {
        if $crate::i18n::ru() { format!($ru $(, $arg)*) } else { format!($en $(, $arg)*) }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_language_wins() {
        assert_eq!(resolve(Language::En), Language::En);
        assert_eq!(resolve(Language::Ru), Language::Ru);
        assert_ne!(resolve(Language::Auto), Language::Auto);
    }
}
