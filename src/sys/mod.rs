//! Связь с операционной системой. Одни и те же функции для Windows (`win.rs`) и Linux (`linux.rs`): канал
//! «показать окно» для второго запуска, один экземпляр, автозапуск, буфер обмена, время, запуск Xray так, чтобы он
//! не пережил приложение. Остальной код от ОС не зависит.

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

/// Отправить запрос уже запущенному экземпляру (одна строка JSON). false — его нет или он не ответил.
pub fn send(req: &serde_json::Value) -> bool {
    use std::io::Write;
    match connect() {
        Some(mut c) => writeln!(c, "{req}").and_then(|_| c.flush()).is_ok(),
        None => false,
    }
}
