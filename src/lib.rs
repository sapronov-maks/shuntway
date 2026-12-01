//! Логика Shuntway без интерфейса: модель, конфиг Xray, запуск, проверки, импорт, процессы, обновление, Windows;
//! движок (`engine`: всё, что идёт само) и команды консоли (`control`) — общие для окна и `shuntway-cli`.
//! Отдельной библиотекой — чтобы тесты шли без прав администратора. Сам exe запускается без прав и просит их у
//! Windows сам (`main`); ярлык программы (`--run`, `launch`) работает без прав.

// Первым и с macro_use: макросы t!/tf! видны во всех модулях ниже.
#[macro_use]
pub mod i18n;

pub mod app;
pub mod check;
pub mod control;
pub mod core;
pub mod countries;
pub mod dns;
pub mod engine;
pub mod firewall;
#[cfg(target_os = "linux")]
pub mod helper;
pub mod import;
#[cfg(windows)]
pub mod launch;
pub mod links;
pub mod model;
pub mod paths;
#[cfg(windows)]
pub mod procs;
#[cfg(target_os = "linux")]
#[path = "procs_linux.rs"]
pub mod procs;
pub mod selfupdate;
pub mod subscription;
pub mod updater;
/// Связь с системой: на Windows — `winsys`, на Linux — `linuxsys` (те же функции); код зовёт их как `sys::`.
#[cfg(windows)]
pub mod winsys;
#[cfg(windows)]
pub use winsys as sys;
#[cfg(target_os = "linux")]
pub mod linuxsys;
#[cfg(target_os = "linux")]
pub use linuxsys as sys;
pub mod xrayconf;
