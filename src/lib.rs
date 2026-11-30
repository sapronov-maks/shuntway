//! Логика Shuntway без интерфейса: модель, конфиг Xray, запуск, проверки, импорт, процессы, обновление, Windows.
//! Отдельной библиотекой — чтобы тесты шли без прав администратора (у основного exe манифест с правами).

// Первым и с macro_use: макросы t!/tf! видны во всех модулях ниже.
#[macro_use]
pub mod i18n;

pub mod app;
pub mod check;
pub mod core;
pub mod countries;
pub mod firewall;
pub mod import;
pub mod links;
pub mod model;
pub mod paths;
pub mod procs;
pub mod selfupdate;
pub mod updater;
pub mod winsys;
pub mod xrayconf;
