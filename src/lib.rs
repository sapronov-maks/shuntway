//! Логика Shuntway без интерфейса: модель, конфиг Xray, запуск, проверки, импорт, процессы, обновление, Windows.
//! Отдельной библиотекой — чтобы тесты шли без прав администратора. Сам exe запускается без прав и просит их у
//! Windows сам (`main`); ярлык программы (`--run`, `launch`) работает без прав.

// Первым и с macro_use: макросы t!/tf! видны во всех модулях ниже.
#[macro_use]
pub mod i18n;

pub mod app;
pub mod check;
pub mod core;
pub mod countries;
pub mod dns;
pub mod firewall;
pub mod import;
pub mod launch;
pub mod links;
pub mod model;
pub mod paths;
pub mod procs;
pub mod selfupdate;
pub mod subscription;
pub mod updater;
pub mod winsys;
pub mod xrayconf;
