//! Где что лежит. Настройки (в них ссылки на серверы — секреты) — %APPDATA%\Shuntway;
//! Xray и рабочие файлы — %LOCALAPPDATA%\Shuntway. В Linux — свои папки (`linuxsys::config_dir`, `data_dir`).

use std::path::PathBuf;

/// Имя исполняемого файла Xray.
#[cfg(windows)]
pub const XRAY_EXE: &str = "xray.exe";
#[cfg(target_os = "linux")]
pub use crate::sys::XRAY_EXE;

#[cfg(windows)]
fn env_dir(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

#[cfg(windows)]
pub fn settings_dir() -> PathBuf {
    env_dir("APPDATA").join("Shuntway")
}

#[cfg(target_os = "linux")]
pub fn settings_dir() -> PathBuf {
    crate::sys::config_dir()
}

pub fn settings_file() -> PathBuf {
    settings_dir().join("settings.json")
}

#[cfg(windows)]
pub fn local_dir() -> PathBuf {
    env_dir("LOCALAPPDATA").join("Shuntway")
}

#[cfg(target_os = "linux")]
pub fn local_dir() -> PathBuf {
    crate::sys::data_dir()
}

/// Папки версий Xray: core\<версия>\xray.exe. Windows: у установленной копии — в папке установки (Program Files:
/// пишет только администратор), у переносной (запущена не оттуда) — в %LOCALAPPDATA%.
pub fn core_dir() -> PathBuf {
    #[cfg(windows)]
    if crate::sys::running_installed() {
        if let Some(d) = crate::sys::install_dir() {
            return d.join("core");
        }
    }
    local_dir().join("core")
}

pub fn core_exe(version: &str) -> PathBuf {
    core_dir().join(version).join(XRAY_EXE)
}

pub fn run_dir() -> PathBuf {
    local_dir().join("run")
}

pub fn config_file() -> PathBuf {
    run_dir().join("config.json")
}

pub fn rules_file() -> PathBuf {
    run_dir().join("rules.json")
}
