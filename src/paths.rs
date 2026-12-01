//! Где что лежит. Настройки (в них ссылки на серверы — секреты): Windows — %APPDATA%\Shuntway, Linux —
//! ~/.config/shuntway. Xray и рабочие файлы: Windows — %LOCALAPPDATA%\Shuntway, Linux — ~/.local/share/shuntway.

use std::path::PathBuf;

#[cfg(windows)]
fn env_dir(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

/// Папка XDG (`$XDG_CONFIG_HOME` и т. п.; по спецификации — только абсолютный путь), иначе `~/<запасная>`.
#[cfg(not(windows))]
fn xdg_dir(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(fallback)))
        .unwrap_or_else(std::env::temp_dir)
}

#[cfg(windows)]
pub fn settings_dir() -> PathBuf {
    env_dir("APPDATA").join("Shuntway")
}

#[cfg(not(windows))]
pub fn settings_dir() -> PathBuf {
    xdg_dir("XDG_CONFIG_HOME", ".config").join("shuntway")
}

pub fn settings_file() -> PathBuf {
    settings_dir().join("settings.json")
}

#[cfg(windows)]
pub fn local_dir() -> PathBuf {
    env_dir("LOCALAPPDATA").join("Shuntway")
}

#[cfg(not(windows))]
pub fn local_dir() -> PathBuf {
    xdg_dir("XDG_DATA_HOME", ".local/share").join("shuntway")
}

/// Папки версий Xray: core/<версия>/xray(.exe).
pub fn core_dir() -> PathBuf {
    local_dir().join("core")
}

pub fn core_exe(version: &str) -> PathBuf {
    core_dir().join(version).join(crate::sys::XRAY_EXE)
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

