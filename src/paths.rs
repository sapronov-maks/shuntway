//! Где что лежит. Настройки (в них ссылки на серверы — секреты) — %APPDATA%\Shuntway;
//! Xray и рабочие файлы — %LOCALAPPDATA%\Shuntway.

use std::path::PathBuf;

fn env_dir(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

pub fn settings_dir() -> PathBuf {
    env_dir("APPDATA").join("Shuntway")
}

pub fn settings_file() -> PathBuf {
    settings_dir().join("settings.json")
}

pub fn local_dir() -> PathBuf {
    env_dir("LOCALAPPDATA").join("Shuntway")
}

/// Папки версий Xray: core\<версия>\xray.exe.
pub fn core_dir() -> PathBuf {
    local_dir().join("core")
}

pub fn core_exe(version: &str) -> PathBuf {
    core_dir().join(version).join("xray.exe")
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

