//! Обновление самой Shuntway — только по кнопке: последний выпуск GitHub → `shuntway.exe` → проверка SHA-256 →
//! замена exe на месте (запущенный exe Windows переименовать даёт, перезаписать — нет) → перезапуск.
//! Хеш — из поля `digest` выпуска (GitHub считает его сам) или из файла `shuntway.exe.sha256` рядом; без хеша не ставим.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

const API: &str = "https://api.github.com/repos/sapronov-maks/shuntway/releases/latest";
const ASSET: &str = "shuntway.exe";
const MAX_EXE: u64 = 100 * 1024 * 1024;

/// Версия этой сборки (из Cargo.toml).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Debug)]
pub struct Release {
    /// «0.2.0» (без «v»).
    pub version: String,
    exe_url: String,
    sha256: Option<String>,
    sha_url: Option<String>,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).user_agent("Shuntway").build()
}

pub fn latest() -> Result<Release, String> {
    let v: serde_json::Value = agent().get(API).call().map_err(|e| format!("GitHub: {e}"))?.into_json().map_err(|e| format!("GitHub: {e}"))?;
    parse_release(&v)
}

fn parse_release(v: &serde_json::Value) -> Result<Release, String> {
    let tag = v["tag_name"].as_str().ok_or(t!("GitHub: missing tag_name", "GitHub: нет tag_name"))?;
    let asset = |name: &str| v["assets"].as_array().into_iter().flatten().find(|a| a["name"] == name).cloned();
    let exe = asset(ASSET).ok_or(t!("release has no shuntway.exe", "в выпуске нет shuntway.exe"))?;
    let exe_url = exe["browser_download_url"].as_str().ok_or(t!("release has no shuntway.exe", "в выпуске нет shuntway.exe"))?.to_string();
    let sha256 = exe["digest"].as_str().and_then(|d| d.strip_prefix("sha256:")).filter(|h| is_hex64(h)).map(|h| h.to_ascii_lowercase());
    let sha_url = asset(&format!("{ASSET}.sha256")).and_then(|a| a["browser_download_url"].as_str().map(str::to_string));
    if sha256.is_none() && sha_url.is_none() {
        return Err(t!("release has no checksum for shuntway.exe", "в выпуске нет контрольной суммы shuntway.exe").into());
    }
    Ok(Release { version: tag.trim_start_matches('v').to_string(), exe_url, sha256, sha_url })
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Первое 64-значное шестнадцатеричное слово файла `.sha256` (формат `sha256sum`: «<hex>  shuntway.exe»).
fn sha_from_text(text: &str) -> Option<String> {
    text.split(|c: char| c.is_whitespace() || c == '=' || c == ':').find(|w| is_hex64(w)).map(|w| w.to_ascii_lowercase())
}

/// Выпуск новее этой сборки.
pub fn is_newer(r: &Release) -> bool {
    crate::updater::newer(&r.version, VERSION)
}

fn old_path(exe: &Path) -> PathBuf {
    exe.with_extension("exe.old")
}

/// Скачать, проверить хеш и поставить вместо `exe` (путь запущенного exe — запомненный при старте: после
/// переименования Windows может отдавать уже новое имя). После успеха остаётся перезапустить новую версию.
/// Сбой на любом шаге — прежний exe на месте.
pub fn install(r: &Release, exe: &Path) -> Result<(), String> {
    let a = agent();
    let want = match &r.sha256 {
        Some(h) => h.clone(),
        None => {
            let url = r.sha_url.as_deref().unwrap_or_default();
            let text = a.get(url).call().map_err(|e| tf!("downloading checksum: {e}", "скачивание контрольной суммы: {e}"))?.into_string().map_err(|e| e.to_string())?;
            sha_from_text(&text).ok_or(t!("no SHA-256 in shuntway.exe.sha256", "в shuntway.exe.sha256 нет SHA-256"))?
        }
    };
    let mut bytes = Vec::new();
    a.get(&r.exe_url)
        .call()
        .map_err(|e| tf!("downloading Shuntway: {e}", "скачивание Shuntway: {e}"))?
        .into_reader()
        .take(MAX_EXE)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    let got = format!("{:x}", Sha256::digest(&bytes));
    if got != want {
        return Err(tf!("hash mismatch: expected {want}, got {got}", "хеш не совпал: ждали {want}, получили {got}"));
    }
    if bytes.get(..2) != Some(b"MZ") {
        return Err(t!("downloaded file is not a Windows program", "скачанный файл — не программа Windows").into());
    }
    // Рядом с exe (тот же диск — переименование мгновенное и атомарное).
    let new = exe.with_extension("exe.new");
    std::fs::write(&new, &bytes).map_err(|e| format!("{}: {e}", new.display()))?;
    let old = old_path(exe);
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(exe, &old) {
        let _ = std::fs::remove_file(&new);
        return Err(format!("{}: {e}", exe.display()));
    }
    if let Err(e) = std::fs::rename(&new, exe) {
        // Вернуть как было.
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&new);
        return Err(format!("{}: {e}", exe.display()));
    }
    Ok(())
}

/// Остаток прошлого обновления (`shuntway.exe.old`) — удалить при запуске новой версии.
pub fn cleanup(exe: &Path) {
    let _ = std::fs::remove_file(old_path(exe));
    let _ = std::fs::remove_file(exe.with_extension("exe.new"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_with_digest_or_sha_file() {
        let h = "ab".repeat(32);
        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [
            { "name": "shuntway.exe", "browser_download_url": "https://example.org/s.exe", "digest": format!("sha256:{h}") }
        ]});
        let r = parse_release(&v).unwrap();
        assert_eq!((r.version.as_str(), r.sha256.as_deref()), ("0.2.0", Some(h.as_str())));

        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [
            { "name": "shuntway.exe", "browser_download_url": "https://example.org/s.exe" },
            { "name": "shuntway.exe.sha256", "browser_download_url": "https://example.org/s.sha256" }
        ]});
        assert!(parse_release(&v).unwrap().sha_url.is_some());

        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [{ "name": "shuntway.exe", "browser_download_url": "x" }] });
        assert!(parse_release(&v).is_err(), "без хеша не ставим");
    }

    #[test]
    fn sha_file_formats() {
        let h = "0f".repeat(32);
        assert_eq!(sha_from_text(&format!("{h}  shuntway.exe\n")), Some(h.clone()));
        assert_eq!(sha_from_text(&format!("SHA256 (shuntway.exe) = {}", h.to_uppercase())), Some(h.clone()));
        assert_eq!(sha_from_text("nothing here"), None);
    }
}
