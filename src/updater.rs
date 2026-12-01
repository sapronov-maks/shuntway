//! Xray — всегда последняя версия: GitHub releases → Xray-windows-64.zip (Linux — Xray-linux-64.zip) + .dgst (SHA-256) →
//! папка core\<версия>\ → `run -test` с текущими настройками → переключение. Храним 2 последние для отката.

use crate::paths;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

const API: &str = "https://api.github.com/repos/XTLS/Xray-core/releases/latest";
#[cfg(windows)]
const ASSET: &str = "Xray-windows-64.zip";
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const ASSET: &str = "Xray-linux-64.zip";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ASSET: &str = "Xray-linux-arm64-v8a.zip";
const AGENT: &str = "Shuntway";
const MAX_ZIP: u64 = 100 * 1024 * 1024;

pub struct Release {
    /// «26.11.8» (без «v»).
    pub version: String,
    zip_url: String,
    dgst_url: String,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(60)).user_agent(AGENT).build()
}

pub fn latest() -> Result<Release, String> {
    release_at(API)
}

/// Выпуск Xray этой версии («26.11.9»).
#[cfg(target_os = "linux")]
pub fn release(version: &str) -> Result<Release, String> {
    if !version.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(tf!("bad Xray version: {version}", "неверная версия Xray: {version}"));
    }
    release_at(&format!("https://api.github.com/repos/XTLS/Xray-core/releases/tags/v{version}"))
}

fn release_at(api: &str) -> Result<Release, String> {
    let v: serde_json::Value = agent().get(api).call().map_err(|e| format!("GitHub: {e}"))?.into_json().map_err(|e| format!("GitHub: {e}"))?;
    let tag = v["tag_name"].as_str().ok_or(t!("GitHub: missing tag_name", "GitHub: нет tag_name"))?;
    let find = |name: &str| {
        v["assets"].as_array().into_iter().flatten().find(|a| a["name"] == name).and_then(|a| a["browser_download_url"].as_str()).map(str::to_string)
    };
    Ok(Release {
        version: tag.trim_start_matches('v').to_string(),
        zip_url: find(ASSET).ok_or_else(|| tf!("release has no {ASSET}", "в выпуске нет {ASSET}"))?,
        dgst_url: find(&format!("{ASSET}.dgst")).ok_or(t!("release has no .dgst", "в выпуске нет .dgst"))?,
    })
}

/// Сравнение версий «26.10.31» < «26.11.8».
pub fn newer(a: &str, b: &str) -> bool {
    let p = |s: &str| s.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    p(a) > p(b)
}

/// SHA-256 из файла .dgst (строка «SHA2-256= <hex>» или «SHA256 (file) = <hex>»).
pub fn dgst_sha256(text: &str) -> Option<String> {
    // Только SHA2-256 (в .dgst бывают ещё SHA3-256 и SHA2-512).
    text.lines()
        .find(|l| {
            let u = l.trim_start().to_ascii_uppercase();
            u.starts_with("SHA2-256") || u.starts_with("SHA256")
        })
        .and_then(|l| l.rsplit(['=', ' ']).find(|s| s.len() == 64))
        .map(|s| s.trim().to_ascii_lowercase())
}

/// Скачивает, проверяет хеш, распаковывает в core\<версия>\. Возвращает путь к xray.exe.
pub fn install(r: &Release) -> Result<PathBuf, String> {
    install_to(r, &paths::core_dir())
}

/// Как `install`, в папку версий `core` (в Linux помощник ставит Xray для перехвата в системную).
pub fn install_to(r: &Release, core: &std::path::Path) -> Result<PathBuf, String> {
    // Два нажатия «Проверить обновления» подряд не должны распаковывать в одну папку одновременно.
    static INSTALL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = INSTALL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = core.join(&r.version);
    let exe = dir.join(paths::XRAY_EXE);
    if exe.is_file() {
        return Ok(exe);
    }
    let a = agent();
    let dgst = a.get(&r.dgst_url).call().map_err(|e| tf!("downloading .dgst: {e}", "скачивание .dgst: {e}"))?.into_string().map_err(|e| e.to_string())?;
    let want = dgst_sha256(&dgst).ok_or(t!("no SHA-256 in .dgst", "в .dgst нет SHA-256"))?;
    let mut zip = Vec::new();
    a.get(&r.zip_url).call().map_err(|e| tf!("downloading Xray: {e}", "скачивание Xray: {e}"))?.into_reader().take(MAX_ZIP).read_to_end(&mut zip).map_err(|e| e.to_string())?;
    let got = format!("{:x}", Sha256::digest(&zip));
    if got != want {
        return Err(tf!("hash mismatch: expected {want}, got {got}", "хеш не совпал: ждали {want}, получили {got}"));
    }
    let tmp = core.join(format!("{}.part", r.version));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip)).map_err(|e| tf!("archive: {e}", "архив: {e}"))?;
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).map_err(|e| e.to_string())?;
        // Берём только нужное; гео-базы не используем.
        let Some(name) = f.enclosed_name().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())) else { continue };
        if !(name.eq_ignore_ascii_case(paths::XRAY_EXE) || name.eq_ignore_ascii_case("wintun.dll") || name.starts_with("LICENSE")) {
            continue;
        }
        let mut out = std::fs::File::create(tmp.join(&name)).map_err(|e| e.to_string())?;
        std::io::copy(&mut f, &mut out).map_err(|e| e.to_string())?;
    }
    if !tmp.join(paths::XRAY_EXE).is_file() {
        return Err(tf!("{} not found in archive", "в архиве нет {}", paths::XRAY_EXE));
    }
    #[cfg(target_os = "linux")]
    crate::sys::make_executable(&tmp.join(paths::XRAY_EXE))?;
    std::fs::rename(&tmp, &dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(exe)
}

/// Установленные версии, новые первыми.
pub fn installed() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(paths::core_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join(paths::XRAY_EXE).is_file())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| !n.ends_with(".part"))
        .collect();
    v.sort_by(|a, b| if newer(a, b) { std::cmp::Ordering::Less } else if newer(b, a) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal });
    v
}

/// Оставляет текущую и одну предыдущую версию.
pub fn prune(current: &str) {
    let all = installed();
    let keep: Vec<&String> = all.iter().filter(|v| v.as_str() == current).chain(all.iter().filter(|v| v.as_str() != current).take(1)).collect();
    for v in &all {
        if !keep.contains(&v) {
            let _ = std::fs::remove_dir_all(paths::core_dir().join(v));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(newer("26.11.8", "26.10.31"));
        assert!(!newer("26.10.31", "26.10.31"));
        assert!(newer("26.10.31", "26.1.23"));
    }

    #[test]
    fn dgst() {
        let h = "a".repeat(64);
        assert_eq!(dgst_sha256(&format!("MD5= x\nSHA2-256= {h}\n")), Some(h.clone()));
        assert_eq!(dgst_sha256(&format!("SHA256 (Xray-windows-64.zip) = {}", h.to_uppercase())), Some(h));
    }
}
