//! Обновление самой Shuntway — только по кнопке: последний выпуск GitHub → `shuntway.exe` (Windows) или
//! `shuntway-x86_64.AppImage` (Linux, окно из AppImage) → проверка SHA-256 → замена файла на месте (запущенный файл
//! переименовать можно, перезаписать — нет) → перезапуск. Хеш — из поля `digest` выпуска (GitHub считает его сам) или
//! из файла `<имя>.sha256` рядом; без хеша не ставим. Linux-сервер (`shuntway-cli`) обновляют вручную.

use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

const API: &str = "https://api.github.com/repos/sapronov-maks/shuntway/releases/latest";
#[cfg(windows)]
const ASSET: &str = "shuntway.exe";
#[cfg(target_os = "linux")]
const ASSET: &str = "shuntway-x86_64.AppImage";
/// Первые байты программы этой системы: PE у Windows, ELF у Linux (AppImage — тоже ELF).
#[cfg(windows)]
const MAGIC: &[u8] = b"MZ";
#[cfg(target_os = "linux")]
const MAGIC: &[u8] = b"\x7fELF";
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

/// Последний выпуск для этой системы. `None` — в выпуске нет файла для неё (выпуск без Linux-сборки или она ещё
/// собирается — GitHub Actions выкладывает её через несколько минут): обновления нет, это не ошибка.
pub fn latest() -> Result<Option<Release>, String> {
    // Только отладочная сборка, для проверки обновления целиком на подставном выпуске. В выпуске этой строки нет.
    #[cfg(debug_assertions)]
    let api = std::env::var("SHUNTWAY_TEST_UPDATE_API").unwrap_or_else(|_| API.to_string());
    #[cfg(not(debug_assertions))]
    let api = API.to_string();
    let v: serde_json::Value = agent().get(&api).call().map_err(|e| format!("GitHub: {e}"))?.into_json().map_err(|e| format!("GitHub: {e}"))?;
    if !has_asset(&v) {
        return Ok(None);
    }
    parse_release(&v).map(Some)
}

fn has_asset(v: &serde_json::Value) -> bool {
    v["assets"].as_array().into_iter().flatten().any(|a| a["name"] == ASSET)
}

fn parse_release(v: &serde_json::Value) -> Result<Release, String> {
    let tag = v["tag_name"].as_str().ok_or(t!("GitHub: missing tag_name", "GitHub: нет tag_name"))?;
    let asset = |name: &str| v["assets"].as_array().into_iter().flatten().find(|a| a["name"] == name).cloned();
    let exe = asset(ASSET).ok_or_else(|| tf!("release has no {ASSET}", "в выпуске нет {ASSET}"))?;
    let exe_url = exe["browser_download_url"].as_str().ok_or_else(|| tf!("release has no {ASSET}", "в выпуске нет {ASSET}"))?.to_string();
    let sha256 = exe["digest"].as_str().and_then(|d| d.strip_prefix("sha256:")).filter(|h| is_hex64(h)).map(|h| h.to_ascii_lowercase());
    let sha_url = asset(&format!("{ASSET}.sha256")).and_then(|a| a["browser_download_url"].as_str().map(str::to_string));
    if sha256.is_none() && sha_url.is_none() {
        return Err(tf!("release has no checksum for {ASSET}", "в выпуске нет контрольной суммы {ASSET}"));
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

/// Умеет ли эта сборка обновляться сама: Windows — да; Linux — только окно, запущенное из AppImage (`$APPIMAGE` —
/// путь к самому файлу); сервер и сборка из исходников — нет.
pub fn supported() -> bool {
    cfg!(windows) || (cfg!(feature = "gui") && std::env::var_os("APPIMAGE").is_some_and(|p| !p.is_empty()))
}

/// Выпуск новее этой сборки.
pub fn is_newer(r: &Release) -> bool {
    crate::updater::newer(&r.version, VERSION)
}

/// Рядом с файлом: `<имя>.old` / `<имя>.new` (тот же диск — переименование мгновенное и атомарное).
fn beside(exe: &Path, ext: &str) -> PathBuf {
    let mut s = exe.as_os_str().to_os_string();
    s.push(ext);
    PathBuf::from(s)
}

fn old_path(exe: &Path) -> PathBuf {
    beside(exe, ".old")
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
            sha_from_text(&text).ok_or_else(|| tf!("no SHA-256 in {ASSET}.sha256", "в {ASSET}.sha256 нет SHA-256"))?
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
    if bytes.get(..MAGIC.len()) != Some(MAGIC) {
        return Err(t!("downloaded file is not a program for this system", "скачанный файл — не программа для этой системы").into());
    }
    let new = beside(exe, ".new");
    std::fs::write(&new, &bytes).map_err(|e| format!("{}: {e}", new.display()))?;
    // Linux: AppImage должен быть исполняемым, как прежний.
    #[cfg(target_os = "linux")]
    crate::sys::make_executable(&new)?;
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
    let _ = std::fs::remove_file(beside(exe, ".new"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_with_digest_or_sha_file() {
        let h = "ab".repeat(32);
        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [
            { "name": ASSET, "browser_download_url": "https://example.org/s.exe", "digest": format!("sha256:{h}") }
        ]});
        let r = parse_release(&v).unwrap();
        assert_eq!((r.version.as_str(), r.sha256.as_deref()), ("0.2.0", Some(h.as_str())));

        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [
            { "name": ASSET, "browser_download_url": "https://example.org/s.exe" },
            { "name": format!("{ASSET}.sha256"), "browser_download_url": "https://example.org/s.sha256" }
        ]});
        assert!(parse_release(&v).unwrap().sha_url.is_some());

        let v = serde_json::json!({ "tag_name": "v0.2.0", "assets": [{ "name": ASSET, "browser_download_url": "x" }] });
        assert!(parse_release(&v).is_err(), "без хеша не ставим");
    }

    #[test]
    fn sha_file_formats() {
        let h = "0f".repeat(32);
        assert_eq!(sha_from_text(&format!("{h}  shuntway.exe\n")), Some(h.clone()));
        assert_eq!(sha_from_text(&format!("SHA256 (shuntway.exe) = {}", h.to_uppercase())), Some(h.clone()));
        assert_eq!(sha_from_text("nothing here"), None);
    }

    /// Отдать `body` на первый же запрос (простой HTTP), адрес — `http://127.0.0.1:<порт>/`.
    fn serve_once(body: Vec<u8>) -> String {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(&body);
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    #[test]
    fn install_replaces_file_and_checks_hash() {
        let dir = std::env::temp_dir().join(format!("sw-selfupdate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(ASSET);
        std::fs::write(&exe, b"old version").unwrap();
        let mut new = MAGIC.to_vec();
        new.extend_from_slice(b" new version");
        let h = format!("{:x}", Sha256::digest(&new));
        // Хеш не совпал — файл на месте, ничего не заменено.
        let v = serde_json::json!({ "tag_name": "v9.9.9", "assets": [{ "name": ASSET, "browser_download_url": serve_once(new.clone()), "digest": format!("sha256:{}", "0".repeat(64)) }] });
        assert!(install(&parse_release(&v).unwrap(), &exe).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"old version");
        // Не программа этой системы — тоже нет.
        let junk = b"not a program".to_vec();
        let hj = format!("{:x}", Sha256::digest(&junk));
        let v = serde_json::json!({ "tag_name": "v9.9.9", "assets": [{ "name": ASSET, "browser_download_url": serve_once(junk), "digest": format!("sha256:{hj}") }] });
        assert!(install(&parse_release(&v).unwrap(), &exe).is_err());
        // Всё верно — новый файл на месте, прежний рядом (`.old`), остатки убирает `cleanup`.
        let v = serde_json::json!({ "tag_name": "v9.9.9", "assets": [{ "name": ASSET, "browser_download_url": serve_once(new.clone()), "digest": format!("sha256:{h}") }] });
        install(&parse_release(&v).unwrap(), &exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), new);
        assert!(old_path(&exe).exists());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o111 != 0, "исполняемый");
        }
        cleanup(&exe);
        assert!(!old_path(&exe).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

}
