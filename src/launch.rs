//! «Ярлык с прокси»: `shuntway.exe --run "<программа>"` — запуск программы сразу с прокси её порта Shuntway, без
//! перехвата. Работает без прав администратора (программа не должна их получить) и без окна Shuntway: проверяет, что
//! порт работает (нет — предлагает включить), что программа не открыта уже без прокси, запускает и завершается.
//! Всем программам — переменные окружения прокси (их наследуют и дочерние процессы); Electron/Chromium — ещё и флаги
//! командной строки (обычным программам их передавать нельзя: незнакомые параметры могут их сломать).

use crate::app::App;
use crate::model::{Launch, Program};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Похожа ли программа на Electron/Chromium — по файлам рядом с её exe. Только подсказка в окне: решает пользователь.
pub fn looks_chromium(exe: &Path) -> bool {
    let Some(dir) = exe.parent() else { return false };
    ["resources\\app.asar", "chrome_100_percent.pak", "resources.pak", "v8_context_snapshot.bin", "icudtl.dat"].iter().any(|f| dir.join(f).exists())
}

/// Годится ли файл для ярлыка: `.exe`, существует, не программа из Microsoft Store (её так не запустить).
pub fn check_exe(exe: &str) -> Result<(), String> {
    if exe.to_ascii_lowercase().contains("\\windowsapps\\") {
        return Err(t!(
            "Microsoft Store apps cannot be started with a proxy shortcut — use interception or the app's own proxy settings",
            "Программу из Microsoft Store так не запустить — используйте перехват или прокси в её собственных настройках",
        )
        .into());
    }
    if !exe.to_ascii_lowercase().ends_with(".exe") || !Path::new(exe).is_file() {
        return Err(t!("Select the app's .exe for the shortcut", "Для ярлыка выберите .exe программы").into());
    }
    Ok(())
}

/// Переменные окружения прокси: стандартные (curl, git, Python, Go, .NET), Node, gRPC, Java.
pub fn env_for(port: u16) -> Vec<(String, String)> {
    let proxy = format!("http://127.0.0.1:{port}");
    let local = "localhost,127.0.0.1,::1".to_string();
    let mut v: Vec<(String, String)> = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "GRPC_PROXY", "http_proxy", "https_proxy", "all_proxy", "grpc_proxy"]
        .iter()
        .map(|k| (k.to_string(), proxy.clone()))
        .collect();
    v.push(("NO_PROXY".into(), local.clone()));
    v.push(("no_proxy".into(), local));
    v.push(("NODE_USE_ENV_PROXY".into(), "1".into()));
    let java = format!(
        "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={port} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={port} -Dhttp.nonProxyHosts=localhost|127.0.0.1"
    );
    let java = match std::env::var("JAVA_TOOL_OPTIONS") {
        Ok(old) if !old.trim().is_empty() => format!("{old} {java}"),
        _ => java,
    };
    v.push(("JAVA_TOOL_OPTIONS".into(), java));
    v
}

/// Флаги Electron/Chromium: прокси, имена — только через прокси (без своего DNS), без QUIC, WebRTC — без UDP мимо
/// прокси.
pub fn chromium_args(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=http://127.0.0.1:{port}"),
        "--proxy-bypass-list=localhost;127.0.0.1;::1".into(),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE localhost , EXCLUDE 127.0.0.1".into(),
        "--disable-quic".into(),
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
    ]
}

/// Что запускать: сохранённый путь; программа обновилась в новую папку с номером версии (Discord `app-1.0.x`) —
/// тот же файл в соседних папках или в папке программы, самый свежий.
pub fn resolve_exe(p: &Program, l: &Launch) -> Option<PathBuf> {
    let exe = PathBuf::from(&l.exe);
    if exe.is_file() {
        return Some(exe);
    }
    let name = exe.file_name()?.to_os_string();
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(up) = exe.parent().and_then(Path::parent) {
        dirs.push(up.to_path_buf());
    }
    if !p.root.is_empty() {
        dirs.push(PathBuf::from(&p.root));
    }
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for d in dirs {
        let mut stack = vec![(d, 0)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let path = e.path();
                if path.is_dir() && depth < 2 {
                    stack.push((path, depth + 1));
                } else if path.file_name() == Some(name.as_os_str()) {
                    let t = e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
                    if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                        best = Some((t, path));
                    }
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

fn port_open(port: u16) -> bool {
    std::net::TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_millis(300)).is_ok()
}

fn wait_port(port: u16, secs: u64) -> bool {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    while std::time::Instant::now() < until {
        if port_open(port) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// Окно сообщения. `ask` — «Да/Нет», вернёт true на «Да».
fn message(text: &str, ask: bool, bad: bool) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO};
    let t: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let c: Vec<u16> = "Shuntway".encode_utf16().chain([0]).collect();
    let style = if ask { MB_YESNO | MB_ICONQUESTION } else if bad { MB_OK | MB_ICONERROR } else { MB_OK | MB_ICONINFORMATION };
    unsafe { MessageBoxW(None, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), style) == IDYES }
}

/// Запуски через ярлык: программа (путь в нижнем регистре) → номер процесса. По нему «уже открыта» отличается от
/// «уже открыта нашим ярлыком» (тогда просто запускаем — программа покажет своё окно).
fn launched_file() -> PathBuf {
    crate::paths::run_dir().join("launched.json")
}

fn launched() -> std::collections::BTreeMap<String, u32> {
    std::fs::read(launched_file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// `--run "<программа>"`.
pub fn run(name: &str) {
    let s = App::load().s;
    let Some((p, l)) = s.programs.iter().find(|p| p.name.eq_ignore_ascii_case(name.trim())).and_then(|p| Some((p, p.launch.as_ref()?))) else {
        message(
            &tf!(
                "Shuntway has no app \"{name}\" with a proxy shortcut. Recreate the shortcut: Shuntway → Apps → right click → \"Recreate shortcut\".",
                "В Shuntway нет программы «{name}» с ярлыком. Пересоздайте ярлык: Shuntway → Программы → правый клик → «Пересоздать ярлык».",
            ),
            false,
            true,
        );
        return;
    };
    let Some(exe) = resolve_exe(p, l) else {
        message(&tf!("\"{}\" not found: {}. Choose it again in Shuntway → Apps.", "«{}» не найдена: {}. Выберите её заново в Shuntway → Программы.", p.name, l.exe), false, true);
        return;
    };
    // Порт программы не работает — без Shuntway программа пошла бы напрямую: не запускаем молча.
    if !port_open(l.port) {
        let running = std::fs::OpenOptions::new().read(true).write(true).open(crate::winsys::PIPE);
        let (ask, secs) = match running {
            Ok(_) => (tf!("Shuntway is off — without it \"{}\" would go direct. Turn Shuntway on and start \"{}\"?", "Shuntway выключена — без неё «{}» пошла бы напрямую. Включить Shuntway и запустить «{}»?", p.name, p.name), 20),
            Err(_) => (tf!("Shuntway is not running — without it \"{}\" would go direct. Start Shuntway and \"{}\"?", "Shuntway не запущена — без неё «{}» пошла бы напрямую. Запустить Shuntway и «{}»?", p.name, p.name), 60),
        };
        if !message(&ask, true, false) {
            return;
        }
        match std::fs::OpenOptions::new().read(true).write(true).open(crate::winsys::PIPE) {
            Ok(mut pipe) => {
                use std::io::Write;
                let _ = writeln!(pipe, "{}", serde_json::json!({ "cmd": "enable" }));
            }
            Err(_) => {
                // Сама попросит права у Windows и включится сразу (`--enable`).
                if let Ok(me) = std::env::current_exe() {
                    let _ = std::process::Command::new(me).args(["--tray", "--enable"]).spawn();
                }
            }
        }
        if !wait_port(l.port, secs) {
            message(&tf!("Port {} of \"{}\" did not open — see Shuntway → Settings → Log.", "Порт {} программы «{}» не открылся — см. Shuntway → Настройки → Журнал.", l.port, p.name), false, true);
            return;
        }
    }
    // Уже открыта не нашим ярлыком — новый запуск только покажет её окно, а прокси не применится.
    let key = exe.to_string_lossy().to_ascii_lowercase();
    let procs = crate::procs::snapshot();
    let open: Vec<u32> = procs.iter().filter(|x| x.exe.to_ascii_lowercase() == key).map(|x| x.pid).collect();
    let ours = launched().get(&key).is_some_and(|pid| open.contains(pid));
    if !open.is_empty() && !ours {
        message(
            &tf!(
                "\"{}\" is already open without the proxy. Close it (also in the tray) and start the shortcut again.",
                "«{}» уже открыта без прокси. Закройте её (и в трее тоже) и запустите ярлык снова.",
                p.name
            ),
            false,
            false,
        );
        return;
    }
    let mut cmd = std::process::Command::new(&exe);
    cmd.envs(env_for(l.port));
    if l.chromium {
        cmd.args(chromium_args(l.port));
    }
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    match cmd.spawn() {
        Ok(child) => {
            if !ours {
                let mut m = launched();
                m.retain(|_, pid| procs.iter().any(|x| x.pid == *pid));
                m.insert(key, child.id());
                let _ = std::fs::create_dir_all(crate::paths::run_dir());
                let _ = std::fs::write(launched_file(), serde_json::to_vec(&m).unwrap_or_default());
            }
        }
        Err(e) => {
            message(&tf!("\"{}\" did not start: {e}", "«{}» не запустилась: {e}", p.name), false, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_and_flags() {
        let e = env_for(28100);
        let get = |k: &str| e.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
        assert_eq!(get("HTTPS_PROXY").as_deref(), Some("http://127.0.0.1:28100"));
        assert_eq!(get("https_proxy").as_deref(), Some("http://127.0.0.1:28100"));
        assert_eq!(get("NO_PROXY").as_deref(), Some("localhost,127.0.0.1,::1"));
        assert_eq!(get("NODE_USE_ENV_PROXY").as_deref(), Some("1"));
        assert!(get("JAVA_TOOL_OPTIONS").unwrap().contains("-Dhttps.proxyPort=28100"));
        let a = chromium_args(28100);
        assert!(a.contains(&"--proxy-server=http://127.0.0.1:28100".to_string()));
        assert!(a.iter().any(|x| x == "--disable-quic"));
    }

    #[test]
    fn store_apps_and_non_exe_rejected() {
        assert!(check_exe(r"C:\Program Files\WindowsApps\Telegram_7.3\Telegram.exe").is_err());
        assert!(check_exe(r"C:\nowhere\x.txt").is_err());
        let me = std::env::current_exe().unwrap();
        assert!(check_exe(&me.to_string_lossy()).is_ok());
    }

    #[test]
    fn exe_found_after_update_in_new_version_folder() {
        let base = std::env::temp_dir().join(format!("shw-launch-{}", std::process::id()));
        let old = base.join("app-1.0.1").join("Disc.exe");
        let new = base.join("app-1.0.2").join("Disc.exe");
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::write(&new, b"x").unwrap();
        let p = Program { name: "Disc".into(), ..Default::default() };
        let l = Launch { exe: old.to_string_lossy().into(), ..Default::default() };
        assert_eq!(resolve_exe(&p, &l), Some(new));
        let _ = std::fs::remove_dir_all(&base);
    }
}
