//! `shuntway-cli`: управление запущенной Shuntway из консоли (и по SSH). Сама ничего не делает: передаёт команду
//! Shuntway по каналу `\\.\pipe\Shuntway` (в Linux — сокет) и печатает ответ. Права администратора не нужны:
//! команду выполняет Shuntway, а принимает её канал только от своей учётной записи этого компьютера (сервер Linux —
//! только от root: `sudo shuntway-cli …`).
//!
//! В Linux она же — сам сервер без окна: `shuntway-cli daemon` (`daemon.rs`).
//!
//! Файлы (`export`, `import`) читает и пишет консоль, с правами пользователя; Shuntway получает и отдаёт только
//! содержимое.

use serde_json::{json, Value};
use shuntway::app::App;
use shuntway::{t, tf};
use std::io::{BufRead, BufReader, Write};
use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod daemon;

fn not_running() -> String {
    t!("Shuntway is not running (start it, then repeat the command)", "Shuntway не запущена (запустите её и повторите команду)").to_string()
}

#[cfg(windows)]
fn open() -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new().read(true).write(true).open(shuntway::sys::PIPE).map_err(|_| not_running())
}

#[cfg(target_os = "linux")]
fn open() -> Result<std::os::unix::net::UnixStream, String> {
    shuntway::sys::connect().map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => t!("the Shuntway server takes commands from root only: sudo shuntway-cli …", "сервер Shuntway принимает команды только от root: sudo shuntway-cli …").to_string(),
        _ => not_running(),
    })
}

/// Ответ Shuntway на команду.
fn ask(args: &[String]) -> Result<Value, String> {
    let mut pipe = open()?;
    writeln!(pipe, "{}", json!({ "cmd": "cli", "args": args })).map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(pipe).read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|_| t!("Shuntway did not answer (an older version?)", "Shuntway не ответила (старая версия?)").to_string())
}

fn main() -> ExitCode {
    shuntway::i18n::set(App::saved_language());
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let json_out = args.iter().any(|a| a == "--json");
    args.retain(|a| a != "--json");
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        args = vec!["help".into()];
    }
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("daemon") {
        return daemon::run();
    }
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("unblock") {
        return unblock();
    }
    // Системный помощник окна (`helper.rs`): так его запускает окно через pkexec.
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("helper") {
        return shuntway::helper::serve();
    }
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("helper-proto") {
        return shuntway::helper::print_proto();
    }
    #[cfg(target_os = "linux")]
    if args.first().map(String::as_str) == Some("helper-install") {
        return shuntway::helper::install_self();
    }
    match run(args) {
        Ok((text, data)) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({ "ok": true, "text": text, "data": data })).unwrap_or_default());
            } else if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            if json_out {
                println!("{}", serde_json::to_string_pretty(&json!({ "ok": false, "text": e })).unwrap_or_default());
            } else {
                eprintln!("{e}");
            }
            ExitCode::FAILURE
        }
    }
}

/// `shuntway-cli unblock` (Linux, root): запасной выход — снять постоянную защиту, даже если Shuntway не запущена
/// или не отвечает (как `shuntway.exe --unblock` в Windows).
#[cfg(target_os = "linux")]
fn unblock() -> ExitCode {
    // Запущена — пусть снимет сама (и запомнит в настройках).
    if let Ok(r) = ask(&["leak".into(), "off".into()]) {
        if r["ok"] == true {
            println!("{}", r["text"].as_str().unwrap_or_default());
            return ExitCode::SUCCESS;
        }
    }
    match shuntway::firewall::disable() {
        Ok(()) => {
            App::load().sync_firewall();
            println!("{}", t!("Permanent leak protection removed: internet is now direct.", "Постоянная защита от утечек снята: интернет работает напрямую."));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{}", tf!("Failed to remove permanent protection: {e}", "Не удалось снять постоянную защиту: {e}"));
            ExitCode::FAILURE
        }
    }
}

/// Команда → (текст, данные). `export` / `import` — с файлом здесь.
fn run(args: Vec<String>) -> Result<(String, Value), String> {
    let file = |i: usize| args.get(i).cloned().ok_or_else(|| t!("file missing", "не указан файл").to_string());
    let req = match args.first().map(String::as_str) {
        // Справка — без Shuntway (и когда она не запущена).
        None | Some("help") => return Ok((shuntway::control::help(), Value::Null)),
        Some("export") => vec!["export".to_string()],
        Some("import") => {
            let f = file(1)?;
            let text = std::fs::read_to_string(&f).map_err(|e| format!("{f}: {e}"))?;
            // Канал принимает до 1 МБ за раз.
            if text.len() > 900_000 {
                return Err(tf!("{f}: file is too large for import", "{f}: файл слишком большой для загрузки"));
            }
            vec!["import".into(), "--settings".into(), text]
        }
        _ => args.clone(),
    };
    let r = ask(&req)?;
    let text = r["text"].as_str().unwrap_or_default().to_string();
    if r["ok"] != true {
        return Err(text);
    }
    if args.first().map(String::as_str) == Some("export") {
        let f = file(1)?;
        let body = serde_json::to_string_pretty(&r["data"]).map_err(|e| e.to_string())?;
        // В копии пароли: в Linux — только владельцу.
        #[cfg(windows)]
        std::fs::write(&f, body).map_err(|e| format!("{f}: {e}"))?;
        #[cfg(target_os = "linux")]
        shuntway::sys::write_private(std::path::Path::new(&f), body.as_bytes()).map_err(|e| format!("{f}: {e}"))?;
        return Ok((tf!("Settings saved: {f} (proxy passwords in plain text)", "Настройки сохранены: {f} (пароли прокси — открытым текстом)"), Value::Null));
    }
    Ok((text, r["data"].clone()))
}
