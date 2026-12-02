//! Системный помощник окна в Linux: то, что требует root (временная и постоянная защита, перенаправление DNS,
//! маршруты сайтов, Xray с правами на сеть), окно делает через него. Пароль администратора — один раз, при установке
//! помощника (только с согласия пользователя в окне Shuntway): файл `/usr/local/libexec/shuntway-helper` (это
//! `shuntway-cli`) и правило polkit, разрешающее **только поставившему его пользователю** запускать **только его** без
//! пароля. Помощник переставляется, только когда меняется он сам (`PROTO`), а не при каждом обновлении Shuntway.
//! Дальше окно запускает его само (`pkexec`), он живёт, пока живо окно: окно закрылось
//! или упало — канал закрыт, помощник выходит, временная защита исчезает.
//!
//! Команды узкие, правила помощник строит сам: защита — по её виду, порт DNS — только порт самой Shuntway (своя
//! группа процессов), маршрут — только в адаптер Shuntway, Xray — только официальный выпуск с GitHub (сверка суммы),
//! в системную папку, куда пользователь писать не может. Так помощник без пароля не даёт программам пользователя
//! ни правил на выбор, ни прав на сеть для своих файлов.
//!
//! Протокол — по строке JSON: запрос `{"op": …}` → ответ `{"ok", "text", …}`.

use crate::firewall::Guard;
use crate::sys;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

/// Где стоит помощник (его путь записан в правиле polkit).
pub const PATH: &str = "/usr/local/libexec/shuntway-helper";
const POLICY: &str = "/usr/share/polkit-1/actions/org.shuntway.helper.policy";
/// Без пароля — только поставившему помощник пользователю: правило polkit (новые версии polkit, JavaScript) и
/// `.pkla` (polkit 0.105 — Ubuntu 22.04, Mint 21, Debian 11).
const RULES: &str = "/etc/polkit-1/rules.d/49-shuntway.rules";
const PKLA: &str = "/etc/polkit-1/localauthority/50-local.d/49-shuntway.pkla";
/// Версия помощника: что он умеет и как поставлен. Меняется — помощник переставляется (с паролем); новая версия
/// Shuntway с тем же помощником пароль не спрашивает.
pub const PROTO: u32 = 2;
/// Xray для перехвата: системная папка (root, 755), версии — как у окна.
const XRAY_DIR: &str = "/usr/local/lib/shuntway/xray";

const POLICY_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Shuntway</vendor>
  <action id="org.shuntway.helper">
    <description>Shuntway: interception and leak protection</description>
    <message>Shuntway needs administrator rights for interception and leak protection</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/libexec/shuntway-helper</annotate>
  </action>
</policyconfig>
"#;

// ── Окно: установить, запустить, спросить

struct Conn {
    child: Child,
    stdin: ChildStdin,
    out: BufReader<ChildStdout>,
}

static CONN: Mutex<Option<Conn>> = Mutex::new(None);
/// Последний порт DNS Shuntway: помощник получает его вместе с защитой (он мог запуститься позже).
static DNS_PORT: Mutex<u16> = Mutex::new(0);

/// `shuntway-cli` рядом с окном (в AppImage — внутри него): из него ставится помощник.
fn bundled() -> Option<PathBuf> {
    let p = std::env::current_exe().ok()?.parent()?.join("shuntway-cli");
    p.is_file().then_some(p)
}

/// Версия поставленного помощника (`shuntway-helper helper-proto`, без прав). Нет его или старый, не знающий этой
/// команды, — 0.
fn installed_proto() -> u32 {
    if !Path::new(PATH).is_file() || !Path::new(POLICY).is_file() {
        return 0;
    }
    Command::new(PATH)
        .arg("helper-proto")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

/// Стоит ли помощник, с которым эта Shuntway умеет работать (запоминается: спрашивать файл при каждом запросе
/// незачем).
pub fn ready() -> bool {
    static READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if READY.load(std::sync::atomic::Ordering::Relaxed) {
        return true;
    }
    let ok = installed_proto() >= PROTO;
    READY.store(ok, std::sync::atomic::Ordering::Relaxed);
    ok
}

/// Помощник есть, но старый (Shuntway обновилась и умеет больше) — тогда окно говорит «обновить», а не «установить».
pub fn outdated() -> bool {
    Path::new(PATH).is_file() && installed_proto() < PROTO
}

/// Помощника нет — перехват и защита не включаются. Ставит его только окно, с согласия пользователя (`install`):
/// фоновые действия (запуск при входе, переключения из консоли) пароль не спрашивают.
pub fn need_text() -> String {
    t!(
        "Interception needs the Shuntway system helper: open Shuntway and press «On» — it asks for the administrator password once",
        "Для перехвата нужен системный помощник Shuntway: откройте Shuntway и нажмите «Включить» — пароль администратора спросят один раз",
    )
    .into()
}

/// Поставить помощник (окно — после согласия пользователя). Системный запрос пароля показывает короткую команду:
/// копия помощника во временной папке и `helper-install` — она сама ставит себя, правило polkit и права.
pub fn install() -> Result<(), String> {
    let bundled = bundled().ok_or(t!("shuntway-cli is missing next to Shuntway", "рядом с Shuntway нет shuntway-cli"))?;
    let pk = sys::find_tool("pkexec").ok_or(t!("pkexec not found: install polkit", "нет pkexec: установите polkit"))?;
    // Из AppImage root читать не может — копия в своей временной папке (только этому пользователю).
    let dir = std::env::temp_dir().join(format!("shuntway-setup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = dir.join("shuntway-helper");
    let r = std::fs::copy(&bundled, &tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))
        .and_then(|_| sys::make_executable(&tmp))
        .and_then(|_| Command::new(pk).arg(&tmp).arg("helper-install").stdin(Stdio::null()).output().map_err(|e| format!("pkexec: {e}")));
    let _ = std::fs::remove_dir_all(&dir);
    let out = r?;
    match out.status.code() {
        Some(0) => {
            *CONN.lock().unwrap_or_else(|e| e.into_inner()) = None;
            Ok(())
        }
        // 126 — окно пароля закрыли, 127 — не разрешено или нет агента polkit.
        Some(126) | Some(127) => Err(t!(
            "Password not entered — interception is not turned on. Press «On» again when ready",
            "Пароль не введён — перехват не включён. Нажмите «Включить» ещё раз, когда будете готовы",
        )
        .into()),
        _ => Err(tf!("the helper was not installed: {}", "помощник не установился: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}

/// Запустить помощник (без пароля — правило polkit). Не поставлен — ошибка с подсказкой: ставит его только окно.
fn connect() -> Result<Conn, String> {
    if !ready() {
        return Err(need_text());
    }
    let pk = sys::find_tool("pkexec").ok_or(t!("pkexec not found: install polkit", "нет pkexec: установите polkit"))?;
    let mut child = Command::new(pk).args([PATH, "helper"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("pkexec: {e}"))?;
    let stdin = child.stdin.take().ok_or("pkexec: no stdin")?;
    let mut out = BufReader::new(child.stdout.take().ok_or("pkexec: no stdout")?);
    let mut line = String::new();
    let hello = out.read_line(&mut line).is_ok() && serde_json::from_str::<Value>(&line).is_ok_and(|v| v["ok"] == true);
    if !hello {
        let _ = child.kill();
        let _ = child.wait();
        return Err(t!(
            "the system helper did not start: polkit did not allow it (another user? reinstall: shuntway --remove-helper, then «On»)",
            "системный помощник не запустился: polkit не разрешил (другой пользователь? переустановить: shuntway --remove-helper, затем «Включить»)",
        )
        .into());
    }
    Ok(Conn { child, stdin, out })
}

/// Запрос помощнику. `start` — запустить, если ещё не запущен (снять то, чего нет, — незачем).
fn call(req: Value, start: bool) -> Result<Option<Value>, String> {
    let mut c = CONN.lock().unwrap_or_else(|e| e.into_inner());
    if c.as_mut().is_some_and(|x| !matches!(x.child.try_wait(), Ok(None))) {
        *c = None;
    }
    if c.is_none() {
        if !start {
            return Ok(None);
        }
        *c = Some(connect()?);
    }
    let x = c.as_mut().ok_or("helper")?;
    let gone = || -> String { t!("the administrator helper has exited", "помощник администратора завершился").into() };
    if writeln!(x.stdin, "{req}").and_then(|_| x.stdin.flush()).is_err() {
        *c = None;
        return Err(gone());
    }
    let mut line = String::new();
    if x.out.read_line(&mut line).unwrap_or(0) == 0 {
        *c = None;
        return Err(gone());
    }
    let v: Value = serde_json::from_str(&line).map_err(|_| gone())?;
    if v["ok"] == true { Ok(Some(v)) } else { Err(v["text"].as_str().unwrap_or("").to_string()) }
}

fn guard_name(g: Guard) -> &'static str {
    match g {
        Guard::Off => "off",
        Guard::Dns => "dns",
        Guard::Full => "full",
    }
}

/// Временная защита (вместе с портом DNS Shuntway). Снять — только если помощник запущен.
pub fn temp(guard: Guard, block_doh: bool) -> Result<(), String> {
    let port = *DNS_PORT.lock().unwrap_or_else(|e| e.into_inner());
    call(json!({ "op": "temp", "guard": guard_name(guard), "block_doh": block_doh, "dns_port": port }), guard != Guard::Off).map(|_| ())
}

/// Порт DNS Shuntway: запомнить; помощник запущен — передать (защита переставится).
pub fn dns_port(port: u16) -> Result<(), String> {
    let old = std::mem::replace(&mut *DNS_PORT.lock().unwrap_or_else(|e| e.into_inner()), port);
    if old == port {
        return Ok(());
    }
    call(json!({ "op": "dns_port", "port": port }), false).map(|_| ())
}

/// Маршрут сайта в адаптер Shuntway.
pub fn route(ip: std::net::IpAddr, bits: u8, add: bool) -> Result<(), String> {
    call(json!({ "op": "route", "ip": ip.to_string(), "bits": bits, "add": add }), add).map(|_| ())
}

/// Постоянная защита: включить / снять.
pub fn leak(on: bool) -> Result<(), String> {
    call(json!({ "op": "leak", "on": on }), true).map(|_| ())
}

/// Xray этой версии с правами на сеть (ставит помощник из официального выпуска) — путь к нему.
pub fn xray(version: &str) -> Result<PathBuf, String> {
    let ready = Path::new(XRAY_DIR).join(version).join(sys::XRAY_EXE);
    if sys::net_rights(&ready) {
        return Ok(ready);
    }
    let v = call(json!({ "op": "xray", "version": version }), true)?.unwrap_or_default();
    v["path"].as_str().map(PathBuf::from).ok_or_else(|| t!("the helper did not install Xray", "помощник не поставил Xray").into())
}

/// Убрать помощник из системы (`shuntway --remove-helper`). Постоянная защита (если стоит) остаётся — её снимают
/// в окне или `--unblock`.
pub fn remove() -> Result<String, String> {
    if !Path::new(PATH).exists() && !Path::new(POLICY).exists() {
        return Ok(t!("The helper is not installed", "Помощник не установлен").into());
    }
    call(json!({ "op": "remove" }), true)?;
    *CONN.lock().unwrap_or_else(|e| e.into_inner()) = None;
    Ok(t!("The helper is removed: next time interception will ask for the password again", "Помощник удалён: в следующий раз перехват снова спросит пароль").into())
}

// ── Помощник (root)

/// Пользователь, запустивший pkexec (`PKEXEC_UID` ставит сам pkexec — подделать его нельзя): имя и группа.
fn pkexec_user() -> Result<(u32, u32, String), String> {
    let uid: u32 = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse().ok()).ok_or("PKEXEC_UID")?;
    // SAFETY: getpwuid — указатель на статическую запись или NULL; поля читаются сразу.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return Err(tf!("unknown user {uid}", "неизвестный пользователь {uid}"));
        }
        let name = std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().to_string();
        Ok((uid, (*pw).pw_gid, name))
    }
}

/// Имя пользователя — только из «безопасных» символов: оно попадает в правило polkit.
fn safe_user(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `shuntway-helper helper-proto`: версия помощника (без прав) — окно решает, переставлять ли его.
pub fn print_proto() -> std::process::ExitCode {
    println!("{PROTO}");
    std::process::ExitCode::SUCCESS
}

/// `<копия>/shuntway-helper helper-install` (через pkexec, с паролем): поставить себя в `PATH`, описание действия
/// polkit и правило «без пароля — только этому пользователю». Xray, поставленный раньше, — только ему же.
pub fn install_self() -> std::process::ExitCode {
    match install_self_inner() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn install_self_inner() -> Result<(), String> {
    if !sys::is_root() {
        return Err(t!("installing the helper needs root (via pkexec)", "установка помощника — только от root (через pkexec)").into());
    }
    let (_uid, gid, user) = pkexec_user()?;
    if !safe_user(&user) {
        return Err(tf!("unsupported user name: {user}", "неподдерживаемое имя пользователя: {user}"));
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let write = |path: &str, text: &str, mode: u32| -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let p = Path::new(path);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let tmp = p.with_extension("new");
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))
    };
    // Сам помощник: новая копия рядом и переименование — запущенный старый (если есть) не ломается.
    {
        use std::os::unix::fs::PermissionsExt;
        let dst = Path::new(PATH);
        std::fs::create_dir_all(dst.parent().unwrap_or(Path::new("/"))).map_err(|e| e.to_string())?;
        let tmp = dst.with_extension("new");
        std::fs::copy(&me, &tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::os::unix::fs::chown(&tmp, Some(0), Some(0)).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    write(POLICY, POLICY_XML, 0o644)?;
    write(
        RULES,
        &format!(
            "// Shuntway system helper: no password only for user {user}, in an active local session.\n\
             polkit.addRule(function(action, subject) {{\n\
             \x20   if (action.id == \"org.shuntway.helper\" && subject.user == \"{user}\" && subject.active && subject.local) {{\n\
             \x20       return polkit.Result.YES;\n\
             \x20   }}\n\
             }});\n"
        ),
        0o644,
    )?;
    write(PKLA, &format!("[Shuntway helper]\nIdentity=unix-user:{user}\nAction=org.shuntway.helper\nResultAny=no\nResultInactive=no\nResultActive=yes\n"), 0o644)?;
    // Xray с правами на сеть — только этому пользователю (и root): папки версий — root:<его группа> 0750.
    restrict_xray(gid);
    Ok(())
}

/// Папки Xray — root:`gid`, 0750: запустить Xray с правами на сеть может только поставивший помощник пользователь.
fn restrict_xray(gid: u32) {
    use std::os::unix::fs::PermissionsExt;
    let dir = Path::new(XRAY_DIR);
    let _ = std::fs::set_permissions(dir.parent().unwrap_or(dir), std::fs::Permissions::from_mode(0o755));
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755));
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let _ = std::os::unix::fs::chown(e.path(), Some(0), Some(gid));
        let _ = std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o750));
    }
}

/// `shuntway-helper helper`: команды окна по строке, пока канал открыт. Только root (через pkexec).
pub fn serve() -> std::process::ExitCode {
    if !sys::is_root() {
        eprintln!("{}", t!("the helper runs as root only (via pkexec)", "помощник работает только от root (через pkexec)"));
        return std::process::ExitCode::FAILURE;
    }
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{}", json!({ "ok": true, "version": crate::selfupdate::VERSION }));
    let _ = out.flush();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(req) => match handle(&req) {
                Ok(v) => v,
                Err(e) => json!({ "ok": false, "text": e }),
            },
            Err(e) => json!({ "ok": false, "text": tf!("invalid request: {e}", "неверный запрос: {e}") }),
        };
        let _ = writeln!(out, "{answer}");
        let _ = out.flush();
    }
    // Канал закрыт (окно закрылось или упало): своя временная защита снимается вместе с этим процессом.
    let _ = crate::firewall::set_temp(Guard::Off, &[], false);
    std::process::ExitCode::SUCCESS
}

/// Правила защиты пропускают «программы» Shuntway: в Linux это метка Xray и группа процессов окна (помощник — в
/// ней же, его запустило окно). Пути здесь не нужны — только то, что они есть.
fn own_apps() -> Vec<String> {
    vec!["xray".into(), "shuntway".into()]
}

fn ok() -> Value {
    json!({ "ok": true })
}

fn handle(req: &Value) -> Result<Value, String> {
    match req["op"].as_str().unwrap_or("") {
        "temp" => {
            let guard = match req["guard"].as_str() {
                Some("off") => Guard::Off,
                Some("dns") => Guard::Dns,
                Some("full") => Guard::Full,
                _ => return Err("guard".into()),
            };
            // Снять — без условий (DNS Shuntway к этому времени уже мог остановиться: порт не проверить).
            let port = if guard == Guard::Off { 0 } else { req["dns_port"].as_u64().unwrap_or(0) as u16 };
            check_dns_port(port)?;
            crate::firewall::set_dns_port(port)?;
            crate::firewall::set_temp(guard, &own_apps(), req["block_doh"] == true)?;
            Ok(ok())
        }
        "dns_port" => {
            let port = req["port"].as_u64().unwrap_or(0) as u16;
            check_dns_port(port)?;
            crate::firewall::set_dns_port(port)?;
            Ok(ok())
        }
        "route" => {
            let ip: std::net::IpAddr = req["ip"].as_str().and_then(|s| s.parse().ok()).ok_or("ip")?;
            let bits = req["bits"].as_u64().unwrap_or(99) as u8;
            if bits > if ip.is_ipv6() { 128 } else { 32 } {
                return Err("bits".into());
            }
            sys::route(crate::xrayconf::TUN_NAME, ip, bits, req["add"] == true)?;
            Ok(ok())
        }
        "leak" => {
            if req["on"] == true {
                crate::firewall::enable(&own_apps())?;
            } else {
                crate::firewall::disable()?;
            }
            Ok(ok())
        }
        "xray" => {
            let version = req["version"].as_str().ok_or("version")?;
            let path = install_xray(version)?;
            Ok(json!({ "ok": true, "path": path }))
        }
        "remove" => {
            let _ = std::fs::remove_file(RULES);
            let _ = std::fs::remove_file(PKLA);
            let _ = std::fs::remove_file(POLICY);
            let _ = std::fs::remove_dir_all(Path::new(XRAY_DIR).parent().unwrap_or(Path::new(XRAY_DIR)));
            let _ = std::fs::remove_file(PATH);
            Ok(ok())
        }
        op => Err(tf!("unknown command \"{op}\"", "неизвестная команда «{op}»")),
    }
}

/// Порт DNS — только порт самой Shuntway: его слушает процесс той же группы процессов, что и помощник (окно). Иначе
/// любая программа пользователя завернула бы DNS всей системы к себе.
fn check_dns_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Ok(());
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    match sys::port_pid(port) {
        Some(pid) if std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default() == own && !own.is_empty() => Ok(()),
        _ => Err(tf!("port {port} is not Shuntway's DNS", "порт {port} — не DNS Shuntway")),
    }
}

/// Xray из официального выпуска (сумма из выпуска — `updater`) в системную папку, права на сеть (`setcap`), старые
/// версии — кроме двух последних — убрать.
fn install_xray(version: &str) -> Result<PathBuf, String> {
    let dir = Path::new(XRAY_DIR);
    let exe = dir.join(version).join(sys::XRAY_EXE);
    if !exe.is_file() {
        let rel = crate::updater::release(version)?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        crate::updater::install_to(&rel, dir)?;
    }
    // Только пользователю, запустившему помощник: папки версий — root:<его группа> 0750.
    restrict_xray(pkexec_user()?.1);
    let setcap = sys::find_tool("setcap").ok_or(t!(
        "setcap not found: install libcap2-bin (Debian, Ubuntu, Mint) or libcap",
        "нет setcap: установите libcap2-bin (Debian, Ubuntu, Mint) или libcap",
    ))?;
    let out = Command::new(setcap).arg("cap_net_admin,cap_net_raw+ep").arg(&exe).output().map_err(|e| format!("setcap: {e}"))?;
    if !out.status.success() {
        return Err(format!("setcap: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    // Две последние версии (текущая и прежняя — для отката).
    let mut versions: Vec<String> = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().to_string()).filter(|n| !n.ends_with(".part")).collect();
    versions.sort_by(|a, b| if crate::updater::newer(a, b) { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater });
    for old in versions.iter().skip(2).filter(|v| v.as_str() != version) {
        let _ = std::fs::remove_dir_all(dir.join(old));
    }
    Ok(exe)
}
