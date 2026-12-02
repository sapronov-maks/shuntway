//! Запуск Xray: свой процесс в Job Object (умирает вместе с приложением; в Linux — `sys::spawn_tied`), журнал —
//! в кольцевой буфер, правила на лету — `xray api adrules` целым списком.

use crate::model::Settings;
use crate::paths;
use crate::xrayconf::{self, Caps};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::thread::JoinHandle;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "linux")]
use crate::sys::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const LOG_LINES: usize = 500;
/// «Отлавливать подключения»: сколько последних соединений держать (в памяти, не на диске).
pub const CONN_LINES: usize = 50;

/// Соединение из журнала Xray: время, откуда (тег входа), куда (адрес:порт), через что (тег выхода).
#[derive(Clone, Debug, PartialEq)]
pub struct Conn {
    pub time: String,
    pub inbound: String,
    pub dest: String,
    pub outbound: String,
}

static CONNS: Mutex<VecDeque<Conn>> = Mutex::new(VecDeque::new());

/// Последние соединения, старые первыми.
pub fn conns() -> Vec<Conn> {
    CONNS.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned().collect()
}

pub fn conns_clear() {
    CONNS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// «from tcp:127.0.0.1:57706 accepted tcp:example.org:443 [port-18299 -> nlx]» (без времени Xray). `>>` — правило не
/// нашлось, выход по умолчанию. Служебный DNS (входы и выходы DNS Shuntway) — не соединения пользователя: пропуск.
fn parse_conn(line: &str) -> Option<Conn> {
    let rest = line.strip_prefix("from ")?;
    let (_, rest) = rest.split_once(" accepted ")?;
    let (dest, rest) = rest.split_once(" [")?;
    let tags = rest.split(']').next()?;
    let (inb, outb) = tags.split_once(" -> ").or_else(|| tags.split_once(" >> "))?;
    let dest = dest.split_once(':').filter(|(n, _)| *n == "tcp" || *n == "udp").map_or(dest, |(_, d)| d);
    let dns = |t: &str| t.starts_with("dns-") || t == crate::xrayconf::DNS_OUT || t == crate::xrayconf::DNS_SW || t == "api";
    if dns(inb) || dns(outb) {
        return None;
    }
    Some(Conn { time: clock(), inbound: inb.trim().into(), dest: dest.into(), outbound: outb.trim().into() })
}

#[derive(Clone, Default)]
pub struct Log(Arc<Mutex<VecDeque<String>>>);

impl Log {
    pub fn push(&self, line: impl Into<String>) {
        let mut q = self.0.lock().unwrap();
        if q.len() >= LOG_LINES {
            q.pop_front();
        }
        q.push_back(format!("{}  {}", clock(), line.into()));
    }

    pub fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    pub fn tail(&self, n: usize) -> Vec<String> {
        let q = self.0.lock().unwrap();
        q.iter().rev().take(n).cloned().collect()
    }
}

#[cfg(target_os = "linux")]
pub use crate::sys::clock;
/// Время ЧЧ:ММ:СС по местному времени Windows.
#[cfg(windows)]
pub fn clock() -> String {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

pub struct Core {
    child: Option<Child>,
    job: Option<Job>,
    pub log: Log,
    pub exe: Option<PathBuf>,
    /// Номер запуска: по нему конец вывода старого процесса не принимается за падение нового.
    run_id: u64,
    /// Последние строки вывода текущего процесса Xray (stdout и stderr) — причина, если он остановится.
    tail: Arc<Mutex<VecDeque<String>>>,
    /// Вызывается из фонового потока (номер запуска, причина), когда процесс Xray завершился. Без опроса: конец
    /// его вывода будит поток чтения сам. Своя остановка (`stop`) сначала забывает процесс — `is_current` даст false.
    pub on_exit: Option<fn(u64, String)>,
}

impl Core {
    pub fn new(log: Log) -> Self {
        Core { child: None, job: None, log, exe: None, run_id: 0, tail: Arc::default(), on_exit: None }
    }

    /// Этот запуск — текущий и мы его не останавливали (значит, Xray завершился сам).
    pub fn is_current(&self, run_id: u64) -> bool {
        self.child.is_some() && self.run_id == run_id
    }

    /// Процесс завершился сам: забыть его (без «Xray остановлен» в журнале). kill — на случай, если вывод
    /// оборвался при живом процессе: иначе wait под блокировкой App ждал бы вечно.
    pub fn forget(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.job = None;
    }

    /// Номер процесса Xray (для проверки, что изменения шли без перезапуска).
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    pub fn running(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// Пишет конфиг и запускает Xray. Прежний процесс останавливается. Конфиг проверяет вызывающий
    /// (`App::restart` / `App::commit`, `run -test` до остановки) — здесь второй раз не проверяем.
    pub fn start(&mut self, exe: &Path, s: &Settings, caps: Caps, busy: &[u16]) -> Result<(), String> {
        self.stop();
        let cfg = paths::config_file();
        write_json(&cfg, &xrayconf::full_config(s, caps, busy))?;
        let mut child = spawn(
            Command::new(exe)
                .args(["run", "-c"])
                .arg(&cfg)
                .current_dir(exe.parent().unwrap_or(Path::new(".")))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .creation_flags(CREATE_NO_WINDOW),
        )
        .map_err(|e| tf!("failed to start Xray: {e}", "не запустился Xray: {e}"))?;
        let job = Job::new().and_then(|j| j.assign(&child).map(|_| j));
        if let Err(e) = &job {
            self.log.push(tf!("Job Object: {e} — Xray may outlive the app", "Job Object: {e} — Xray может пережить приложение"));
        }
        // Журнал читается непрерывно: иначе канал вывода переполнится и Xray встанет.
        // Конец stdout = процесс завершился: так узнаём о падении без опроса.
        self.run_id += 1;
        let run_id = self.run_id;
        self.tail = Arc::default();
        // stderr (паники Go) читается своим потоком; поток stdout в конце дожидается его — причина полная.
        let err_thread = child.stderr.take().map(|s| read_output(Box::new(s), self.log.clone(), self.tail.clone()));
        if let Some(out) = child.stdout.take() {
            let (log, tail, on_exit) = (self.log.clone(), self.tail.clone(), self.on_exit);
            std::thread::spawn(move || {
                let _ = read_output(Box::new(out), log, tail.clone()).join();
                if let Some(t) = err_thread {
                    let _ = t.join();
                }
                if let Some(f) = on_exit {
                    f(run_id, reason(&tail));
                }
            });
        }
        self.child = Some(child);
        self.job = job.ok();
        self.exe = Some(exe.to_path_buf());
        // Дать Xray поднять входы; если упал сразу — сказать почему.
        std::thread::sleep(std::time::Duration::from_millis(400));
        if !self.running() {
            // Забываем сразу: конец его вывода не должен считаться падением и вызывать перезапуск.
            self.forget();
            return Err(tf!("Xray stopped immediately after start: {}", "Xray остановился сразу после запуска: {}", reason(&self.tail)));
        }
        let tun = if s.needs_tun() { t!(", TUN", ", перехват") } else { "" };
        self.log.push(tf!("Xray started: mode \"{}\", ports {}{}", "Xray запущен: режим «{}», портов {}{}", s.mode.title(), s.ports.len() - busy.len().min(s.ports.len()), tun));
        Ok(())
    }

    pub fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
            self.log.push(t!("Xray stopped", "Xray остановлен"));
        }
        self.job = None;
    }

    /// Применить новый конфиг к работающему Xray без перезапуска: только разница — выходы и порты (добавить,
    /// заменить, убрать) и все правила. Порядок такой, чтобы правила ни на миг не ссылались на то, чего нет:
    /// новые выходы и порты → правила → убрать ненужное. Перехват, DNS и прочее должны совпадать (это решает
    /// вызывающий, `App::apply_now`). Ошибка — вызывающий перезапускает Xray целиком.
    pub fn apply_live(&self, api_port: u16, cur: &serde_json::Value, next: &serde_json::Value) -> Result<(), String> {
        use serde_json::{json, Value};
        let by_tag = |v: &Value| -> std::collections::BTreeMap<String, Value> {
            v.as_array().into_iter().flatten().filter_map(|x| Some((x["tag"].as_str()?.to_string(), x.clone()))).collect()
        };
        let (old_out, new_out) = (by_tag(&cur["outbounds"]), by_tag(&next["outbounds"]));
        let (old_in, new_in) = (by_tag(&cur["inbounds"]), by_tag(&next["inbounds"]));
        // Изменился — сначала убрать прежний (тег занят), потом добавить новый.
        let changed = |old: &std::collections::BTreeMap<String, Value>, new: &std::collections::BTreeMap<String, Value>| -> (Vec<String>, Vec<Value>) {
            let mut remove = Vec::new();
            let mut add = Vec::new();
            for (tag, v) in new {
                match old.get(tag) {
                    Some(o) if o == v => {}
                    Some(_) => {
                        remove.push(tag.clone());
                        add.push(v.clone());
                    }
                    None => add.push(v.clone()),
                }
            }
            (remove, add)
        };
        let (out_replace, out_add) = changed(&old_out, &new_out);
        let (in_replace, in_add) = changed(&old_in, &new_in);
        if !out_replace.is_empty() {
            self.api(api_port, "rmo", &out_replace, None)?;
        }
        if !out_add.is_empty() {
            self.api(api_port, "ado", &[], Some(&json!({ "outbounds": out_add })))?;
        }
        if !in_replace.is_empty() {
            self.api(api_port, "rmi", &in_replace, None)?;
        }
        if !in_add.is_empty() {
            self.api(api_port, "adi", &[], Some(&json!({ "inbounds": in_add })))?;
            // Xray открывает новый порт не мгновенно: ждём (до 2 с), чтобы программа не получила отказ.
            for i in &in_add {
                let (Some(port), Some(listen)) = (i["port"].as_u64(), i["listen"].as_str()) else { continue };
                let host = if listen == "0.0.0.0" { "127.0.0.1" } else { listen };
                let Ok(addr) = format!("{host}:{port}").parse::<std::net::SocketAddr>() else { continue };
                let t0 = std::time::Instant::now();
                while t0.elapsed() < std::time::Duration::from_secs(2)
                    && std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_err()
                {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
        if cur["routing"] != next["routing"] || !out_add.is_empty() || !in_add.is_empty() {
            self.api(api_port, "adrules", &[], Some(&json!({ "routing": next["routing"] })))?;
        }
        let out_gone: Vec<String> = old_out.keys().filter(|t| !new_out.contains_key(*t)).cloned().collect();
        let in_gone: Vec<String> = old_in.keys().filter(|t| !new_in.contains_key(*t)).cloned().collect();
        if !out_gone.is_empty() {
            self.api(api_port, "rmo", &out_gone, None)?;
        }
        if !in_gone.is_empty() {
            self.api(api_port, "rmi", &in_gone, None)?;
        }
        Ok(())
    }

    /// `xray api <cmd>`: теги — аргументами, данные — файлом JSON.
    fn api(&self, api_port: u16, cmd: &str, tags: &[String], data: Option<&serde_json::Value>) -> Result<(), String> {
        let exe = self.exe.as_ref().ok_or(t!("Xray is not running", "Xray не запущен"))?;
        let server = format!("--server=127.0.0.1:{api_port}");
        let mut args: Vec<&str> = vec!["api", cmd, &server];
        args.extend(tags.iter().map(String::as_str));
        let file = match data {
            Some(v) => {
                let f = paths::run_dir().join(format!("api-{cmd}.json"));
                write_json(&f, v)?;
                Some(f)
            }
            None => None,
        };
        let out = run(exe, &args, file.as_deref());
        if let Some(f) = &file {
            let _ = std::fs::remove_file(f);
        }
        let out = out?;
        if !out.0 {
            return Err(tf!("Xray did not accept the change ({cmd}): {}", "Xray не принял изменение ({cmd}): {}", out.1.trim()));
        }
        Ok(())
    }

    /// Заменяет все правила в работающем Xray без перезапуска.
    pub fn apply_rules(&self, s: &Settings, busy: &[u16]) -> Result<(), String> {
        let exe = self.exe.as_ref().ok_or(t!("Xray is not running", "Xray не запущен"))?;
        let f = paths::rules_file();
        write_json(&f, &xrayconf::rules_file(s, busy))?;
        let out = run(exe, &["api", "adrules", &format!("--server=127.0.0.1:{}", s.api_port)], Some(&f))?;
        if !out.0 {
            return Err(tf!("rules rejected: {}", "правила не приняты: {}", out.1.trim()));
        }
        Ok(())
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Читает вывод Xray до конца (конец = процесс завершился) в журнал и в `tail`. Строки — побайтно, с заменой
/// неверных байтов: из-за одного не-UTF-8 байта чтение не должно оборваться при живом Xray.
fn read_output(stream: Box<dyn std::io::Read + Send>, log: Log, tail: Arc<Mutex<VecDeque<String>>>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut r = BufReader::new(stream);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match r.read_until(b'\n', &mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                // Ошибка чтения при живом процессе почти невозможна; если всё же — дальше читать нечего.
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            let line = strip_xray_time(String::from_utf8_lossy(&buf).trim());
            // Журнал соединений (только при «Отлавливать подключения») — в свой короткий список, не в журнал.
            // У его строк время Xray без «[уровня]»: «2026/12/02 20:52:48.328950 from …».
            let line = match line.split_once(" from ") {
                Some((ts, rest)) if ts.len() < 30 && ts.starts_with("20") && ts.as_bytes().get(4) == Some(&b'/') => format!("from {rest}"),
                _ => line,
            };
            if line.starts_with("from ") && line.contains(" accepted ") {
                if let Some(c) = parse_conn(&line) {
                    let mut q = CONNS.lock().unwrap_or_else(|e| e.into_inner());
                    if q.len() >= CONN_LINES {
                        q.pop_front();
                    }
                    q.push_back(c);
                }
                continue;
            }
            // Заставка Xray при запуске — не события: в журнал не пишем.
            let banner = line.is_empty()
                || line.starts_with("Xray ")
                || line.starts_with("A unified platform")
                || line.contains("infra/conf/serial: Reading config")
                || (line.contains("core: Xray") && line.ends_with("started"))
                // Linux: правило «сама Shuntway — напрямую» ищет процесс соединения; чужие процессы (root, другие
                // пользователи) Xray не видит — это не ошибка, а шум на каждое соединение.
                || line.contains("Unables to find local process name");
            if !banner {
                let mut t = tail.lock().unwrap_or_else(|e| e.into_inner());
                if t.len() >= 3 {
                    t.pop_front();
                }
                t.push_back(line.chars().take(200).collect());
                drop(t);
                log.push(line);
            }
        }
    })
}

/// Причина остановки — последние строки вывода этого процесса Xray.
fn reason(tail: &Arc<Mutex<VecDeque<String>>>) -> String {
    let t = tail.lock().unwrap_or_else(|e| e.into_inner());
    if t.is_empty() { t!("Xray gave no output (killed externally?)", "Xray ничего не сообщил (завершён извне?)").into() } else { t.iter().cloned().collect::<Vec<_>>().join(" | ") }
}

fn strip_xray_time(line: &str) -> String {
    // «2026/11/07 14:00:07.042551 [Warning] ...» → «[Warning] ...»
    match line.find(" [") {
        Some(i) if line.starts_with("20") && i < 30 => line[i + 1..].to_string(),
        _ => line.to_string(),
    }
}

pub fn write_json(path: &Path, v: &serde_json::Value) -> Result<(), String> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let tmp = path.with_extension("tmp");
    #[cfg(windows)]
    std::fs::write(&tmp, serde_json::to_vec_pretty(v).unwrap()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    // В Linux файлы общей папки видны всем пользователям: настройки и конфиг Xray (в них ключи) — только владельцу.
    #[cfg(target_os = "linux")]
    crate::sys::write_private(&tmp, &serde_json::to_vec_pretty(v).unwrap()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Запуск xray.exe с аргументами (+ файл в конце). Возвращает (успех, вывод).
fn run(exe: &Path, args: &[&str], file: Option<&Path>) -> Result<(bool, String), String> {
    let mut c = Command::new(exe);
    c.args(args).creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null());
    if let Some(f) = file {
        c.arg(f);
    }
    let out = c.output().map_err(|e| format!("Xray: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    Ok((out.status.success(), text))
}

/// `xray run -test`: конфиг понятен этой версии.
pub fn test_config(exe: &Path, cfg: &Path) -> Result<(), String> {
    let (_, text) = run(exe, &["run", "-test", "-c"], Some(cfg))?;
    if text.contains("Configuration OK") {
        Ok(())
    } else {
        let msg = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
        Err(tf!("Xray rejected settings: {msg}", "Xray не принял настройки: {msg}"))
    }
}

/// Версия xray.exe («26.10.31»).
pub fn exe_version(exe: &Path) -> Option<String> {
    let (_, text) = run(exe, &["version"], None).ok()?;
    text.split_whitespace().nth(1).map(str::to_string)
}

/// Проверка VLESS / HTTPS-прокси без рабочего порта: отдельный Xray только с этим прокси на свободном локальном
/// порту, проверка через него как через порт, затем Xray закрывается. Рабочий Xray не трогается. Конфиг (в нём
/// ключи) удаляется сразу, как Xray его прочитал; сам процесс — в Job Object, не переживёт приложение.
pub fn check_via_temp_xray(exe: &Path, kind: &crate::model::ProxyKind) -> (crate::model::Check, Option<String>) {
    let fail = |e: String| (crate::model::Check { ok: false, at: clock()[..5].to_string(), ..Default::default() }, Some(e));
    let port = match std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()) {
        Ok(a) => a.port(),
        Err(e) => return fail(tf!("no free local port: {e}", "нет свободного локального порта: {e}")),
    };
    let cfg = paths::run_dir().join(format!("check-{port}.json"));
    let conf = serde_json::json!({
        "log": { "loglevel": "none" },
        "inbounds": [{ "tag": "check", "listen": "127.0.0.1", "port": port, "protocol": "http" }],
        "outbounds": [xrayconf::proxy_outbound("proxy", kind)],
    });
    if let Err(e) = write_json(&cfg, &conf) {
        return fail(e);
    }
    let spawned = spawn(
        Command::new(exe)
            .args(["run", "-c"])
            .arg(&cfg)
            .current_dir(exe.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW),
    );
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg);
            return fail(tf!("failed to start Xray: {e}", "не запустился Xray: {e}"));
        }
    };
    let _job = Job::new().and_then(|j| j.assign(&child).map(|_| j));
    // Ждём, пока Xray откроет порт (обычно доли секунды), не дольше 5 с.
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let started = std::time::Instant::now();
    let mut ready = false;
    while started.elapsed() < std::time::Duration::from_secs(5) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(&cfg);
    let r = if ready {
        // Проверка по кнопке — заодно IPv6 у сервера, параллельно.
        let probe = std::thread::spawn(move || crate::check::ipv6_via(&format!("http://127.0.0.1:{port}")));
        let (mut c, e) = crate::check::via_port(port);
        c.ipv6 = probe.join().ok();
        (c, e)
    } else {
        fail(t!("Xray for the check did not start (settings of this proxy?)", "Xray для проверки не запустился (настройки этого прокси?)").into())
    };
    let _ = child.kill();
    let _ = child.wait();
    r
}

/// Проверить группу: `light` — только подключение к серверам; иначе полная проверка, где VLESS, HTTPS и выходы
/// подписок идут через ОДИН временный Xray на всю группу (у каждого прокси свой вход на свободном порту), а не по
/// Xray на прокси. Рабочий Xray не трогается; конфиг удаляется, как только Xray его прочитал. `done` — на каждый
/// результат, из рабочих потоков. Возвращается, когда проверено всё.
pub fn check_group<F>(exe: Option<&Path>, items: Vec<(String, crate::model::ProxyKind)>, light: bool, ipv6: bool, done: F)
where
    F: Fn(String, crate::model::Check, Option<String>) + Send + Sync + 'static,
{
    use crate::check::{self, many_with, PARALLEL};
    use crate::model::{Check, ProxyKind};
    // Одинаковый сервер (те же настройки целиком) — один раз: результат `App::set_check` прописывает всем копиям.
    let mut items = items;
    let mut seen: Vec<ProxyKind> = Vec::new();
    items.retain(|(_, k)| {
        if seen.contains(k) {
            return false;
        }
        seen.push(k.clone());
        true
    });
    if light {
        return many_with(items, PARALLEL, check::reach, done);
    }
    let direct = |k: &ProxyKind| matches!(k, ProxyKind::Socks(_)) || matches!(k, ProxyKind::Http(s) if !s.tls);
    let (plain, tunneled): (Vec<_>, Vec<_>) = items.into_iter().partition(|(_, k)| direct(k));
    let mut child = None;
    let mut _job = None;
    let mut jobs: Vec<(String, Result<u16, String>)> = Vec::new();
    if !tunneled.is_empty() {
        let mut good = tunneled;
        if start_check_xray(exe, &good).map(|(c, ports, job)| {
            child = Some(c);
            _job = job;
            jobs = good.iter().zip(ports).map(|((id, _), p)| (id.clone(), Ok(p))).collect();
        })
        .is_err()
        {
            // Общий временный Xray не поднялся — у какого-то сервера настройки, которых Xray не принял. Найти их
            // проверкой настроек (`run -test`, по одному: один короткий процесс за раз, а не по Xray на сервер
            // одновременно), остальные — снова одним Xray.
            let mut bad = Vec::new();
            good.retain(|(id, k)| match test_one(exe, k) {
                Ok(()) => true,
                Err(e) => {
                    bad.push((id.clone(), Err(e)));
                    false
                }
            });
            jobs = bad;
            if !good.is_empty() {
                match start_check_xray(exe, &good) {
                    Ok((c, ports, job)) => {
                        child = Some(c);
                        _job = job;
                        jobs.extend(good.iter().zip(ports).map(|((id, _), p)| (id.clone(), Ok(p))));
                    }
                    Err(e) => jobs.extend(good.iter().map(|(id, _)| (id.clone(), Err(e.clone())))),
                }
            }
        }
    }
    enum How {
        Direct(Box<ProxyKind>),
        Port(Result<u16, String>),
    }
    let mut all: Vec<(String, How)> = plain.into_iter().map(|(id, k)| (id, How::Direct(Box::new(k)))).collect();
    all.extend(jobs.into_iter().map(|(id, p)| (id, How::Port(p))));
    // IPv6 у сервера (`ipv6`) — параллельно с основной проверкой, через тот же путь.
    // Ответ про IPv6 ждём не дольше 6 с после основной проверки: опоздал — «неизвестно», проверка не висит.
    let with_v6 = move |url: Option<String>, main: &dyn Fn() -> (Check, Option<String>)| {
        let probe = url.filter(|_| ipv6).map(|u| {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(check::ipv6_via(&u));
            });
            rx
        });
        let (mut c, e) = main();
        if let Some(rx) = probe {
            c.ipv6 = rx.recv_timeout(std::time::Duration::from_secs(6)).ok();
        }
        (c, e)
    };
    many_with(
        all,
        PARALLEL,
        move |h: &How| match h {
            How::Direct(k) => with_v6(k.url(), &|| check::proxy(k)),
            How::Port(Ok(p)) => with_v6(Some(format!("http://127.0.0.1:{p}")), &|| check::via_port(*p)),
            How::Port(Err(e)) => (Check { ok: false, at: clock()[..5].to_string(), ..Default::default() }, Some(e.clone())),
        },
        done,
    );
    if let Some(mut c) = child {
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// Принимает ли Xray настройки одного сервера (`run -test`, без запуска): ошибка — его текст.
fn test_one(exe: Option<&Path>, k: &crate::model::ProxyKind) -> Result<(), String> {
    let exe = exe.ok_or(t!("Xray is not installed yet", "Xray ещё не установлен"))?;
    let conf = serde_json::json!({
        "log": { "loglevel": "none" },
        "inbounds": [{ "tag": "in-0", "listen": "127.0.0.1", "port": 1, "protocol": "http" }],
        "outbounds": [xrayconf::proxy_outbound("out-0", k)],
        "routing": { "rules": [{ "inboundTag": ["in-0"], "outboundTag": "out-0" }] }
    });
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let cfg = paths::run_dir().join(format!("check-one-{}-{n}.json", std::process::id()));
    write_json(&cfg, &conf)?;
    let r = test_config(exe, &cfg);
    let _ = std::fs::remove_file(&cfg);
    r
}

/// Временный Xray для проверки группы: вход i (HTTP на 127.0.0.1) → выход i. Готов — когда открыт последний вход.
fn start_check_xray(exe: Option<&Path>, items: &[(String, crate::model::ProxyKind)]) -> Result<(Child, Vec<u16>, Option<Job>), String> {
    let exe = exe.ok_or(t!("Xray is not installed yet", "Xray ещё не установлен"))?;
    // Свободные порты — сразу на все (держим, пока не узнали все номера, чтобы не получить один и тот же дважды).
    let listeners: Vec<std::net::TcpListener> = (0..items.len())
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<Result<_, _>>()
        .map_err(|e| tf!("no free local port: {e}", "нет свободного локального порта: {e}"))?;
    let ports: Vec<u16> = listeners.iter().filter_map(|l| l.local_addr().ok()).map(|a| a.port()).collect();
    drop(listeners);
    let inbounds: Vec<_> =
        ports.iter().enumerate().map(|(i, p)| serde_json::json!({ "tag": format!("in-{i}"), "listen": "127.0.0.1", "port": p, "protocol": "http" })).collect();
    let outbounds: Vec<_> = items.iter().enumerate().map(|(i, (_, k))| xrayconf::proxy_outbound(&format!("out-{i}"), k)).collect();
    let rules: Vec<_> = (0..items.len()).map(|i| serde_json::json!({ "inboundTag": [format!("in-{i}")], "outboundTag": format!("out-{i}") })).collect();
    let conf = serde_json::json!({ "log": { "loglevel": "none" }, "inbounds": inbounds, "outbounds": outbounds, "routing": { "rules": rules } });
    let cfg = paths::run_dir().join(format!("check-group-{}.json", ports[0]));
    write_json(&cfg, &conf)?;
    let spawned = spawn(
        Command::new(exe)
            .args(["run", "-c"])
            .arg(&cfg)
            .current_dir(exe.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW),
    );
    let mut c = match spawned {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg);
            return Err(tf!("failed to start Xray: {e}", "не запустился Xray: {e}"));
        }
    };
    let job = Job::new().and_then(|j| j.assign(&c).map(|_| j)).ok();
    let last = std::net::SocketAddr::from(([127, 0, 0, 1], *ports.last().unwrap()));
    let t0 = std::time::Instant::now();
    let mut ready = false;
    while t0.elapsed() < std::time::Duration::from_secs(8) {
        if matches!(c.try_wait(), Ok(Some(_))) {
            break;
        }
        if std::net::TcpStream::connect_timeout(&last, std::time::Duration::from_millis(200)).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = std::fs::remove_file(&cfg);
    if !ready {
        let _ = c.kill();
        let _ = c.wait();
        return Err(t!("Xray for the check did not start (settings of some proxy?)", "Xray для проверки не запустился (настройки какого-то прокси?)").into());
    }
    Ok((c, ports, job))
}

/// Запуск Xray. В Windows его к Shuntway привязывает Job Object (после запуска); в Linux — сам запуск.
#[cfg(windows)]
fn spawn(c: &mut Command) -> std::io::Result<Child> {
    c.spawn()
}

#[cfg(target_os = "linux")]
fn spawn(c: &mut Command) -> std::io::Result<Child> {
    crate::sys::spawn_tied(c)
}

/// В Linux Xray привязан к Shuntway уже при запуске (`sys::spawn_tied`): отдельного объекта нет.
#[cfg(target_os = "linux")]
struct Job;

#[cfg(target_os = "linux")]
impl Job {
    fn new() -> Result<Job, String> {
        Ok(Job)
    }

    fn assign(&self, _child: &Child) -> Result<(), String> {
        Ok(())
    }
}

/// Job Object с «убить всех при закрытии»: Xray не переживёт приложение, даже если оно упадёт.
#[cfg(windows)]
struct Job(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    fn new() -> Result<Job, String> {
        use windows::Win32::System::JobObjects::*;
        unsafe {
            let h = CreateJobObjectW(None, None).map_err(|e| e.to_string())?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(h, JobObjectExtendedLimitInformation, &info as *const _ as *const _, std::mem::size_of_val(&info) as u32)
                .map_err(|e| e.to_string())?;
            Ok(Job(h))
        }
    }

    fn assign(&self, child: &Child) -> Result<(), String> {
        use std::os::windows::io::AsRawHandle;
        unsafe {
            windows::Win32::System::JobObjects::AssignProcessToJobObject(self.0, windows::Win32::Foundation::HANDLE(child.as_raw_handle() as _))
                .map_err(|e| e.to_string())
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn access_lines_become_connections() {
        let c = super::parse_conn("from tcp:127.0.0.1:57706 accepted tcp:example.org:443 [port-18299 -> nlx]").unwrap();
        assert_eq!((c.inbound.as_str(), c.dest.as_str(), c.outbound.as_str()), ("port-18299", "example.org:443", "nlx"));
        let c = super::parse_conn("from 198.18.0.1:5000 accepted udp:203.0.113.5:53 [tun >> block]").unwrap();
        assert_eq!((c.inbound.as_str(), c.dest.as_str(), c.outbound.as_str()), ("tun", "203.0.113.5:53", "block"));
        assert!(super::parse_conn("from tcp:198.18.0.2:1 accepted udp:198.18.0.2:53 [tun -> dns-out]").is_none());
        assert!(super::parse_conn("[Warning] core: something").is_none());
        assert_eq!(super::strip_xray_time("2026/12/02 20:52:48.328950 [Warning] core: x"), "[Warning] core: x");
    }

    use super::*;

    #[test]
    fn output_survives_bad_bytes() {
        // Неверный UTF-8 в середине вывода не обрывает чтение (иначе — ложное «падение» при живом Xray).
        let data: &'static [u8] = b"2026/11/07 14:00:07.042551 [Warning] a\xff\xfeb\nsecond\nthird\nfourth\n";
        let (log, tail) = (Log::default(), Arc::new(Mutex::new(VecDeque::new())));
        read_output(Box::new(std::io::Cursor::new(data)), log.clone(), tail.clone()).join().unwrap();
        assert_eq!(log.tail(10).len(), 4);
        assert_eq!(reason(&tail), "second | third | fourth");
        assert!(log.tail(10).last().unwrap().contains("[Warning] a"));
    }

    #[test]
    fn strip_time() {
        assert_eq!(strip_xray_time("2026/11/07 14:00:07.042551 [Warning] x"), "[Warning] x");
        assert_eq!(strip_xray_time("plain"), "plain");
    }
}

/// Живая проверка применения на лету: настоящий Xray на тестовых портах, без перехвата.
/// `cargo test --lib live_apply -- --ignored --nocapture`.
#[cfg(test)]
mod live {
    use super::*;
    use crate::model::{Group, Port, Proxy, ProxyKind, ProxyServer, Settings, Target};

    /// Запрос через порт; разовый сбой сети — повтор.
    fn curl(port: u16) -> bool {
        (0..2).any(|_| curl_once(port))
    }

    fn curl_once(port: u16) -> bool {
        Command::new("curl.exe")
            .args(["-s", "-m", "8", "-o", "NUL", "-w", "%{http_code}", "-x", &format!("http://127.0.0.1:{port}"), "https://www.cloudflare.com/cdn-cgi/trace"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "200")
            .unwrap_or(false)
    }

    fn lso(exe: &Path, api: u16) -> String {
        run(exe, &["api", "lso", &format!("--server=127.0.0.1:{api}")], None).map(|o| o.1).unwrap_or_default()
    }

    #[test]
    #[ignore]
    fn live_apply() {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let exe = std::path::PathBuf::from(format!(r"{local}\Shuntway\core\26.11.9\xray.exe"));
        let mut s = Settings::first_run();
        s.api_port = 18298;
        s.enabled = true;
        let dummy = |id: &str, port: u16| Proxy { id: id.into(), name: String::new(), kind: ProxyKind::Socks(ProxyServer { address: "203.0.113.1".into(), port, ..Default::default() }), check: None, gone: false };
        s.groups = vec![Group { id: "g".into(), name: "G".into(), proxies: vec![dummy("pa", 1080), dummy("pb", 1081)], ..Default::default() }];
        s.ports = vec![Port { listen: "127.0.0.1".into(), port: 18291, name: String::new(), target: Target::Direct, sites: false }];
        let caps = crate::xrayconf::Caps::default();
        let mut core = Core::new(Log::default());
        core.start(&exe, &s, caps, &[]).unwrap();
        let pid = core.pid();
        let mut cur = xrayconf::full_config(&s, caps, &[]);
        assert!(curl(18291), "18291 напрямую");
        assert!(!lso(&exe, 18298).contains("\"pa\""), "неиспользуемый выход не загружен");

        // Добавить порт 18292 и второй порт на «pa»: на лету.
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18292, name: String::new(), target: Target::Direct, sites: false });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18293, name: String::new(), target: Target::Proxy("pa".into()), sites: false });
        let next = xrayconf::full_config(&s, caps, &[]);
        core.apply_live(18298, &cur, &next).unwrap();
        cur = next;
        assert!(curl(18292), "новый порт открылся на лету");
        assert!(lso(&exe, 18298).contains("\"pa\""), "выход pa добавлен");

        // Порт 18293 — на «pb» (pa больше не нужен), порт 18291 убрать.
        s.ports.retain(|p| p.port != 18291);
        s.ports.iter_mut().find(|p| p.port == 18293).unwrap().target = Target::Proxy("pb".into());
        let next = xrayconf::full_config(&s, caps, &[]);
        core.apply_live(18298, &cur, &next).unwrap();
        let out = lso(&exe, 18298);
        println!("{}", out.lines().filter(|l| l.contains("\"tag\"")).collect::<Vec<_>>().join(" "));
        assert!(out.contains("\"pb\"") && !out.contains("\"pa\""), "pa убран, pb добавлен");
        assert!(!curl(18291), "убранный порт закрыт");
        assert!(curl(18292), "остальные порты работают");
        assert_eq!(core.pid(), pid, "Xray не перезапускался");
        core.stop();
    }
}
