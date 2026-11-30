//! Запуск Xray: свой процесс в Job Object (умирает вместе с приложением), журнал — в кольцевой буфер,
//! правила на лету — `xray api adrules` целым списком.

use crate::model::Settings;
use crate::paths;
use crate::xrayconf::{self, Caps};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::thread::JoinHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const LOG_LINES: usize = 500;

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

/// Время ЧЧ:ММ:СС по местному времени Windows.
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
        let mut child = Command::new(exe)
            .args(["run", "-c"])
            .arg(&cfg)
            .current_dir(exe.parent().unwrap_or(Path::new(".")))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| tf!("failed to start xray.exe: {e}", "не запустился xray.exe: {e}"))?;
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
            // Заставка Xray при запуске — не события: в журнал не пишем.
            let banner = line.is_empty()
                || line.starts_with("Xray ")
                || line.starts_with("A unified platform")
                || line.contains("infra/conf/serial: Reading config")
                || (line.contains("core: Xray") && line.ends_with("started"));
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
    std::fs::write(&tmp, serde_json::to_vec_pretty(v).unwrap()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Запуск xray.exe с аргументами (+ файл в конце). Возвращает (успех, вывод).
fn run(exe: &Path, args: &[&str], file: Option<&Path>) -> Result<(bool, String), String> {
    let mut c = Command::new(exe);
    c.args(args).creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null());
    if let Some(f) = file {
        c.arg(f);
    }
    let out = c.output().map_err(|e| format!("xray.exe: {e}"))?;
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
    let spawned = Command::new(exe)
        .args(["run", "-c"])
        .arg(&cfg)
        .current_dir(exe.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    let mut child = match spawned {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg);
            return fail(tf!("failed to start xray.exe: {e}", "не запустился xray.exe: {e}"));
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
        crate::check::via_port(port)
    } else {
        fail(t!("Xray for the check did not start (settings of this proxy?)", "Xray для проверки не запустился (настройки этого прокси?)").into())
    };
    let _ = child.kill();
    let _ = child.wait();
    r
}

/// Job Object с «убить всех при закрытии»: Xray не переживёт приложение, даже если оно упадёт.
struct Job(windows::Win32::Foundation::HANDLE);

unsafe impl Send for Job {}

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

impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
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
