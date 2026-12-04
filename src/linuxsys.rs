//! Связь с Linux — те же функции, что `winsys.rs` у Windows (код зовёт их как `sys::`), и своё: сокет команд,
//! один экземпляр (flock), запуск Xray, привязанный к Shuntway (PR_SET_PDEATHSIG), где что лежит.
//!
//! Два вида работы: **сервер** (`shuntway-cli daemon` от root через systemd: настройки в `/etc/shuntway`, данные в
//! `/var/lib/shuntway`, сокет `/run/shuntway/shuntway.sock` — только root) и **пользователь** (папки XDG, сокет в
//! `$XDG_RUNTIME_DIR` — только ему). Папки можно задать явно: `SHUNTWAY_CONFIG_DIR`, `SHUNTWAY_DATA_DIR`,
//! `SHUNTWAY_RUN_DIR`.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{mpsc, Mutex, OnceLock};

/// Имя исполняемого файла Xray.
pub const XRAY_EXE: &str = "xray";
/// Метка соединений Xray и собственных запросов DNS Shuntway (SO_MARK): защита от утечек пропускает их,
/// перенаправление DNS программ в Shuntway — не трогает.
pub const XRAY_MARK: u32 = 0x5357;

/// Поставить метку `XRAY_MARK` на сокет (нужны права root или CAP_NET_ADMIN; без них — ошибка, сокет как был).
pub fn mark_socket(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let mark = XRAY_MARK;
    let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK, (&mark as *const u32).cast(), std::mem::size_of::<u32>() as libc::socklen_t) };
    if r == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// TCP-соединение с меткой `XRAY_MARK` (метка ставится до соединения — стандартной библиотекой так нельзя).
pub fn connect_marked(addr: std::net::SocketAddr, timeout: std::time::Duration) -> std::io::Result<std::net::TcpStream> {
    use std::os::fd::FromRawFd;
    let domain = if addr.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Владеет TcpStream: закроется сам и при ошибке ниже.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    // Без прав на метку перенаправление DNS и так не поставить — соединяемся без неё.
    let _ = mark_socket(fd);
    // Время на соединение: connect в Linux ждёт не дольше SO_SNDTIMEO.
    stream.set_write_timeout(Some(timeout))?;
    let (sa, len) = sockaddr(addr);
    if unsafe { libc::connect(fd, (&sa as *const libc::sockaddr_storage).cast(), len) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    stream.set_write_timeout(None)?;
    Ok(stream)
}

fn sockaddr(addr: std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        std::net::SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
                sin_zero: [0; 8],
            };
            unsafe { std::ptr::write((&mut ss as *mut libc::sockaddr_storage).cast(), sin) };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        std::net::SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr { s6_addr: a.ip().octets() },
                sin6_scope_id: a.scope_id(),
            };
            unsafe { std::ptr::write((&mut ss as *mut libc::sockaddr_storage).cast(), sin6) };
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as libc::socklen_t)
}

/// Своя группа процессов (cgroup v2) — только Shuntway и её Xray: путь от корня и глубина. Своя — это служба
/// `shuntway.service` (сервер) или `shuntway-*.scope` (окно: `in_own_scope`). Иначе (общая группа сеанса, корень в
/// контейнере) — None: защита по ней пропускала бы и чужие программы.
pub fn own_cgroup() -> Option<(String, usize)> {
    let t = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let path = t.lines().find_map(|l| l.strip_prefix("0::"))?.trim().trim_matches('/').to_string();
    let leaf = path.rsplit('/').next().unwrap_or("");
    if !(leaf == "shuntway.service" || (leaf.starts_with("shuntway-") && leaf.ends_with(".scope"))) {
        return None;
    }
    let level = path.split('/').count();
    Some((path, level))
}

/// Окно: стать собой же в своей группе процессов (`systemd-run --user --scope`, заменив этот процесс), чтобы защита
/// от утечек отличала трафик Shuntway и её Xray от остальных программ. Возвращается, только если не нужно или нельзя
/// (уже в своей, root, нет systemd пользователя): тогда работаем как есть — без своей группы перехват и защита в окне
/// недоступны (`App::linux_limits`).
pub fn run_in_own_scope(args: &[String]) {
    if is_root() || own_cgroup().is_some() || std::env::var_os("SHUNTWAY_SCOPE").is_some() {
        return;
    }
    let Some(run) = find_tool("systemd-run") else { return };
    // systemd пользователя работает — есть его сокет.
    if !env_path("XDG_RUNTIME_DIR").is_some_and(|r| r.join("systemd/private").exists()) {
        return;
    }
    let Some(exe) = std::env::var_os("APPIMAGE").map(PathBuf::from).or_else(|| std::env::current_exe().ok()) else { return };
    let unit = format!("shuntway-{}", std::process::id());
    // --scope: systemd-run сам становится командой (окружение и рабочий стол — как у нас) в новой группе.
    let err = Command::new(run).args(["--user", "--scope", "--quiet", "--collect", "--unit", &unit]).arg(exe).args(args).env("SHUNTWAY_SCOPE", "1").exec();
    eprintln!("systemd-run: {err}");
}

// ── Права root

/// Выполнить скрипт `sh` от root и вернуть его вывод (сервер — сам root). Окно (не root) делает это системным
/// помощником (`helper.rs`), а не скриптами. Ошибка — последняя строка вывода.
pub fn root_sh(script: &str) -> Result<String, String> {
    if !is_root() {
        return Err(t!("needs root", "нужны права root").into());
    }
    let out = Command::new("/bin/sh").arg("-c").arg(script).output().map_err(|e| format!("sh: {e}"))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if out.status.success() { Ok(text) } else { Err(last_line(&text)) }
}

fn last_line(text: &str) -> String {
    text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string()
}

/// Строка для `sh` в одинарных кавычках.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Есть ли у файла Xray права на сеть (CAP_NET_ADMIN и CAP_NET_RAW, действующие) — выданы `setcap` (Xray, который
/// ставит помощник). У root они и так.
pub fn net_rights(xray: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if is_root() {
        return true;
    }
    let Ok(path) = std::ffi::CString::new(xray.as_os_str().as_bytes()) else { return false };
    // struct vfs_cap_data: magic_etc (младший бит — «действующие»), затем permitted/inheritable.
    let mut buf = [0u8; 24];
    let n = unsafe { libc::getxattr(path.as_ptr(), c"security.capability".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 12 {
        return false;
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let permitted = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    // CAP_NET_ADMIN = 12, CAP_NET_RAW = 13 (linux/capability.h).
    let need = (1u32 << 12) | (1u32 << 13);
    magic & 1 == 1 && permitted & need == need
}

/// Ставить ли метку на соединения Xray (`xrayconf`): только если Xray может (root или права `setcap`) — иначе его
/// соединения не открылись бы.
static XRAY_MARKS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn set_xray_marks(on: bool) {
    XRAY_MARKS.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn xray_marks() -> bool {
    XRAY_MARKS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Системная программа: в `PATH` или в обычных папках (`/usr/sbin` у обычного пользователя в `PATH` бывает не всегда).
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

pub fn is_root() -> bool {
    // Только отладочная сборка, для проверки в лаборатории: вести себя как окно обычного пользователя (через
    // системного помощника), будучи root в пространстве имён. В выпуске этой строки нет.
    #[cfg(debug_assertions)]
    if std::env::var_os("SHUNTWAY_TEST_USER").is_some() {
        return false;
    }
    unsafe { libc::geteuid() == 0 }
}

/// Папка из переменной окружения (только абсолютный путь).
fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_absolute())
}

fn home() -> PathBuf {
    env_path("HOME").unwrap_or_else(std::env::temp_dir)
}

/// Настройки (в них ссылки на серверы — секреты).
pub fn config_dir() -> PathBuf {
    if let Some(d) = env_path("SHUNTWAY_CONFIG_DIR") {
        return d;
    }
    if is_root() {
        return PathBuf::from("/etc/shuntway");
    }
    env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config")).join("shuntway")
}

/// Xray и рабочие файлы.
pub fn data_dir() -> PathBuf {
    if let Some(d) = env_path("SHUNTWAY_DATA_DIR") {
        return d;
    }
    if is_root() {
        return PathBuf::from("/var/lib/shuntway");
    }
    env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share")).join("shuntway")
}

/// Папка сокета и блокировки: у root — `/run/shuntway`, у пользователя — `$XDG_RUNTIME_DIR` (его личная), иначе
/// временная с uid. Права — только владельцу.
fn run_dir() -> PathBuf {
    let d = env_path("SHUNTWAY_RUN_DIR").unwrap_or_else(|| {
        if is_root() {
            PathBuf::from("/run/shuntway")
        } else {
            match env_path("XDG_RUNTIME_DIR").filter(|d| d.is_dir()) {
                Some(d) => d.join("shuntway"),
                None => std::env::temp_dir().join(format!("shuntway-{}", unsafe { libc::getuid() })),
            }
        }
    });
    let _ = std::fs::create_dir_all(&d);
    let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    d
}

pub fn socket_path() -> PathBuf {
    run_dir().join("shuntway.sock")
}

/// Сокет сервера (root) — консоль пробует его первым.
pub const SYSTEM_SOCKET: &str = "/run/shuntway/shuntway.sock";

/// Подключиться к запущенной Shuntway: свой сокет, а нет его — системный (сервер).
pub fn connect() -> Result<UnixStream, std::io::Error> {
    match UnixStream::connect(socket_path()) {
        Ok(s) => Ok(s),
        Err(own) => match UnixStream::connect(SYSTEM_SOCKET) {
            Ok(s) => Ok(s),
            // Сервер есть, но сокет только для root.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(e),
            Err(_) => Err(own),
        },
    }
}

/// Первый экземпляр: блокировка файла (flock). Снимается сама, когда процесс завершается (в том числе при падении),
/// «зависших» блокировок не бывает. Файл держим открытым до конца процесса.
pub fn single_instance() -> bool {
    use std::os::fd::AsRawFd;
    static LOCK: OnceLock<std::fs::File> = OnceLock::new();
    if LOCK.get().is_some() {
        return true;
    }
    let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(run_dir().join("shuntway.lock")) else { return false };
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return false;
    }
    let _ = LOCK.set(f);
    true
}

/// Сервер сокета: каждое подключение — одна строка-запрос JSON → одна строка-ответ (у подключения свой поток —
/// долгие команды ждут итога). Сокет — только владельцу (0600 в папке 0700). Вызывать после `single_instance`.
pub fn serve<F>(handler: F) -> Result<(), String>
where
    F: Fn(serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
{
    let path = socket_path();
    // Блокировка наша — значит, прежний сокет остался от завершившегося экземпляра.
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(stream) = conn else { continue };
            let handler = handler.clone();
            std::thread::spawn(move || {
                let Ok(clone) = stream.try_clone() else { return };
                // Не больше 1 МБ на запрос.
                let mut reader = BufReader::new(std::io::Read::take(clone, 1_000_000));
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() && line.ends_with('\n') {
                    let answer = match serde_json::from_str(&line) {
                        Ok(req) => handler(req),
                        Err(e) => serde_json::json!({ "ok": false, "text": tf!("invalid request: {e}", "неверный запрос: {e}") }),
                    };
                    let mut w = stream;
                    let _ = writeln!(w, "{answer}");
                    let _ = w.flush();
                }
            });
        }
    });
    Ok(())
}

/// Записать файл с секретами (настройки, конфиг Xray) — только владельцу (0600 с самого создания).
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(path)?;
    // Файл мог остаться от прошлого раза с другими правами.
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    f.write_all(data)
}

/// Сделать файл запускаемым (Xray из архива).
pub fn make_executable(path: &Path) -> Result<(), String> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Время ЧЧ:ММ:СС по местному времени.
pub fn clock() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return "00:00:00".into();
        }
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

/// `creation_flags` у Windows прячет окно консоли запущенной программы; в Linux окон консоли нет — ничего не нужно.
/// Так строки запуска программ остаются общими.
pub trait CommandExt {
    fn creation_flags(&mut self, flags: u32) -> &mut Self;
}

impl CommandExt for Command {
    fn creation_flags(&mut self, _flags: u32) -> &mut Self {
        self
    }
}

type SpawnJob = (Command, mpsc::Sender<std::io::Result<Child>>);

/// Запуск процесса, который не переживёт Shuntway, даже если она упадёт: ядро убивает его (SIGKILL), когда
/// завершается запустивший поток (PR_SET_PDEATHSIG). Поэтому запуск — всегда из одного вечного потока: потоки
/// действий короткие, и Xray, запущенный из такого, умер бы вместе с ним. (В Windows то же делает Job Object.)
pub fn spawn_tied(cmd: &mut Command) -> std::io::Result<Child> {
    static SPAWNER: OnceLock<Mutex<mpsc::Sender<SpawnJob>>> = OnceLock::new();
    let tx = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnJob>();
        std::thread::Builder::new()
            .name("spawner".into())
            .spawn(move || {
                for (mut cmd, reply) in rx {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("spawner thread");
        Mutex::new(tx)
    });
    let parent = std::process::id() as libc::pid_t;
    // Command не клонируется — забираем его настройки в новый, оставляя вызывающему пустой.
    let mut own = std::mem::replace(cmd, Command::new(""));
    unsafe {
        own.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // Shuntway успела завершиться между fork и prctl — сигнала уже не будет, выходим сами.
            if libc::getppid() != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let (reply_tx, reply_rx) = mpsc::channel();
    tx.lock()
        .unwrap_or_else(|e| e.into_inner())
        .send((own, reply_tx))
        .map_err(|_| std::io::Error::other("spawner thread is gone"))?;
    reply_rx.recv().map_err(|_| std::io::Error::other("spawner thread is gone"))?
}

/// Имя процесса, слушающего TCP-порт: `/proc/net/tcp{,6}` → номер сокета → чей он (`/proc/<pid>/fd`). Процессы
/// другого пользователя (без root) не видны — тогда None.
pub fn port_owner(port: u16) -> Option<String> {
    let inode = ["/proc/net/tcp", "/proc/net/tcp6"].iter().find_map(|f| listen_inode(&std::fs::read_to_string(f).ok()?, port))?;
    let target = format!("socket:[{inode}]");
    for p in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = p.file_name();
        let Some(pid) = name.to_str().filter(|n| n.bytes().all(|b| b.is_ascii_digit())) else { continue };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else { continue };
        if fds.flatten().any(|fd| std::fs::read_link(fd.path()).map(|l| l.as_os_str() == target.as_str()).unwrap_or(false)) {
            return std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| s.trim().to_string());
        }
    }
    None
}

/// Процесс, слушающий TCP-порт (номер процесса).
pub fn port_pid(port: u16) -> Option<u32> {
    let inode = ["/proc/net/tcp", "/proc/net/tcp6"].iter().find_map(|f| listen_inode(&std::fs::read_to_string(f).ok()?, port))?;
    let target = format!("socket:[{inode}]");
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|p| {
        let pid: u32 = p.file_name().to_str()?.parse().ok()?;
        let fds = std::fs::read_dir(p.path().join("fd")).ok()?;
        fds.flatten().any(|fd| std::fs::read_link(fd.path()).map(|l| l.as_os_str() == target.as_str()).unwrap_or(false)).then_some(pid)
    })
}

/// Номер сокета (inode), слушающего порт, из таблицы `/proc/net/tcp`: «sl local rem st … inode».
fn listen_inode(table: &str, port: u16) -> Option<u64> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let local_port = u16::from_str_radix(f.get(1)?.rsplit(':').next()?, 16).ok()?;
        // 0A — LISTEN.
        (local_port == port && *f.get(3)? == "0A").then(|| f.get(9)?.parse().ok()).flatten()
    })
}

/// Включён ли IPv6 в системе.
pub fn ipv6_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6").map(|v| v.trim() == "0").unwrap_or(false)
}

/// Есть ли настоящий IPv6 в интернет: маршрут к внешнему IPv6-адресу идёт с внешнего (2000::/3) адреса. Без отправки
/// пакетов (`connect` у UDP только выбирает маршрут).
pub fn ipv6_internet() -> bool {
    let Ok(sock) = std::net::UdpSocket::bind("[::]:0") else { return false };
    if sock.connect("[2001:4860:4860::8888]:53").is_err() {
        return false;
    }
    match sock.local_addr() {
        Ok(std::net::SocketAddr::V6(a)) => a.ip().segments()[0] & 0xe000 == 0x2000,
        _ => false,
    }
}

/// DNS-сервер системы. Шифрования DNS на уровне системы, как в Windows, здесь не бывает (`doh` всегда false).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsServer {
    pub ip: std::net::IpAddr,
    pub doh: bool,
}

/// DNS-серверы системы по порядку. systemd-resolved (в `/etc/resolv.conf` — его 127.0.0.53) — его настоящие
/// серверы из `/run/systemd/resolve/resolv.conf`: сам 127.0.0.53 спрашивал бы через перехват, по кругу.
pub fn dns_servers() -> Vec<DnsServer> {
    let read = |f: &str| std::fs::read_to_string(f).map(|t| nameservers(&t)).unwrap_or_default();
    let mut ips = read("/etc/resolv.conf");
    if ips.iter().all(|ip| ip.is_loopback()) {
        let upstream = read("/run/systemd/resolve/resolv.conf");
        if !upstream.is_empty() {
            ips = upstream;
        }
    }
    ips.retain(|ip| !ip.is_loopback());
    ips.dedup();
    ips.into_iter().map(|ip| DnsServer { ip, doh: false }).collect()
}

/// Строки `nameserver <ip>` (у IPv6 бывает `%интерфейс` — без него).
fn nameservers(text: &str) -> Vec<std::net::IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            (w.next()? == "nameserver").then_some(())?;
            w.next()?.split('%').next()?.parse().ok()
        })
        .collect()
}

/// Ярлыков «программа через Shuntway» в Linux пока нет (в Windows — .lnk на рабочем столе и в «Пуске»).
pub fn shell_folder(_desktop: bool) -> Option<PathBuf> {
    None
}

pub fn create_shortcut(_lnk: &Path, _target: &Path, _args: &str, _icon: &Path, _description: &str) -> Result<(), String> {
    Err(t!("shortcuts are not supported on Linux yet", "ярлыков в Linux пока нет").into())
}

/// Есть ли сетевой интерфейс с таким именем.
pub fn adapter_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

/// Маршрут подсети в интерфейс `name` — поставить или снять (`ip route`). Только в памяти: исчезает вместе с
/// интерфейсом. Уже есть при добавлении / нет при снятии — не ошибка.
pub fn route(name: &str, ip: std::net::IpAddr, bits: u8, add: bool) -> Result<(), String> {
    // Окно — через системного помощника (только адаптер Shuntway).
    if !is_root() {
        return crate::helper::route(ip, bits, add);
    }
    let net = format!("{ip}/{bits}");
    let family = if ip.is_ipv6() { "-6" } else { "-4" };
    let cmd = if add {
        format!("ip {family} route replace {net} dev {}", sh_quote(name))
    } else {
        // Маршрута уже нет — не ошибка.
        format!("ip {family} route del {net} dev {} 2>/dev/null || true", sh_quote(name))
    };
    root_sh(&cmd).map(|_| ()).map_err(|e| tf!("route {net}: {e}", "маршрут {net}: {e}"))
}

/// Значок и ярлык в меню приложений (`~/.local/share`) для AppImage: по ним рабочий стол показывает значок
/// Shuntway у окна (Wayland ищет его по имени приложения окна, `shuntway`). Пишется, только если поменялось
/// (первый запуск, AppImage перенесли). Не AppImage (пакет, сборка) — ничего: у пакета свои файлы.
pub fn desktop_entry_sync(icon: &[u8]) -> Result<bool, String> {
    let Some(exe) = std::env::var_os("APPIMAGE").map(PathBuf::from) else { return Ok(false) };
    if is_root() {
        return Ok(false);
    }
    let data = env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share"));
    let png = data.join("icons/hicolor/256x256/apps/shuntway.png");
    let entry = data.join("applications/shuntway.desktop");
    let text = format!(
        "[Desktop Entry]\nType=Application\nName=Shuntway\nComment=Every app, port and site gets its own exit\nComment[ru]=У каждой программы, порта и сайта — свой выход\nExec={}\nIcon={}\nTerminal=false\nCategories=Network;\nStartupWMClass=shuntway\n", // i18n: keep — ярлык .desktop: оба языка в одном файле
        desktop_quote(&exe.to_string_lossy()),
        png.display()
    );
    let mut changed = false;
    for (f, bytes) in [(&png, icon), (&entry, text.as_bytes())] {
        if std::fs::read(f).ok().as_deref() == Some(bytes) {
            continue;
        }
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(f, bytes).map_err(|e| format!("{}: {e}", f.display()))?;
        changed = true;
    }
    Ok(changed)
}

fn autostart_file() -> PathBuf {
    env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config")).join("autostart").join("shuntway.desktop")
}

/// Значение для `Exec=` файла .desktop: в кавычках, `"` `` ` `` `$` `\` — с обратной косой (спецификация XDG).
fn desktop_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    // В .desktop обратная косая сама экранируется ещё раз (строковое значение).
    out.replace('\\', "\\\\")
}

/// Автозапуск при входе: файл .desktop в `~/.config/autostart` (стандарт XDG: GNOME, KDE, Cinnamon, XFCE, MATE).
/// Сервер (root) запускается не так, а службой systemd.
pub fn set_autostart(on: bool) -> Result<(), String> {
    if is_root() {
        return Err(t!("the server starts as a systemd service: systemctl enable shuntway", "сервер запускается службой systemd: systemctl enable shuntway").into());
    }
    let f = autostart_file();
    if !on {
        return match std::fs::remove_file(&f) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", f.display())),
            _ => Ok(()),
        };
    }
    let exe = std::env::var_os("APPIMAGE").map(PathBuf::from).or_else(|| std::env::current_exe().ok()).ok_or(t!("own program path is unknown", "путь к программе неизвестен"))?;
    let text = format!(
        "[Desktop Entry]\nType=Application\nName=Shuntway\nComment=Shuntway: start on sign-in\nExec={} --tray\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        desktop_quote(&exe.to_string_lossy())
    );
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(&f, text).map_err(|e| format!("{}: {e}", f.display()))
}

/// Автозапуск включён, а файл указывает на старое место (AppImage перенесли) — переписать на нынешнее. Ok(true) —
/// поправлено.
pub fn autostart_fix() -> Result<bool, String> {
    if is_root() || autostart_on() != Some(true) {
        return Ok(false);
    }
    let exe = std::env::var_os("APPIMAGE").map(PathBuf::from).or_else(|| std::env::current_exe().ok()).ok_or("exe")?;
    let text = std::fs::read_to_string(autostart_file()).map_err(|e| e.to_string())?;
    let want = format!("Exec={} --tray", desktop_quote(&exe.to_string_lossy()));
    if text.lines().any(|l| l.trim() == want) {
        return Ok(false);
    }
    set_autostart(true).map(|_| true)
}

/// Есть ли файл автозапуска (и не выключен ли он в настройках рабочего стола: `Hidden=true`).
pub fn autostart_on() -> Option<bool> {
    match std::fs::read_to_string(autostart_file()) {
        Ok(t) => Some(!t.lines().any(|l| l.trim() == "Hidden=true")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// «Отпечаток» сети: интерфейсы с маршрутом по умолчанию (IPv4 и IPv6, без своего адаптера перехвата), их шлюзы и
/// адреса (без `fe80::`). Сеть та же (событие от служебных адресов, контейнеров, своего адаптера) — отпечаток тот же.
/// Только чтение (`/proc/net`, `getifaddrs`).
pub fn net_fingerprint() -> Vec<String> {
    let mut out = Vec::new();
    let mut ifaces: Vec<String> = Vec::new();
    // IPv4: строка «iface 00000000 шлюз …» — маршрут по умолчанию.
    for l in std::fs::read_to_string("/proc/net/route").unwrap_or_default().lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() > 2 && f[1] == "00000000" && f[0] != crate::xrayconf::TUN_NAME {
            out.push(format!("{} gw {}", f[0], f[2]));
            ifaces.push(f[0].to_string());
        }
    }
    // IPv6: назначение ::/0, шлюз — 5-е поле, интерфейс — последнее.
    for l in std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() == 10 && f[0].bytes().all(|b| b == b'0') && f[1] == "00" && f[9] != "lo" && f[9] != crate::xrayconf::TUN_NAME && f[4].bytes().any(|b| b != b'0') {
            out.push(format!("{} gw6 {}", f[9], f[4]));
            ifaces.push(f[9].to_string());
        }
    }
    unsafe {
        let mut ifa: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifa) == 0 {
            let mut p = ifa;
            while let Some(i) = p.as_ref() {
                p = i.ifa_next;
                if i.ifa_addr.is_null() {
                    continue;
                }
                let name = std::ffi::CStr::from_ptr(i.ifa_name).to_string_lossy().to_string();
                if !ifaces.contains(&name) {
                    continue;
                }
                let ip: std::net::IpAddr = match (*i.ifa_addr).sa_family as i32 {
                    libc::AF_INET => std::net::Ipv4Addr::from(u32::from_be((*(i.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr)).into(),
                    libc::AF_INET6 => {
                        let a = std::net::Ipv6Addr::from((*(i.ifa_addr as *const libc::sockaddr_in6)).sin6_addr.s6_addr);
                        if (a.segments()[0] & 0xffc0) == 0xfe80 {
                            continue;
                        }
                        a.into()
                    }
                    _ => continue,
                };
                out.push(format!("{name} {ip}"));
            }
            libc::freeifaddrs(ifa);
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Сколько компьютер проспал с загрузки: `CLOCK_BOOTTIME` идёт и во сне, `CLOCK_MONOTONIC` — нет.
fn slept_total() -> std::time::Duration {
    let now = |c| unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(c, &mut t);
        std::time::Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    now(libc::CLOCK_BOOTTIME).saturating_sub(now(libc::CLOCK_MONOTONIC))
}

/// Слежение за сетью без опросов: ядро присылает изменения интерфейсов и адресов (netlink), поток спит в `recv`.
/// `on_event(slept)`: `slept` — с прошлого события компьютер спал (после сна сеть всегда шевелится — так узнаём и про
/// сон, без отдельного слежения).
pub fn watch_network(on_event: fn(bool)) {
    std::thread::spawn(move || unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
        if fd < 0 {
            return;
        }
        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as u16;
        sa.nl_groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32;
        if libc::bind(fd, &sa as *const libc::sockaddr_nl as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) < 0 {
            libc::close(fd);
            return;
        }
        let mut buf = vec![0u8; 32 * 1024];
        let mut slept = slept_total();
        loop {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error();
                // Прерван или очередь событий переполнилась (их было много) — всё равно «что-то изменилось».
                if e != Some(libc::EINTR) && e != Some(libc::ENOBUFS) {
                    break;
                }
            }
            let now = slept_total();
            let woke = now.saturating_sub(slept) > std::time::Duration::from_secs(5);
            slept = now;
            on_event(woke);
        }
        libc::close(fd);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_tcp() {
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                 0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 100 0 0 10 0\n\
                 1: 0100007F:1F91 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 4343 1 0 100 0 0 10 0\n";
        assert_eq!(listen_inode(t, 8080), Some(4242));
        assert_eq!(listen_inode(t, 8081), None, "не LISTEN");
    }

    #[test]
    fn resolv_conf() {
        let t = "# comment\nnameserver 127.0.0.53\nnameserver fe80::1%eth0\noptions edns0\nnameserver 198.51.100.1\n";
        let ips: Vec<String> = nameservers(t).iter().map(|i| i.to_string()).collect();
        assert_eq!(ips, ["127.0.0.53", "fe80::1", "198.51.100.1"]);
    }

    #[test]
    fn desktop_exec() {
        assert_eq!(desktop_quote("/home/u/Apps/shuntway.AppImage"), "\"/home/u/Apps/shuntway.AppImage\"");
        assert_eq!(desktop_quote("/a b/$x\"y"), "\"/a b/\\\\$x\\\\\"y\"");
    }

    #[test]
    fn clock_format() {
        let c = clock();
        assert_eq!(c.len(), 8);
        assert_eq!(&c[2..3], ":");
    }
}

