//! Связь с Linux: сокет «показать окно» для второго запуска, один экземпляр (flock), автозапуск — файл
//! `~/.config/autostart/shuntway.desktop` (стандарт XDG: GNOME, KDE, Cinnamon, XFCE, MATE), буфер обмена (Wayland и X11),
//! права Xray на перехват (`setcap` через `pkexec` — пароль один раз на версию Xray). Само приложение работает без root.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{mpsc, Mutex, OnceLock};

/// Перехват программ и сайтов (TUN) и защита от утечек есть.
pub const CAN_INTERCEPT: bool = true;
/// Имя адаптера перехвата (в Linux — до 15 знаков, по нему же правила защиты от утечек).
pub const TUN_NAME: &str = "shuntway0";
/// Метка соединений Xray (SO_MARK): защита от утечек пропускает в интернет только их.
pub const XRAY_MARK: u32 = 0x5357;
/// Права Xray, выдаваемые `setcap`: адаптер и маршруты, привязка к интерфейсу, метка соединений.
const CAPS: &str = "cap_net_admin,cap_net_raw+ep";
/// Имя исполняемого файла Xray и архив его выпуска на GitHub.
pub const XRAY_EXE: &str = "xray";
#[cfg(target_arch = "x86_64")]
pub const XRAY_ASSET: &str = "Xray-linux-64.zip";
#[cfg(target_arch = "aarch64")]
pub const XRAY_ASSET: &str = "Xray-linux-arm64-v8a.zip";
/// Файл выпуска Shuntway для этой ОС.
#[cfg(target_arch = "x86_64")]
pub const SELF_ASSET: &str = "shuntway-x86_64.AppImage";
#[cfg(target_arch = "aarch64")]
pub const SELF_ASSET: &str = "shuntway-aarch64.AppImage";

/// Папка для сокета и блокировки: `$XDG_RUNTIME_DIR` (своя у пользователя, только ему), иначе временная с uid.
fn runtime_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir()) {
        Some(d) => d,
        None => {
            let d = std::env::temp_dir().join(format!("shuntway-{}", unsafe { libc::getuid() }));
            let _ = std::fs::create_dir_all(&d);
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
            d
        }
    }
}

fn socket_path() -> PathBuf {
    runtime_dir().join("shuntway.sock")
}

/// Подключиться к сокету запущенного экземпляра.
pub fn connect() -> Option<UnixStream> {
    UnixStream::connect(socket_path()).ok()
}

/// Первый экземпляр: блокировка файла (flock). Снимается сама, когда процесс завершается (в том числе при падении),
/// поэтому «зависших» блокировок не бывает. Файл держим открытым до конца процесса.
pub fn single_instance() -> bool {
    use std::os::fd::AsRawFd;
    static LOCK: OnceLock<std::fs::File> = OnceLock::new();
    if LOCK.get().is_some() {
        return true;
    }
    let Ok(f) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(runtime_dir().join("shuntway.lock")) else { return false };
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return false;
    }
    let _ = LOCK.set(f);
    true
}

/// Сервер сокета: каждое подключение — одна строка-запрос JSON → одна строка-ответ. Сокет — только этому
/// пользователю (права 0600, папка `$XDG_RUNTIME_DIR` и так только его). Вызывать после `single_instance`.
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
                        Err(e) => serde_json::json!({ "ok": false, "error": tf!("invalid request: {e}", "неверный запрос: {e}") }),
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

/// Путь своего файла, который заменяет самообновление: у AppImage — сам файл AppImage (`$APPIMAGE`), не
/// распакованный во временную папку exe.
pub fn self_exe() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE").map(PathBuf::from).filter(|p| p.is_file()).or_else(|| std::env::current_exe().ok())
}

/// Скачанный файл — программа Linux (ELF; AppImage — тоже ELF).
pub fn is_program(bytes: &[u8]) -> bool {
    bytes.get(..4) == Some(b"\x7fELF")
}

/// Сделать скачанный файл запускаемым.
pub fn make_executable(path: &Path) -> Result<(), String> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Файл с секретами (настройки, конфиг Xray) — только этому пользователю.
pub fn restrict(path: &Path) {
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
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

/// Права на сеть у файла Xray (CAP_NET_ADMIN и CAP_NET_RAW в разрешённых и действующих) — выданы `setcap`.
/// Приложение запущено от root — права у Xray и так есть.
pub fn net_rights(xray: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    let Ok(path) = std::ffi::CString::new(xray.as_os_str().as_bytes()) else { return false };
    // struct vfs_cap_data: magic_etc (u32, младший бит — «действующие»), затем permitted/inheritable (u32 ×2, ×2).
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

/// Выдать Xray права на перехват: `pkexec setcap …` — система спросит пароль администратора (окно своего рабочего
/// стола). true — выдали сейчас, false — уже были. Права держатся на самом файле: новой версии Xray — заново.
pub fn grant_tun_rights(xray: &Path) -> Result<bool, String> {
    if net_rights(xray) {
        return Ok(false);
    }
    let setcap = find_tool("setcap").ok_or(t!(
        "setcap not found: install libcap2-bin (Debian, Ubuntu, Mint) or libcap",
        "нет setcap: установите libcap2-bin (Debian, Ubuntu, Mint) или libcap",
    ))?;
    pkexec(Command::new(&setcap).arg(CAPS).arg(xray))?;
    if net_rights(xray) {
        Ok(true)
    } else {
        Err(t!(
            "Xray did not get network rights (is the home folder mounted with nosuid?)",
            "Xray не получил права на сеть (домашняя папка смонтирована с nosuid?)",
        )
        .into())
    }
}

/// Запуск от имени администратора через polkit (`pkexec`): окно пароля рабочего стола, в терминале — вопрос там же.
pub fn pkexec(cmd: &mut Command) -> Result<(), String> {
    let pk = find_tool("pkexec").ok_or(t!("pkexec not found: install polkit", "нет pkexec: установите polkit"))?;
    let program = cmd.get_program().to_owned();
    let args: Vec<_> = cmd.get_args().map(|a| a.to_owned()).collect();
    let out = Command::new(pk).arg(program).args(args).stdin(std::process::Stdio::null()).output().map_err(|e| format!("pkexec: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(()),
        // 126 — окно пароля закрыли, 127 — не разрешено (или нет агента polkit).
        Some(126) | Some(127) => Err(t!("administrator password was not entered", "пароль администратора не введён").into()),
        _ => {
            let err = String::from_utf8_lossy(&out.stderr);
            let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").trim().to_string();
            Err(tf!("as administrator: {last}", "от администратора: {last}"))
        }
    }
}

/// Системная программа: в `PATH` или в обычных папках (`/usr/sbin` у обычного пользователя в `PATH` бывает не всегда).
fn find_tool(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].map(PathBuf::from))
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

/// Метка соединений для конфига Xray — только если Xray может её ставить (есть права); иначе соединения
/// не открывались бы вовсе.
pub fn xray_mark(xray: &Path) -> Option<u32> {
    net_rights(xray).then_some(XRAY_MARK)
}

/// Остановить Xray мягко (SIGTERM): он сам убирает адаптер и маршруты; не вышел за 3 с — SIGKILL.
pub fn stop_child(c: &mut Child) {
    unsafe {
        libc::kill(c.id() as libc::pid_t, libc::SIGTERM);
    }
    for _ in 0..30 {
        if matches!(c.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = c.kill();
    let _ = c.wait();
}

/// Открыть папку в файловом менеджере рабочего стола.
pub fn open_folder(dir: &str) {
    let _ = Command::new("xdg-open").arg(dir).stdin(std::process::Stdio::null()).spawn();
}

/// Короткий запуск (в Linux окна консоли не бывает — ничего не нужно).
pub fn quiet(cmd: &mut Command) -> &mut Command {
    cmd
}

/// Привязка процесса к приложению. В Linux она — в самом процессе (PR_SET_PDEATHSIG), отдельного объекта нет.
pub struct Tie;

type SpawnJob = (Command, mpsc::Sender<std::io::Result<Child>>);

/// Запуск фонового процесса (Xray), который не переживёт приложение, даже если оно упадёт: ядро убивает его
/// (SIGKILL), когда завершается запустивший поток. Поэтому запуск — всегда из одного вечного потока: потоки
/// действий приложения короткие, и Xray, запущенный из такого, умер бы вместе с ним.
pub fn spawn_tied(cmd: &mut Command) -> std::io::Result<(Child, Result<Tie, String>)> {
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
            // Приложение успело завершиться между fork и prctl — сигнала уже не будет, выходим сами.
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
    let child = reply_rx.recv().map_err(|_| std::io::Error::other("spawner thread is gone"))??;
    Ok((child, Ok(Tie)))
}

/// Порт не открылся: особая причина этой ОС, если есть.
pub fn port_error(e: &std::io::Error) -> Option<String> {
    (e.raw_os_error() == Some(libc::EACCES)).then(|| t!("ports below 1024 need root", "порты ниже 1024 — только с правами root").into())
}

/// Имя процесса, слушающего TCP-порт: `/proc/net/tcp{,6}` → номер сокета → чей он (`/proc/<pid>/fd`). Чужие
/// процессы (другого пользователя, root) не видны — тогда None.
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

/// Номер сокета (inode), слушающего порт, из таблицы `/proc/net/tcp`: «sl local rem st … inode».
fn listen_inode(table: &str, port: u16) -> Option<u64> {
    table.lines().skip(1).find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let local_port = u16::from_str_radix(f.get(1)?.rsplit(':').next()?, 16).ok()?;
        // 0A — LISTEN.
        (local_port == port && *f.get(3)? == "0A").then(|| f.get(9)?.parse().ok()).flatten()
    })
}

fn autostart_file() -> PathBuf {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"));
    config.join("autostart").join("shuntway.desktop")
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

/// Автозапуск: файл .desktop в `~/.config/autostart` — его понимают все рабочие столы (стандарт XDG Autostart).
pub fn set_autostart(on: bool) -> Result<(), String> {
    let f = autostart_file();
    if !on {
        return match std::fs::remove_file(&f) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", f.display())),
            _ => Ok(()),
        };
    }
    let exe = self_exe().ok_or(t!("own program path is unknown", "путь к программе неизвестен"))?;
    let text = format!(
        "[Desktop Entry]\nType=Application\nName=Shuntway\nComment=Shuntway: start on sign-in\nExec={} --tray\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
        desktop_quote(&exe.to_string_lossy())
    );
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(&f, text).map_err(|e| format!("{}: {e}", f.display()))
}

/// Есть ли файл автозапуска (и не выключен ли он в настройках рабочего стола: `Hidden=true`).
pub fn autostart_on() -> Option<bool> {
    match std::fs::read_to_string(autostart_file()) {
        Ok(t) => Some(!t.lines().any(|l| l.trim() == "Hidden=true")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// Включён ли IPv6 в системе.
pub fn ipv6_enabled() -> bool {
    std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6").map(|v| v.trim() == "0").unwrap_or(false)
}

/// Текст в буфер обмена. В X11 текст отдаёт тот, кто его скопировал, — объект буфера живёт до конца приложения.
pub fn set_clipboard(text: &str) -> Result<(), String> {
    static CLIP: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);
    let mut c = CLIP.lock().unwrap_or_else(|e| e.into_inner());
    if c.is_none() {
        *c = Some(arboard::Clipboard::new().map_err(|e| tf!("clipboard: {e}", "буфер обмена: {e}"))?);
    }
    c.as_mut().unwrap().set_text(text).map_err(|e| tf!("clipboard: {e}", "буфер обмена: {e}"))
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
