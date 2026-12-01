//! Связь с Windows: канал «показать окно» для второго запуска, автозапуск через планировщик (только если
//! пользователь включил), IPv6. Ничего не пишет в реестр и не трогает сетевые настройки.

use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const PIPE: &str = r"\\.\pipe\Shuntway";
const NO_WINDOW: u32 = 0x0800_0000;

/// Перехват программ и сайтов (TUN) и защита от утечек (WFP) есть.
pub const CAN_INTERCEPT: bool = true;
/// Имя адаптера перехвата (Wintun).
pub const TUN_NAME: &str = "Shuntway";

/// Права на перехват в Windows — у самого приложения (манифест «от администратора»), Xray их наследует.
pub fn grant_tun_rights(_xray: &std::path::Path) -> Result<bool, String> {
    Ok(false)
}

/// Метка соединений не нужна: защита от утечек в Windows различает программы по пути.
pub fn xray_mark(_xray: &std::path::Path) -> Option<u32> {
    None
}

/// Остановить Xray. Адаптер Wintun и маршруты Windows убирает сама, когда процесс завершается.
pub fn stop_child(c: &mut Child) {
    let _ = c.kill();
    let _ = c.wait();
}

/// Открыть папку в Проводнике.
pub fn open_folder(dir: &str) {
    let _ = Command::new("explorer.exe").arg(dir).spawn();
}
/// Имя исполняемого файла Xray и архив его выпуска на GitHub.
pub const XRAY_EXE: &str = "xray.exe";
pub const XRAY_ASSET: &str = "Xray-windows-64.zip";
/// Файл выпуска Shuntway для этой ОС.
pub const SELF_ASSET: &str = "shuntway.exe";

/// Подключиться к каналу запущенного экземпляра.
pub fn connect() -> Option<std::fs::File> {
    std::fs::OpenOptions::new().read(true).write(true).open(PIPE).ok()
}

/// Первый экземпляр: именованный мьютекс. Держим до конца процесса (ручку не закрываем — Windows закроет при выходе).
pub fn single_instance() -> bool {
    use windows::core::w;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    unsafe {
        let Ok(h) = CreateMutexW(None, true, w!("Local\\Shuntway-single")) else { return false };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // Закрыть свою ручку: иначе мьютекс жил бы и после выхода первого экземпляра (ожидание `--updated`).
            let _ = CloseHandle(h);
            return false;
        }
    }
    true
}

/// Путь своего exe, который заменяет самообновление.
pub fn self_exe() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

/// Скачанный файл — программа этой ОС.
pub fn is_program(bytes: &[u8]) -> bool {
    bytes.get(..2) == Some(b"MZ")
}

/// Сделать скачанный файл запускаемым (в Windows ничего не нужно).
pub fn make_executable(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}

/// Файл с секретами — только этому пользователю. В Windows права папок `%APPDATA%` / `%LOCALAPPDATA%` и так такие.
pub fn restrict(_path: &std::path::Path) {}

/// Время ЧЧ:ММ:СС по местному времени.
pub fn clock() -> String {
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

/// Короткий запуск без окна консоли.
pub fn quiet(cmd: &mut Command) -> &mut Command {
    cmd.creation_flags(NO_WINDOW)
}

/// Запуск фонового процесса (Xray), который не переживёт приложение, даже если оно упадёт: Job Object с
/// «убить всех при закрытии». Второе — ошибка привязки (процесс запущен, но может пережить приложение).
pub fn spawn_tied(cmd: &mut Command) -> std::io::Result<(Child, Result<Tie, String>)> {
    let child = cmd.creation_flags(NO_WINDOW).spawn()?;
    let tie = Tie::new().and_then(|j| j.assign(&child).map(|_| j));
    Ok((child, tie))
}

/// Привязка процесса к приложению (Job Object). Пока жива — процесс живёт; закрыта — Windows его завершает.
pub struct Tie(HANDLE);

unsafe impl Send for Tie {}

impl Tie {
    fn new() -> Result<Tie, String> {
        use windows::Win32::System::JobObjects::*;
        unsafe {
            let h = CreateJobObjectW(None, None).map_err(|e| e.to_string())?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(h, JobObjectExtendedLimitInformation, &info as *const _ as *const _, std::mem::size_of_val(&info) as u32)
                .map_err(|e| e.to_string())?;
            Ok(Tie(h))
        }
    }

    fn assign(&self, child: &Child) -> Result<(), String> {
        use std::os::windows::io::AsRawHandle;
        unsafe { windows::Win32::System::JobObjects::AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle() as _)).map_err(|e| e.to_string()) }
    }
}

impl Drop for Tie {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Порт не открылся: особая причина этой ОС (диапазоны, зарезервированные Windows), если есть.
pub fn port_error(e: &std::io::Error) -> Option<String> {
    (e.raw_os_error() == Some(10013)).then(|| t!("reserved by Windows (WSL / Hyper-V)", "зарезервирован Windows (WSL / Hyper-V)").into())
}

/// Имя процесса, слушающего TCP-порт (таблица соединений Windows).
pub fn port_owner(port: u16) -> Option<String> {
    use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER};
    let mut size = 0u32;
    unsafe {
        let _ = GetExtendedTcpTable(None, &mut size, false, 2, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 64];
        if GetExtendedTcpTable(Some(buf.as_mut_ptr() as *mut _), &mut size, false, 2, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0 {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        let pid = rows.iter().find(|r| u16::from_be((r.dwLocalPort & 0xffff) as u16) == port)?.dwOwningPid;
        let exe = crate::procs::snapshot().into_iter().find(|p| p.pid == pid)?.exe;
        exe.rsplit(['\\', '/']).next().map(str::to_string)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// SID текущего пользователя строкой («S-1-5-21-…»).
pub fn user_sid() -> Result<String, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| e.to_string())?;
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let r = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr() as *mut _), len, &mut len);
        let _ = CloseHandle(token);
        r.map_err(|e| e.to_string())?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s).map_err(|e| e.to_string())?;
        let out = s.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(HLOCAL(s.0 as _));
        out
    }
}

/// Сервер канала: каждое подключение — одна строка-запрос JSON → одна строка-ответ.
/// Доступ — только этому пользователю; метка Medium — чтобы и запуск без прав администратора мог показать окно.
pub fn serve<F>(handler: F) -> Result<(), String>
where
    F: Fn(serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
{
    let sddl = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)S:(ML;;NW;;;ME)", user_sid()?);
    let handler = std::sync::Arc::new(handler);
    std::thread::spawn(move || loop {
        let pipe = unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let w = wide(&sddl);
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(w.as_ptr()), SDDL_REVISION_1, &mut sd, None).is_err() {
                return;
            }
            let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
            let name = wide(PIPE);
            let h = CreateNamedPipeW(PCWSTR(name.as_ptr()), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, PIPE_UNLIMITED_INSTANCES, 64 * 1024, 64 * 1024, 0, Some(&sa));
            let _ = LocalFree(HLOCAL(sd.0));
            if h.is_invalid() {
                std::thread::sleep(std::time::Duration::from_secs(2));
                continue;
            }
            // Клиент мог подключиться между Create и Connect — тогда ошибка ERROR_PIPE_CONNECTED, это нормально.
            let _ = ConnectNamedPipe(h, None);
            h.0 as isize
        };
        let handler = handler.clone();
        std::thread::spawn(move || {
            // HANDLE не Send — передаём числом.
            let file = unsafe { std::fs::File::from_raw_handle(pipe as _) };
            let Ok(clone) = file.try_clone() else { return };
            // Не больше 1 МБ на запрос.
            let mut reader = BufReader::new(std::io::Read::take(clone, 1_000_000));
            let mut line = String::new();
            if reader.read_line(&mut line).is_ok() && line.ends_with('\n') {
                let answer = match serde_json::from_str(&line) {
                    Ok(req) => handler(req),
                    Err(e) => serde_json::json!({ "ok": false, "error": tf!("invalid request: {e}", "неверный запрос: {e}") }),
                };
                let mut w = file;
                let _ = writeln!(w, "{answer}");
                let _ = w.flush();
            }
        });
    });
    Ok(())
}

/// Автозапуск: задача планировщика при входе, с наивысшими правами (из «Автозагрузки» Windows
/// программы с правами не запускает), работает и от батареи.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let run = |args: &[&str]| -> Result<(), String> {
        let out = Command::new("schtasks").args(args).creation_flags(NO_WINDOW).output().map_err(|e| e.to_string())?;
        if out.status.success() { Ok(()) } else { Err(tf!("schtasks: code {:?}", "schtasks: код {:?}", out.status.code())) }
    };
    if !on {
        let _ = run(&["/Delete", "/TN", "Shuntway", "/F"]);
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let user = format!("{}\\{}", std::env::var("USERDOMAIN").unwrap_or_default(), std::env::var("USERNAME").unwrap_or_default());
    // Имя пользователя попадает в XML — спецсимволы (&, <, кавычки) экранируются.
    let user = xml_escape(&user);
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Shuntway: start on logon</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{}</Command><Arguments>--tray</Arguments></Exec></Actions>
</Task>"#,
        xml_escape(&exe.to_string_lossy())
    );
    let f = crate::paths::run_dir().join("autostart.xml");
    std::fs::create_dir_all(crate::paths::run_dir()).map_err(|e| e.to_string())?;
    // schtasks ждёт UTF-16 с BOM.
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(|u| u.to_le_bytes()));
    std::fs::write(&f, bytes).map_err(|e| e.to_string())?;
    let r = run(&["/Create", "/TN", "Shuntway", "/XML", &f.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&f);
    r
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Есть ли задача автозапуска. None — schtasks не запустился (не знаем).
pub fn autostart_on() -> Option<bool> {
    Command::new("schtasks").args(["/Query", "/TN", "Shuntway"]).creation_flags(NO_WINDOW).output().ok().map(|o| o.status.success())
}

/// Включён ли IPv6: чтение `Tcpip6\Parameters\DisabledComponents` (0xFF — выключен целиком). Только чтение реестра,
/// без запуска процессов.
pub fn ipv6_enabled() -> bool {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
    let key = wide(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters");
    let name = wide("DisabledComponents");
    let mut value: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), PCWSTR(name.as_ptr()), RRF_RT_REG_DWORD, None, Some(&mut value as *mut u32 as *mut _), Some(&mut size)) };
    if r.is_err() {
        return true;
    }
    value & 0xFF != 0xFF
}

/// Текст в буфер обмена.
pub fn set_clipboard(text: &str) -> Result<(), String> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows::Win32::System::Ole::CF_UNICODETEXT;
    let data = wide(text);
    unsafe {
        OpenClipboard(None).map_err(|e| tf!("clipboard: {e}", "буфер обмена: {e}"))?;
        let r = (|| -> Result<(), String> {
            EmptyClipboard().map_err(|e| e.to_string())?;
            let h = GlobalAlloc(GMEM_MOVEABLE, data.len() * 2).map_err(|e| e.to_string())?;
            let p = GlobalLock(h) as *mut u16;
            if p.is_null() {
                return Err(t!("clipboard: out of memory", "буфер обмена: нет памяти").into());
            }
            std::ptr::copy_nonoverlapping(data.as_ptr(), p, data.len());
            let _ = GlobalUnlock(h);
            SetClipboardData(CF_UNICODETEXT.0 as u32, HANDLE(h.0)).map_err(|e| e.to_string())?;
            Ok(())
        })();
        let _ = CloseClipboard();
        r
    }
}
