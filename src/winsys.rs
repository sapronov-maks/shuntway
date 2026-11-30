//! Связь с Windows: канал «показать окно» для второго запуска, автозапуск через планировщик (только если
//! пользователь включил), IPv6. Ничего не пишет в реестр и не трогает сетевые настройки.

use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
use windows::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub const PIPE: &str = r"\\.\pipe\Shuntway";
const NO_WINDOW: u32 = 0x0800_0000;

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
pub fn serve_pipe<F>(handler: F) -> Result<(), String>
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
