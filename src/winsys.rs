//! Связь с Windows: канал «показать окно» для второго запуска, автозапуск через планировщик (только если
//! пользователь включил), IPv6, маршруты сайтов в адаптер перехвата (только в памяти, исчезают вместе с ним).
//! Ничего не пишет в реестр и не трогает настройки настоящих адаптеров.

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

/// DNS-сервер настоящего адаптера и включено ли для него «Шифрование DNS» Windows (DoH).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsServer {
    pub ip: std::net::IpAddr,
    pub doh: bool,
}

/// DNS-серверы, которыми Windows пользуется без Shuntway: у работающих (подключённых) адаптеров со шлюзом, в порядке
/// приоритета адаптеров, без повторов. Отключённые адаптеры (их старые записи в реестре) не в счёт — иначе каждый
/// прямой запрос сначала ждал бы мёртвый сервер. Свой адаптер перехвата (198.18.0.0/15) и служебные IPv6 Windows
/// (`fe80::`, `fec0:0:0:ffff::`) не в счёт. Только чтение.
pub fn dns_servers() -> Vec<DnsServer> {
    use windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    let Some(buf) = adapters_buf() else { return Vec::new() };
    let mut adapters: Vec<(u32, String, Vec<std::net::IpAddr>)> = Vec::new();
    unsafe {
        let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while let Some(ad) = a.as_ref() {
            a = ad.Next;
            if ad.OperStatus != IfOperStatusUp || ad.FirstGatewayAddress.is_null() {
                continue;
            }
            let guid = ad.AdapterName.to_string().unwrap_or_default();
            let mut ips = Vec::new();
            let mut d = ad.FirstDnsServerAddress;
            while let Some(dns) = d.as_ref() {
                d = dns.Next;
                if let Some(ip) = sockaddr_ip(dns.Address.lpSockaddr) {
                    ips.push(ip);
                }
            }
            adapters.push((ad.Ipv4Metric, guid, ips));
        }
    }
    adapters.sort_by_key(|(metric, ..)| *metric);
    let mut out: Vec<DnsServer> = Vec::new();
    for (_, guid, ips) in adapters {
        for ip in ips {
            let skip = match ip {
                std::net::IpAddr::V4(v) => v.octets()[0] == 198 && (v.octets()[1] & 0xfe) == 18,
                std::net::IpAddr::V6(v) => (v.segments()[0] & 0xffc0) == 0xfe80 || v.segments()[0] == 0xfec0,
            };
            if skip || out.iter().any(|d| d.ip == ip) {
                continue;
            }
            // «Шифрование DNS» Windows для этого сервера: DohFlags ≠ 0 (нет ключа или 0 — выключено).
            let family = if ip.is_ipv6() { "Doh6" } else { "Doh" };
            let doh_key = format!(r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{guid}\DohInterfaceSettings\{family}\{ip}");
            let doh = reg_any(&doh_key, "DohFlags").and_then(|v| v.parse::<u64>().ok()).is_some_and(|v| v != 0);
            out.push(DnsServer { ip, doh });
        }
    }
    out
}


/// Адаптеры Windows (`GetAdaptersAddresses`, со шлюзами): буфер со списком `IP_ADAPTER_ADDRESSES_LH`.
fn adapters_buf() -> Option<Vec<u64>> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;
    let mut size: u32 = 16 * 1024;
    for _ in 0..3 {
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if r == 0 {
            return Some(buf);
        }
        if r != 111 {
            // Не ERROR_BUFFER_OVERFLOW — читать нечего.
            return None;
        }
    }
    None
}

/// Адрес из `SOCKADDR` (IPv4 или IPv6).
unsafe fn sockaddr_ip(sa: *const windows::Win32::Networking::WinSock::SOCKADDR) -> Option<std::net::IpAddr> {
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    let f = sa.as_ref()?.sa_family;
    if f == AF_INET {
        Some(std::net::Ipv4Addr::from((*(sa as *const SOCKADDR_IN)).sin_addr.S_un.S_addr.to_ne_bytes()).into())
    } else if f == AF_INET6 {
        Some(std::net::Ipv6Addr::from((*(sa as *const SOCKADDR_IN6)).sin6_addr.u.Byte).into())
    } else {
        None
    }
}

/// «Отпечаток» сети: подключённые адаптеры со шлюзом (без своего адаптера перехвата 198.18.0.0/15), их адреса и
/// шлюзы. Сеть та же (событие от смены служебных адресов, своего адаптера) — отпечаток тот же. Только чтение.
pub fn net_fingerprint() -> Vec<String> {
    use windows::Win32::NetworkManagement::IpHelper::IP_ADAPTER_ADDRESSES_LH;
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    let Some(buf) = adapters_buf() else { return Vec::new() };
    let own = |ip: &std::net::IpAddr| matches!(ip, std::net::IpAddr::V4(v) if v.octets()[0] == 198 && (v.octets()[1] & 0xfe) == 18);
    let mut out = Vec::new();
    unsafe {
        let mut a = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while let Some(ad) = a.as_ref() {
            a = ad.Next;
            if ad.OperStatus != IfOperStatusUp || ad.FirstGatewayAddress.is_null() {
                continue;
            }
            let name = ad.AdapterName.to_string().unwrap_or_default();
            let mut items = Vec::new();
            let mut u = ad.FirstUnicastAddress;
            while let Some(x) = u.as_ref() {
                u = x.Next;
                items.extend(sockaddr_ip(x.Address.lpSockaddr).filter(|ip| !matches!(ip, std::net::IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80)));
            }
            if items.iter().any(own) {
                continue;
            }
            let mut g = ad.FirstGatewayAddress;
            while let Some(x) = g.as_ref() {
                g = x.Next;
                items.extend(sockaddr_ip(x.Address.lpSockaddr));
            }
            out.extend(items.into_iter().map(|ip| format!("{name} {ip}")));
        }
    }
    out.sort();
    out
}

/// Слежение за сетью без опросов: Windows сама вызывает Shuntway при смене IP-адресов (`NotifyUnicastIpAddressChange`)
/// и при выходе из сна (`PowerRegisterSuspendResumeNotification`); `on_event(slept)`. Регистрация — на всё время
/// работы.
pub fn watch_network(on_event: fn(bool)) {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{NotifyUnicastIpAddressChange, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW};
    use windows::Win32::Networking::WinSock::AF_UNSPEC;
    use windows::Win32::System::Power::{PowerRegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS};
    use windows::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND};
    static ON_EVENT: std::sync::OnceLock<fn(bool)> = std::sync::OnceLock::new();
    if ON_EVENT.set(on_event).is_err() {
        return;
    }
    unsafe extern "system" fn addr_changed(_: *const core::ffi::c_void, _: *const MIB_UNICASTIPADDRESS_ROW, _: MIB_NOTIFICATION_TYPE) {
        if let Some(f) = ON_EVENT.get() {
            f(false);
        }
    }
    unsafe extern "system" fn power(_: *const core::ffi::c_void, kind: u32, _: *const core::ffi::c_void) -> u32 {
        if kind == PBT_APMRESUMEAUTOMATIC || kind == PBT_APMRESUMESUSPEND {
            if let Some(f) = ON_EVENT.get() {
                f(true);
            }
        }
        0
    }
    unsafe {
        let mut h = HANDLE::default();
        let _ = NotifyUnicastIpAddressChange(AF_UNSPEC, Some(addr_changed), None, false, &mut h);
        let params: &'static DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
            Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(power), Context: std::ptr::null_mut() }));
        let mut reg: *mut core::ffi::c_void = std::ptr::null_mut();
        let _ = PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, HANDLE(params as *const _ as *mut _), &mut reg);
    }
}

/// Значение HKLM\key любого текстового вида (REG_SZ, REG_MULTI_SZ — строки через \0) или DWORD (как число).
fn reg_any(key: &str, name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, REG_DWORD, REG_VALUE_TYPE, RRF_RT_ANY};
    let k = wide(key);
    let n = wide(name);
    let mut buf = vec![0u8; 4096];
    let mut size = buf.len() as u32;
    let mut ty = REG_VALUE_TYPE::default();
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(k.as_ptr()), PCWSTR(n.as_ptr()), RRF_RT_ANY, Some(&mut ty), Some(buf.as_mut_ptr() as *mut _), Some(&mut size)) };
    if r.is_err() {
        return None;
    }
    if ty == REG_DWORD {
        return Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]).to_string());
    }
    if ty == windows::Win32::System::Registry::REG_QWORD {
        return Some(u64::from_le_bytes([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]]).to_string());
    }
    let words: Vec<u16> = buf[..size as usize].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    Some(String::from_utf16_lossy(&words).trim_end_matches('\0').to_string())
}

/// Есть ли у компьютера настоящий IPv6 в интернет: маршрут к внешнему IPv6-адресу идёт с внешнего (2000::/3)
/// адреса. Без отправки пакетов (`connect` у UDP только выбирает маршрут), мгновенно. Внутренние `fe80::`/`fd..`
/// и адрес самого перехвата (`fc00::`) не в счёт — так же решает и сама Windows, ходить ли по IPv6.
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

/// Запущен ли процесс с правами администратора (повышенный токен).
pub fn is_elevated() -> bool {
    use windows::Win32::Security::{TokenElevation, TOKEN_ELEVATION};
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut e = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let r = GetTokenInformation(token, TokenElevation, Some(&mut e as *mut _ as *mut _), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len);
        let _ = CloseHandle(token);
        r.is_ok() && e.TokenIsElevated != 0
    }
}

/// Запустить этот же exe с правами администратора (окно разрешения Windows) с теми же параметрами. Отказ в
/// разрешении — Err.
pub fn relaunch_elevated(args: &[String]) -> Result<(), String> {
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_DEFAULT, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let params = args.iter().map(|a| if a.contains(' ') || a.is_empty() { format!("\"{a}\"") } else { a.clone() }).collect::<Vec<_>>().join(" ");
    let (verb, file, par) = (wide("runas"), wide(&exe.to_string_lossy()), wide(&params));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_DEFAULT,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(par.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }.map_err(|e| e.message())
}

/// Папка установки — `C:\\Program Files\\Shuntway`: пишет туда только администратор, поэтому программу с правами
/// администратора (и её Xray) не подменить программой без прав.
pub fn install_dir() -> Option<std::path::PathBuf> {
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_ProgramFiles, KF_FLAG_DEFAULT};
    static DIR: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    DIR.get_or_init(|| unsafe {
        let p = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const _));
        s.map(|s| std::path::PathBuf::from(s).join("Shuntway"))
    })
    .clone()
}

/// Запущена ли эта копия из папки установки (сравнение без учёта регистра — пути Windows).
pub fn running_installed() -> bool {
    let (Some(dir), Ok(me)) = (install_dir(), std::env::current_exe()) else { return false };
    me.parent().is_some_and(|p| p.to_string_lossy().to_lowercase() == dir.to_string_lossy().to_lowercase())
}

/// Версия программы `exe` (`shuntway.exe --version`), без окна. Не ответила за 3 с (старая версия без
/// `--version` запустилась как обычное приложение) — завершаем именно этот процесс и считаем версию неизвестной.
pub fn exe_version(exe: &std::path::Path) -> Option<String> {
    exe_version_cmd(Command::new(exe).arg("--version"), 3000)
}

fn exe_version_cmd(cmd: &mut Command, timeout_ms: u32) -> Option<String> {
    use std::io::Read;
    use std::os::windows::io::AsRawHandle;
    use std::process::Stdio;
    use windows::Win32::Foundation::WAIT_OBJECT_0;
    use windows::Win32::System::Threading::WaitForSingleObject;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(NO_WINDOW)
        .spawn()
        .ok()?;
    let waited = unsafe { WaitForSingleObject(HANDLE(child.as_raw_handle() as _), timeout_ms) };
    if waited != WAIT_OBJECT_0 {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    let mut buf = Vec::new();
    child.stdout.take()?.take(128).read_to_end(&mut buf).ok()?;
    let v = String::from_utf8_lossy(&buf).trim().to_string();
    (!v.is_empty() && v.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(v)
}

/// Поставить себя в `dir` (с правами администратора): `shuntway.exe` (прежний — в `.old`, он мог быть запущен),
/// `shuntway-cli.exe` рядом (если есть), скачанные версии Xray из `%LOCALAPPDATA%`, ярлыки «Shuntway» на рабочем
/// столе и в меню «Пуск». Возвращает путь установленного `shuntway.exe`.
pub fn install_self(dir: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let target = dir.join("shuntway.exe");
    if target.exists() {
        let old = dir.join("shuntway.exe.old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&target, &old).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    std::fs::copy(&me, &target).map_err(|e| format!("{}: {e}", target.display()))?;
    if let Some(cli) = me.parent().map(|p| p.join("shuntway-cli.exe")).filter(|p| p.is_file()) {
        let _ = std::fs::copy(&cli, dir.join("shuntway-cli.exe"));
    }
    // Уже скачанный Xray — не качать заново.
    let from = crate::paths::local_dir().join("core");
    for e in std::fs::read_dir(&from).into_iter().flatten().flatten() {
        let dst = dir.join("core").join(e.file_name());
        if e.path().is_dir() && !dst.exists() {
            let _ = copy_dir(&e.path(), &dst);
        }
    }
    let icon = target.clone();
    for desktop in [true, false] {
        if let Some(d) = shell_folder(desktop) {
            let _ = create_shortcut(&d.join("Shuntway.lnk"), &target, "", &icon, "Shuntway");
        }
    }
    Ok(target)
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)?.flatten() {
        let dst = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &dst)?;
        } else {
            std::fs::copy(e.path(), dst)?;
        }
    }
    Ok(())
}

/// Папка рабочего стола (`desktop`) или меню «Пуск» → «Программы» этого пользователя.
pub fn shell_folder(desktop: bool) -> Option<std::path::PathBuf> {
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_Desktop, FOLDERID_Programs, KF_FLAG_DEFAULT};
    unsafe {
        let p = SHGetKnownFolderPath(if desktop { &FOLDERID_Desktop } else { &FOLDERID_Programs }, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        windows::Win32::System::Com::CoTaskMemFree(Some(p.0 as *const _));
        s.map(std::path::PathBuf::from)
    }
}

/// Ярлык `.lnk`: что запускать, с какими параметрами, иконка (файл и номер), описание. Есть — перезаписывается.
pub fn create_shortcut(lnk: &std::path::Path, target: &std::path::Path, args: &str, icon: &std::path::Path, description: &str) -> Result<(), String> {
    use windows::core::Interface;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    unsafe {
        // Уже инициализирован в другом режиме — не ошибка: ярлык создаётся и так.
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).map_err(|e| e.message())?;
        let (t, a, i, d) = (wide(&target.to_string_lossy()), wide(args), wide(&icon.to_string_lossy()), wide(description));
        link.SetPath(PCWSTR(t.as_ptr())).map_err(|e| e.message())?;
        link.SetArguments(PCWSTR(a.as_ptr())).map_err(|e| e.message())?;
        link.SetIconLocation(PCWSTR(i.as_ptr()), 0).map_err(|e| e.message())?;
        link.SetDescription(PCWSTR(d.as_ptr())).map_err(|e| e.message())?;
        if let Some(dir) = target.parent() {
            let w = wide(&dir.to_string_lossy());
            link.SetWorkingDirectory(PCWSTR(w.as_ptr())).map_err(|e| e.message())?;
        }
        let file: IPersistFile = link.cast().map_err(|e| e.message())?;
        let l = wide(&lnk.to_string_lossy());
        file.Save(PCWSTR(l.as_ptr()), true).map_err(|e| e.message())
    }
}

/// Путь цели ярлыка `.lnk` (что он запускает). Только чтение.
pub fn shortcut_target(lnk: &std::path::Path) -> Option<std::path::PathBuf> {
    use windows::core::Interface;
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, STGM};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        let l = wide(&lnk.to_string_lossy());
        file.Load(PCWSTR(l.as_ptr()), STGM(0)).ok()?;
        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(&buf[..n]);
        (!s.is_empty()).then(|| std::path::PathBuf::from(s))
    }
}

/// Есть ли адаптер с таким именем (адаптер перехвата появился). Только чтение.
pub fn adapter_exists(alias: &str) -> bool {
    use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    let w = wide(alias);
    let mut luid = NET_LUID_LH::default();
    unsafe { ConvertInterfaceAliasToLuid(PCWSTR(w.as_ptr()), &mut luid) }.is_ok()
}

/// Маршрут подсети в адаптер `alias` (без шлюза — как маршруты самого перехвата) — поставить или снять. Только в
/// памяти Windows: исчезает вместе с адаптером (Shuntway или Xray завершились) и при перезагрузке. Уже есть при
/// добавлении / нет при снятии — не ошибка.
pub fn route(alias: &str, ip: std::net::IpAddr, bits: u8, add: bool) -> Result<(), String> {
    use windows::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS};
    use windows::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6};
    let w = wide(alias);
    let mut luid = NET_LUID_LH::default();
    unsafe { ConvertInterfaceAliasToLuid(PCWSTR(w.as_ptr()), &mut luid) }
        .ok()
        .map_err(|e| tf!("no adapter {alias}: {e}", "нет адаптера {alias}: {e}"))?;
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    match ip {
        std::net::IpAddr::V4(a) => {
            row.DestinationPrefix.Prefix.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(a.octets()) } },
                ..Default::default()
            };
            row.NextHop.Ipv4 = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
        }
        std::net::IpAddr::V6(a) => {
            row.DestinationPrefix.Prefix.Ipv6 = SOCKADDR_IN6 { sin6_family: AF_INET6, sin6_addr: IN6_ADDR { u: IN6_ADDR_0 { Byte: a.octets() } }, ..Default::default() };
            row.NextHop.Ipv6 = SOCKADDR_IN6 { sin6_family: AF_INET6, ..Default::default() };
        }
    }
    row.DestinationPrefix.PrefixLength = bits;
    let r = unsafe { if add { CreateIpForwardEntry2(&row) } else { DeleteIpForwardEntry2(&row) } };
    if r.is_ok() || (add && r == ERROR_OBJECT_ALREADY_EXISTS) || (!add && r == ERROR_NOT_FOUND) {
        Ok(())
    } else {
        Err(tf!("route {ip}/{bits}: {}", "маршрут {ip}/{bits}: {}", r.to_hresult().message()))
    }
}

/// Строка из `HKLM\<key>` (REG_SZ); нет — None. Только чтение.
pub fn reg_string(key: &str, name: &str) -> Option<String> {
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};
    let key = wide(key);
    let name = wide(name);
    let mut buf = [0u16; 256];
    let mut size = (buf.len() * 2) as u32;
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr()), PCWSTR(name.as_ptr()), RRF_RT_REG_SZ, None, Some(buf.as_mut_ptr() as *mut _), Some(&mut size)) };
    if r.is_err() {
        return None;
    }
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..n])).filter(|s| !s.is_empty())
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

#[cfg(test)]
mod ipv6_tests {
    /// Только смотрит маршрут — не падает и не шлёт пакетов. Значение зависит от сети компьютера.
    #[test]
    fn ipv6_internet_runs() {
        println!("ipv6_internet = {}", super::ipv6_internet());
        println!("dns_servers = {:?}", super::dns_servers());
    }
}

#[cfg(test)]
mod tests {
    /// Живые адаптеры этого компьютера: печатает, что нашлось; служебных IPv6 и адреса перехвата нет.
    #[test]
    fn dns_servers_of_up_adapters() {
        let v = super::dns_servers();
        println!("{v:?}");
        assert!(v.iter().all(|d| match d.ip {
            std::net::IpAddr::V4(x) => !(x.octets()[0] == 198 && (x.octets()[1] & 0xfe) == 18),
            std::net::IpAddr::V6(x) => (x.segments()[0] & 0xffc0) != 0xfe80,
        }));
    }

    #[test]
    fn exe_version_parses_and_kills_on_timeout() {
        let mut fast = std::process::Command::new("cmd");
        fast.args(["/c", "echo", "0.1.2"]);
        assert_eq!(super::exe_version_cmd(&mut fast, 3000).as_deref(), Some("0.1.2"));

        let mut slow = std::process::Command::new("ping");
        slow.args(["-n", "6", "127.0.0.1"]);
        let t0 = std::time::Instant::now();
        assert_eq!(super::exe_version_cmd(&mut slow, 200), None);
        assert!(t0.elapsed() < std::time::Duration::from_secs(2), "процесс должен завершиться по таймауту");
    }

    #[test]
    fn shortcut_target_reads_created_lnk() {
        let dir = std::env::temp_dir().join(format!("sw-lnk-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lnk = dir.join("Test Shuntway.lnk");
        let me = std::env::current_exe().unwrap();
        super::create_shortcut(&lnk, &me, "--run \"Test\"", &me, "Test via Shuntway").unwrap();
        let got = super::shortcut_target(&lnk).expect("цель ярлыка");
        assert_eq!(got.to_string_lossy().to_lowercase(), me.to_string_lossy().to_lowercase());
        let _ = std::fs::remove_dir_all(&dir);
    }
}