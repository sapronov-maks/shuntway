//! Проверки: прокси напрямую (без Xray — работает и при выключенном приложении) и порты.
//! Прокси: один запрос `http://www.cloudflare.com/cdn-cgi/trace` через прокси (туннель CONNECT / SOCKS5 — свой,
//! логин и пароль — как есть) → отклик, выходной IP (`ip=`), страна (`loc=`). По `http://`, не `https://`: без
//! второго TLS-рукопожатия (с Cloudflare) — ~1,7 КБ вместо ~7 КБ и меньше процессора (решение пользователя 03.12);
//! до сервера прокси трафик и так шифрует сам прокси. Прокси не пускает туннель на порт 80 (бывает у HTTP-прокси) —
//! тот же запрос по `https://` (TLS — rustls, как у ureq). Cloudflare видит выходной IP прокси, не пользователя.

use crate::model::{Check, ProxyKind};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// `http://www.cloudflare.com/cdn-cgi/trace` (запасной — `https://`).
pub const TRACE_HOST: &str = "www.cloudflare.com";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const TIMEOUT: Duration = Duration::from_secs(8);
/// Одновременно проверяем не больше стольких прокси («Проверить все» на 500 — порциями).
pub const PARALLEL: usize = 20;

/// `ip=…`, `loc=…` и `colo=…` (дата-центр Cloudflare) из ответа Cloudflare.
pub fn parse_trace(body: &str) -> (String, String, String) {
    let get = |k: &str| body.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
    (get("ip="), get("loc=").to_ascii_uppercase(), get("colo=").to_ascii_uppercase())
}

fn connect(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|_| tf!("host {host} not found", "адрес {host} не найден"))?.collect();
    let mut last = String::from(t!("no addresses", "нет адресов"));
    for a in addrs {
        match TcpStream::connect_timeout(&a, TIMEOUT) {
            Ok(s) => {
                // Без Nagle: иначе маленький запрос после рукопожатия ждёт подтверждения (delayed ACK Windows)
                // и отклик выходит на 100–200 мс больше настоящего.
                let _ = s.set_nodelay(true);
                let _ = s.set_read_timeout(Some(TIMEOUT));
                let _ = s.set_write_timeout(Some(TIMEOUT));
                return Ok(s);
            }
            Err(e) => last = short_err(&e.to_string()),
        }
    }
    Err(last)
}

fn read_response(s: &mut impl Read) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                // Ответ trace короткий: хватает строк loc= и warp= (или конца ответа).
                if (text.contains("\nloc=") && text.contains("\nwarp=")) || buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(e) if buf.is_empty() => return Err(short_err(&e.to_string())),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.split_whitespace().nth(1).unwrap_or("").to_string();
    match status.as_str() {
        "200" => Ok(text),
        "407" => Err(t!("invalid username or password", "неверный логин или пароль").into()),
        "" => Err(t!("proxy closed connection", "прокси закрыл соединение").into()),
        other => Err(tf!("response {other}", "ответ {other}")),
    }
}

/// HTTPS-запрос к Cloudflare поверх уже открытого туннеля (корни сертификатов — встроенные, как у ureq).
/// Возвращает ответ и отклик: время одного запроса, когда туннель и TLS уже готовы (≈ один «туда-обратно»
/// через прокси, как «задержка» в других клиентах), а не всей проверки с подключением и рукопожатиями.
fn https_get(stream: TcpStream) -> Result<(String, u32), String> {
    use std::sync::{Arc, OnceLock};
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cfg = CFG
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .expect("TLS")
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )
        })
        .clone();
    let name = rustls::pki_types::ServerName::try_from(TRACE_HOST).map_err(|e| e.to_string())?.to_owned();
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| format!("TLS: {}", short_err(&e.to_string())))?;
    }
    let req = format!("GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    let t = Instant::now();
    tls.write_all(req.as_bytes()).map_err(|e| format!("TLS: {}", short_err(&e.to_string())))?;
    let body = read_response(&mut tls)?;
    Ok((body, t.elapsed().as_millis() as u32))
}

/// Запрос по `http://` поверх уже открытого туннеля. Отклик — как у `https_get`: время одного запроса по готовой
/// цепочке. Xray отвечает «туннель открыт» сразу, ещё не дозвонившись до сервера, — поэтому первый запрос
/// прогревает цепочку (подключение к серверу и к Cloudflare), а замеряется второй по тому же соединению
/// (у `https://` эту роль играло TLS-рукопожатие). Закрыл соединение после первого — его ответ и время.
fn http_get(mut stream: TcpStream) -> Result<(String, u32), String> {
    let req = |keep: bool| {
        format!(
            "GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: {}\r\n\r\n",
            if keep { "keep-alive" } else { "close" }
        )
    };
    let io = |e: std::io::Error| short_err(&e.to_string());
    let t = Instant::now();
    stream.write_all(req(true).as_bytes()).map_err(io)?;
    let (first, keep) = read_one(&mut stream)?;
    let first_ms = t.elapsed().as_millis() as u32;
    if !keep {
        return Ok((first, first_ms));
    }
    let t = Instant::now();
    if stream.write_all(req(false).as_bytes()).is_err() {
        return Ok((first, first_ms));
    }
    match read_one(&mut stream) {
        Ok((body, _)) => Ok((body, t.elapsed().as_millis() as u32)),
        Err(_) => Ok((first, first_ms)),
    }
}

/// Один ответ HTTP/1.1 целиком (заголовки и тело по Content-Length), не дожидаясь закрытия соединения. Код ответа —
/// как у `read_response`. Второе значение — можно ли слать следующий запрос.
fn read_one(s: &mut impl Read) -> Result<(String, bool), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(t!("unexpected response", "непонятный ответ").into());
        }
        match s.read(&mut chunk) {
            Ok(0) if buf.is_empty() => return Err(t!("proxy closed connection", "прокси закрыл соединение").into()),
            Ok(0) => return Err(t!("unexpected response", "непонятный ответ").into()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(short_err(&e.to_string())),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let header = |name: &str| head.lines().find_map(|l| l.strip_prefix(name)).map(|v| v.trim().to_string());
    let len = header("content-length:").and_then(|v| v.parse::<usize>().ok());
    let keep = len.is_some() && header("connection:").as_deref() != Some("close");
    let want = end + len.unwrap_or(64 * 1024).min(64 * 1024);
    while buf.len() < want {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) if len.is_none() => break,
            Err(e) => return Err(short_err(&e.to_string())),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    match text.split_whitespace().nth(1).unwrap_or("") {
        "200" => Ok((text, keep)),
        "407" => Err(t!("invalid username or password", "неверный логин или пароль").into()),
        other => Err(tf!("response {other}", "ответ {other}")),
    }
}

/// Через HTTP-прокси: туннель на порт 80 и запрос по `http://`; на 80 не пускает — по `https://`.
fn via_http(host: &str, port: u16, user: &str, pass: &str) -> Result<(String, u32), String> {
    match http_tunnel(host, port, user, pass, 80)? {
        Some(s) => http_get(s),
        None => match http_tunnel(host, port, user, pass, 443)? {
            Some(s) => https_get(s),
            None => Err(t!("proxy denied connection", "прокси запретил соединение").into()),
        },
    }
}

/// CONNECT с логином и паролем как есть. `None` — прокси не пускает на этот порт (403/405).
fn http_tunnel(host: &str, port: u16, user: &str, pass: &str, to: u16) -> Result<Option<TcpStream>, String> {
    use base64::Engine;
    let mut s = connect(host, port)?;
    let mut req = format!("CONNECT {TRACE_HOST}:{to} HTTP/1.1\r\nHost: {TRACE_HOST}:{to}\r\n");
    if !user.is_empty() {
        let b = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {b}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| short_err(&e.to_string()))?;
    // Ответ на CONNECT — до пустой строки, побайтно (дальше пойдёт TLS).
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match s.read(&mut b) {
            Ok(1) => head.push(b[0]),
            Ok(_) => return Err(t!("proxy closed connection", "прокси закрыл соединение").into()),
            Err(e) => return Err(short_err(&e.to_string())),
        }
        if head.len() > 8192 {
            return Err(t!("unexpected proxy response", "непонятный ответ прокси").into());
        }
    }
    let text = String::from_utf8_lossy(&head);
    match text.split_whitespace().nth(1).unwrap_or("") {
        "200" => Ok(Some(s)),
        "407" => Err(t!("invalid username or password", "неверный логин или пароль").into()),
        "403" | "405" => Ok(None),
        other => Err(tf!("proxy returned {other}", "прокси ответил {other}")),
    }
}

/// Через SOCKS5: порт 80 и запрос по `http://`; на 80 не пускает — по `https://`.
fn via_socks(host: &str, port: u16, user: &str, pass: &str) -> Result<(String, u32), String> {
    match socks_tunnel(host, port, user, pass, 80)? {
        Some(s) => http_get(s),
        None => match socks_tunnel(host, port, user, pass, 443)? {
            Some(s) => https_get(s),
            None => Err(t!("proxy denied connection", "прокси запретил соединение").into()),
        },
    }
}

/// SOCKS5: логин/пароль (RFC 1929), адрес — доменом (разрешает сам прокси). `None` — прокси не пускает на этот
/// порт (правила, ответ 2).
fn socks_tunnel(host: &str, port: u16, user: &str, pass: &str, to: u16) -> Result<Option<TcpStream>, String> {
    let mut s = connect(host, port)?;
    let io = |e: std::io::Error| short_err(&e.to_string());
    let methods: &[u8] = if user.is_empty() { &[5, 1, 0] } else { &[5, 2, 0, 2] };
    s.write_all(methods).map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).map_err(io)?;
    match r[1] {
        0 => {}
        2 => {
            let (u, p) = (user.as_bytes(), pass.as_bytes());
            if u.len() > 255 || p.len() > 255 {
                return Err(t!("username or password longer than 255", "логин или пароль длиннее 255").into());
            }
            let mut m = vec![1, u.len() as u8];
            m.extend_from_slice(u);
            m.push(p.len() as u8);
            m.extend_from_slice(p);
            s.write_all(&m).map_err(io)?;
            s.read_exact(&mut r).map_err(io)?;
            if r[1] != 0 {
                return Err(t!("invalid username or password", "неверный логин или пароль").into());
            }
        }
        0xff => return Err(if user.is_empty() { t!("proxy requires username and password", "прокси требует логин и пароль").into() } else { t!("proxy rejected auth method", "прокси не принял способ входа").into() }),
        _ => return Err(t!("unexpected SOCKS5 response", "непонятный ответ SOCKS5").into()),
    }
    let h = TRACE_HOST.as_bytes();
    let mut req = vec![5, 1, 0, 3, h.len() as u8];
    req.extend_from_slice(h);
    req.extend_from_slice(&to.to_be_bytes());
    s.write_all(&req).map_err(io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(io)?;
    if head[1] == 2 {
        return Ok(None);
    }
    if head[1] != 0 {
        return Err(match head[1] {
            3 | 4 => t!("network unreachable from proxy", "сеть недоступна с прокси").into(),
            5 => t!("connection refused", "соединение отклонено").into(),
            n => tf!("SOCKS5: error {n}", "SOCKS5: ошибка {n}"),
        });
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).map_err(io)?;
            l[0] as usize + 2
        }
        _ => return Err(t!("unexpected SOCKS5 response", "непонятный ответ SOCKS5").into()),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).map_err(io)?;
    Ok(Some(s))
}

fn short_err(e: &str) -> String {
    let low = e.to_ascii_lowercase();
    if low.contains("timed out") || low.contains("timeout") || low.contains("10060") {
        t!("not responding (timeout)", "не отвечает (таймаут)").into()
    } else if low.contains("refused") || low.contains("10061") {
        t!("connection refused", "соединение отклонено").into()
    } else if low.contains("reset") || low.contains("10054") {
        t!("connection reset", "соединение сброшено").into()
    } else {
        e.chars().take(120).collect()
    }
}

fn finish(r: Result<(String, u32), String>) -> (Check, Option<String>) {
    let at = crate::core::clock()[..5].to_string();
    let r = r.and_then(|(body, ms)| {
        let (ip, loc, colo) = parse_trace(&body);
        if ip.is_empty() { Err(t!("response without IP", "ответ без IP").to_string()) } else { Ok((ip, loc, colo, ms)) }
    });
    match r {
        Ok((exit_ip, country, colo, ms)) => (Check { ok: true, ms, exit_ip, country, colo, at, light: false, ipv6: None }, None),
        Err(e) => (Check { ok: false, at, ..Default::default() }, Some(e)),
    }
}

/// Проверка прокси напрямую (без Xray). VLESS и HTTPS-прокси так не проверить — через порт или временный Xray
/// (`core::check_via_temp_xray`).
pub fn proxy(kind: &ProxyKind) -> (Check, Option<String>) {
    let r = match kind {
        ProxyKind::Http(s) if s.tls => Err(t!("HTTPS proxy is checked via port", "HTTPS-прокси проверяется через порт").into()),
        ProxyKind::Http(s) => via_http(&s.address, s.port, &s.user, &s.pass),
        ProxyKind::Socks(s) => via_socks(&s.address, s.port, &s.user, &s.pass),
        ProxyKind::Vless(_) | ProxyKind::Xray(_) => Err(t!("VLESS is checked via Xray only", "VLESS проверяется только через Xray").into()),
    };
    finish(r)
}

/// Лёгкая проверка: только подключение к самому серверу (жив ли и как далеко), без запроса через него. Не видит,
/// если сервер отвечает, а прокси на нём не работает. Адрес выхода и страна не меняются (`Check::light`).
pub fn reach(kind: &ProxyKind) -> (Check, Option<String>) {
    let at = crate::core::clock()[..5].to_string();
    // Сначала адреса (DNS — не в счёт отклика), потом подключение — к каждому по очереди, как делает сама
    // Windows: недоступный IPv6 не даёт ложного «не отвечает», если IPv4 работает.
    let r = kind.endpoint().to_socket_addrs().map_err(|e| short_err(&e.to_string())).and_then(|addrs| {
        let mut last = t!("address not found", "адрес не найден").to_string();
        for a in addrs {
            let start = Instant::now();
            match TcpStream::connect_timeout(&a, Duration::from_secs(4)) {
                Ok(_) => return Ok(start.elapsed().as_millis() as u32),
                Err(e) => last = short_err(&e.to_string()),
            }
        }
        Err(last)
    });
    match r {
        Ok(ms) => (Check { ok: true, ms, at, light: true, ..Default::default() }, None),
        Err(e) => (Check { ok: false, at, light: true, ..Default::default() }, Some(e)),
    }
}

/// Умеет ли прокси IPv6: запрос через него к IPv6-адресу Cloudflare (до 3 с). `proxy` — `http://…` или `socks5://…`.
pub fn ipv6_via(proxy: &str) -> bool {
    let Ok(p) = ureq::Proxy::new(proxy) else { return false };
    // Ограничение и на каждый шаг (подключение, чтение, запись), и на весь запрос: сервер, принявший соединение и
    // замолчавший, иначе держал бы проверку бесконечно.
    let step = Duration::from_secs(3);
    let agent = ureq::AgentBuilder::new().timeout_connect(step).timeout_read(step).timeout_write(step).timeout(Duration::from_secs(5)).proxy(p).user_agent("curl/8").build();
    let Ok(r) = agent.get("https://[2606:4700:4700::1111]/cdn-cgi/trace").call() else { return false };
    let mut body = String::new();
    let _ = r.into_reader().take(4096).read_to_string(&mut body);
    // Вышли по IPv6 — в ответе адрес выхода с двоеточиями.
    body.lines().any(|l| l.strip_prefix("ip=").is_some_and(|ip| ip.contains(':')))
}

/// Проверка всей цепочки: `127.0.0.1:порт` → Xray → прокси → интернет.
pub fn via_port(port: u16) -> (Check, Option<String>) {
    finish(via_http("127.0.0.1", port, "", ""))
}

/// Проверить список прокси: `PARALLEL` рабочих потоков берут из общей очереди следующий, как только закончили
/// свой (медленный прокси не держит остальных). `done` вызывается на каждый результат (из рабочих потоков).
pub fn many<F>(items: Vec<(String, How)>, done: F)
where
    F: Fn(String, Check, Option<String>) + Send + Sync + 'static,
{
    many_with(
        items,
        PARALLEL,
        |h: &How| match h {
            How::Direct(kind) => proxy(kind),
            How::Port(port) => via_port(*port),
            How::TempXray(exe, kind) => crate::core::check_via_temp_xray(exe, kind),
        },
        done,
    );
}

/// Как проверять прокси в «Проверить все»: напрямую; VLESS и HTTPS — через его рабочий порт, а без такого порта —
/// через временный Xray (путь к xray.exe и сам прокси).
#[derive(Clone, Debug)]
pub enum How {
    Direct(Box<ProxyKind>),
    Port(u16),
    TempXray(std::path::PathBuf, Box<ProxyKind>),
}

pub(crate) fn many_with<T, C, F>(items: Vec<(String, T)>, workers: usize, check: C, done: F)
where
    T: Send + 'static,
    C: Fn(&T) -> (Check, Option<String>) + Send + Sync + 'static,
    F: Fn(String, Check, Option<String>) + Send + Sync + 'static,
{
    use std::sync::{Arc, Mutex};
    let workers = workers.min(items.len());
    let queue = Arc::new(Mutex::new(items.into_iter()));
    let (check, done) = (Arc::new(check), Arc::new(done));
    let handles: Vec<_> = (0..workers)
        .map(|_| {
            let (queue, check, done) = (queue.clone(), check.clone(), done.clone());
            std::thread::spawn(move || loop {
                let next = queue.lock().unwrap_or_else(|e| e.into_inner()).next();
                let Some((id, kind)) = next else { break };
                let (c, e) = check(&kind);
                done(id, c, e);
            })
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
}

/// Порт свободен? Нет — кем занят (имя exe), если удалось узнать. Проверять, когда наш Xray остановлен.
/// Проверяются TCP и UDP (вход Xray открывает оба); диапазоны, зарезервированные Windows (WSL, Hyper-V), — отдельно.
pub fn port_busy(listen: &str, port: u16) -> Option<String> {
    let err = match (std::net::TcpListener::bind((listen, port)), std::net::UdpSocket::bind((listen, port))) {
        (Ok(_), Ok(_)) => return None,
        (Err(e), _) | (_, Err(e)) => e,
    };
    if err.raw_os_error() == Some(10013) {
        return Some(t!("reserved by Windows (WSL / Hyper-V)", "зарезервирован Windows (WSL / Hyper-V)").into());
    }
    Some(port_owner(port).unwrap_or_else(|| t!("another app", "другой программой").into()))
}

#[cfg(target_os = "linux")]
pub use crate::sys::port_owner;
/// Имя процесса, слушающего TCP-порт (таблица соединений Windows).
#[cfg(windows)]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_parse() {
        let body = "fl=1\nh=www.cloudflare.com\nip=203.0.113.12\nts=1\ncolo=ams\nloc=nl\nwarp=off\n";
        assert_eq!(parse_trace(body), ("203.0.113.12".into(), "NL".into(), "AMS".into()));
        assert_eq!(parse_trace("ip=203.0.113.12\nloc=NL\n").2, "", "старый ответ без colo");
    }

    /// Живая проверка: `XD_TEST_PROXY=http://логин:пароль@хост:порт cargo test --lib live_proxy -- --ignored`.
    #[test]
    #[ignore]
    fn live_proxy() {
        let url = std::env::var("XD_TEST_PROXY").expect("XD_TEST_PROXY");
        let (parsed, _) = crate::import::parse_list(&url);
        let p = &parsed[0];
        let srv = crate::model::ProxyServer { address: p.address.clone(), port: p.port, user: p.user.clone(), pass: p.pass.clone(), ..Default::default() };
        let kind = if url.starts_with("socks") { ProxyKind::Socks(srv) } else { ProxyKind::Http(srv) };
        let (c, e) = proxy(&kind);
        println!("check: {c:?} err: {e:?}");
        assert!(c.ok, "{e:?}");
        assert!(!c.exit_ip.is_empty() && c.country.len() == 2);
        // Неверный пароль — понятная ошибка.
        let bad = match kind {
            ProxyKind::Http(mut x) => { x.pass.push('x'); ProxyKind::Http(x) }
            ProxyKind::Socks(mut x) => { x.pass.push('x'); ProxyKind::Socks(x) }
            k => k,
        };
        let (c2, e2) = proxy(&bad);
        println!("bad: ok={} err={e2:?}", c2.ok);
        assert!(!c2.ok);
        // Через порт приложения (если запущено): XD_TEST_PORT=18119.
        if let Ok(port) = std::env::var("XD_TEST_PORT") {
            let (c3, e3) = via_port(port.parse().unwrap());
            println!("port {port}: {c3:?} {e3:?}");
            assert!(c3.ok);
        }
    }

    /// Пул: медленный прокси не держит остальных, каждый проверен ровно один раз.
    #[test]
    fn pool_does_not_wait_for_slowest() {
        use std::sync::{Arc, Mutex};
        let items: Vec<(String, ProxyKind)> = (0..9u16)
            .map(|i| (i.to_string(), ProxyKind::Http(crate::model::ProxyServer { port: i, ..Default::default() })))
            .collect();
        let got = Arc::new(Mutex::new(Vec::new()));
        let g = got.clone();
        let t = Instant::now();
        many_with(
            items,
            3,
            |k| {
                let ProxyKind::Http(s) = k else { unreachable!() };
                // Первый — 1000 мс, остальные — по 100: порциями по 3 вышло бы ≥ 1200 мс, пулом — около 1000.
                std::thread::sleep(Duration::from_millis(if s.port == 0 { 1000 } else { 100 }));
                (Check { ok: true, ..Default::default() }, None)
            },
            move |id, _, _| g.lock().unwrap().push(id),
        );
        let ms = t.elapsed().as_millis();
        let mut got = got.lock().unwrap().clone();
        assert_eq!(got.last().map(String::as_str), Some("0"), "медленный — последним");
        got.sort();
        assert_eq!(got, (0..9).map(|i| i.to_string()).collect::<Vec<_>>());
        assert!(ms < 1150, "{ms} мс");
        many_with(Vec::<(String, How)>::new(), 3, |_| unreachable!(), |_, _, _| unreachable!());
    }

    #[test]
    fn busy_detects_owner() {
        // Порт, свободный и для UDP: Windows (Hyper-V/WSL) резервирует диапазоны UDP поверх случайных портов TCP —
        // такой порт после закрытия всё равно «занят» (и это правильный ответ port_busy, но не то, что проверяем).
        // Перебор подряд вне диапазона случайных портов (49152+, куда Windows и кладёт резервы): случайные порты
        // TCP порой все 50 раз попадали в зарезервированный для UDP диапазон.
        let (l, port) = (20000u16..24000)
            .find_map(|port| {
                let l = std::net::TcpListener::bind(("127.0.0.1", port)).ok()?;
                std::net::UdpSocket::bind(("127.0.0.1", port)).ok()?;
                Some((l, port))
            })
            .expect("нет порта, свободного для TCP и UDP");
        let owner = port_busy("127.0.0.1", port).expect("порт занят");
        #[cfg(windows)]
        assert!(owner.to_ascii_lowercase().ends_with(".exe"), "{owner}");
        // В Linux — имя процесса (сам тест).
        #[cfg(target_os = "linux")]
        assert!(owner.starts_with("shuntway"), "{owner}");
        drop(l);
        assert!(port_busy("127.0.0.1", port).is_none());
    }
}
