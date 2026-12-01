//! DNS-пересылка Shuntway для режимов с перехватом («способ роутеров», docs: tasks/intercept.md).
//!
//! Xray отправляет сюда DNS-запросы программ из перехвата. Ответы — настоящие, без подмены:
//! - имя сайта из списка → спрашиваем через его выход (шифрованно, DoH через вход Xray, привязанный к выходу), и ДО
//!   ответа программе его адреса уходят в правило «через выход» (`Plan::on_site`);
//! - иначе — по умолчанию режима: «напрямую» — как Windows (те же серверы адаптера, по порядку, переход на запасной,
//!   «Шифрование DNS», если включено в Windows) или через выход VPN;
//! - у выхода нет IPv6 — на запрос IPv6-адреса пустой ответ: программа возьмёт IPv4;
//! - «Не давать обходить DNS Shuntway»: Firefox — штатный сигнал `use-application-dns.net` → «нет такого».
//!
//! Собственные запросы Shuntway к DNS-серверам идут мимо перехвата (правило «сама Shuntway — напрямую»).

use crate::sys::DnsServer;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Куда спрашивать имя.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// Как Windows: серверы адаптера.
    Direct,
    /// Через выход: шифрованный DNS через вход Xray `127.0.0.1:port`, который ведёт в этот выход.
    Exit { id: String, port: u16, ipv6: bool },
}

/// Что сейчас действует: собирается в `App` при каждом применении настроек.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// Сайты из списка: (домен — основной или дополнительный, сайт — его основной домен, куда). Подходит сам домен и
    /// его поддомены.
    pub sites: Vec<(String, String, Route)>,
    /// Домены серверов прокси — всегда как Windows: имя сервера VPN через сам этот VPN — замкнутый круг (при полной
    /// защите Windows спрашивает только Shuntway).
    pub direct: Vec<String>,
    /// Всё остальное.
    pub default: Option<Route>,
    /// DNS-серверы Windows (для `Route::Direct`).
    pub servers: Vec<DnsServer>,
    /// «Не давать программам обходить DNS Shuntway».
    pub block_bypass: bool,
}

impl Plan {
    /// Маршрут имени: домены серверов прокси — как Windows; иначе самый длинный подходящий домен из списка сайтов,
    /// иначе по умолчанию. Возвращает и сайт (основной домен).
    fn route(&self, name: &str) -> (Option<&str>, Route) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let under = |d: &str| name == d || (name.len() > d.len() && name.ends_with(d) && name.as_bytes()[name.len() - d.len() - 1] == b'.');
        if self.direct.iter().any(|d| under(d)) {
            return (None, Route::Direct);
        }
        let hit = self.sites.iter().filter(|(d, ..)| under(d)).max_by_key(|(d, ..)| d.len());
        match hit {
            Some((_, site, r)) => (Some(site.as_str()), r.clone()),
            None => (None, self.default.clone().unwrap_or(Route::Direct)),
        }
    }
}

/// Сколько запросов UDP отвечается сейчас (по потоку на запрос — медленный ответ через выход не держит остальные) и
/// предел: при наплыве лишние отбрасываются (программа повторит), потоки не копятся.
static BUSY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const MAX_BUSY: usize = 64;

/// Вызывается до ответа программе: адреса сайта из списка (домен, адреса). Возвращается, когда правило применено.
pub type OnSite = Arc<dyn Fn(&str, Vec<IpAddr>) + Send + Sync>;

/// Работающий DNS-сервер Shuntway. Останавливается при `drop`.
pub struct Server {
    pub port: u16,
    stop: Arc<AtomicBool>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Разбудить ожидающие потоки: пустой запрос на свой порт.
        let _ = UdpSocket::bind("127.0.0.1:0").and_then(|s| s.send_to(&[0], ("127.0.0.1", self.port)));
        let _ = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], self.port)), Duration::from_millis(200));
    }
}

/// Запустить на `127.0.0.1` (свободный порт — UDP и TCP один и тот же).
pub fn start(plan: Arc<RwLock<Plan>>, on_site: OnSite) -> Result<Server, String> {
    let (udp, tcp) = (0..20)
        .find_map(|_| {
            let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
            let port = udp.local_addr().ok()?.port();
            let tcp = TcpListener::bind(("127.0.0.1", port)).ok()?;
            Some((udp, tcp))
        })
        .ok_or(t!("no free local port for DNS", "нет свободного локального порта для DNS"))?;
    let port = udp.local_addr().map_err(|e| e.to_string())?.port();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let (plan, on_site, stop) = (plan.clone(), on_site.clone(), stop.clone());
        let udp = Arc::new(udp);
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop.load(Ordering::Relaxed) {
                let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if BUSY.load(Ordering::Relaxed) >= MAX_BUSY {
                    continue;
                }
                let q = buf[..n].to_vec();
                let (plan, on_site, udp) = (plan.clone(), on_site.clone(), udp.clone());
                BUSY.fetch_add(1, Ordering::Relaxed);
                std::thread::spawn(move || {
                    if let Some(a) = answer(&plan, &on_site, &q) {
                        let _ = udp.send_to(&a, from);
                    }
                    BUSY.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
    }
    {
        let stop = stop.clone();
        std::thread::spawn(move || {
            for c in tcp.incoming() {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut c) = c else { continue };
                let (plan, on_site) = (plan.clone(), on_site.clone());
                std::thread::spawn(move || {
                    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                    loop {
                        let mut len = [0u8; 2];
                        if c.read_exact(&mut len).is_err() {
                            break;
                        }
                        let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                        if c.read_exact(&mut q).is_err() {
                            break;
                        }
                        let Some(a) = answer(&plan, &on_site, &q) else { break };
                        let mut out = (a.len() as u16).to_be_bytes().to_vec();
                        out.extend(a);
                        if c.write_all(&out).is_err() {
                            break;
                        }
                    }
                });
            }
        });
    }
    Ok(Server { port, stop })
}

/// Ответ на запрос (сырые байты DNS). None — запрос не разобрать и не переслать.
fn answer(plan: &RwLock<Plan>, on_site: &OnSite, q: &[u8]) -> Option<Vec<u8>> {
    let question = parse_question(q)?;
    let plan = plan.read().ok()?.clone();
    let name = question.name.to_ascii_lowercase();
    if plan.block_bypass && (name == "use-application-dns.net" || name.ends_with(".use-application-dns.net")) {
        return Some(reply_empty(q, 3)); // NXDOMAIN: Firefox выключает свой DoH
    }
    let (site, route) = plan.route(&name);
    // IPv6-адрес через выход без IPv6 — пустой ответ, программа возьмёт IPv4.
    if question.qtype == 28 && matches!(&route, Route::Exit { ipv6: false, .. }) {
        return Some(reply_empty(q, 0));
    }
    let mut a = match &route {
        Route::Direct => ask_direct(&plan.servers, q),
        Route::Exit { port, .. } => ask_doh(q, Some(*port)),
    }?;
    // Короче заголовка — не ответ DNS (и номер запроса в него не вписать).
    if a.len() < 12 {
        return None;
    }
    // Ответ DoH приходит с другим номером запроса — вернуть программе её номер.
    a[0] = q[0];
    a[1] = q[1];
    if let Some(domain) = site {
        let ips = answer_ips(&a);
        if !ips.is_empty() {
            on_site(domain, ips);
        }
    }
    Some(a)
}

/// Как Windows: серверы по порядку; обычный DNS — ждём 1 с и к следующему; шифрованный — до 3 с.
fn ask_direct(servers: &[DnsServer], q: &[u8]) -> Option<Vec<u8>> {
    for s in servers {
        let r = if s.doh { ask_doh_at(q, s.ip, None) } else { ask_udp(q, s.ip) };
        if r.is_some() {
            return r;
        }
    }
    None
}

fn ask_udp(q: &[u8], ip: IpAddr) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(if ip.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).ok()?;
    // Linux: запрос самой Shuntway — с меткой, иначе перенаправление DNS программ вернуло бы его сюда же (без прав
    // на метку перенаправление и так не поставить).
    #[cfg(target_os = "linux")]
    let _ = crate::sys::mark_socket(std::os::fd::AsRawFd::as_raw_fd(&sock));
    sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    sock.send_to(q, (ip, 53)).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    let a = buf[..n].to_vec();
    // Усечённый ответ (TC) — по TCP, как Windows.
    if a.len() > 2 && a[2] & 0x02 != 0 {
        return ask_tcp(q, ip).or(Some(a));
    }
    Some(a)
}

fn ask_tcp(q: &[u8], ip: IpAddr) -> Option<Vec<u8>> {
    #[cfg(windows)]
    let mut c = TcpStream::connect_timeout(&SocketAddr::new(ip, 53), Duration::from_secs(2)).ok()?;
    #[cfg(target_os = "linux")]
    let mut c = crate::sys::connect_marked(SocketAddr::new(ip, 53), Duration::from_secs(2)).ok()?;
    c.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut out = (q.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(q);
    c.write_all(&out).ok()?;
    let mut len = [0u8; 2];
    c.read_exact(&mut len).ok()?;
    let mut a = vec![0u8; u16::from_be_bytes(len) as usize];
    c.read_exact(&mut a).ok()?;
    Some(a)
}

/// Шифрованный DNS через выход: Cloudflare 1.1.1.1, при неудаче Google 8.8.8.8 — через вход Xray `port`.
fn ask_doh(q: &[u8], port: Option<u16>) -> Option<Vec<u8>> {
    ["1.1.1.1", "8.8.8.8"].iter().find_map(|ip| ask_doh_at(q, ip.parse().ok()?, port))
}

/// Клиенты DoH по входу (`port`; None — напрямую): соединение с сервером DoH держится открытым и переиспользуется —
/// без нового TLS (и нового соединения через выход) на каждый запрос.
static AGENTS: std::sync::Mutex<Vec<(Option<u16>, ureq::Agent)>> = std::sync::Mutex::new(Vec::new());

fn agent(port: Option<u16>) -> Option<ureq::Agent> {
    let mut list = AGENTS.lock().ok()?;
    if let Some((_, a)) = list.iter().find(|(p, _)| *p == port) {
        return Some(a.clone());
    }
    let mut b = ureq::AgentBuilder::new().timeout(Duration::from_secs(4)).user_agent("Shuntway").max_idle_connections_per_host(2);
    if let Some(p) = port {
        b = b.proxy(ureq::Proxy::new(format!("socks5://127.0.0.1:{p}")).ok()?);
    }
    let a = b.build();
    // Входы к выходам меняются с настройками — старые не копить.
    if list.len() >= 16 {
        list.remove(0);
    }
    list.push((port, a.clone()));
    Some(a)
}

/// DoH (RFC 8484, GET) к серверу по IP; `port` — через SOCKS5-вход Xray на 127.0.0.1.
fn ask_doh_at(q: &[u8], ip: IpAddr, port: Option<u16>) -> Option<Vec<u8>> {
    use base64::Engine;
    let host = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
    let url = format!("https://{host}/dns-query?dns={}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(q));
    let r = agent(port)?.get(&url).set("accept", "application/dns-message").call().ok()?;
    let mut a = Vec::new();
    r.into_reader().take(65535).read_to_end(&mut a).ok()?;
    (a.len() >= 12).then_some(a)
}

struct Question {
    name: String,
    qtype: u16,
}

/// Первый вопрос запроса: имя и тип (1 — A, 28 — AAAA).
fn parse_question(q: &[u8]) -> Option<Question> {
    if q.len() < 12 || u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let (name, end) = read_name(q, 12)?;
    let qtype = u16::from_be_bytes([*q.get(end)?, *q.get(end + 1)?]);
    Some(Question { name, qtype })
}

/// Имя по смещению; возвращает имя и смещение сразу за ним (сжатые ссылки — поддерживаются).
fn read_name(m: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut parts: Vec<String> = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let len = *m.get(i)? as usize;
        if len == 0 {
            return Some((parts.join("."), end.unwrap_or(i + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *m.get(i + 1)? as usize;
            end.get_or_insert(i + 2);
            i = ptr;
            continue;
        }
        parts.push(String::from_utf8_lossy(m.get(i + 1..i + 1 + len)?).into_owned());
        i += 1 + len;
    }
    None
}

/// Адреса A и AAAA из ответа.
fn answer_ips(a: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let (Some(qd), Some(an)) = (a.get(4..6), a.get(6..8)) else { return out };
    let (qd, an) = (u16::from_be_bytes([qd[0], qd[1]]), u16::from_be_bytes([an[0], an[1]]));
    let mut i = 12;
    for _ in 0..qd {
        let Some((_, e)) = read_name(a, i) else { return out };
        i = e + 4;
    }
    for _ in 0..an {
        let Some((_, e)) = read_name(a, i) else { return out };
        let Some(h) = a.get(e..e + 10) else { return out };
        let (ty, len) = (u16::from_be_bytes([h[0], h[1]]), u16::from_be_bytes([h[8], h[9]]) as usize);
        let Some(data) = a.get(e + 10..e + 10 + len) else { return out };
        match (ty, len) {
            (1, 4) => out.push(IpAddr::from([data[0], data[1], data[2], data[3]])),
            (28, 16) => out.push(IpAddr::from(<[u8; 16]>::try_from(data).unwrap())),
            _ => {}
        }
        i = e + 10 + len;
    }
    out
}

/// Ответ без записей: код `rcode` (0 — нет таких записей, 3 — нет такого имени), вопрос — как в запросе.
fn reply_empty(q: &[u8], rcode: u8) -> Vec<u8> {
    let end = parse_question(q).and_then(|_| read_name(q, 12)).map(|(_, e)| e + 4).unwrap_or(q.len()).min(q.len());
    let mut a = q[..end].to_vec();
    a[2] = 0x80 | (q[2] & 0x01); // ответ, RD как в запросе
    a[3] = 0x80 | rcode; // RA
    a[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запрос A/AAAA для имени.
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for p in name.split('.') {
            q.push(p.len() as u8);
            q.extend(p.as_bytes());
        }
        q.push(0);
        q.extend(qtype.to_be_bytes());
        q.extend([0, 1]);
        q
    }

    #[test]
    fn parse_and_empty_reply() {
        let q = query("www.YouTube.com", 28);
        let qu = parse_question(&q).unwrap();
        assert_eq!((qu.name.as_str(), qu.qtype), ("www.YouTube.com", 28));
        let a = reply_empty(&q, 3);
        assert_eq!(&a[0..2], &[0x12, 0x34]);
        assert_eq!(a[3] & 0x0f, 3);
        assert_eq!(parse_question(&a).unwrap().name, "www.YouTube.com");
        assert!(answer_ips(&a).is_empty());
    }

    #[test]
    fn route_by_suffix() {
        let exit = Route::Exit { id: "nl".into(), port: 1, ipv6: false };
        let plan = Plan {
            sites: vec![
                ("youtube.com".into(), "youtube.com".into(), exit.clone()),
                ("ytimg.com".into(), "youtube.com".into(), exit.clone()),
                ("gosuslugi.ru".into(), "gosuslugi.ru".into(), Route::Direct),
            ],
            direct: vec!["vpn.example.org".into()],
            default: Some(exit.clone()),
            ..Default::default()
        };
        assert_eq!(plan.route("www.youtube.com."), (Some("youtube.com"), exit.clone()));
        assert_eq!(plan.route("youtube.com").0, Some("youtube.com"));
        // Дополнительный домен сайта — адреса к основному.
        assert_eq!(plan.route("i.ytimg.com"), (Some("youtube.com"), exit.clone()));
        assert_eq!(plan.route("notyoutube.com"), (None, exit.clone()), "не поддомен — не подходит");
        assert_eq!(plan.route("lk.gosuslugi.ru"), (Some("gosuslugi.ru"), Route::Direct));
        // Сервер прокси — как Windows, даже когда всё остальное через выход.
        assert_eq!(plan.route("vpn.example.org"), (None, Route::Direct));
        assert_eq!(plan.route("a.vpn.example.org"), (None, Route::Direct));
    }

    #[test]
    fn ipv6_blocked_for_exit_without_ipv6() {
        let plan = RwLock::new(Plan {
            sites: vec![("example.org".into(), "example.org".into(), Route::Exit { id: "nl".into(), port: 1, ipv6: false })],
            ..Default::default()
        });
        let called = Arc::new(AtomicBool::new(false));
        let c2 = called.clone();
        let on: OnSite = Arc::new(move |_, _| c2.store(true, Ordering::Relaxed));
        let a = answer(&plan, &on, &query("www.example.org", 28)).unwrap();
        assert_eq!(a[3] & 0x0f, 0, "пустой ответ, не ошибка");
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 0);
        assert!(!called.load(Ordering::Relaxed));
        // Firefox: сигнал выключить свой DoH — только при включённой настройке.
        plan.write().unwrap().block_bypass = true;
        let a = answer(&plan, &on, &query("use-application-dns.net", 1)).unwrap();
        assert_eq!(a[3] & 0x0f, 3);
    }

    /// Настоящий DNS: роутер или серверы Windows (сеть нужна). `cargo test --lib live_dns -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_dns() {
        let servers = crate::sys::dns_servers();
        let a = ask_direct(&servers, &query("www.cloudflare.com", 1)).expect("ответ");
        println!("{servers:?} → {:?}", answer_ips(&a));
        assert!(!answer_ips(&a).is_empty());
        // Без выхода (port None) — шифрованный DNS напрямую: проверка разбора DoH.
        let a = ask_doh(&query("www.cloudflare.com", 1), None);
        println!("DoH напрямую: {:?}", a.as_deref().map(answer_ips));
    }
}
