//! Модель настроек: группы прокси, порты, программы, сайты, режим. Хранится в %APPDATA%\Shuntway\settings.json.
//! Старый формат (до 29.11.2026: `exits`, `all_traffic`, `strict`…) переносится при чтении — `Settings::from_json`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Режим работы (в шапке и в трее). «Выключено» — не режим, а `Settings::enabled = false`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Только порты: без перехвата, остальное напрямую.
    PortsOnly,
    /// Весь компьютер через выход VPN; порты, программы и сайты — по своим правилам.
    AllExcept,
    /// Порты, программы и сайты по правилам; остальное напрямую.
    #[default]
    PortsPrograms,
    /// Весь компьютер и все порты через выход VPN, без правил.
    AllVpn,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::PortsOnly, Mode::AllExcept, Mode::PortsPrograms, Mode::AllVpn];

    pub fn title(self) -> &'static str {
        match self {
            Mode::PortsOnly => t!("Ports only", "Только порты"),
            Mode::AllExcept => t!("All except exclusions", "Всё, кроме исключений"),
            Mode::PortsPrograms => t!("Ports and apps", "Порты и программы"),
            Mode::AllVpn => t!("All via VPN", "Всё через VPN"),
        }
    }

    /// Нужен выход VPN (весь остальной трафик идёт через него).
    pub fn uses_vpn(self) -> bool {
        matches!(self, Mode::AllExcept | Mode::AllVpn)
    }

    /// Действуют ли правила программ (нужен перехват).
    pub fn uses_rules(self) -> bool {
        matches!(self, Mode::AllExcept | Mode::PortsPrograms)
    }

    /// Действуют ли правила сайтов: только в режимах с правилами («Всё, кроме исключений», «Порты и программы»).
    pub fn uses_sites(self) -> bool {
        self.uses_rules()
    }

    /// Режим есть в этой ОС: без перехвата (Linux, пока) — только «Только порты».
    pub fn supported(self) -> bool {
        crate::sys::CAN_INTERCEPT || self == Mode::PortsOnly
    }
}

/// Куда идёт порт, программа или сайт.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(tag = "via", content = "id", rename_all = "snake_case")]
pub enum Target {
    #[default]
    Direct,
    /// Конкретный прокси (id).
    Proxy(String),
    /// «Как порт N»: туда же, куда сейчас ведёт порт N.
    Port(u16),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OnStart {
    /// Включаться сразу.
    Enable,
    /// Ждать клика.
    #[default]
    Wait,
}

/// Язык интерфейса; `Auto` — как в Windows (русский, если Windows на русском, иначе английский).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Auto,
    En,
    Ru,
}

impl Language {
    /// Порядок кнопок в «Общих».
    pub const ALL: [Language; 3] = [Language::Auto, Language::En, Language::Ru];
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct StartOptions {
    pub autostart: bool,
    pub on_start: OnStart,
    /// None — последний режим.
    pub mode: Option<Mode>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Settings {
    pub groups: Vec<Group>,
    pub ports: Vec<Port>,
    pub programs: Vec<Program>,
    pub sites: Vec<Site>,
    pub mode: Mode,
    /// Последнее состояние кнопки «Включено».
    pub enabled: bool,
    /// Выход VPN для режимов «Всё…» (id прокси).
    pub vpn: Option<String>,
    pub start: StartOptions,
    /// Версия Xray, на которой работаем (папка core\<версия>).
    pub core_version: Option<String>,
    /// Порт API Xray (только 127.0.0.1) — правила на лету без перезапуска.
    pub api_port: u16,
    /// Защита от утечек (WFP) включена кнопкой: интернет только через Xray. Сами фильтры живут в Windows
    /// (`firewall`); это поле — чтобы при запуске Xray обновить разрешение под его путь.
    pub firewall: bool,
    /// Язык интерфейса (своя настройка компьютера: копия настроек его не переносит).
    pub language: Language,
    /// Последняя проверка обновлений (секунды Unix): суточная проверка считает от неё.
    pub last_update_check: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub proxies: Vec<Proxy>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Proxy {
    /// Тег выхода в конфиге Xray: латиница, цифры, «-».
    pub id: String,
    /// Своё название (необязательно); пусто — показывается адрес.
    #[serde(default)]
    pub name: String,
    pub kind: ProxyKind,
    #[serde(default)]
    pub check: Option<Check>,
}

// VLESS крупнее HTTP/SOCKS (сотня байт на прокси) — на 500 прокси это ничто, упаковка в Box не нужна.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProxyKind {
    Http(ProxyServer),
    Socks(ProxyServer),
    Vless(Vless),
}

impl ProxyKind {
    /// Умеет ли UDP (игры, звонки). HTTP — нет: UDP через него блокируется, напрямую не уходит.
    pub fn udp(&self) -> bool {
        !matches!(self, ProxyKind::Http(_))
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            ProxyKind::Http(p) if p.tls => "HTTPS",
            ProxyKind::Http(_) => "HTTP",
            ProxyKind::Socks(_) => "SOCKS5",
            ProxyKind::Vless(_) => "VLESS",
        }
    }

    /// Адрес подключения `хост:порт`.
    pub fn endpoint(&self) -> String {
        let (h, p) = match self {
            ProxyKind::Http(s) | ProxyKind::Socks(s) => (s.address.as_str(), s.port),
            ProxyKind::Vless(v) => (v.address.as_str(), v.port),
        };
        if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") }
    }

    /// Прокси целиком для вставки в программу: `http://логин:пароль@ip:порт`. VLESS — None.
    pub fn url(&self) -> Option<String> {
        use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
        // Кодируем только то, что в адресе запрещено; `- . _ ~` остаются как есть (иначе программа получит «%5F»).
        const USERINFO: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');
        let (scheme, s) = match self {
            ProxyKind::Http(s) => (if s.tls { "https" } else { "http" }, s),
            ProxyKind::Socks(s) => ("socks5", s),
            ProxyKind::Vless(_) => return None,
        };
        let auth = if s.user.is_empty() {
            String::new()
        } else {
            format!("{}:{}@", utf8_percent_encode(&s.user, USERINFO), utf8_percent_encode(&s.pass, USERINFO))
        };
        Some(format!("{scheme}://{auth}{}", self.endpoint()))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Check {
    pub ok: bool,
    /// Отклик, мс.
    pub ms: u32,
    pub exit_ip: String,
    /// Код страны (ISO, «NL»).
    pub country: String,
    /// Дата-центр Cloudflare, куда пришёл запрос проверки (`colo=`, «AMS») — ближайший к выходу прокси.
    pub colo: String,
    /// Когда, «ЧЧ:ММ».
    pub at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Vless {
    pub address: String,
    pub port: u16,
    pub id: String,
    pub flow: String,
    /// tcp | xhttp | ws | grpc
    pub network: String,
    /// reality | tls | none
    pub security: String,
    pub sni: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub spider_x: String,
    pub path: String,
    pub host: String,
    /// Режим XHTTP: auto | packet-up | stream-up | stream-one
    pub mode: String,
    pub alpn: String,
    /// Mux (только без Vision).
    pub mux: bool,
    /// Доп. настройки XHTTP из ссылки (`extra`, объект JSON): лимиты XMUX и пр. Xray получает их как есть
    /// (`xhttpSettings.extra`). Только для XHTTP; нет — `null`.
    #[serde(skip_serializing_if = "Value::is_null")]
    pub extra: Value,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct ProxyServer {
    pub address: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    /// HTTPS-прокси (TLS до прокси).
    pub tls: bool,
    pub sni: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Port {
    /// `127.0.0.1` — только этот компьютер; `0.0.0.0` — вся локальная сеть.
    #[serde(default = "loopback")]
    pub listen: String,
    pub port: u16,
    #[serde(default)]
    pub name: String,
    /// Куда идёт порт: прокси или напрямую (не «как порт»).
    #[serde(default)]
    pub target: Target,
    /// Не используется (было: правила сайтов на трафике порта). Оставлено для чтения старых файлов.
    #[serde(default, skip_serializing)]
    pub sites: bool,
}

fn loopback() -> String {
    "127.0.0.1".into()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Program {
    pub name: String,
    /// Корень папки программы (всё внутри, на любой глубине). Пусто — только `files`.
    pub root: String,
    /// Отдельные файлы: полный путь, или имя для общих (`node.exe`).
    pub files: Vec<String>,
    pub target: Target,
}

impl Program {
    /// Значения для поля `process` правила Xray: папка — с «/» на конце, путь — с «/», имя — без «.exe».
    pub fn xray_process(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.root.is_empty() {
            let f = self.root.replace('\\', "/");
            v.push(if f.ends_with('/') { f } else { format!("{f}/") });
        }
        for f in &self.files {
            if crate::procs::unstable_path(f) {
                // AppImage и flatpak: путь каждый раз другой или общий — по имени файла.
                v.push(f.rsplit('/').next().unwrap_or(f).to_string());
            } else if f.contains('\\') || f.contains('/') {
                v.push(f.replace('\\', "/"));
            } else {
                let lower = f.to_ascii_lowercase();
                v.push(if lower.ends_with(".exe") { f[..f.len() - 4].to_string() } else { f.clone() });
            }
        }
        v
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Site {
    /// Основной домен или IP (поддомены входят).
    pub domain: String,
    /// Ещё домены / IP / подсети.
    pub extra: Vec<String>,
    pub target: Target,
}

impl Site {
    pub fn all(&self) -> impl Iterator<Item = &String> {
        std::iter::once(&self.domain).chain(self.extra.iter())
    }
}

/// Домен или IP (подсеть) для правил Xray: `domain:x`, IP — как есть.
pub enum Address {
    Domain(String),
    Ip(String),
}

/// Разбор строки сайта: домен (без схемы и пути), IPv4/IPv6, подсеть `a.b.c.d/n`.
pub fn parse_address(text: &str) -> Option<Address> {
    let t = text.trim().trim_end_matches('.').to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    let (ip, bits) = t.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((t.as_str(), None));
    if let Ok(addr) = ip.trim_matches(|c| c == '[' || c == ']').parse::<std::net::IpAddr>() {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        return match bits {
            None => Some(Address::Ip(addr.to_string())),
            Some(b) => b.parse::<u8>().ok().filter(|n| *n <= max).map(|n| Address::Ip(format!("{addr}/{n}"))),
        };
    }
    if bits.is_some() {
        return None;
    }
    let d = t.trim_start_matches("www.");
    let ok = d.len() <= 253
        && d.contains('.')
        && !d.starts_with('.')
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    ok.then(|| Address::Domain(d.to_string()))
}

pub const DIRECT: &str = "direct";
pub const BLOCK: &str = "block";

impl Settings {
    /// Настройки первого запуска: тестовые порты 18118+.
    pub fn first_run() -> Self {
        Settings {
            groups: vec![Group { id: "g1".into(), name: t!("My VPN", "Мои VPN").into(), proxies: vec![] }],
            ports: vec![],
            api_port: 18180,
            ..Default::default()
        }
    }

    /// Чтение файла настроек: новый формат или перенос старого.
    pub fn from_json(v: Value) -> Result<Settings, String> {
        if v.get("exits").is_some() && v.get("groups").is_none() {
            return Ok(legacy::convert(v));
        }
        let mut s: Settings = serde_json::from_value(v).map_err(|e| e.to_string())?;
        if s.api_port == 0 {
            s.api_port = 18180;
        }
        Ok(s)
    }

    pub fn proxies(&self) -> impl Iterator<Item = &Proxy> {
        self.groups.iter().flat_map(|g| g.proxies.iter())
    }

    pub fn proxy(&self, id: &str) -> Option<&Proxy> {
        self.proxies().find(|p| p.id == id)
    }

    pub fn proxy_mut(&mut self, id: &str) -> Option<&mut Proxy> {
        self.groups.iter_mut().flat_map(|g| g.proxies.iter_mut()).find(|p| p.id == id)
    }

    pub fn group_of(&self, proxy_id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.proxies.iter().any(|p| p.id == proxy_id))
    }

    pub fn port(&self, n: u16) -> Option<&Port> {
        self.ports.iter().find(|p| p.port == n)
    }

    /// Тег выхода Xray для цели: `direct`, id прокси или `block` (неизвестное не уходит мимо).
    /// «Как порт N» — туда же, куда порт N; порт не найден или ссылается на порт — блок.
    pub fn out_tag(&self, t: &Target) -> String {
        match t {
            Target::Direct => DIRECT.into(),
            Target::Proxy(id) if self.proxy(id).is_some() => id.clone(),
            Target::Proxy(_) => BLOCK.into(),
            Target::Port(n) => match self.port(*n).map(|p| &p.target) {
                Some(t @ (Target::Direct | Target::Proxy(_))) => self.out_tag(t),
                _ => BLOCK.into(),
            },
        }
    }

    /// Выход VPN для режимов «Всё…»: не выбран или удалён — блок.
    pub fn vpn_tag(&self) -> String {
        match &self.vpn {
            Some(id) if self.proxy(id).is_some() => id.clone(),
            _ => BLOCK.into(),
        }
    }

    /// Есть ли HTTP-прокси под этим тегом (UDP через него не идёт — режем сразу).
    pub fn is_http(&self, tag: &str) -> bool {
        matches!(self.proxy(tag).map(|p| &p.kind), Some(ProxyKind::Http(_)))
    }

    /// Привести к возможностям ОС: режим — из доступных (иначе «Только порты»), защиты от утечек без перехвата нет.
    /// Программы и сайты остаются в настройках (копия с Windows их не теряет), просто не действуют.
    pub fn fit_os(&mut self) {
        if !self.mode.supported() {
            self.mode = Mode::PortsOnly;
        }
        if self.start.mode.is_some_and(|m| !m.supported()) {
            self.start.mode = None;
        }
        if !crate::sys::CAN_INTERCEPT {
            self.firewall = false;
        }
    }

    /// Нужен ли перехват (TUN) в текущем режиме.
    pub fn needs_tun(&self) -> bool {
        match self.mode {
            Mode::PortsOnly => false,
            Mode::AllExcept | Mode::AllVpn => true,
            Mode::PortsPrograms => !self.programs.is_empty() || !self.sites.is_empty(),
        }
    }

    /// Новый id: латиница из подсказки, не занятый другими прокси и группами.
    pub fn new_id(&self, base: &str) -> String {
        let base: String = base
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
            .collect::<String>()
            .split('-')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let base = if base.is_empty() || base == DIRECT || base == BLOCK || base == "api" || base == "tun" { "p".to_string() } else { base };
        let taken = |id: &str| self.proxy(id).is_some() || self.groups.iter().any(|g| g.id == id);
        if !taken(&base) {
            return base;
        }
        (2..).map(|n| format!("{base}-{n}")).find(|id| !taken(id)).unwrap()
    }

    /// Сколько ссылок на прокси: (порты, программы, сайты, VPN) — для «Заменить везде на…».
    pub fn usage(&self, proxy_id: &str) -> (usize, usize, usize, bool) {
        let is = |t: &Target| matches!(t, Target::Proxy(id) if id == proxy_id);
        (
            self.ports.iter().filter(|p| is(&p.target)).count(),
            self.programs.iter().filter(|p| is(&p.target)).count(),
            self.sites.iter().filter(|p| is(&p.target)).count(),
            self.vpn.as_deref() == Some(proxy_id),
        )
    }

    /// Заменить прокси везде (порты, программы, сайты, VPN).
    pub fn replace_everywhere(&mut self, from: &str, to: &str) {
        let fix = |t: &mut Target| {
            if matches!(t, Target::Proxy(id) if id == from) {
                *t = Target::Proxy(to.to_string());
            }
        };
        self.ports.iter_mut().for_each(|p| fix(&mut p.target));
        self.programs.iter_mut().for_each(|p| fix(&mut p.target));
        self.sites.iter_mut().for_each(|p| fix(&mut p.target));
        if self.vpn.as_deref() == Some(from) {
            self.vpn = Some(to.to_string());
        }
    }
}

/// Перенос старого формата (до 29.11.2026).
mod legacy {
    use super::*;

    fn target(s: &str) -> Target {
        match s {
            DIRECT => Target::Direct,
            // «Блок» в новой модели — ссылка на несуществующий прокси (out_tag даст block).
            BLOCK | "" => Target::Proxy(BLOCK.into()),
            id => Target::Proxy(id.into()),
        }
    }

    pub fn convert(v: Value) -> Settings {
        let mut s = Settings::first_run();
        let mut proxies = Vec::new();
        for e in v["exits"].as_array().into_iter().flatten() {
            let Some(id) = e["id"].as_str() else { continue };
            let Ok(kind) = serde_json::from_value::<ProxyKind>(e["kind"].clone()) else { continue };
            proxies.push(Proxy { id: id.into(), name: e["name"].as_str().unwrap_or("").into(), kind, check: None });
        }
        s.groups[0].proxies = proxies;
        for p in v["ports"].as_array().into_iter().flatten() {
            let Some(n) = p["port"].as_u64().and_then(|n| u16::try_from(n).ok()) else { continue };
            s.ports.push(Port {
                listen: loopback(),
                port: n,
                name: p["name"].as_str().unwrap_or("").into(),
                target: target(p["exit"].as_str().unwrap_or("")),
                sites: p["sites"].as_bool().unwrap_or(false),
            });
        }
        for p in v["programs"].as_array().into_iter().flatten() {
            let value = p["matcher"]["value"].as_str().unwrap_or("").to_string();
            let (root, files) = match p["matcher"]["by"].as_str() {
                Some("folder") => (value, vec![]),
                _ if value.is_empty() => continue,
                _ => (String::new(), vec![value]),
            };
            s.programs.push(Program { name: p["name"].as_str().unwrap_or("").into(), root, files, target: target(p["exit"].as_str().unwrap_or("")) });
        }
        for x in v["sites"].as_array().into_iter().flatten() {
            let Some(d) = x["domain"].as_str() else { continue };
            let extra = x["extra"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
            s.sites.push(Site { domain: d.into(), extra, target: target(x["exit"].as_str().unwrap_or("")) });
        }
        // Перехват не должен включиться сам после обновления: только если он уже был (весь трафик или «Перехват»).
        let had_capture = v["programs"].as_array().into_iter().flatten().any(|p| p["capture"].as_bool().unwrap_or(false));
        if let Some(id) = v["all_traffic"].as_str() {
            s.mode = Mode::AllExcept;
            s.vpn = Some(id.into());
        } else {
            s.mode = if had_capture { Mode::PortsPrograms } else { Mode::PortsOnly };
        }
        s.enabled = !v["paused"].as_bool().unwrap_or(false);
        s.start.autostart = v["autostart"].as_bool().unwrap_or(false);
        s.core_version = v["core_version"].as_str().map(String::from);
        s.api_port = v["api_port"].as_u64().and_then(|n| u16::try_from(n).ok()).unwrap_or(18180);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn http(addr: &str, port: u16) -> ProxyKind {
        ProxyKind::Http(ProxyServer { address: addr.into(), port, user: "u".into(), pass: "p@ss:1".into(), ..Default::default() })
    }

    pub fn sample() -> Settings {
        let mut s = Settings::first_run();
        s.groups[0].proxies.push(Proxy { id: "nl".into(), name: "NL :8001".into(), kind: http("203.0.113.10", 8001), check: None });
        s.groups.push(Group { id: "g2".into(), name: "GitHub".into(), proxies: vec![Proxy { id: "gh1".into(), name: String::new(), kind: http("203.0.113.10", 8080), check: None }] });
        s.ports.push(Port { listen: loopback(), port: 18119, name: "Browser".into(), target: Target::Proxy("nl".into()), sites: false });
        s
    }

    #[test]
    fn targets() {
        let s = sample();
        assert_eq!(s.out_tag(&Target::Direct), DIRECT);
        assert_eq!(s.out_tag(&Target::Proxy("nl".into())), "nl");
        assert_eq!(s.out_tag(&Target::Proxy("gone".into())), BLOCK);
        assert_eq!(s.out_tag(&Target::Port(18119)), "nl");
        assert_eq!(s.out_tag(&Target::Port(1)), BLOCK);
        assert_eq!(s.vpn_tag(), BLOCK);
    }

    #[test]
    fn copy_url() {
        let k = http("1.2.3.4", 3128);
        assert_eq!(k.url().unwrap(), "http://u:p%40ss%3A1@1.2.3.4:3128");
        let k2 = ProxyKind::Http(ProxyServer { address: "h".into(), port: 1, user: "px_a-b.c~".into(), pass: "x".into(), ..Default::default() });
        assert_eq!(k2.url().unwrap(), "http://px_a-b.c~:x@h:1");
        assert_eq!(k.endpoint(), "1.2.3.4:3128");
    }

    #[test]
    fn addresses() {
        assert!(matches!(parse_address("www.GitHub.com"), Some(Address::Domain(d)) if d == "github.com"));
        assert!(matches!(parse_address("140.82.112.0/20"), Some(Address::Ip(d)) if d == "140.82.112.0/20"));
        assert!(matches!(parse_address("2001:db8::1"), Some(Address::Ip(_))));
        assert!(parse_address("https://github.com/x").is_none());
        assert!(parse_address("localhost").is_none());
        assert!(parse_address("1.2.3.4/40").is_none());
    }

    #[test]
    fn program_values() {
        let p = Program { name: "A".into(), root: r"C:\Apps\A".into(), files: vec![r"C:\x\cli.exe".into(), "node.exe".into()], target: Target::Direct };
        assert_eq!(p.xray_process(), vec!["C:/Apps/A/", "C:/x/cli.exe", "node"]);
    }

    #[test]
    fn replace() {
        let mut s = sample();
        s.vpn = Some("nl".into());
        assert_eq!(s.usage("nl"), (1, 0, 0, true));
        s.replace_everywhere("nl", "gh1");
        assert_eq!(s.ports[0].target, Target::Proxy("gh1".into()));
        assert_eq!(s.vpn.as_deref(), Some("gh1"));
    }

    fn old_json() -> Value {
        json!({
            "exits": [{ "id": "nl", "name": "NL", "short": "NL", "kind": { "type": "http", "address": "1.2.3.4", "port": 8000, "user": "u", "pass": "p" } }],
            "ports": [{ "port": 18119, "sites": false, "exit": "nl", "name": "П2" }, { "port": 18118, "exit": "block", "name": "П1" }],
            "programs": [{ "name": "Bnet", "matcher": { "by": "folder", "value": "C:\\Games\\Bnet" }, "path": "", "exit": "nl", "capture": true, "strict": true }],
            "sites": [], "all_traffic": null, "autostart": false, "auto_update": true, "core_version": "26.10.31",
            "api_port": 18180, "chrome_port": 18121, "paused": false
        })
    }

    #[test]
    fn legacy_convert() {
        let s = Settings::from_json(old_json()).unwrap();
        assert_eq!(s.groups[0].proxies.len(), 1);
        assert_eq!(s.out_tag(&s.ports[0].target), "nl");
        assert_eq!(s.out_tag(&s.ports[1].target), BLOCK);
        assert_eq!(s.programs[0].root, "C:\\Games\\Bnet");
        assert_eq!(s.mode, Mode::PortsPrograms); // был «Перехват»
        let mut no_cap = old_json();
        no_cap["programs"][0]["capture"] = json!(false);
        assert_eq!(Settings::from_json(no_cap).unwrap().mode, Mode::PortsOnly);
        assert!(s.enabled);
        // Новый формат читается обратно.
        let back = Settings::from_json(serde_json::to_value(&s).unwrap()).unwrap();
        assert_eq!(back.ports.len(), 2);
    }

    #[test]
    fn ids() {
        let s = sample();
        assert_eq!(s.new_id("NL"), "nl-2");
        assert_eq!(s.new_id("203.0.113.10"), "203-0-113-10");
        assert_eq!(s.new_id("direct"), "p");
    }
}
