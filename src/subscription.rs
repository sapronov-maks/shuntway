//! Подписки: ссылка провайдера → разделы с серверами. Скачивание (с ID устройства — так панели вроде Remnawave
//! считают лимит устройств), разбор ответа (полный JSON для Xray — массив конфигов, как отдают Happ; или список
//! ссылок, base64 или текстом) и сведения из заголовков (срок, трафик, как часто обновлять).
//!
//! Серверы из JSON хранятся выходом Xray целиком (`ProxyKind::Xray`): так проходит всё, что провайдер положил в
//! конфиг (finalmask, шифрование VLESS и пр.), без разбора каждого поля.

use crate::model::{Group, Proxy, ProxyKind, Settings, XrayOutbound};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::time::Duration;

/// Больше подписка не бывает (у провайдера на 46 серверов — 170 КБ).
const MAX_BODY: u64 = 8 * 1024 * 1024;

/// Кем представляться провайдеру. От этого зависит формат: Happ и INCY получают полный JSON, остальные — ссылки.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Client {
    #[default]
    Happ,
    Incy,
    Shuntway,
    /// Свой User-Agent (`Subscription::user_agent`).
    Custom,
}

impl Client {
    pub fn user_agent(self, custom: &str) -> String {
        match self {
            Client::Happ => "Happ/3.7.0".into(),
            Client::Incy => "INCY/1.0".into(),
            Client::Shuntway => format!("Shuntway/{}", env!("CARGO_PKG_VERSION")),
            Client::Custom => custom.trim().to_string(),
        }
    }
}

/// Пункт подписки по порядку провайдера: раздел (группа Shuntway) или заголовок над следующими разделами.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct LayoutItem {
    pub name: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub header: bool,
}

/// Как часто обновлять.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(tag = "how", content = "hours", rename_all = "snake_case")]
pub enum Every {
    /// Как просит провайдер (`profile-update-interval`); не просит — раз в сутки.
    #[default]
    Provider,
    Hours(u32),
    Manual,
}

/// Сведения от провайдера (заголовки ответа).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Info {
    /// Название подписки (`profile-title`).
    pub title: String,
    pub upload: u64,
    pub download: u64,
    /// Лимит трафика, байт; 0 — без лимита.
    pub total: u64,
    /// Срок, unix-время; 0 — бессрочно / не сказано.
    pub expire: u64,
    /// Как часто обновлять, часов (`profile-update-interval`); 0 — не сказано.
    pub interval: u32,
    pub announce: String,
    pub support_url: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    /// Ссылка — секрет (по ней любой получит серверы и ключ); хранится только в настройках.
    pub url: String,
    pub client: Client,
    /// Для `Client::Custom`.
    pub user_agent: String,
    /// ID устройства (`x-hwid`): по умолчанию — из ID Windows (`default_hwid`), можно вписать свой.
    pub hwid: String,
    pub every: Every,
    /// Скачивать через порт Shuntway (HTTP-прокси на 127.0.0.1); 0 — напрямую.
    pub via_port: u16,
    /// Разделы, которые пользователь не берёт (по названию).
    pub off: Vec<String>,
    /// Разделы последнего ответа (без заголовков) — для галочек «что брать».
    pub sections: Vec<String>,
    /// Порядок, как у провайдера: разделы и заголовки (`⬇️…⬇️`). Окно строит по нему дерево подписки: разделы до
    /// первого заголовка — сразу в подписке, после заголовка — под ним.
    pub layout: Vec<LayoutItem>,
    pub info: Info,
    /// Последнее удачное обновление, unix-время.
    pub updated: u64,
    /// Последняя попытка (удачная или нет), unix-время.
    pub tried: u64,
    /// Ошибка последней попытки; пусто — обошлось.
    pub error: String,
    /// После обновления проверить разделы, чей «Авто» где-то выбран (серверы могли смениться). Как на телефоне.
    pub check_after: bool,
}

impl Default for Subscription {
    fn default() -> Self {
        Subscription {
            id: String::new(),
            url: String::new(),
            client: Default::default(),
            user_agent: String::new(),
            hwid: String::new(),
            every: Default::default(),
            via_port: 0,
            off: Vec::new(),
            sections: Vec::new(),
            layout: Vec::new(),
            info: Default::default(),
            updated: 0,
            tried: 0,
            error: String::new(),
            check_after: true,
        }
    }
}

impl Subscription {
    /// Через сколько часов обновлять; None — только вручную.
    pub fn period_hours(&self) -> Option<u32> {
        match self.every {
            Every::Manual => None,
            Every::Hours(h) => Some(h.max(1)),
            Every::Provider => Some(if self.info.interval > 0 { self.info.interval } else { 24 }),
        }
    }

    /// Когда обновлять в следующий раз (unix-время); None — только вручную. Неудача — повтор не раньше чем через час.
    pub fn due(&self) -> Option<u64> {
        let h = self.period_hours()? as u64;
        let next = self.updated + h * 3600;
        if self.tried > self.updated {
            return Some(next.max(self.tried + 3600.min(h * 3600)));
        }
        Some(next)
    }
}

/// Один сервер раздела.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    /// Место в разделе: тег выхода в конфиге провайдера или название ссылки. По нему сервер узнаётся при
    /// обновлении — сменил провайдер адрес «Германии», а правила пользователя остаются на ней.
    pub key: String,
    pub kind: ProxyKind,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub name: String,
    pub servers: Vec<Server>,
    /// У провайдера в разделе есть балансировщик — Shuntway предлагает выход «Авто».
    pub balancer: bool,
    /// Тот же набор серверов, что у раздела с этим номером (раньше по списку).
    pub dup_of: Option<usize>,
}

impl Section {
    /// Заголовок: повтор уже бывшего набора серверов (у провайдера «⬇️ Reserve ⬇️» — те же серверы, что «Auto»)
    /// или название в стрелках вниз. В дереве — над следующими разделами (их родитель); со своими серверами —
    /// ещё и группа, как в Happ.
    pub fn header(&self) -> bool {
        let n = self.name.trim().trim_end_matches('\u{fe0f}');
        self.dup_of.is_some() || (n.starts_with('⬇') && n.ends_with('⬇'))
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Fetched {
    pub sections: Vec<Section>,
    pub info: Info,
    /// Строк или выходов, которые не разобрались (неизвестный протокол и т. п.).
    pub skipped: usize,
    /// Подписка ссылками (у серверов есть имена `#…`), а не конфигами Xray.
    pub links: bool,
}

/// ID устройства по умолчанию: из `MachineGuid` Windows через sha256 — сам он провайдеру не уходит, а после
/// переустановки Shuntway ID тот же (лишний слот устройства не тратится). Нет MachineGuid — случайный.
pub fn default_hwid() -> String {
    let seed = machine_guid().unwrap_or_else(|| {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        format!("{t}-{}", std::process::id())
    });
    let h = Sha256::digest(format!("shuntway-hwid:{seed}").as_bytes());
    hex(&h[..8])
}

#[cfg(windows)]
fn machine_guid() -> Option<String> {
    crate::sys::reg_string(r"SOFTWARE\Microsoft\Cryptography", "MachineGuid")
}

#[cfg(not(windows))]
fn machine_guid() -> Option<String> {
    std::fs::read_to_string("/etc/machine-id").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Id выхода сервера подписки: латиница и цифры, постоянный для «подписка + раздел + место в разделе».
pub fn proxy_id(sub_id: &str, section: &str, key: &str) -> String {
    let h = Sha256::digest(format!("{sub_id}\n{section}\n{key}").as_bytes());
    format!("s{}", hex(&h[..5]))
}

/// Версия Windows для заголовка `x-ver-os`: «11» с 22000-й сборки, иначе «10».
fn os_version() -> String {
    #[cfg(windows)]
    {
        let build = crate::sys::reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
            .and_then(|b| b.parse::<u32>().ok())
            .unwrap_or(0);
        if build >= 22000 { "11".into() } else { "10".into() }
    }
    #[cfg(not(windows))]
    {
        "10".into()
    }
}

/// Скачать и разобрать. Сетевая часть — здесь, разбор — `parse` (проверяется тестами без сети).
pub fn fetch(sub: &Subscription) -> Result<Fetched, String> {
    let url = sub.url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(t!("the link must start with https://", "ссылка должна начинаться с https://").into());
    }
    let ua = sub.client.user_agent(&sub.user_agent);
    let mut b = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).user_agent(if ua.is_empty() { "Shuntway" } else { &ua });
    if sub.via_port != 0 {
        let p = ureq::Proxy::new(format!("http://127.0.0.1:{}", sub.via_port)).map_err(|e| e.to_string())?;
        b = b.proxy(p);
    }
    let mut req = b.build().get(url);
    let hwid = sub.hwid.trim();
    if !hwid.is_empty() {
        req = req
            .set("x-hwid", hwid)
            .set("x-device-os", "Windows")
            .set("x-ver-os", &os_version())
            .set("x-device-model", "Shuntway");
    }
    let resp = match req.call() {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => {
            return Err(tf!("the provider answered {code}", "провайдер ответил {code}"));
        }
        Err(e) => return Err(tf!("no connection: {e}", "нет связи: {e}")),
    };
    let headers: Vec<(String, String)> =
        resp.headers_names().into_iter().filter_map(|n| resp.header(&n).map(|v| (n.to_ascii_lowercase(), v.to_string()))).collect();
    let mut body = String::new();
    resp.into_reader().take(MAX_BODY).read_to_string(&mut body).map_err(|e| tf!("reading the answer: {e}", "чтение ответа: {e}"))?;
    let got = parse(&body, &headers)?;
    if got.sections.iter().all(|s| s.servers.is_empty()) {
        let h = |n: &str| headers.iter().any(|(k, v)| k == n && v == "true");
        if h("x-hwid-limit") || h("x-hwid-max-devices-reached") {
            return Err(t!(
                "the provider gave no servers: the device limit is reached (free a slot in the provider's bot or enter the device ID already in use)",
                "провайдер не дал серверов: исчерпан лимит устройств (освободите место в боте провайдера или впишите уже занятый ID устройства)"
            )
            .into());
        }
        if h("x-hwid-not-supported") || hwid.is_empty() {
            return Err(t!(
                "the provider gave no servers: it needs a device ID",
                "провайдер не дал серверов: нужен ID устройства"
            )
            .into());
        }
        return Err(t!("the provider gave no servers", "провайдер не дал ни одного сервера").into());
    }
    Ok(got)
}

/// Разбор ответа: заголовки (имена — в нижнем регистре) и тело.
pub fn parse(body: &str, headers: &[(String, String)]) -> Result<Fetched, String> {
    let info = parse_info(headers);
    let body = body.trim_start_matches('\u{feff}').trim();
    let mut out = if body.starts_with('[') || body.starts_with('{') {
        let v: Value = serde_json::from_str(body).map_err(|e| tf!("the answer is not valid JSON: {e}", "ответ — неверный JSON: {e}"))?;
        parse_json(v)
    } else {
        let title = if info.title.is_empty() { t!("Subscription", "Подписка").to_string() } else { info.title.clone() };
        parse_links(&decode_links(body), &title)
    };
    out.info = info;
    mark_dups(&mut out.sections);
    Ok(out)
}

fn parse_info(headers: &[(String, String)]) -> Info {
    let get = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    let mut i = Info { title: b64_text(&get("profile-title")), announce: b64_text(&get("announce")), support_url: get("support-url"), ..Default::default() };
    i.interval = get("profile-update-interval").parse().unwrap_or(0);
    for part in get("subscription-userinfo").split(';') {
        let Some((k, v)) = part.split_once('=') else { continue };
        let n: u64 = v.trim().parse().unwrap_or(0);
        match k.trim() {
            "upload" => i.upload = n,
            "download" => i.download = n,
            "total" => i.total = n,
            "expire" => i.expire = n,
            _ => {}
        }
    }
    i
}

/// `base64:…` → текст; иначе как есть.
fn b64_text(s: &str) -> String {
    match s.strip_prefix("base64:") {
        Some(b) => b64(b).and_then(|v| String::from_utf8(v).ok()).unwrap_or_default().trim().to_string(),
        None => s.to_string(),
    }
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let e = base64::engine::general_purpose::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let u = base64::engine::general_purpose::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    e.decode(&s).or_else(|_| u.decode(&s)).ok()
}

/// Тело со ссылками: base64 целиком или уже текст.
fn decode_links(body: &str) -> String {
    if body.contains("://") {
        return body.to_string();
    }
    b64(body).and_then(|v| String::from_utf8(v).ok()).unwrap_or_default()
}

/// Заглушка провайдера вместо сервера: адрес 0.0.0.0 или порт 1 («приложение не поддерживается»).
fn placeholder(address: &str, port: u64) -> bool {
    address.is_empty() || address == "0.0.0.0" || port <= 1
}

const NOT_SERVERS: [&str; 5] = ["freedom", "blackhole", "dns", "loopback", "block"];

fn parse_json(v: Value) -> Fetched {
    let configs = match v {
        Value::Array(a) => a,
        o @ Value::Object(_) => vec![o],
        _ => Vec::new(),
    };
    let mut out = Fetched::default();
    let mut names: Vec<String> = Vec::new();
    for (n, c) in configs.iter().enumerate() {
        let base = c["remarks"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| tf!("Section {}", "Раздел {}", n + 1));
        // Одинаковые названия разделов — с номером, иначе их серверы смешались бы в одной группе.
        let mut name = base.clone();
        let mut k = 2;
        while names.contains(&name) {
            name = format!("{base} ({k})");
            k += 1;
        }
        names.push(name.clone());
        let mut servers = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for o in c["outbounds"].as_array().into_iter().flatten() {
            let proto = o["protocol"].as_str().unwrap_or("");
            if proto.is_empty() || NOT_SERVERS.contains(&proto) {
                continue;
            }
            let Some(x) = XrayOutbound::from_provider(o) else {
                out.skipped += 1;
                continue;
            };
            let (addr, port) = x.endpoint_parts();
            if placeholder(&addr, port as u64) {
                continue;
            }
            let mut key = o["tag"].as_str().unwrap_or("").to_string();
            if key.is_empty() || keys.contains(&key) {
                key = format!("{key}#{}", servers.len() + 1);
            }
            keys.push(key.clone());
            servers.push(Server { key, kind: ProxyKind::Xray(x) });
        }
        let balancer = c["routing"]["balancers"].as_array().is_some_and(|b| !b.is_empty());
        out.sections.push(Section { name, servers, balancer, dup_of: None });
    }
    // Раздел с одним сервером «Авто» не нужен.
    for s in &mut out.sections {
        if s.servers.len() < 2 {
            s.balancer = false;
        }
    }
    out
}

fn parse_links(text: &str, title: &str) -> Fetched {
    let mut out = Fetched { links: true, ..Default::default() };
    let mut servers: Vec<Server> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        match crate::links::parse_link(line) {
            Ok(p) => {
                let (addr, port) = endpoint_of(&p.kind);
                if placeholder(&addr, port as u64) {
                    continue;
                }
                let base = if p.name.is_empty() { addr } else { p.name };
                let mut key = base.clone();
                let mut k = 2;
                while servers.iter().any(|s| s.key == key) {
                    key = format!("{base} ({k})");
                    k += 1;
                }
                servers.push(Server { key, kind: p.kind });
            }
            Err(_) => out.skipped += 1,
        }
    }
    out.sections.push(Section { name: title.to_string(), servers, balancer: false, dup_of: None });
    out
}

fn endpoint_of(k: &ProxyKind) -> (String, u16) {
    match k {
        ProxyKind::Http(s) | ProxyKind::Socks(s) => (s.address.clone(), s.port),
        ProxyKind::Vless(v) => (v.address.clone(), v.port),
        ProxyKind::Xray(x) => x.endpoint_parts(),
    }
}

/// Разделы с тем же набором серверов, что у раздела выше (по адресу и порту): у провайдера это одни и те же
/// серверы под другим заголовком («Резервные», «Без обхода»).
fn mark_dups(sections: &mut [Section]) {
    let sets: Vec<Vec<(String, u16)>> = sections
        .iter()
        .map(|s| {
            let mut v: Vec<_> = s.servers.iter().map(|x| endpoint_of(&x.kind)).collect();
            v.sort();
            v
        })
        .collect();
    for i in 0..sections.len() {
        if sets[i].is_empty() {
            continue;
        }
        sections[i].dup_of = (0..i).find(|&j| sets[j] == sets[i] && sections[j].dup_of.is_none());
    }
}

pub const AUTO_PREFIX: &str = "auto-";

/// Выход «Авто — лучший сервер» группы подписки: в правилах — как прокси с этим id, в Xray — балансировщик.
pub fn auto_id(group_id: &str) -> String {
    format!("{AUTO_PREFIX}{group_id}")
}

/// Что изменилось при обновлении — для сообщения.
#[derive(Debug, Default, PartialEq)]
pub struct Merged {
    pub servers: usize,
    pub added: usize,
    pub changed: usize,
    /// Убраны провайдером.
    pub removed: usize,
    /// Из них (и пропавших разделов с выбранным «Авто») — выбраны в порту, программе, сайте или выходе VPN: оставлены
    /// серыми «нет в подписке», окно спросит, что с ними делать.
    pub gone: usize,
}

/// Разложить ответ по группам подписки `sub_id` (подписка уже в `s.subs`). Сервер узнаётся по разделу и месту в
/// нём (`proxy_id`): сменил провайдер адрес — правила остаются, Xray перезапустится с новым сервером.
pub fn merge(s: &mut Settings, sub_id: &str, f: &Fetched) -> Merged {
    let mut m = Merged::default();
    let Some(si) = s.subs.iter().position(|x| x.id == sub_id) else { return m };
    {
        let sub = &mut s.subs[si];
        sub.sections = f.sections.iter().map(|x| x.name.clone()).collect();
        sub.layout = f.sections.iter().map(|x| LayoutItem { name: x.name.clone(), header: x.header() }).collect();
        let names = sub.sections.clone();
        sub.off.retain(|n| names.contains(n));
        sub.info = f.info.clone();
    }
    let off = s.subs[si].off.clone();
    let first = s.groups.iter().position(|g| g.sub == sub_id).unwrap_or(s.groups.len());
    let (old, rest): (Vec<Group>, Vec<Group>) = std::mem::take(&mut s.groups).into_iter().partition(|g| g.sub == sub_id);
    s.groups = rest;
    let old_proxy = |id: &str| old.iter().flat_map(|g| g.proxies.iter()).find(|p| p.id == id);
    // Свои названия из копии настроек (серверов в ней нет).
    let old_name = |id: &str| old.iter().find_map(|g| g.names.get(id)).cloned();
    let mut fresh: Vec<Group> = Vec::new();
    let mut ids: Vec<String> = Vec::new();
    for sec in f.sections.iter().filter(|x| !off.contains(&x.name) && !x.servers.is_empty()) {
        let mut g = match old.iter().find(|g| g.section == sec.name) {
            Some(g) => Group { proxies: Vec::new(), names: Default::default(), ..g.clone() },
            None => {
                // Свои группы подписки сейчас вне s.groups — занятость проверяем и среди них.
                let taken = |id: &str| fresh.iter().chain(old.iter()).chain(s.groups.iter()).any(|x| x.id == id) || s.proxy(id).is_some();
                let id = (1..).map(|n| if n == 1 { "g-sub".to_string() } else { format!("g-sub-{n}") }).find(|id| !taken(id)).unwrap();
                // Провайдер даёт автовыбор — «Авто» сразу включён (пользователь может выключить; обновление не трогает).
                let (auto, autosel) = if sec.balancer { (true, crate::model::AutoSettings::on()) } else { (false, Default::default()) };
                Group { id, name: sec.name.clone(), sub: sub_id.to_string(), section: sec.name.clone(), auto, autosel, ..Default::default() }
            }
        };
        g.same_as = sec.dup_of.map(|j| f.sections[j].name.clone()).unwrap_or_default();
        for srv in &sec.servers {
            let id = proxy_id(sub_id, &sec.name, &srv.key);
            let p = match old_proxy(&id) {
                Some(o) => {
                    if o.kind != srv.kind || o.gone {
                        m.changed += 1;
                    }
                    let check = if o.kind == srv.kind { o.check.clone() } else { None };
                    Proxy { kind: srv.kind.clone(), check, gone: false, ..o.clone() }
                }
                None => {
                    m.added += 1;
                    // Подписка ссылками: имя сервера у провайдера («#Нидерланды 1») — его название (переименовать можно,
                    // своё имя обновление не трогает). Ключ JSON-подписки — тег выхода («proxy#2») — не название.
                    let name = old_name(&id)
                        .unwrap_or_else(|| if f.links && srv.key != srv.kind.endpoint() { srv.key.clone() } else { String::new() });
                    Proxy { id: id.clone(), name, kind: srv.kind.clone(), check: None, gone: false }
                }
            };
            ids.push(id);
            g.proxies.push(p);
            m.servers += 1;
        }
        fresh.push(g);
    }
    // Убранное провайдером: без правил — удаляется; выбранное в порту, программе, сайте или выходе VPN — остаётся
    // серым («нет в подписке», трафик идёт по-старому), окно спрашивает, что с ним делать (решение пользователя 03.12,
    // как на телефоне). Пропал весь раздел, а его «Авто» выбран — группа остаётся (без живых серверов «Авто» — блок).
    let refs = s.referenced();
    for og in &old {
        let mut kept = Vec::new();
        for p in &og.proxies {
            if ids.contains(&p.id) {
                continue;
            }
            if !p.gone {
                m.removed += 1;
            }
            if refs.contains(&p.id) {
                if !p.gone {
                    m.gone += 1;
                }
                kept.push(Proxy { gone: true, ..p.clone() });
            }
        }
        match fresh.iter_mut().find(|g| g.id == og.id) {
            Some(g) => g.proxies.extend(kept),
            None => {
                let auto_used = refs.contains(&auto_id(&og.id));
                if !kept.is_empty() || auto_used {
                    if auto_used && og.proxies.iter().any(|p| !p.gone) {
                        m.gone += 1;
                    }
                    fresh.push(Group { proxies: kept, names: Default::default(), ..og.clone() });
                }
            }
        }
    }
    let at = first.min(s.groups.len());
    s.groups.splice(at..at, fresh);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vless_out(tag: &str, addr: &str, port: u16) -> Value {
        json!({
            "tag": tag, "protocol": "vless",
            "settings": { "vnext": [{ "address": addr, "port": port, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
            "streamSettings": { "network": "tcp", "security": "reality",
                "realitySettings": { "serverName": "a.example.org", "publicKey": "KEY", "shortId": "ab", "fingerprint": "firefox" },
                "finalmask": { "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "lengths": ["10-20"], "delays": ["0"] } }] },
                "sockopt": { "dialerProxy": "other", "tcpFastOpen": true } }
        })
    }

    fn config(remarks: &str, outs: Vec<Value>, balancer: bool) -> Value {
        let mut all = outs;
        all.push(json!({ "tag": "direct", "protocol": "freedom" }));
        all.push(json!({ "tag": "block", "protocol": "blackhole" }));
        let balancers = if balancer { json!([{ "tag": "b", "selector": ["de"], "strategy": { "type": "leastLoad" } }]) } else { json!([]) };
        json!({ "remarks": remarks, "outbounds": all, "routing": { "rules": [], "balancers": balancers } })
    }

    fn headers() -> Vec<(String, String)> {
        vec![
            ("profile-title".into(), "base64:RGVtbyBWUE4=".into()),
            ("profile-update-interval".into(), "1".into()),
            ("subscription-userinfo".into(), "upload=5; download=1000; total=0; expire=1805796002".into()),
            ("support-url".into(), "https://example.org/help".into()),
        ]
    }

    #[test]
    fn happ_json_sections() {
        let body = json!([
            config("Auto", vec![vless_out("de", "203.0.113.1", 8442), vless_out("de-2", "203.0.113.2", 8442)], true),
            config("Germany", vec![vless_out("de", "203.0.113.1", 8442), vless_out("de-2", "203.0.113.2", 8442)], true),
            config("Reserve", vec![vless_out("proxy", "203.0.113.3", 8443)], false),
            config("Stub", vec![vless_out("proxy", "0.0.0.0", 1)], false),
        ])
        .to_string();
        let f = parse(&body, &headers()).unwrap();
        assert_eq!(f.sections.len(), 4);
        assert_eq!(f.sections[0].name, "Auto");
        assert!(f.sections[0].balancer);
        assert_eq!(f.sections[1].dup_of, Some(0));
        assert_eq!(f.sections[2].servers.len(), 1);
        assert!(!f.sections[2].balancer);
        assert!(f.sections[3].servers.is_empty(), "заглушка 0.0.0.0:1 отброшена");
        let s = &f.sections[0].servers[1];
        assert_eq!(s.key, "de-2");
        let ProxyKind::Xray(x) = &s.kind else { panic!() };
        assert_eq!(x.endpoint_parts(), ("203.0.113.2".to_string(), 8442));
        // Тег и цепочка через чужой выход провайдера убраны, finalmask и прочее — как есть.
        assert!(x.outbound.get("tag").is_none());
        assert!(x.outbound["streamSettings"]["sockopt"].get("dialerProxy").is_none());
        assert_eq!(x.outbound["streamSettings"]["sockopt"]["tcpFastOpen"], true);
        assert_eq!(x.outbound["streamSettings"]["finalmask"]["tcp"][0]["type"], "fragment");
        assert_eq!(f.info.title, "Demo VPN");
        assert_eq!(f.info.interval, 1);
        assert_eq!(f.info.download, 1000);
        assert_eq!(f.info.expire, 1805796002);
        assert_eq!(f.info.support_url, "https://example.org/help");
    }

    #[test]
    fn same_section_names_numbered() {
        let body = json!([config("A", vec![vless_out("x", "203.0.113.1", 1000)], false), config("A", vec![vless_out("x", "203.0.113.9", 1000)], false)]).to_string();
        let f = parse(&body, &[]).unwrap();
        assert_eq!(f.sections[1].name, "A (2)");
    }

    #[test]
    fn links_base64() {
        let text = "vless://11111111-2222-3333-4444-555555555555@203.0.113.5:443?security=reality&sni=a.example.org&pbk=K&sid=ab&type=tcp&flow=xtls-rprx-vision#Germany\n\
                    vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1#App not supported\n\
                    ss://YWVzLTEyOC1nY206eA@web.example.org:1234#Header\n\
                    vless://11111111-2222-3333-4444-555555555555@203.0.113.6:443?security=reality&sni=a.example.org&pbk=K&sid=ab#Germany\n";
        let body = base64::engine::general_purpose::STANDARD.encode(text);
        let f = parse(&body, &headers()).unwrap();
        assert_eq!(f.sections.len(), 1);
        assert_eq!(f.sections[0].name, "Demo VPN");
        let keys: Vec<_> = f.sections[0].servers.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(keys, ["Germany", "Germany (2)"]);
        assert_eq!(f.skipped, 1, "ss:// не поддерживается");
    }

    #[test]
    fn plain_links_and_garbage() {
        let f = parse("socks5://198.51.100.7:1080#S\n", &[]).unwrap();
        assert_eq!(f.sections[0].servers.len(), 1);
        assert!(parse("[{bad", &[]).is_err());
        let f = parse("not base64 at all!!", &[]).unwrap();
        assert!(f.sections[0].servers.is_empty());
    }

    #[test]
    fn ids_stable_and_tag_safe() {
        let a = proxy_id("sub1", "Germany", "de-2");
        assert_eq!(a, proxy_id("sub1", "Germany", "de-2"));
        assert_ne!(a, proxy_id("sub1", "Germany", "de-3"));
        assert!(a.len() == 11 && a.chars().all(|c| c.is_ascii_alphanumeric()));
        let h = default_hwid();
        assert_eq!(h.len(), 16);
        assert_eq!(h, default_hwid(), "из ID Windows — тот же при каждом вызове");
    }

    /// (раздел, [(ключ, адрес)], автовыбор).
    type Spec<'a> = Vec<(&'a str, Vec<(&'a str, &'a str)>, bool)>;

    fn fetched(sections: Spec) -> Fetched {
        let mut f = Fetched::default();
        for (name, servers, balancer) in sections {
            let servers = servers
                .into_iter()
                .map(|(key, addr)| Server { key: key.into(), kind: ProxyKind::Xray(XrayOutbound::from_provider(&vless_out(key, addr, 8442)).unwrap()) })
                .collect();
            f.sections.push(Section { name: name.into(), servers, balancer, dup_of: None });
        }
        mark_dups(&mut f.sections);
        f
    }

    fn with_sub() -> Settings {
        let mut s = Settings::first_run();
        s.groups = vec![Group { id: "mine".into(), name: "Mine".into(), ..Default::default() }];
        s.subs.push(Subscription { id: "sub1".into(), updated: 1, ..Default::default() });
        s
    }

    #[test]
    fn export_without_sub_servers_restores_names() {
        // Как на телефоне: в копии нет серверов подписок, свои названия — в `names`; после загрузки группы ждут
        // скачивания (не «пропали»), правила и «Авто» на месте; скачали — серверы с теми же id и своими названиями.
        use crate::model::{Port, Target};
        let mut s = with_sub();
        let f = || fetched(vec![("Germany", vec![("de", "203.0.113.1"), ("de2", "203.0.113.2")], true)]);
        merge(&mut s, "sub1", &f());
        let gid = s.groups[1].id.clone();
        let de2 = s.groups[1].proxies[1].id.clone();
        s.proxy_mut(&de2).unwrap().name = "My DE".into();
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(de2.clone()), sites: false });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18120, name: String::new(), target: Target::Proxy(auto_id(&gid)), sites: false });
        let text = serde_json::to_string(&s.for_export()).unwrap();
        assert!(!text.contains("203.0.113."), "серверов подписки в копии нет");
        let mut back = Settings::from_json(serde_json::from_str(&text).unwrap()).unwrap();
        assert!(back.sub_pending("sub1"));
        back.drop_unused_gone();
        assert!(back.groups.iter().any(|g| g.id == gid && g.auto), "группа ждёт скачивания");
        assert!(back.gone_used().is_empty(), "не спрашивать о пропаже до скачивания");
        merge(&mut back, "sub1", &f());
        back.subs[0].updated = 2;
        assert_eq!(back.proxy(&de2).unwrap().name, "My DE");
        assert!(back.groups.iter().all(|g| g.names.is_empty()));
        assert_eq!(back.ports[0].target, Target::Proxy(de2));
        assert!(back.gone_used().is_empty());
    }

    #[test]
    fn merge_creates_groups_skips_dups() {
        let mut s = with_sub();
        let f = fetched(vec![
            ("Auto", vec![("de", "203.0.113.1"), ("de-2", "203.0.113.2")], true),
            ("Reserve", vec![("de", "203.0.113.1"), ("de-2", "203.0.113.2")], true),
            ("Germany", vec![("proxy", "203.0.113.3")], false),
        ]);
        let m = merge(&mut s, "sub1", &f);
        assert_eq!(m.added, 5, "у заголовка — свои записи тех же серверов");
        let names: Vec<_> = s.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["Mine", "Auto", "Reserve", "Germany"], "заголовок со своими серверами — тоже группа");
        assert_eq!(s.groups[2].same_as, "Auto");
        assert_eq!(s.children(&s.groups[2].id), [s.groups[3].id.clone()], "раздел под заголовком — его ребёнок");
        assert!(s.children(&s.groups[1].id).is_empty());
        assert_eq!(s.subs[0].sections, ["Auto", "Reserve", "Germany"]);
        let layout: Vec<_> = s.subs[0].layout.iter().map(|x| (x.name.as_str(), x.header)).collect();
        assert_eq!(layout, [("Auto", false), ("Reserve", true), ("Germany", false)]);
        assert!(s.groups[1].auto);
        assert_eq!(s.groups[1].autosel.every, 15);
        assert!(s.groups[2].auto, "Reserve — с автовыбором провайдера");
        assert!(!s.groups[3].auto, "у Germany автовыбора провайдера нет — выключен");
        assert_ne!(s.groups[1].id, s.groups[2].id);
        assert!(s.groups[1].proxies.iter().all(|p| p.id.starts_with('s')));
        // Пользователь снял «Germany» — при следующем обновлении её нет, прежние группы — те же.
        let auto_id = s.groups[1].id.clone();
        s.subs[0].off = vec!["Germany".into(), "Reserve".into()];
        merge(&mut s, "sub1", &f);
        let names: Vec<_> = s.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["Mine", "Auto"]);
        assert_eq!(s.groups[1].id, auto_id);
        // Название в стрелках — заголовок, даже если серверы свои.
        let f = fetched(vec![("⬇️⚡️RESERVE⚡️⬇️", vec![("x", "203.0.113.7")], false), ("A", vec![("y", "203.0.113.8")], false)]);
        assert!(f.sections[0].header());
        assert!(!f.sections[1].header());
    }

    #[test]
    fn merge_keeps_rules_when_server_changes() {
        let mut s = with_sub();
        merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1"), ("de-2", "203.0.113.2")], true)]));
        let gid = s.groups[1].id.clone();
        let de = s.groups[1].proxies[0].id.clone();
        let de2 = s.groups[1].proxies[1].id.clone();
        s.vpn = Some(de.clone());
        s.groups[1].proxies[0].name = "My DE".into();
        // Провайдер сменил сервер «de», «de-2» убрал.
        let m = merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.9")], false)]));
        assert_eq!((m.added, m.changed, m.gone), (0, 1, 0));
        let g = &s.groups[1];
        assert_eq!(g.id, gid);
        assert_eq!(g.proxies.len(), 1, "de-2 без правил удалён");
        assert_eq!(g.proxies[0].id, de);
        assert_eq!(g.proxies[0].name, "My DE", "своё название сохраняется");
        assert_eq!(g.proxies[0].kind.endpoint(), "203.0.113.9:8442");
        assert!(g.auto, "автовыбор — выбор пользователя, обновление его не снимает");
        assert!(s.proxy(&de2).is_none());
    }

    #[test]
    fn merge_gone_used_kept_grey() {
        // Решение пользователя 03.12 (как на телефоне): убранное провайдером без правил удаляется; выбранное в правилах
        // остаётся серым («нет в подписке»), окно спрашивает; правил не стало — удаляется.
        use crate::model::{Port, Target};
        let mut s = with_sub();
        merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1"), ("de2", "203.0.113.2")], false), ("France", vec![("fr", "203.0.113.5")], false)]));
        let fr = s.groups[2].proxies[0].id.clone();
        let de2 = s.groups[1].proxies[1].id.clone();
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(fr.clone()), sites: false });
        let m = merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false)]));
        assert_eq!((m.removed, m.gone), (2, 1));
        assert!(s.proxy(&de2).is_none(), "без правил — удалён");
        assert!(s.proxy(&fr).unwrap().gone, "с правилом — серый");
        assert_eq!(s.group_of(&fr).unwrap().name, "France", "раздел пропал — группа осталась ради правила");
        assert_eq!(s.gone_used(), std::slice::from_ref(&fr));
        // Повторное обновление — не считается новым пропажей.
        let m = merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false)]));
        assert_eq!((m.removed, m.gone), (0, 0));
        // Провайдер вернул раздел — тот же сервер снова обычный, группа одна.
        merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false), ("France", vec![("fr", "203.0.113.5")], false)]));
        assert!(!s.proxy(&fr).unwrap().gone);
        assert_eq!(s.groups.iter().filter(|g| g.name == "France").count(), 1);
        assert!(s.gone_used().is_empty());
        // Снова пропал, правило переставили — серый убирается.
        merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false)]));
        s.ports[0].target = Target::Direct;
        s.drop_unused_gone();
        assert!(s.proxy(&fr).is_none() && !s.groups.iter().any(|g| g.name == "France"));
    }

    #[test]
    fn merge_gone_section_with_auto() {
        use crate::model::{Port, Target};
        let mut s = with_sub();
        merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false), ("France", vec![("fr", "203.0.113.5")], true)]));
        let gid = s.groups[2].id.clone();
        let auto = auto_id(&gid);
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        let m = merge(&mut s, "sub1", &fetched(vec![("Germany", vec![("de", "203.0.113.1")], false)]));
        assert_eq!(m.gone, 1);
        assert!(s.groups.iter().any(|g| g.id == gid && g.proxies.is_empty()), "группа осталась ради «Авто»");
        assert!(s.auto_group(&auto).is_none(), "серверов нет — «Авто» в блок");
        assert_eq!(s.gone_used(), [auto]);
    }

    #[test]
    fn due_times() {
        let mut s = Subscription { updated: 1000, info: Info { interval: 2, ..Default::default() }, ..Default::default() };
        assert_eq!(s.due(), Some(1000 + 2 * 3600));
        s.every = Every::Hours(6);
        assert_eq!(s.due(), Some(1000 + 6 * 3600));
        s.every = Every::Manual;
        assert_eq!(s.due(), None);
        // Неудачная попытка позже срока — повтор не раньше чем через час.
        s.every = Every::Hours(1);
        s.tried = 1000 + 3600 + 10;
        assert_eq!(s.due(), Some(1000 + 3600 + 10 + 3600));
        s.every = Every::Provider;
        s.info.interval = 0;
        s.tried = 0;
        assert_eq!(s.due(), Some(1000 + 24 * 3600));
    }
}

/// Живая проверка на настоящем ответе провайдера (файл вне репозитория): разбор, раскладка по группам, конфиг с
/// «Авто» на порту — через `xray run -test`. `SW_TEST_SUB=<файл JSON> cargo test --lib live_sub -- --ignored`.
#[cfg(test)]
mod live {
    use super::*;
    use crate::model::{Port, Target};

    #[test]
    #[ignore]
    fn live_sub() {
        let Ok(path) = std::env::var("SW_TEST_SUB") else { return };
        let body = std::fs::read_to_string(&path).unwrap();
        let f = parse(&body, &[("profile-update-interval".into(), "1".into())]).unwrap();
        for (i, s) in f.sections.iter().enumerate() {
            println!("{i:2} {:3} auto={} dup={:?} {}", s.servers.len(), s.balancer, s.dup_of, s.name);
        }
        println!("skipped {}", f.skipped);
        let mut s = Settings::first_run();
        s.subs.push(Subscription { id: "sub1".into(), ..Default::default() });
        let m = merge(&mut s, "sub1", &f);
        println!("{m:?}; groups {}", s.groups.len());
        let g = s.groups.iter().find(|g| g.auto).unwrap();
        let auto = auto_id(&g.id);
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        let one = s.groups.iter().find(|g| !g.auto && !g.sub.is_empty()).unwrap().proxies[0].id.clone();
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18117, name: String::new(), target: Target::Proxy(one), sites: false });
        let c = crate::xrayconf::full_config(&s, crate::xrayconf::Caps::default(), &[]);
        let pick = g.auto_pick().unwrap().id.clone();
        assert!(c["routing"]["rules"].as_array().unwrap().iter().any(|r| r["ruleTag"] == "port 18118" && r["outboundTag"] == pick.as_str()));
        // Проверка группы «Авто» одним временным Xray (полная) и лёгкая — по-настоящему, через серверы провайдера.
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let exe = std::path::PathBuf::from(format!(r"{local}\Shuntway\core\26.11.9\xray.exe"));
        let items: Vec<_> = g.proxies.iter().map(|p| (p.id.clone(), p.kind.clone())).collect();
        for light in [false, true] {
            let res = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let r2 = res.clone();
            let t0 = std::time::Instant::now();
            crate::core::check_group(Some(&exe), items.clone(), light, !light, move |id, c, e| r2.lock().unwrap().push((id, c, e)));
            let res = res.lock().unwrap();
            let ok = res.iter().filter(|x| x.1.ok).count();
            println!("light={light}: {} servers, ok {ok}, {:?}", res.len(), t0.elapsed());
            for (_, c, e) in res.iter().take(3) {
                println!("  ok={} ms={} ip={} country={} ipv6={:?} err={:?}", c.ok, c.ms, c.exit_ip, c.country, c.ipv6, e);
            }
            assert_eq!(res.len(), items.len());
        }
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let xray = std::path::PathBuf::from(format!(r"{local}\Shuntway\core\26.11.9\xray.exe"));
        let dir = std::env::temp_dir().join("shuntway-live-sub");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.json");
        std::fs::write(&file, serde_json::to_string_pretty(&c).unwrap()).unwrap();
        let out = std::process::Command::new(&xray).args(["run", "-test", "-c"]).arg(&file).output().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        println!("{}", text.lines().filter(|l| !l.contains("Reading config")).collect::<Vec<_>>().join("\n"));
        assert!(text.contains("Configuration OK"));
    }
}

/// Один битый сервер не валит проверку группы (временный Xray для всей группы не поднялся → по одному).
/// `SW_TEST_SUB=<файл JSON> cargo test --lib live_broken -- --ignored --nocapture`.
#[cfg(test)]
mod live_broken {
    use super::*;

    #[test]
    #[ignore]
    fn live_broken() {
        let Ok(path) = std::env::var("SW_TEST_SUB") else { return };
        let f = parse(&std::fs::read_to_string(&path).unwrap(), &[]).unwrap();
        let mut items: Vec<(String, ProxyKind)> = f.sections.iter().find(|s| s.servers.len() >= 2).unwrap().servers[..2]
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("ok{i}"), s.kind.clone()))
            .collect();
        // Битый: VLESS с невозможным flow — Xray такой конфиг не примет.
        let ProxyKind::Xray(mut bad) = items[0].1.clone() else { panic!() };
        bad.outbound["settings"]["vnext"][0]["users"][0]["flow"] = serde_json::json!("no-such-flow");
        items.push(("bad".into(), ProxyKind::Xray(bad)));
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let exe = std::path::PathBuf::from(format!(r"{local}\Shuntway\core\26.11.9\xray.exe"));
        let res = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let r2 = res.clone();
        crate::core::check_group(Some(&exe), items, false, true, move |id, c, e| r2.lock().unwrap().push((id, c.ok, e)));
        let mut res = res.lock().unwrap().clone();
        res.sort_by(|a, b| a.0.cmp(&b.0));
        println!("{res:?}");
        assert!(res.iter().filter(|x| x.0.starts_with("ok")).all(|x| x.1), "рабочие серверы — отвечают");
        assert!(res.iter().any(|x| x.0 == "bad" && !x.1), "битый — со своей ошибкой");
    }
}
