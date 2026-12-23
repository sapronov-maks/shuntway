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
    /// Включаться сразу (по умолчанию: запуск при входе в систему — чтобы VPN был сразу).
    #[default]
    Enable,
    /// Ждать клика.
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
    /// Подписки провайдеров: их серверы — в группах с `Group::sub`.
    pub subs: Vec<crate::subscription::Subscription>,
    /// Вид окна: что свёрнуто в списке групп, ширина списка.
    pub view: View,
    /// «Не давать программам обходить DNS Shuntway» (пока есть правила сайтов в режиме с перехватом): Firefox —
    /// штатный сигнал выключить свой DoH, известные серверы шифрованного DNS — в блок. По умолчанию — да.
    #[serde(default = "yes")]
    pub block_dns_bypass: bool,
    /// Время работы (не сохраняется): DNS Shuntway для перехвата — его порт (0 — не нужен), входы Xray к выходам для
    /// шифрованного DNS через них (выход → порт), адреса сайтов из ответов DNS (домен → адреса).
    #[serde(skip)]
    pub dns_port: u16,
    /// «Отлавливать подключения» (журнал): Xray выводит журнал соединений, Shuntway держит последние
    /// `core::CONN_LINES` в памяти. Не сохраняется: после запуска всегда выключено.
    #[serde(skip)]
    pub capture: bool,
    /// Искать новую версию раз в сутки (выключено — только кнопкой «Проверить обновления»).
    #[serde(default = "yes")]
    pub update_check: bool,
    /// «Экономия»: что было до неё (вернуть при выключении кнопкой). Сама экономия — не режим, а положение
    /// настроек (`eco_break`); это поле есть, только пока экономия включена кнопкой и её никто не нарушил.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eco: Option<EcoBack>,
    #[serde(skip)]
    pub dns_up: std::collections::BTreeMap<String, u16>,
    /// Входы проверки «Авто» (группа → порт на 127.0.0.1, `xrayconf::probe_tag`): проверка текущего сервера через
    /// рабочий Xray и тот же выход, что у трафика «Авто» (смена сети, выход из сна). Только на время работы.
    #[serde(skip)]
    pub probe_ports: std::collections::BTreeMap<String, u16>,
    #[serde(skip)]
    pub site_ips: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
}

fn yes() -> bool {
    true
}

/// Вид окна (только запоминание, на работу не влияет).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct View {
    /// Свёрнуто/развёрнуто не так, как по умолчанию (подписка — развёрнута, заголовок подписки — свёрнут):
    /// ключ (`sub:<id>` или `hdr:<id>:<название>`) → развёрнуто.
    pub folds: std::collections::BTreeMap<String, bool>,
    /// Ширина списка групп, пикселей; 0 — по умолчанию.
    pub sidebar: u32,
    /// Ширины колонок таблиц, заданные мышью: «ports.addr» → пикселей.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cols: std::collections::BTreeMap<String, u32>,
    /// Сортировка таблиц: таблица («exits», «ports», «programs», «sites») → колонка («ping» — по возрастанию,
    /// «-ping» — по убыванию). Нет — обычный порядок.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sort: std::collections::BTreeMap<String, String>,
}

impl View {
    /// Щелчок по заголовку колонки: по возрастанию → по убыванию → обычный порядок.
    pub fn sort_click(&mut self, table: &str, col: &str) {
        let next = match self.sort.get(table).map(String::as_str) {
            Some(c) if c == col => Some(format!("-{col}")),
            Some(c) if c.strip_prefix('-') == Some(col) => None,
            _ => Some(col.to_string()),
        };
        match next {
            Some(v) => self.sort.insert(table.to_string(), v),
            None => self.sort.remove(table),
        };
    }
}

/// Значение ячейки для сортировки: число (порт, отклик, IPv4) или текст; `None` — пусто (всегда внизу).
#[derive(PartialEq, PartialOrd, Debug, Clone)]
pub enum SortKey {
    Num(u128),
    Text(String),
}

impl SortKey {
    pub fn text(s: &str) -> Option<SortKey> {
        let s = s.trim();
        (!s.is_empty()).then(|| SortKey::Text(s.to_lowercase()))
    }

    /// Адрес: IP — по числу (IPv4 раньше IPv6), иначе — текстом.
    pub fn ip(s: &str) -> Option<SortKey> {
        match s.trim().parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v)) => Some(SortKey::Num(u32::from(v) as u128)),
            Ok(std::net::IpAddr::V6(v)) => Some(SortKey::Num((1u128 << 64).saturating_add(u128::from(v) >> 64))),
            Err(_) => SortKey::text(s),
        }
    }
}

/// Отсортировать строки по колонке (`sort` — как в `View::sort`): `key` даёт значение ячейки. Пустые — внизу при любом
/// направлении; равные — в обычном порядке.
pub fn sort_rows<T>(rows: &mut [T], sort: &str, key: impl Fn(&T, &str) -> Option<SortKey>) {
    let (col, desc) = match sort.strip_prefix('-') {
        Some(c) => (c, true),
        None => (sort, false),
    };
    if col.is_empty() {
        return;
    }
    rows.sort_by(|a, b| match (key(a, col), key(b, col)) {
        (Some(x), Some(y)) => {
            let o = x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal);
            if desc { o.reverse() } else { o }
        }
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    });
}

/// Что было до «Экономии».
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct EcoBack {
    /// Срок обновления подписок: id → как было.
    pub subs: std::collections::BTreeMap<String, crate::subscription::Every>,
    /// Группы, у которых было «Авто».
    pub autos: Vec<String>,
    /// Где был выбран «Авто» и какой сервер встал вместо него.
    pub moved: Vec<EcoMoved>,
    pub update_check: bool,
}

/// Место, где «Авто» заменён сервером на время экономии.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EcoMoved {
    pub place: EcoPlace,
    /// Выход «Авто» (`auto-<группа>`).
    pub auto: String,
    /// Сервер, вставший вместо него.
    pub server: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EcoPlace {
    Vpn,
    Port(u16),
    /// Программа (по названию).
    Program(String),
    /// Сайт (по основному домену).
    Site(String),
}

impl View {
    /// Развёрнут ли пункт: подписка — по умолчанию да, заголовок внутри — нет.
    pub fn open(&self, key: &str) -> bool {
        self.folds.get(key).copied().unwrap_or(key.starts_with("sub:"))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub proxies: Vec<Proxy>,
    /// Группа подписки (id из `Settings::subs`); пусто — обычная группа.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sub: String,
    /// Раздел подписки, из которого группа (по нему группа находится при обновлении).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub section: String,
    /// Те же серверы, что у раздела с этим названием (заголовок-повтор провайдера, например «⬇️ Reserve ⬇️» = «Auto»):
    /// подсказка.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub same_as: String,
    /// Автовыбор: у группы есть выход «Авто» (`subscription::auto_id`) — один сервер группы, который Shuntway
    /// выбирает сама по проверкам. У разделов подписки с автовыбором провайдера включён сразу.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    /// Настройки и состояние автовыбора.
    #[serde(skip_serializing_if = "AutoSettings::is_default")]
    pub autosel: AutoSettings,
    /// Копия настроек: группа подписки без серверов (их скачают заново), свои названия серверов — здесь, по id
    /// (id сервера подписки постоянный). Обновление подписки накладывает их и очищает.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub names: std::collections::BTreeMap<String, String>,
}

/// Автовыбор группы. Проверяется вся группа или ничего; в фоне — только пока «Авто» группы где-то выбран.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct AutoSettings {
    /// Проверять всю группу раз в N минут; 0 — не проверять в фоне (выбор — по последней проверке).
    pub every: u32,
    /// Лёгкая проверка: только подключение к серверу (жив ли), без запроса через него.
    pub light: bool,
    /// Переходить и на заметно более быстрый сервер (иначе — только когда текущий не отвечает).
    pub faster: bool,
    /// Сервер, выбранный сейчас (id прокси группы).
    pub pick: String,
    /// Последняя проверка группы для автовыбора, unix-время.
    pub checked: u64,
}

impl AutoSettings {
    pub fn is_default(&self) -> bool {
        *self == AutoSettings::default()
    }

    /// Включаемый автовыбор: всю группу раз в 15 минут полной проверкой, переход — только при падении.
    pub fn on() -> AutoSettings {
        AutoSettings { every: 15, ..Default::default() }
    }
}

impl Group {
    /// Сервер для «Авто»: выбранный, пока он есть и не помечен «не отвечает»; иначе лучший по последней проверке;
    /// не проверяли — первый живой.
    pub fn auto_pick(&self) -> Option<&Proxy> {
        let live = || self.proxies.iter().filter(|p| !p.gone);
        let failed = |p: &Proxy| p.check.as_ref().is_some_and(|c| !c.ok);
        if let Some(p) = live().find(|p| p.id == self.autosel.pick && !failed(p)) {
            return Some(p);
        }
        live()
            .filter(|p| p.check.as_ref().is_some_and(|c| c.ok))
            .min_by_key(|p| p.check.as_ref().map(|c| c.ms).unwrap_or(u32::MAX))
            .or_else(|| live().find(|p| !failed(p)))
            .or_else(|| live().next())
    }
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
    /// Сервер пропал из подписки, но на него есть правила: остаётся (серым), пока пользователь не выберет другой.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gone: bool,
}

impl Proxy {
    /// Подпись в окне: своё название или адрес сервера.
    pub fn label(&self) -> String {
        if !self.name.is_empty() {
            return self.name.clone();
        }
        // Провайдер даёт один сервер в двух видах — с фрагментацией TLS (обход блокировок) и без: адрес один, а
        // строки должны различаться.
        match &self.kind {
            ProxyKind::Xray(x) if x.fragmented() => tf!("{} · fragment", "{} · фрагментация", self.kind.endpoint()),
            _ => self.kind.endpoint(),
        }
    }
}

// VLESS крупнее HTTP/SOCKS (сотня байт на прокси) — на 500 прокси это ничто, упаковка в Box не нужна.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProxyKind {
    Http(ProxyServer),
    Socks(ProxyServer),
    Vless(Vless),
    /// Выход Xray как его дал провайдер подписки (любой протокол и транспорт).
    Xray(XrayOutbound),
}

impl ProxyKind {
    /// Пускать ли UDP (игры, звонки) через этот прокси. HTTP — нет (не умеет); SOCKS5 — если UDP не заблокирован
    /// галочкой. Где нет — UDP блокируется сразу, напрямую не уходит.
    pub fn udp(&self) -> bool {
        match self {
            ProxyKind::Http(_) => false,
            ProxyKind::Socks(s) => !s.block_udp,
            ProxyKind::Vless(_) => true,
            ProxyKind::Xray(x) => x.protocol() != "http",
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            ProxyKind::Http(p) if p.tls => "HTTPS",
            ProxyKind::Http(_) => "HTTP",
            ProxyKind::Socks(_) => "SOCKS5",
            ProxyKind::Vless(_) => "VLESS",
            ProxyKind::Xray(x) => match x.protocol() {
                "vless" => "VLESS",
                "vmess" => "VMess",
                "trojan" => "Trojan",
                "shadowsocks" => "Shadowsocks",
                "socks" => "SOCKS5",
                "http" => "HTTP",
                "hysteria" => "Hysteria2",
                "wireguard" => "WireGuard",
                _ => "Xray",
            },
        }
    }

    /// Хост сервера (домен или IP), без порта.
    pub fn host(&self) -> String {
        match self {
            ProxyKind::Http(s) | ProxyKind::Socks(s) => s.address.clone(),
            ProxyKind::Vless(v) => v.address.clone(),
            ProxyKind::Xray(x) => x.endpoint_parts().0,
        }
    }

    /// Адрес подключения `хост:порт`.
    pub fn endpoint(&self) -> String {
        let (h, p) = match self {
            ProxyKind::Http(s) | ProxyKind::Socks(s) => (s.address.as_str(), s.port),
            ProxyKind::Vless(v) => (v.address.as_str(), v.port),
            ProxyKind::Xray(x) => {
                let (h, p) = x.endpoint_parts();
                return if h.contains(':') { format!("[{h}]:{p}") } else { format!("{h}:{p}") };
            }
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
            ProxyKind::Vless(_) | ProxyKind::Xray(_) => return None,
        };
        let auth = if s.user.is_empty() {
            String::new()
        } else {
            format!("{}:{}@", utf8_percent_encode(&s.user, USERINFO), utf8_percent_encode(&s.pass, USERINFO))
        };
        Some(format!("{scheme}://{auth}{}", self.endpoint()))
    }
}

/// Выход Xray целиком, без тега (его Shuntway ставит свой). Хранится как дал провайдер: так проходят и новые
/// поля Xray (finalmask, шифрование VLESS), которых Shuntway не знает.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct XrayOutbound {
    pub outbound: Value,
}

impl XrayOutbound {
    /// Фрагментация TLS-приветствия (`finalmask` / `fragment` в настройках потока) — вариант того же сервера для обхода
    /// блокировок.
    pub fn fragmented(&self) -> bool {
        let st = &self.outbound["streamSettings"];
        st["finalmask"].to_string().contains("\"fragment\"") || st["sockopt"]["fragment"].is_object()
    }

    /// Из выхода в конфиге провайдера: тег и ссылки на другие его выходы (цепочки) убираются — у нас их нет.
    pub fn from_provider(o: &Value) -> Option<Self> {
        let mut o = o.clone();
        let m = o.as_object_mut()?;
        m.get("protocol")?.as_str().filter(|p| !p.is_empty())?;
        m.remove("tag");
        m.remove("proxySettings");
        if let Some(so) = m.get_mut("streamSettings").and_then(|s| s.get_mut("sockopt")).and_then(Value::as_object_mut) {
            so.remove("dialerProxy");
        }
        Some(XrayOutbound { outbound: o })
    }

    pub fn protocol(&self) -> &str {
        self.outbound["protocol"].as_str().unwrap_or("")
    }

    /// Адрес и порт сервера: `vnext` (VLESS/VMess), `servers` (Trojan, SS, SOCKS, HTTP) или прямо в `settings`.
    pub fn endpoint_parts(&self) -> (String, u16) {
        let s = &self.outbound["settings"];
        let first = [&s["vnext"][0], &s["servers"][0], s].into_iter().find(|x| x.get("address").is_some()).unwrap_or(&Value::Null);
        let addr = first["address"].as_str().unwrap_or("").to_string();
        let port = first["port"].as_u64().or_else(|| first["port"].as_str().and_then(|p| p.parse().ok())).unwrap_or(0);
        (addr, u16::try_from(port).unwrap_or(0))
    }

    /// Выход для конфига с нашим тегом.
    pub fn with_tag(&self, tag: &str) -> Value {
        let mut o = self.outbound.clone();
        flatten_settings(&mut o);
        native_multiplex(&mut o);
        o["tag"] = Value::String(tag.to_string());
        o
    }
}

/// Прежняя запись сервера (`settings.vnext[0].users[0]`, `settings.servers[0]`) → нынешняя, прямо в `settings`: Xray
/// 26.12.22 прежнюю не принимает, 26.11.9 понимает обе. Подписки присылают и ту, и другую. Серверов или
/// пользователей не ровно один — не трогаем: Xray сам назовёт ошибку.
fn flatten_settings(o: &mut Value) {
    let Some(settings) = o.get_mut("settings").and_then(Value::as_object_mut) else { return };
    for key in ["vnext", "servers"] {
        let Some([Value::Object(server)]) = settings.get(key).and_then(Value::as_array).map(Vec::as_slice) else { continue };
        let mut flat = server.clone();
        match flat.remove("users") {
            None | Some(Value::Null) => {}
            Some(Value::Array(users)) => match users.as_slice() {
                [] => {}
                [Value::Object(user)] => flat.extend(user.clone()),
                _ => continue,
            },
            Some(_) => continue,
        }
        settings.remove(key);
        settings.extend(flat);
    }
}

/// `mux` из подписки → ещё и `settings.multiplex`: Xray 26.12.22 прежний `mux` молча пропускает, 26.11.9 не знает нового.
/// Формат на проводе один. Только VLESS и VMess; с Vision (`flow`) не переводим — остаётся, как было.
fn native_multiplex(o: &mut Value) {
    if !matches!(o["protocol"].as_str(), Some("vless" | "vmess")) || o["mux"]["enabled"] != true {
        return;
    }
    let mux = o["mux"].clone();
    let Some(settings) = o.get_mut("settings").and_then(Value::as_object_mut) else { return };
    if settings.contains_key("multiplex") || settings.get("flow").and_then(Value::as_str).is_some_and(|f| !f.is_empty()) {
        return;
    }
    // Прежний `concurrency`: 0 или нет — 8, меньше нуля — TCP без Mux.
    let tcp = match mux["concurrency"].as_i64().unwrap_or(0) {
        0 => 8,
        n => n.clamp(0, 128),
    };
    let udp = mux["xudpConcurrency"].as_i64().unwrap_or(0).clamp(0, 1024);
    if tcp == 0 && udp == 0 {
        return;
    }
    let mut m = serde_json::json!({ "maxInnerConns": tcp, "xudpMaxInnerConns": udp });
    if let Some(mode) = mux["xudpProxyUDP443"].as_str().filter(|x| !x.is_empty()) {
        m["xudpProxyUDP443"] = mode.into();
    }
    settings.insert("multiplex".into(), m);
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
    /// Лёгкая проверка (только подключение к серверу): адрес выхода и страна — от прошлой полной.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub light: bool,
    /// Сервер умеет IPv6 (запрос через него к IPv6-адресу Cloudflare). None — эта проверка IPv6 не смотрела (прежний
    /// результат сохраняется, `App::set_check`); не известно — считаем «нет»: DNS отдаёт только IPv4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Vless {
    pub address: String,
    pub port: u16,
    pub id: String,
    pub flow: String,
    /// tcp | xhttp | ws | grpc | httpupgrade
    pub network: String,
    /// reality | tls | none
    pub security: String,
    pub sni: String,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub spider_x: String,
    /// Reality ML-DSA-65 (pqv=).
    pub pqv: String,
    pub path: String,
    pub host: String,
    /// Режим XHTTP (auto | packet-up | stream-up | stream-one) или gRPC (multi).
    pub mode: String,
    /// gRPC authority.
    pub authority: String,
    pub alpn: String,
    /// VLESS encryption (none или mlkem768x25519plus...).
    pub encryption: String,
    /// TLS ECH (echConfigList).
    pub ech: String,
    /// TLS pinnedPeerCertSha256 (pcs=).
    pub pcs: String,
    /// TLS verifyPeerCertByName (vcn=).
    pub vcn: String,
    /// Mux (только без Vision).
    pub mux: bool,
    /// Дробить первый пакет TLS (ClientHello) на куски по 10–20 байт (`finalmask` fragment): так DPI труднее
    /// узнать соединение. Только на этом компьютере, сервер не меняется. Только с Reality или TLS.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fragment: bool,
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
    /// SOCKS5: не пускать UDP через этот прокси (сервер без UDP) — блок сразу, как у HTTP.
    pub block_udp: bool,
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
    /// Не перехват, а «Ярлык с прокси»: программа запускается ярлыком (`shuntway.exe --run`) сразу с прокси —
    /// перехват всего трафика ради неё не нужен.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launch: Option<Launch>,
}

/// «Ярлык с прокси» программы.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(default)]
pub struct Launch {
    /// Что запускать: полный путь к `.exe`. Программа обновилась в новую папку — ищется заново (`--run`).
    pub exe: String,
    /// Electron/Chromium: ещё и флаги прокси в командной строке (обычным программам их передавать нельзя).
    pub chromium: bool,
    /// Свой порт программы на 127.0.0.1 (HTTP и SOCKS5) — заводит Shuntway, номер постоянный.
    pub port: u16,
    /// Ярлык ещё и в меню «Пуск» (на рабочем столе — всегда).
    pub start_menu: bool,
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
            if f.contains('\\') || f.contains('/') {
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
            groups: vec![Group { id: "g1".into(), name: t!("My VPN", "Мои VPN").into(), ..Default::default() }],
            ports: vec![],
            api_port: 18180,
            block_dns_bypass: true,
            update_check: true,
            ..Default::default()
        }
    }

    /// Чтение файла настроек: новый формат или перенос старого.
    pub fn from_json(mut v: Value) -> Result<Settings, String> {
        if v.get("exits").is_some() && v.get("groups").is_none() {
            return Ok(legacy::convert(v));
        }
        // Копия с другого устройства (телефон: свой режим `selected`, программы `apps` — пакеты Android): чего здесь
        // нет — пропускается, режим — по умолчанию; группы, подписки и прокси те же.
        if let Some(m) = v.get("mode").and_then(Value::as_str) {
            if serde_json::from_value::<Mode>(Value::String(m.to_string())).is_err() {
                if let Some(o) = v.as_object_mut() {
                    o.remove("mode");
                }
            }
        }
        let mut s: Settings = serde_json::from_value(v).map_err(|e| e.to_string())?;
        if s.api_port == 0 {
            s.api_port = 18180;
        }
        Ok(s)
    }

    /// Для копии настроек (как на телефоне): серверы подписок не пишутся — после загрузки подписки скачаются
    /// заново; свои названия — в `Group::names`. Остаются только пропавшие из подписки с правилами (их больше не
    /// скачать). Срок подписки сброшен — загруженная копия обновит её сразу.
    pub fn for_export(&self) -> Settings {
        let mut s = self.clone();
        for g in s.groups.iter_mut().filter(|g| !g.sub.is_empty()) {
            for p in g.proxies.iter().filter(|p| !p.gone && !p.name.is_empty()) {
                g.names.insert(p.id.clone(), p.name.clone());
            }
            g.proxies.retain(|p| p.gone);
        }
        for sub in &mut s.subs {
            sub.updated = 0;
            sub.tried = 0;
            sub.error.clear();
        }
        s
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
            Target::Proxy(id) if self.auto_group(id).is_some() => self.auto_group(id).and_then(Group::auto_pick).map(|p| p.id.clone()).unwrap(),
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
            Some(id) if self.auto_group(id).is_some() => self.auto_group(id).and_then(Group::auto_pick).map(|p| p.id.clone()).unwrap(),
            _ => BLOCK.into(),
        }
    }

    /// Группа выхода «Авто» по его id (`subscription::auto_id`): есть, пока у группы включён автовыбор и в ней есть
    /// живой сервер.
    pub fn auto_group(&self, id: &str) -> Option<&Group> {
        let gid = id.strip_prefix(crate::subscription::AUTO_PREFIX)?;
        self.groups.iter().find(|g| g.id == gid && g.auto && g.proxies.iter().any(|p| !p.gone))
    }

    /// Дочерние группы: у заголовка подписки — разделы под ним (до следующего заголовка, порядок провайдера).
    pub fn children(&self, gid: &str) -> Vec<String> {
        let Some(g) = self.groups.iter().find(|g| g.id == gid) else { return Vec::new() };
        let Some(sub) = self.subs.iter().find(|x| x.id == g.sub) else { return Vec::new() };
        let Some(i) = sub.layout.iter().position(|x| x.header && x.name == g.section) else { return Vec::new() };
        sub.layout[i + 1..]
            .iter()
            .take_while(|x| !x.header)
            .filter_map(|x| self.groups.iter().find(|c| c.sub == g.sub && c.section == x.name))
            .map(|c| c.id.clone())
            .collect()
    }

    /// Цели, которые действуют сейчас: Shuntway включена, и в этом режиме они в работе. «Только порты» — порты;
    /// «Порты и программы», «Всё, кроме…» — порты, программы, сайты (+ выход VPN во «Всё, кроме…»); «Всё через
    /// VPN» — только выход VPN (порты идут через него же).
    pub fn active_targets(&self) -> impl Iterator<Item = &Target> + '_ {
        let on = self.enabled;
        let ports = on && self.mode != Mode::AllVpn;
        let rules = on && self.needs_tun() && self.mode.uses_rules();
        self.ports
            .iter()
            .filter(move |_| ports)
            .map(|p| &p.target)
            .chain(self.programs.iter().filter(move |p| if p.launch.is_some() { on } else { rules }).map(|p| &p.target))
            .chain(self.sites.iter().filter(move |_| rules).map(|p| &p.target))
    }

    /// Прокси (или «Авто») цели: «как порт N» — цель порта N.
    fn target_proxy<'a>(&'a self, t: &'a Target) -> Option<&'a str> {
        match t {
            Target::Proxy(id) => Some(id.as_str()),
            Target::Port(n) => match self.port(*n).map(|p| &p.target) {
                Some(Target::Proxy(id)) => Some(id.as_str()),
                _ => None,
            },
            Target::Direct => None,
        }
    }

    /// Выходы «Авто», которые сейчас где-то выбраны (порт, программа, сайт, VPN): только их группы проверяются в фоне.
    pub fn used_autos(&self) -> Vec<&Group> {
        let mut ids: Vec<&str> = self.active_targets().filter_map(|t| self.target_proxy(t)).collect();
        if self.enabled && self.mode.uses_vpn() {
            ids.extend(self.vpn.as_deref());
        }
        ids.sort();
        ids.dedup();
        ids.into_iter().filter_map(|id| self.auto_group(id)).collect()
    }

    /// Прокси под этим тегом без UDP: HTTP или SOCKS5 с «Блокировать UDP» (UDP через него — сразу в блок).
    pub fn no_udp(&self, tag: &str) -> bool {
        self.proxy(tag).is_some_and(|p| !p.kind.udp())
    }

    /// Нужен ли DNS Shuntway: режим с перехватом и либо «Всё…» (DNS через выход VPN), либо есть правила сайтов.
    pub fn needs_dns(&self) -> bool {
        self.needs_tun() && (self.mode.uses_vpn() || (self.mode.uses_rules() && !self.sites.is_empty()))
    }

    /// Выходы, через которые Shuntway спрашивает DNS: выход VPN (в «Всё…») и выходы сайтов из списка.
    pub fn dns_exits(&self) -> Vec<String> {
        if !self.needs_dns() {
            return Vec::new();
        }
        let mut v = Vec::new();
        if self.mode.uses_vpn() {
            v.push(self.vpn_tag());
        }
        if self.mode.uses_rules() {
            v.extend(self.sites.iter().map(|x| self.out_tag(&x.target)));
        }
        let mut v: Vec<String> = v.into_iter().filter(|id| self.proxy(id).is_some()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Нужен ли перехват (TUN) в текущем режиме.
    pub fn needs_tun(&self) -> bool {
        match self.mode {
            Mode::PortsOnly => false,
            Mode::AllExcept | Mode::AllVpn => true,
            Mode::PortsPrograms => self.intercepted().next().is_some() || !self.sites.is_empty(),
        }
    }

    /// Перехват только для сайтов из списка («Порты и программы» без программ): в адаптер перехвата идут только адреса
    /// этих сайтов (маршрутами на лету, `site_nets`) и DNS, остальное — мимо Shuntway, как без неё. С программами так
    /// нельзя: Windows выбирает маршрут по адресу, а не по программе, — нужен перехват всего.
    /// С постоянной защитой — нет: она пускает в интернет только Xray и перехват, и всё мимо перехвата осталось бы
    /// без сети (а в «Порты и программы» оно должно идти напрямую).
    pub fn routes_only(&self) -> bool {
        self.mode == Mode::PortsPrograms && self.intercepted().next().is_none() && !self.sites.is_empty() && !self.firewall
    }

    /// Программы под перехватом (не «Ярлык с прокси»).
    pub fn intercepted(&self) -> impl Iterator<Item = &Program> {
        self.programs.iter().filter(|p| p.launch.is_none())
    }

    /// Порты программ с ярлыком (свои, на 127.0.0.1).
    pub fn launch_ports(&self) -> impl Iterator<Item = (&Program, u16)> {
        self.programs.iter().filter_map(|p| p.launch.as_ref().filter(|l| l.port != 0).map(|l| (p, l.port)))
    }

    /// Подсети сайтов из списка для маршрутов в перехват: заданные адресами в самом сайте и адреса из ответов DNS
    /// Shuntway. `ipv6` — есть ли IPv6 у перехвата (нет — IPv6-маршрутам некуда вести).
    pub fn site_nets(&self, ipv6: bool) -> std::collections::BTreeSet<(std::net::IpAddr, u8)> {
        let mut v = std::collections::BTreeSet::new();
        let mut add = |t: &str| {
            let (a, b) = t.split_once('/').map(|(a, b)| (a, b.parse::<u8>().ok())).unwrap_or((t, None));
            if let Ok(ip) = a.parse::<std::net::IpAddr>() {
                if ip.is_ipv4() || ipv6 {
                    v.insert((ip, b.unwrap_or(if ip.is_ipv4() { 32 } else { 128 })));
                }
            }
        };
        for x in self.sites.iter().filter(|x| self.out_tag(&x.target) != DIRECT) {
            for a in x.all().filter_map(|t| parse_address(t)) {
                if let Address::Ip(i) = a {
                    add(&i);
                }
            }
            for i in self.site_ips.get(&x.domain.to_ascii_lowercase()).into_iter().flatten() {
                add(i);
            }
        }
        v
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

    /// На что есть правила (порты, программы, сайты, выход VPN) — id прокси и «Авто», в любом режиме.
    pub fn referenced(&self) -> std::collections::HashSet<String> {
        let mut out: std::collections::HashSet<String> = self
            .ports
            .iter()
            .map(|p| &p.target)
            .chain(self.programs.iter().map(|p| &p.target))
            .chain(self.sites.iter().map(|p| &p.target))
            .filter_map(|t| match t {
                Target::Proxy(id) => Some(id.clone()),
                _ => None,
            })
            .collect();
        out.extend(self.vpn.clone());
        out
    }

    /// Пропавшее из подписки, на что есть правила: серверы «нет в подписке» и «Авто» пропавших разделов — окно
    /// спрашивает, что с ними делать.
    pub fn gone_used(&self) -> Vec<String> {
        let refs = self.referenced();
        let mut out = Vec::new();
        for g in self.groups.iter().filter(|g| !g.sub.is_empty() && !self.sub_pending(&g.sub)) {
            let auto = crate::subscription::auto_id(&g.id);
            if refs.contains(&auto) && g.proxies.iter().all(|p| p.gone) {
                out.push(auto);
            }
            out.extend(g.proxies.iter().filter(|p| p.gone && refs.contains(&p.id)).map(|p| p.id.clone()));
        }
        out
    }

    /// Пропавшее, на что правил больше нет, — убрать: серверы «нет в подписке» и группы пропавших разделов.
    pub fn drop_unused_gone(&mut self) {
        let refs = self.referenced();
        for g in self.groups.iter_mut().filter(|g| !g.sub.is_empty()) {
            g.proxies.retain(|p| !p.gone || refs.contains(&p.id));
        }
        let pending: std::collections::HashSet<String> = self.subs.iter().filter(|x| x.updated == 0).map(|x| x.id.clone()).collect();
        self.groups.retain(|g| {
            g.sub.is_empty() || !g.proxies.is_empty() || pending.contains(&g.sub) || refs.contains(&crate::subscription::auto_id(&g.id))
        });
    }

    /// Подписка ещё ни разу не скачана здесь (копия настроек без серверов): её группы пусты не потому, что серверы
    /// пропали, — ждут скачивания.
    pub fn sub_pending(&self, sub_id: &str) -> bool {
        self.subs.iter().any(|x| x.id == sub_id && x.updated == 0)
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

    // ── «Экономия»: всё, что Shuntway делает сама, — выключено. Не режим, а положение настроек: подписки только
    // вручную, «Авто» нигде нет (где был выбран — стоит сервер, на котором он был), новая версия — только кнопкой,
    // подключения не отлавливаются. Поменяли любое из этого — экономия выключена.

    /// Что мешает экономии (для подсказки «экономия выключена: …»); `None` — экономия включена.
    pub fn eco_break(&self) -> Option<String> {
        use crate::subscription::Every;
        if let Some(x) = self.subs.iter().find(|x| x.every != Every::Manual) {
            return Some(tf!("scheduled update of subscription \"{}\"", "обновление подписки «{}» по сроку", crate::app::sub_title(x)));
        }
        if let Some(g) = self.groups.iter().find(|g| g.auto) {
            return Some(tf!("\"Auto\" in group \"{}\"", "«Авто» у группы «{}»", g.name));
        }
        if self.update_check {
            return Some(t!("daily check for a new version", "поиск новой версии раз в сутки").into());
        }
        if self.capture {
            return Some(t!("connection capture in the log", "отлавливание подключений в журнале").into());
        }
        None
    }

    pub fn eco_on(&self) -> bool {
        self.eco_break().is_none()
    }

    /// Включить экономию: «Авто» выключить везде (где выбран — встаёт сервер, на котором он сейчас), подписки —
    /// вручную, поиск версии и отлавливание подключений — выкл. Что было — в `eco`.
    pub fn with_eco(&self) -> Settings {
        use crate::subscription::{auto_id, Every};
        let mut s = self.clone();
        let mut back = EcoBack { update_check: self.update_check, ..Default::default() };
        for g in self.groups.iter().filter(|g| g.auto) {
            back.autos.push(g.id.clone());
            let auto = auto_id(&g.id);
            let server = g.proxies.iter().find(|p| p.id == g.autosel.pick && !p.gone).or_else(|| g.auto_pick()).map(|p| p.id.clone());
            let Some(server) = server else { continue };
            let is = |t: &Target| matches!(t, Target::Proxy(id) if *id == auto);
            let mut moved = |place: EcoPlace| back.moved.push(EcoMoved { place, auto: auto.clone(), server: server.clone() });
            if s.vpn.as_deref() == Some(auto.as_str()) {
                moved(EcoPlace::Vpn);
            }
            s.ports.iter().filter(|p| is(&p.target)).for_each(|p| moved(EcoPlace::Port(p.port)));
            s.programs.iter().filter(|p| is(&p.target)).for_each(|p| moved(EcoPlace::Program(p.name.clone())));
            s.sites.iter().filter(|p| is(&p.target)).for_each(|p| moved(EcoPlace::Site(p.domain.clone())));
            s.replace_everywhere(&auto, &server);
        }
        for g in s.groups.iter_mut() {
            g.auto = false;
        }
        for x in s.subs.iter_mut() {
            back.subs.insert(x.id.clone(), x.every);
            x.every = Every::Manual;
        }
        s.update_check = false;
        s.capture = false;
        s.eco = Some(back);
        s
    }

    /// Выключить экономию кнопкой: вернуть, что было до неё (подписки, появившиеся позже, — как по умолчанию;
    /// «Авто» — на места, где на его сервере ничего не меняли).
    pub fn without_eco(&self) -> Settings {
        let mut s = self.clone();
        let back = s.eco.take().unwrap_or_default();
        for x in s.subs.iter_mut() {
            x.every = back.subs.get(&x.id).copied().unwrap_or_default();
        }
        for g in s.groups.iter_mut().filter(|g| back.autos.contains(&g.id)) {
            g.auto = true;
        }
        for m in &back.moved {
            if s.auto_group(&m.auto).is_none() {
                continue;
            }
            let was = |t: &Target| matches!(t, Target::Proxy(id) if *id == m.server);
            let to = Target::Proxy(m.auto.clone());
            match &m.place {
                EcoPlace::Vpn => {
                    if s.vpn.as_deref() == Some(m.server.as_str()) {
                        s.vpn = Some(m.auto.clone());
                    }
                }
                EcoPlace::Port(n) => s.ports.iter_mut().filter(|p| p.port == *n && was(&p.target)).for_each(|p| p.target = to.clone()),
                EcoPlace::Program(n) => s.programs.iter_mut().filter(|p| p.name == *n && was(&p.target)).for_each(|p| p.target = to.clone()),
                EcoPlace::Site(d) => s.sites.iter_mut().filter(|p| p.domain == *d && was(&p.target)).for_each(|p| p.target = to.clone()),
            }
        }
        s.update_check = back.update_check;
        // Вернуть нечего (всё выключали по одному) — поиск версии как по умолчанию, чтобы галочка снялась.
        if s.eco_on() {
            s.update_check = true;
        }
        s
    }

    /// Экономию нарушили (что-то из её настроек поменяли не кнопкой) — прежнее забывается.
    pub fn eco_forget_if_broken(&mut self) {
        if self.eco.is_some() && !self.eco_on() {
            self.eco = None;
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
            proxies.push(Proxy { id: id.into(), name: e["name"].as_str().unwrap_or("").into(), kind, check: None, gone: false });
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
            s.programs.push(Program { name: p["name"].as_str().unwrap_or("").into(), root, files, target: target(p["exit"].as_str().unwrap_or("")), launch: None });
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

    /// Прежняя запись сервера → плоская; остальные поля `settings` на месте; неоднозначная — как была.
    #[test]
    fn server_entry_is_flattened() {
        let settings = |o: Value| XrayOutbound::from_provider(&o).unwrap().with_tag("t")["settings"].clone();
        assert_eq!(
            settings(json!({ "protocol": "vless", "settings": { "vnext": [{ "address": "a.example.org", "port": 443, "users": [{ "id": "I", "flow": "F" }] }] } })),
            json!({ "address": "a.example.org", "port": 443, "id": "I", "flow": "F" })
        );
        assert_eq!(
            settings(json!({ "protocol": "http", "settings": { "headers": { "A": "b" }, "servers": [{ "address": "a.example.org", "port": 1, "users": [] }] } })),
            json!({ "headers": { "A": "b" }, "address": "a.example.org", "port": 1 })
        );
        for same in [
            json!({ "address": "a.example.org", "port": 443, "id": "I" }),
            json!({ "servers": [{ "address": "a.example.org", "port": 1 }, { "address": "b.example.org", "port": 1 }] }),
            json!({ "vnext": [{ "address": "a.example.org", "port": 1, "users": [{ "id": "I" }, { "id": "J" }] }] }),
        ] {
            assert_eq!(settings(json!({ "protocol": "vless", "settings": same.clone() })), same);
        }
    }

    /// `mux` подписки переводится в `settings.multiplex`; выключенный, с Vision и у других протоколов — нет.
    #[test]
    fn provider_mux_is_native() {
        let plex = |o: Value| XrayOutbound::from_provider(&o).unwrap().with_tag("t")["settings"].get("multiplex").cloned();
        let out = |protocol: &str, flow: &str, mux: Value| json!({ "protocol": protocol, "settings": { "address": "a.example.org", "port": 443, "id": "I", "flow": flow }, "mux": mux });
        assert_eq!(plex(out("vless", "", json!({ "enabled": true }))), Some(json!({ "maxInnerConns": 8, "xudpMaxInnerConns": 0 })));
        assert_eq!(
            plex(out("vmess", "", json!({ "enabled": true, "concurrency": -1, "xudpConcurrency": 16, "xudpProxyUDP443": "reject" }))),
            Some(json!({ "maxInnerConns": 0, "xudpMaxInnerConns": 16, "xudpProxyUDP443": "reject" }))
        );
        assert_eq!(plex(out("vless", "", json!({ "enabled": false, "concurrency": 8 }))), None);
        assert_eq!(plex(out("vless", "xtls-rprx-vision", json!({ "enabled": true }))), None);
        assert_eq!(plex(out("trojan", "", json!({ "enabled": true }))), None);
    }

    fn http(addr: &str, port: u16) -> ProxyKind {
        ProxyKind::Http(ProxyServer { address: addr.into(), port, user: "u".into(), pass: "p@ss:1".into(), ..Default::default() })
    }

    pub fn sample() -> Settings {
        let mut s = Settings::first_run();
        s.groups[0].proxies.push(Proxy { id: "nl".into(), name: "NL :8001".into(), kind: http("203.0.113.10", 8001), check: None, gone: false });
        s.groups.push(Group { id: "g2".into(), name: "GitHub".into(), proxies: vec![Proxy { id: "gh1".into(), name: String::new(), kind: http("203.0.113.10", 8080), check: None, gone: false }], ..Default::default() });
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
    fn sort_click_and_rows() {
        let mut v = View::default();
        v.sort_click("exits", "ping");
        assert_eq!(v.sort["exits"], "ping");
        v.sort_click("exits", "ping");
        assert_eq!(v.sort["exits"], "-ping");
        v.sort_click("exits", "ping");
        assert!(!v.sort.contains_key("exits"));
        v.sort_click("exits", "ping");
        v.sort_click("exits", "ip");
        assert_eq!(v.sort["exits"], "ip");
        let mut rows = vec![(None, "b"), (Some(300), "a"), (Some(40), "c"), (None, "d"), (Some(40), "e")];
        let key = |r: &(Option<u128>, &str), _: &str| r.0.map(SortKey::Num);
        sort_rows(&mut rows, "ping", key);
        assert_eq!(rows.iter().map(|r| r.1).collect::<String>(), "ceabd", "быстрые сверху, равные — по порядку, пустые внизу");
        sort_rows(&mut rows, "-ping", key);
        assert_eq!(rows.iter().map(|r| r.1).collect::<String>(), "aceb d".replace(' ', ""), "по убыванию — пустые всё равно внизу");
        let mut ips = vec!["203.0.113.10", "", "198.51.100.2", "203.0.113.9", "2001:db8::1"];
        sort_rows(&mut ips, "ip", |r, _| SortKey::ip(r));
        assert_eq!(ips, ["198.51.100.2", "203.0.113.9", "203.0.113.10", "2001:db8::1", ""]);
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
        let p = Program { name: "A".into(), root: r"C:\Apps\A".into(), files: vec![r"C:\x\cli.exe".into(), "node.exe".into()], target: Target::Direct, launch: None };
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

    #[test]
    fn old_settings_vless_without_new_fields() {
        let v = json!({
            "groups": [{
                "id": "g1",
                "name": "My VPN",
                "proxies": [{
                    "id": "v1",
                    "name": "Old VLESS",
                    "kind": {
                        "type": "vless",
                        "address": "203.0.113.10",
                        "port": 443,
                        "id": "11111111-2222-3333-4444-555555555555",
                        "flow": "xtls-rprx-vision",
                        "network": "tcp",
                        "security": "reality",
                        "sni": "example.org",
                        "fingerprint": "chrome",
                        "public_key": "KEY",
                        "short_id": "ab12",
                        "spider_x": "/",
                        "path": "",
                        "host": "",
                        "mode": "",
                        "alpn": "",
                        "mux": false
                    }
                }]
            }],
            "ports": [],
            "api_port": 18180
        });
        let s = Settings::from_json(v).unwrap();
        let ProxyKind::Vless(vl) = &s.groups[0].proxies[0].kind else { panic!() };
        assert_eq!(vl.address, "203.0.113.10");
        assert_eq!(vl.sni, "example.org");
        assert_eq!(vl.flow, "xtls-rprx-vision");
        assert_eq!(vl.encryption, "");
        assert_eq!(vl.pqv, "");
        assert_eq!(vl.ech, "");
        assert_eq!(vl.pcs, "");
        assert_eq!(vl.vcn, "");
        assert_eq!(vl.authority, "");
        assert!(vl.extra.is_null());
    }
}
