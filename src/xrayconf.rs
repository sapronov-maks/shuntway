//! Сборка конфига Xray из настроек и режима. Первое совпавшее правило решает:
//! [перехват: сам Xray → DNS → локальная сеть] → порты → программы (перехват) →
//! сайты (перехват) → остальное по режиму. «Всё через VPN» — порты и перехват на выход VPN, без правил.
//! Резервов нет: прокси не отвечает — соединение не устанавливается; неизвестное — в блок, не напрямую.
//! Системные настройки не трогаем: маршруты и адаптер — только у самого TUN Xray, исчезают вместе с ним. Защита от
//! утечек (фильтры WFP) — не здесь и не в Xray, а в `firewall.rs`.

use crate::model::{parse_address, Address, Mode, Port, ProxyKind, Settings, Target, Vless, BLOCK, DIRECT};
use serde_json::{json, Value};

/// Что умеет система / версия Xray.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caps {
    /// IPv6 в системе включён — TUN получает адрес IPv6 и маршрут ::/0.
    pub ipv6: bool,
}

pub const TUN_TAG: &str = "tun";
/// Сколько секунд прямое соединение при перехвате всего ждёт подтверждения (`outbounds`, решение пользователя 01.12).
pub const DIRECT_MAXRT_SECS: u32 = 3;
/// Имя адаптера перехвата в Windows (по нему ставятся маршруты сайтов).
pub const TUN_NAME: &str = "Shuntway";
/// Сеть адаптера перехвата и его DNS (адрес внутри неё; запросы к нему отвечает Shuntway).
pub const TUN_NET: &str = "198.18.0.1/30"; // защита от утечек (`firewall::TUN_V4`) пропускает эту же сеть
pub const TUN_DNS: &str = "198.18.0.2";
pub const DNS_OUT: &str = "dns-out";
pub const DNS_IN: &str = "dns-internal";

/// Локальные сети — в перехвате всегда напрямую (роутер, принтер, WSL).
pub const LAN: [&str; 11] = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
    "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "::1/128",
];

pub fn dns_up_tag(id: &str) -> String {
    format!("dns-up-{id}")
}

/// Выход, ведущий в DNS Shuntway (`dns.rs`).
pub const DNS_SW: &str = "dns-sw";

/// Вход программы с «Ярлыком с прокси».
pub fn launch_tag(port: u16) -> String {
    format!("launch-{port}")
}

pub fn port_tag(p: &Port) -> String {
    format!("port-{}", p.port)
}

/// Вход проверки текущего сервера «Авто» группы (`Settings::probe_ports`).
pub fn probe_tag(gid: &str) -> String {
    format!("probe-{gid}")
}


/// Путь к самому shuntway.exe для правила «напрямую» (его проверки прокси не должны уходить в перехват).
/// Путь — настоящий (регистр и папки без ссылок), как у программ пользователя: Xray сравнивает пути с учётом
/// регистра, а запуск через ярлык или путь в другом регистре дал бы другой `current_exe`.
fn self_exe() -> Option<String> {
    let p = std::env::current_exe().ok()?;
    let p = std::fs::canonicalize(&p).map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_string()).unwrap_or_else(|_| p.to_string_lossy().to_string());
    Some(p.replace('\\', "/"))
}

/// Порты, которые реально откроются (занятые пропускаются, чтобы Xray не упал целиком).
fn live_ports<'a>(s: &'a Settings, busy: &'a [u16]) -> impl Iterator<Item = &'a Port> {
    s.ports.iter().filter(move |p| !busy.contains(&p.port))
}

pub fn inbounds(s: &Settings, caps: Caps, busy: &[u16]) -> Vec<Value> {
    let mut v = Vec::new();
    // Входы для шифрованного DNS Shuntway через выход: 127.0.0.1:порт → этот выход.
    for id in s.dns_exits() {
        if let Some(port) = s.dns_up.get(&id) {
            v.push(json!({ "tag": dns_up_tag(&id), "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": { "auth": "noauth", "udp": false } }));
        }
    }
    for (gid, port) in &s.probe_ports {
        v.push(json!({ "tag": probe_tag(gid), "protocol": "http", "listen": "127.0.0.1", "port": port }));
    }
    for (_, port) in s.launch_ports().filter(|(_, n)| !busy.contains(n)) {
        v.push(json!({ "tag": launch_tag(port), "protocol": "socks", "listen": "127.0.0.1", "port": port, "settings": { "auth": "noauth", "udp": true, "ip": "127.0.0.1" } }));
    }
    for p in live_ports(s, busy) {
        let mut settings = json!({ "auth": "noauth", "udp": true });
        if p.listen == "127.0.0.1" {
            settings["ip"] = json!("127.0.0.1");
        }
        // Один порт принимает и SOCKS5, и HTTP.
        v.push(json!({ "tag": port_tag(p), "protocol": "socks", "listen": p.listen, "port": p.port, "settings": settings }));
    }
    if s.needs_tun() {
        // Адрес адаптера — из 198.18.0.0/15 (под тестовые сети, в интернете не используется; WSL и Hyper-V берут
        // случайную сеть из 172.16–31 — 172.19.x мог совпасть).
        let mut gateway = vec![TUN_NET.to_string()];
        let mut routes = vec!["0.0.0.0/0".to_string()];
        if caps.ipv6 {
            gateway.push("fc00::19:1/126".into());
            routes.push("::/0".into());
        }
        let mut settings = json!({ "name": TUN_NAME, "mtu": 1500, "gateway": gateway, "autoOutboundsInterface": "auto" });
        // Только сайты — маршрутов на всё нет: Shuntway ставит маршруты на адреса сайтов сама, на лету
        // (`Settings::site_nets`); остальной трафик в перехват не попадает вовсе.
        if !s.routes_only() {
            settings["autoSystemRoutingTable"] = json!(routes);
        }
        if s.needs_dns() {
            // DNS системы — в перехват, оттуда — DNS Shuntway (`dns.rs`). Адрес — свой внутренний, а не 1.1.1.1:
            // увидев в системе DNS Cloudflare или Google, Chrome и Edge сами переходят на свой шифрованный DNS
            // мимо Windows.
            settings["dns"] = json!([TUN_DNS]);
        }
        // Угадывания сайта по началу соединения нет (решение пользователя 01.12): адрес назначения не подменяется,
        // программы со своим прокси или VPN работают; сайты узнаются по DNS (docs: tasks/intercept.md).
        v.push(json!({ "tag": TUN_TAG, "protocol": "tun", "port": 0, "settings": settings }));
    }
    #[cfg(target_os = "linux")]
    linux::tun_routes(&mut v);
    v
}

fn vless_outbound(tag: &str, v: &Vless) -> Value {
    let network = match v.network.as_str() {
        "" | "raw" => "tcp",
        s => s,
    };
    let encryption = if v.encryption.is_empty() { "none" } else { v.encryption.as_str() };
    let mut user = json!({ "id": v.id, "encryption": encryption });
    if !v.flow.is_empty() && !v.mux {
        user["flow"] = json!(v.flow);
    }
    let mut stream = json!({ "network": network, "security": v.security });
    match v.security.as_str() {
        "reality" => {
            let mut r = json!({
                "serverName": v.sni,
                "fingerprint": if v.fingerprint.is_empty() { "chrome" } else { v.fingerprint.as_str() },
                "publicKey": v.public_key, "shortId": v.short_id, "spiderX": v.spider_x
            });
            if !v.pqv.is_empty() {
                r["mldsa65Verify"] = json!(v.pqv);
            }
            stream["realitySettings"] = r;
        }
        "tls" => {
            let mut tls = json!({ "serverName": v.sni });
            if !v.fingerprint.is_empty() {
                tls["fingerprint"] = json!(v.fingerprint);
            }
            if !v.alpn.is_empty() {
                tls["alpn"] = json!(v.alpn.split(',').collect::<Vec<_>>());
            }
            if !v.ech.is_empty() {
                tls["echConfigList"] = json!(v.ech);
            }
            if !v.pcs.is_empty() {
                tls["pinnedPeerCertSha256"] = json!(v.pcs);
            }
            if !v.vcn.is_empty() {
                tls["verifyPeerCertByName"] = json!(v.vcn);
            }
            stream["tlsSettings"] = tls;
        }
        _ => {}
    }
    match network {
        "xhttp" => {
            let mut x = json!({ "path": if v.path.is_empty() { "/" } else { v.path.as_str() } });
            if !v.host.is_empty() {
                x["host"] = json!(v.host);
            }
            if !v.mode.is_empty() {
                x["mode"] = json!(v.mode);
            }
            // Как в ссылке: Xray берёт остальные настройки XHTTP (XMUX и пр.) из extra, а путь, host и режим — снаружи.
            if v.extra.is_object() {
                x["extra"] = v.extra.clone();
            }
            stream["xhttpSettings"] = x;
        }
        "ws" => stream["wsSettings"] = json!({ "path": v.path, "host": v.host }),
        "httpupgrade" => stream["httpupgradeSettings"] = json!({ "path": v.path, "host": v.host }),
        "grpc" => {
            let mut g = json!({ "serviceName": v.path });
            if !v.authority.is_empty() {
                g["authority"] = json!(v.authority);
            }
            if v.mode == "multi" {
                g["multiMode"] = json!(true);
            }
            stream["grpcSettings"] = g;
        }
        _ => {}
    }
    if v.fragment && matches!(v.security.as_str(), "reality" | "tls") {
        stream["finalmask"] = fragment_mask();
    }
    // Сервер — прямо в `settings`: прежнюю запись (`vnext`, `servers`) Xray 26.12.22 не принимает.
    let mut settings = user;
    settings["address"] = json!(v.address);
    settings["port"] = json!(v.port);
    let mut out = json!({ "tag": tag, "protocol": "vless", "settings": settings, "streamSettings": stream });
    if v.mux {
        // Xray 26.12.22 прежний `mux` молча пропускает и читает `settings.multiplex`; 26.11.9 — наоборот. Пишем оба.
        out["mux"] = json!({ "enabled": true, "concurrency": 8, "xudpConcurrency": 16, "xudpProxyUDP443": "reject" });
        out["settings"]["multiplex"] = json!({ "maxInnerConns": 8, "xudpMaxInnerConns": 16, "xudpProxyUDP443": "reject" });
    }
    out
}

/// Дробление TLS ClientHello: куски по 10–20 байт, одной отправкой (как у провайдеров для мобильного интернета).
pub fn fragment_mask() -> Value {
    json!({ "tcp": [{ "type": "fragment", "settings": { "packets": "tlshello", "lengths": ["10-20"], "delays": ["0"] } }] })
}

pub fn proxy_outbound(tag: &str, kind: &ProxyKind) -> Value {
    match kind {
        ProxyKind::Vless(x) => vless_outbound(tag, x),
        ProxyKind::Xray(x) => x.with_tag(tag),
        ProxyKind::Http(p) | ProxyKind::Socks(p) => {
            let proto = if matches!(kind, ProxyKind::Http(_)) { "http" } else { "socks" };
            let mut settings = json!({ "address": p.address, "port": p.port });
            if !p.user.is_empty() {
                settings["user"] = json!(p.user);
                settings["pass"] = json!(p.pass);
            }
            let mut o = json!({ "tag": tag, "protocol": proto, "settings": settings });
            if p.tls {
                o["streamSettings"] = json!({ "security": "tls", "tlsSettings": { "serverName": if p.sni.is_empty() { &p.address } else { &p.sni } } });
            }
            o
        }
    }
}

/// Прокси, на которые сейчас ведут правила (порты, программы, сайты, выход VPN; у «Авто» — выбранный сейчас сервер).
/// Только они уходят в Xray: при сотнях серверов подписок конфиг остаётся маленьким, а обновление подписки,
/// поменявшее неиспользуемый сервер, Xray не трогает.
pub fn used_proxies(s: &Settings, busy: &[u16]) -> std::collections::BTreeSet<String> {
    rules(s, busy).iter().filter_map(|r| r["outboundTag"].as_str()).filter(|t| s.proxy(t).is_some()).map(String::from).collect()
}

/// С этой версии Xray понимает `firewall` у `freedom` (и предупреждает, что `blackhole` уберёт).
const FIREWALL_SINCE: &str = "26.12.22";

/// Выход «блок». Прежние версии `firewall` молча пропускают — заблокированное ушло бы напрямую, поэтому им (и когда
/// версия неизвестна) — `blackhole`. `delay` 0 — рвать сразу, как `blackhole`: без него Xray держит соединение 30–90 с.
fn block_outbound(xray: Option<&str>) -> Value {
    if xray.is_some_and(|v| !crate::updater::newer(FIREWALL_SINCE, v)) {
        json!({ "tag": BLOCK, "protocol": "freedom", "settings": { "firewall": [{ "action": "block", "delay": 0, "logLevel": "none" }] } })
    } else {
        json!({ "tag": BLOCK, "protocol": "blackhole" })
    }
}

/// Выходы Xray: служебные + используемые прокси (`used_proxies`). Смена выхода у порта или правила — на лету
/// (`App::apply_now`: добавить выход, заменить правила, убрать ненужный), без перезапуска Xray.
pub fn outbounds(s: &Settings, busy: &[u16]) -> Vec<Value> {
    let mut direct = json!({ "tag": DIRECT, "protocol": "freedom" });
    // Перехват всего: программа соединяется с Xray мгновенно (у себя) и сама уже не повторит, если провайдер молча
    // потерял соединение (так бывает с Cloudflare/Google) — Xray ждал бы 16 с. TCP_MAXRT (IPPROTO_TCP=6, опция 5) =
    // 3 с: попытка бросается через 3 с, Xray повторяет новым соединением (до 5 раз). То же число — сколько открытое
    // прямое соединение ждёт подтверждений, когда сеть совсем пропала (долгий ответ сервера не мешает: проверено
    // 01.12.2026, docs/LOG.md). Только при перехвате всего — «только сайты», ярлыки и VPN не затрагиваются.
    if s.needs_tun() && !s.routes_only() {
        direct["streamSettings"] = json!({ "sockopt": { "customSockopt": [
            { "system": "windows", "network": "tcp", "level": "6", "opt": "5", "value": DIRECT_MAXRT_SECS.to_string(), "type": "int" }
        ] } });
    }
    let mut v = vec![direct, block_outbound(s.core_version.as_deref())];
    if s.needs_tun() {
        v.push(json!({ "tag": DNS_OUT, "protocol": "dns" }));
    }
    if s.needs_dns() && s.dns_port != 0 {
        v.push(json!({ "tag": DNS_SW, "protocol": "freedom", "settings": { "redirect": format!("127.0.0.1:{}", s.dns_port) } }));
    }
    let used = used_proxies(s, busy);
    for p in s.proxies().filter(|p| used.contains(&p.id)) {
        v.push(proxy_outbound(&p.id, &p.kind));
    }
    #[cfg(target_os = "linux")]
    linux::mark_outbounds(&mut v);
    v
}

/// Linux: своё у конфига Xray.
#[cfg(target_os = "linux")]
mod linux {
    use serde_json::{json, Value};

    /// Маршруты перехвата — половинками (`0.0.0.0/1` + `128.0.0.0/1`), а не `0.0.0.0/0`: Xray ставит маршрут в TUN с
    /// метрикой 1, и основной маршрут системы с метрикой 0 (на серверах так часто) выигрывал бы — перехвата не было
    /// бы. Более узкий маршрут выигрывает всегда; соединения самого Xray привязаны к настоящему интерфейсу
    /// (`autoOutboundsInterface`) и идут по его маршрутам.
    pub fn tun_routes(inbounds: &mut [Value]) {
        for i in inbounds.iter_mut().filter(|i| i["protocol"] == "tun") {
            let Some(routes) = i["settings"]["autoSystemRoutingTable"].as_array() else { continue };
            let halves: Vec<&str> = routes
                .iter()
                .filter_map(Value::as_str)
                .flat_map(|r| match r {
                    "0.0.0.0/0" => vec!["0.0.0.0/1", "128.0.0.0/1"],
                    "::/0" => vec!["::/1", "8000::/1"],
                    r => vec![r],
                })
                .collect();
            i["settings"]["autoSystemRoutingTable"] = json!(halves);
        }
    }

    /// Метка на соединениях Xray (SO_MARK): защита от утечек пускает их в интернет, перенаправление DNS — не трогает.
    /// Только если Xray может её ставить (root или права `setcap`): иначе его соединения не открывались бы.
    pub fn mark_outbounds(outbounds: &mut [Value]) {
        if !crate::sys::xray_marks() {
            return;
        }
        for o in outbounds.iter_mut().filter(|o| o["tag"] != super::BLOCK && o["protocol"] != "dns") {
            o["streamSettings"]["sockopt"]["mark"] = json!(crate::sys::XRAY_MARK);
        }
    }
}

/// Правило; если выход без UDP (HTTP-прокси или SOCKS5 с «Блокировать UDP»), перед ним то же для UDP → блок
/// (режем сразу, без ожидания и без засорения журнала; напрямую не уходит).
fn push(s: &Settings, r: &mut Vec<Value>, rule: Value) {
    let out = rule["outboundTag"].as_str().unwrap_or("").to_string();
    if s.no_udp(&out) {
        let mut udp = rule.clone();
        udp["ruleTag"] = json!(format!("{} udp", rule["ruleTag"].as_str().unwrap_or("")));
        udp["network"] = json!("udp");
        udp["outboundTag"] = json!(BLOCK);
        r.push(udp);
    }
    r.push(rule);
}

/// Правила сайта: домены и IP — отдельными правилами (поля одного правила в Xray складываются через «И»).
fn site_rules(s: &Settings, inbound_tags: &[String], r: &mut Vec<Value>) {
    for x in &s.sites {
        let (mut domains, mut ips) = (Vec::new(), Vec::new());
        for a in x.all().filter_map(|t| parse_address(t)) {
            match a {
                Address::Domain(d) => domains.push(format!("domain:{d}")),
                Address::Ip(i) => ips.push(i),
            }
        }
        // Адреса сайта из ответов DNS Shuntway («способ роутеров»): по ним сайт узнаётся в перехвате.
        ips.extend(s.site_ips.get(&x.domain.to_ascii_lowercase()).into_iter().flatten().cloned());
        let out = s.out_tag(&x.target);
        if !domains.is_empty() {
            push(s, r, json!({ "ruleTag": format!("site {}", x.domain), "inboundTag": inbound_tags, "domain": domains, "outboundTag": out }));
        }
        if !ips.is_empty() {
            push(s, r, json!({ "ruleTag": format!("site-ip {}", x.domain), "inboundTag": inbound_tags, "ip": ips, "outboundTag": out }));
        }
    }
}

/// Известные серверы шифрованного DNS (DoH 443, DoT 853): Cloudflare (в т. ч. cloudflare-dns.com и для Firefox),
/// Google, Quad9, AdGuard, OpenDNS, Яндекс, Mullvad.
pub(crate) const DOH_SERVERS: [&str; 26] = [
    "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", "104.16.248.249", "104.16.249.249",
    "162.159.61.4", "172.64.41.4", "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", "9.9.9.9",
    "149.112.112.112", "2620:fe::fe", "2620:fe::9", "94.140.14.14", "94.140.15.15", "208.67.222.222", "208.67.220.220",
    "77.88.8.8", "77.88.8.1", "2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff", "194.242.2.2", "2a07:e340::2",
];

/// Серверы (IP и порт), через которые сейчас идёт перехваченный трафик: выход VPN (в режимах с ним) и выходы
/// программ и сайтов (в режимах с правилами). Только серверы с IP-адресом.
fn exit_servers(s: &Settings) -> Vec<(String, u16)> {
    let mut ids: Vec<String> = Vec::new();
    if s.mode.uses_vpn() {
        ids.push(s.vpn_tag());
    }
    if s.mode.uses_rules() {
        ids.extend(s.programs.iter().map(|p| s.out_tag(&p.target)));
        ids.extend(s.sites.iter().map(|x| s.out_tag(&x.target)));
    }
    let mut v: Vec<(String, u16)> = ids
        .iter()
        .filter_map(|id| s.proxy(id))
        .map(|p| match &p.kind {
            ProxyKind::Http(x) | ProxyKind::Socks(x) => (x.address.clone(), x.port),
            ProxyKind::Vless(x) => (x.address.clone(), x.port),
            ProxyKind::Xray(x) => x.endpoint_parts(),
        })
        .filter(|(a, port)| *port != 0 && a.parse::<std::net::IpAddr>().is_ok())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Все правила — пересылаются в Xray целиком при каждой правке (`xray api adrules` без -append).
pub fn rules(s: &Settings, busy: &[u16]) -> Vec<Value> {
    let mut r = Vec::new();
    let tun = s.needs_tun();
    // Шифрованный DNS Shuntway через выход: вход dns-up-<выход> → этот выход.
    for id in s.dns_exits() {
        if s.dns_up.contains_key(&id) {
            r.push(json!({ "ruleTag": format!("dns-up {id}"), "inboundTag": [dns_up_tag(&id)], "outboundTag": id }));
        }
    }
    // Проверка «Авто»: вход probe-<группа> → тот же выход, куда сейчас идёт трафик этого «Авто».
    for gid in s.probe_ports.keys() {
        let out = s.out_tag(&Target::Proxy(crate::subscription::auto_id(gid)));
        r.push(json!({ "ruleTag": format!("probe {gid}"), "inboundTag": [probe_tag(gid)], "outboundTag": out }));
    }
    let default = if s.mode.uses_vpn() { s.vpn_tag() } else { DIRECT.to_string() };
    let ports: Vec<&Port> = live_ports(s, busy).collect();
    // Порт для всей сети не пускает соседей к самому ноутбуку (API Xray, WSL, локальные серверы).
    let lan_ports: Vec<String> = ports.iter().filter(|p| p.listen != "127.0.0.1").map(|p| port_tag(p)).collect();
    if !lan_ports.is_empty() {
        r.push(json!({ "ruleTag": "lan-port-loopback", "inboundTag": lan_ports, "ip": ["127.0.0.0/8", "::1/128"], "outboundTag": BLOCK }));
    }
    if tun {
        // Сам Xray (его DNS через систему) и Shuntway (проверки прокси) — напрямую, иначе петля и ложные замеры.
        let mut me = vec!["self/".to_string()];
        me.extend(self_exe());
        r.push(json!({ "ruleTag": "self", "inboundTag": [TUN_TAG], "process": me, "outboundTag": DIRECT }));
        if s.needs_dns() && s.dns_port != 0 {
            // DNS программ — в DNS Shuntway: там решается, как спрашивать (как Windows или через выход) и какие адреса
            // у сайтов из списка. Сама Shuntway выше (правило self) — её запросы к DNS-серверам идут напрямую.
            r.push(json!({ "ruleTag": "dns", "inboundTag": [TUN_TAG], "port": "53", "outboundTag": DNS_SW }));
        } else if s.mode.uses_vpn() {
            r.push(json!({ "ruleTag": "dns", "inboundTag": [TUN_TAG], "port": "53", "outboundTag": DNS_OUT }));
        }
        push(s, &mut r, json!({ "ruleTag": "dns-internal", "inboundTag": [DNS_IN], "outboundTag": default }));
        r.push(json!({ "ruleTag": "lan", "inboundTag": [TUN_TAG], "ip": LAN, "outboundTag": DIRECT }));
        // Программа сама подключается ровно к тому серверу и порту, через который идёт её выход (выход VPN — прокси
        // NL:8000, а программа сама ходит на NL:8000): «через NL на NL» невозможно — прямо на него. Тот же адрес с
        // другим портом и всё остальное — по правилам режима. Сервер, записанный доменом, сюда не попадает.
        for (ip, port) in exit_servers(s) {
            r.push(json!({ "ruleTag": format!("exit-server {ip}:{port}"), "inboundTag": [TUN_TAG], "ip": [ip], "port": port.to_string(), "outboundTag": DIRECT }));
        }
        // «Не давать программам обходить DNS Shuntway»: пока есть правила сайтов, шифрованный DNS известных серверов —
        // в блок (браузер вернётся к обычному DNS, то есть к Shuntway). Сама Shuntway — выше (правило self).
        if s.block_dns_bypass && s.needs_dns() && s.mode.uses_rules() && !s.sites.is_empty() {
            r.push(json!({ "ruleTag": "dns-bypass", "inboundTag": [TUN_TAG], "ip": DOH_SERVERS, "port": "443,853", "outboundTag": BLOCK }));
        }
    }
    // Программы с ярлыком — как порты: в «Всё через VPN» — через выход VPN, иначе — через свой выход.
    let launches: Vec<(&crate::model::Program, u16)> = s.launch_ports().filter(|(_, n)| !busy.contains(n)).collect();
    if s.mode == Mode::AllVpn {
        let tags: Vec<String> = ports.iter().map(|p| port_tag(p)).chain(launches.iter().map(|(_, n)| launch_tag(*n))).collect();
        if !tags.is_empty() {
            push(s, &mut r, json!({ "ruleTag": "ports", "inboundTag": tags, "outboundTag": default }));
        }
    } else {
        for p in &ports {
            push(s, &mut r, json!({ "ruleTag": format!("port {}", p.port), "inboundTag": [port_tag(p)], "outboundTag": s.out_tag(&p.target) }));
        }
        for (p, n) in &launches {
            push(s, &mut r, json!({ "ruleTag": format!("launch {}", p.name), "inboundTag": [launch_tag(*n)], "outboundTag": s.out_tag(&p.target) }));
        }
        if tun && s.mode.uses_rules() {
            for p in s.intercepted() {
                let process = p.xray_process();
                if process.is_empty() {
                    continue;
                }
                push(s, &mut r, json!({ "ruleTag": format!("program {}", p.name), "inboundTag": [TUN_TAG], "process": process, "outboundTag": s.out_tag(&p.target) }));
            }
            site_rules(s, &[TUN_TAG.to_string()], &mut r);
        }
    }
    if tun {
        push(s, &mut r, json!({ "ruleTag": "rest", "inboundTag": [TUN_TAG], "outboundTag": default }));
    }
    r
}

pub fn full_config(s: &Settings, caps: Caps, busy: &[u16]) -> Value {
    let mut c = json!({
        // Журнал соединений — только по галочке «Отлавливать подключения», в вывод Xray (не в файл).
        "log": { "loglevel": "warning", "access": if s.capture { "" } else { "none" } },
        "api": { "tag": "api", "listen": format!("127.0.0.1:{}", s.api_port), "services": ["RoutingService", "HandlerService"] },
        "inbounds": inbounds(s, caps, busy),
        "outbounds": outbounds(s, busy),
        "routing": { "domainStrategy": "AsIs", "rules": rules(s, busy) }
    });
    if s.needs_tun() {
        // Свой DNS Xray: DoH до 1.1.1.1 — через выход по правилу dns-internal (TCP, проходит и через HTTP-прокси).
        c["dns"] = json!({ "servers": ["https://1.1.1.1/dns-query"], "tag": DNS_IN, "queryStrategy": if caps.ipv6 { "UseIP" } else { "UseIPv4" } });
    }
    c
}

/// Файл для `xray api adrules`: только маршрутизация.
pub fn rules_file(s: &Settings, busy: &[u16]) -> Value {
    json!({ "routing": { "domainStrategy": "AsIs", "rules": rules(s, busy) } })
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::model::*;

    fn http(addr: &str, port: u16) -> ProxyKind {
        ProxyKind::Http(ProxyServer { address: addr.into(), port, user: "u".into(), pass: "p".into(), ..Default::default() })
    }

    /// Версии Xray для проверок `run -test`: из `SW_TEST_XRAY` (пути через `;`), иначе — установленные на Windows.
    /// Ни одной нет — проверка пропускается.
    pub fn test_xrays() -> Vec<std::path::PathBuf> {
        let list = std::env::var("SW_TEST_XRAY").unwrap_or_else(|_| {
            let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
            ["26.11.9", "26.12.22"].map(|v| format!(r"{local}\Shuntway\core\{v}\xray.exe")).join(";")
        });
        list.split(';').map(std::path::PathBuf::from).filter(|p| p.is_file()).collect()
    }

    /// Конфиг принимают все версии Xray из `test_xrays`.
    pub fn assert_accepted(name: &str, config: &Value) {
        let xrays = test_xrays();
        if xrays.is_empty() {
            eprintln!("{name}: Xray не найден, конфиг живым Xray НЕ проверен (задайте SW_TEST_XRAY)");
        }
        for (i, xray) in xrays.iter().enumerate() {
            assert_accepted_by(xray, &format!("{name}-{i}"), config);
        }
    }

    /// Конфиг принимает этот Xray.
    fn assert_accepted_by(xray: &std::path::Path, name: &str, config: &Value) {
        let f = std::env::temp_dir().join(format!("shuntway-test-{}-{name}.json", std::process::id()));
        std::fs::write(&f, serde_json::to_string_pretty(config).unwrap()).unwrap();
        let out = std::process::Command::new(xray).args(["run", "-test", "-c"]).arg(&f).output().unwrap();
        let _ = std::fs::remove_file(&f);
        let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains("Configuration OK"), "{name}, {}: {text}", xray.display());
    }

    pub fn sample() -> Settings {
        let mut s = Settings::first_run();
        s.groups[0].proxies.push(Proxy { id: "nl".into(), name: String::new(), kind: http("203.0.113.10", 8001), check: None, gone: false });
        s.groups[0].proxies.push(Proxy {
            id: "nls".into(), name: String::new(),
            kind: ProxyKind::Socks(ProxyServer { address: "203.0.113.10".into(), port: 8001, ..Default::default() }), check: None, gone: false,
        });
        // VLESS + Reality + XHTTP с лимитами XMUX из ссылки (extra) — проверяется и живым Xray (`run -test`).
        s.groups[0].proxies.push(Proxy {
            id: "nlx".into(), name: String::new(),
            kind: ProxyKind::Vless(Vless {
                address: "198.51.100.7".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
                network: "xhttp".into(), security: "reality".into(), sni: "s.example.org".into(), fingerprint: "chrome".into(),
                public_key: "K5vjuazZEU39lgfESGG0Bs9htZZ2PSiYIsRgqMKHTXU".into(), short_id: "ab12".into(),
                path: "/up".into(), mode: "stream-one".into(),
                extra: serde_json::json!({ "xmux": { "maxConnections": 2, "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000" } }),
                ..Default::default()
            }),
            check: None, gone: false,
        });
        s.groups.push(Group { id: "g2".into(), name: "GitHub".into(), proxies: (1..=500).map(|i| Proxy { id: format!("gh{i}"), name: String::new(), kind: http("203.0.113.10", 8000 + i as u16), check: None, gone: false }).collect(), ..Default::default() });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: "Browser".into(), target: Target::Proxy("nl".into()), sites: false });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18120, name: "Browser 2".into(), target: Target::Proxy("gh7".into()), sites: true });
        s.programs.push(Program { name: "Battle.net".into(), root: r"C:\Games\Battle.net".into(), files: vec![], target: Target::Proxy("nls".into()), launch: None });
        s.programs.push(Program { name: "Discord".into(), root: String::new(), files: vec![r"C:\D\Discord.exe".into()], target: Target::Port(18119), launch: None });
        s.sites.push(Site { domain: "github.com".into(), extra: vec!["140.82.112.0/20".into()], target: Target::Proxy("gh1".into()) });
        s.sites.push(Site { domain: "sberbank.ru".into(), extra: vec![], target: Target::Direct });
        s.vpn = Some("nls".into());
        s.enabled = true;
        s
    }

    fn tags(rules: &[Value]) -> Vec<String> {
        rules.iter().map(|r| r["ruleTag"].as_str().unwrap().to_string()).collect()
    }

    fn find<'a>(rules: &'a [Value], tag: &str) -> &'a Value {
        rules.iter().find(|r| r["ruleTag"] == tag).unwrap_or_else(|| panic!("{tag} нет в {:?}", tags(rules)))
    }

    /// Вход проверки «Авто»: на 127.0.0.1, правило — в тот же выход, куда сейчас идёт трафик этого «Авто».
    #[test]
    fn probe_inbound_follows_auto() {
        let mut s = sample();
        s.groups[1].auto = true;
        s.groups[1].autosel.pick = "gh7".into();
        s.vpn = Some(crate::subscription::auto_id("g2"));
        s.probe_ports.insert("g2".into(), 40123);
        let c = full_config(&s, Caps::default(), &[]);
        let ins = c["inbounds"].as_array().unwrap();
        let p = ins.iter().find(|i| i["tag"] == "probe-g2").unwrap();
        assert_eq!((p["listen"].as_str(), p["port"].as_u64(), p["protocol"].as_str()), (Some("127.0.0.1"), Some(40123), Some("http")));
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "probe g2")["outboundTag"], "gh7");
        assert_eq!(find(&r, "probe g2")["inboundTag"][0], "probe-g2");
    }

    #[test]
    fn direct_retries_fast_only_with_full_capture() {
        let maxrt = |s: &Settings| {
            let o = outbounds(s, &[]);
            let d = o.iter().find(|x| x["tag"] == DIRECT).unwrap().clone();
            d["streamSettings"]["sockopt"]["customSockopt"][0]["value"].as_str().map(String::from)
        };
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        assert_eq!(maxrt(&s).as_deref(), Some("3"), "программы под перехватом — перехват всего");
        s.mode = Mode::AllExcept;
        assert_eq!(maxrt(&s).as_deref(), Some("3"));
        s.mode = Mode::PortsOnly;
        assert_eq!(maxrt(&s), None, "без перехвата — как обычно");
        s.mode = Mode::PortsPrograms;
        s.programs.clear();
        assert!(s.routes_only());
        assert_eq!(maxrt(&s), None, "только сайты — прямой трафик мимо Xray");
    }

    #[test]
    fn launch_app_gets_own_port_not_interception() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        s.programs.clear();
        s.programs.push(Program {
            name: "Editor".into(),
            root: r"C:\Ed".into(),
            files: vec![],
            target: Target::Proxy("nl".into()),
            launch: Some(crate::model::Launch { exe: r"C:\Ed\Editor.exe".into(), chromium: true, port: 28100, start_menu: false }),
        });
        // Ярлык не включает перехват всего: остаются только сайты (маршрутами).
        assert!(s.routes_only());
        let ins = inbounds(&s, Caps::default(), &[]);
        let l = ins.iter().find(|i| i["tag"] == launch_tag(28100)).expect("вход программы");
        assert_eq!((l["listen"].as_str(), l["port"].as_u64()), (Some("127.0.0.1"), Some(28100)));
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "launch Editor")["outboundTag"], "nl");
        assert!(!tags(&r).iter().any(|t| t == "program Editor"), "не правило перехвата");
        // В «Только порты» — тоже работает (как порт), в «Всё через VPN» — через выход VPN.
        s.mode = Mode::PortsOnly;
        assert!(!s.needs_tun());
        assert_eq!(find(&rules(&s, &[]), "launch Editor")["outboundTag"], "nl");
        s.mode = Mode::AllVpn;
        assert!(find(&rules(&s, &[]), "ports")["inboundTag"].as_array().unwrap().iter().any(|t| t == &json!(launch_tag(28100))));
        // Занятый порт — входа нет (Xray не падает целиком).
        assert!(!inbounds(&s, Caps::default(), &[28100]).iter().any(|i| i["tag"] == launch_tag(28100)));
    }

    /// Маршрут перехвата «на всё»: в Linux — половинками (`linux::tun_routes`).
    #[cfg(windows)]
    const ALL_V4: &str = "0.0.0.0/0";
    #[cfg(target_os = "linux")]
    const ALL_V4: &str = "0.0.0.0/1";

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_routes_and_mark() {
        crate::sys::set_xray_marks(true);
        let mut s = sample();
        s.mode = Mode::AllVpn;
        let tun = inbounds(&s, Caps { ipv6: true }, &[]).into_iter().find(|i| i["tag"] == TUN_TAG).unwrap();
        assert_eq!(tun["settings"]["autoSystemRoutingTable"], json!(["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"]));
        for version in [None, Some("26.12.22")] {
            s.core_version = version.map(String::from);
            let outs = outbounds(&s, &[]);
            assert!(outs.len() > 3);
            for o in &outs {
                let marked = o["streamSettings"]["sockopt"]["mark"] == crate::sys::XRAY_MARK;
                assert_eq!(marked, o["tag"] != BLOCK && o["protocol"] != "dns", "{o}");
            }
        }
    }

    /// «Блок»: новая запись — только версиям, которые её понимают; прежним и неизвестной — `blackhole`.
    #[test]
    fn block_follows_xray_version() {
        let block = |v: Option<&str>| {
            let mut s = sample();
            s.core_version = v.map(String::from);
            outbounds(&s, &[]).into_iter().find(|o| o["tag"] == BLOCK).unwrap()
        };
        for v in [None, Some(""), Some("26.10.31"), Some("26.11.9")] {
            assert_eq!(block(v)["protocol"], "blackhole", "{v:?}");
        }
        for v in ["26.12.22", "27.1.5"] {
            let o = block(Some(v));
            assert_eq!(o["protocol"], "freedom", "{v}");
            assert_eq!(o["settings"]["firewall"], json!([{ "action": "block", "delay": 0, "logLevel": "none" }]), "{v}");
        }
        // Каждая версия Xray принимает свою запись.
        for xray in test_xrays() {
            let mut s = sample();
            s.core_version = crate::core::exe_version(&xray);
            assert!(s.core_version.is_some(), "{}", xray.display());
            assert_accepted_by(&xray, "block", &full_config(&s, Caps::default(), &[]));
        }
    }

    #[test]
    fn sites_only_capture_has_no_default_route() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        // С программами — перехват всего (маршрут на всё).
        assert!(!s.routes_only());
        let tun = |s: &Settings| inbounds(s, Caps { ipv6: true }, &[]).into_iter().find(|i| i["tag"] == TUN_TAG).unwrap();
        assert_eq!(tun(&s)["settings"]["autoSystemRoutingTable"][0], ALL_V4);
        // Только сайты — маршрутов на всё нет, DNS адаптера — Shuntway, правила сайтов есть.
        s.programs.clear();
        assert!(s.routes_only());
        let t = tun(&s);
        assert!(t["settings"].get("autoSystemRoutingTable").is_none(), "{t}");
        assert_eq!(t["settings"]["dns"][0], TUN_DNS);
        assert!(tags(&rules(&s, &[])).iter().any(|x| x == "site github.com"));
        // Адреса для маршрутов: подсеть из сайта и адреса из ответов DNS; IPv6 — только если он есть у перехвата.
        s.site_ips.entry("github.com".into()).or_default().extend(["140.82.121.4".to_string(), "2001:db8::1".to_string()]);
        let v4: Vec<String> = s.site_nets(false).iter().map(|(ip, n)| format!("{ip}/{n}")).collect();
        assert_eq!(v4, ["140.82.112.0/20", "140.82.121.4/32"]);
        assert!(s.site_nets(true).contains(&("2001:db8::1".parse().unwrap(), 128)));
        // Сайт «напрямую» — без маршрута в перехват (Xray отправил бы его напрямую же).
        s.sites[1].extra = vec!["198.51.100.0/24".into()];
        assert!(!s.site_nets(false).iter().any(|(ip, _)| ip.to_string().starts_with("198.51.100")));
        // Постоянная защита пускает в сеть только перехват — тогда перехват всего, как раньше.
        s.firewall = true;
        assert!(!s.routes_only());
        assert_eq!(tun(&s)["settings"]["autoSystemRoutingTable"][0], ALL_V4);
        s.firewall = false;
        // «Всё, кроме…» и пустой список сайтов — не этот случай.
        s.mode = Mode::AllExcept;
        assert!(!s.routes_only());
        s.mode = Mode::PortsPrograms;
        s.sites.clear();
        assert!(!s.routes_only());
    }

    #[test]
    fn ports_only() {
        let mut s = sample();
        s.mode = Mode::PortsOnly;
        assert!(!s.needs_tun());
        let ins = inbounds(&s, Caps::default(), &[]);
        assert!(!ins.iter().any(|i| i["tag"] == TUN_TAG));
        let r = rules(&s, &[]);
        let t = tags(&r);
        assert!(!t.iter().any(|x| x.starts_with("program")));
        // Сайты в «Только порты» не действуют.
        assert!(!t.iter().any(|x| x.starts_with("site")));
        assert_eq!(find(&r, "port 18119")["outboundTag"], "nl");
        // UDP на HTTP-выход — сразу в блок, правилом перед ним.
        assert!(t.iter().position(|x| x == "port 18119 udp") < t.iter().position(|x| x == "port 18119"));
        assert_eq!(find(&r, "port 18119 udp")["outboundTag"], BLOCK);
    }

    #[test]
    fn ports_programs_order() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        let r = rules(&s, &[]);
        let t = tags(&r);
        let pos = |name: &str| t.iter().position(|x| x == name).unwrap_or_else(|| panic!("{name} нет в {t:?}"));
        assert!(pos("self") < pos("lan"));
        assert!(pos("lan") < pos("port 18119"));
        assert!(find(&r, "self")["process"].as_array().unwrap().len() == 2, "сам Shuntway — напрямую");
        assert!(pos("port 18120") < pos("program Battle.net"));
        assert!(pos("program Discord") < pos("site-ip github.com"));
        assert_eq!(t.last().unwrap(), "rest");
        assert_eq!(find(&r, "rest")["outboundTag"], DIRECT);
        assert_eq!(find(&r, "program Discord")["outboundTag"], "nl"); // как порт 18119
        assert_eq!(find(&r, "program Battle.net")["process"][0], "C:/Games/Battle.net/");
        assert!(!t.contains(&"dns".to_string()), "без VPN DNS системы не перехватываем");
        assert_eq!(find(&r, "site github.com")["domain"][0], "domain:github.com");
        assert_eq!(find(&r, "site-ip github.com")["ip"][0], "140.82.112.0/20");
    }

    #[test]
    fn ports_programs_without_rules_no_tun() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        s.programs.clear();
        s.sites.clear();
        assert!(!s.needs_tun());
    }

    #[test]
    fn all_except() {
        let mut s = sample();
        s.mode = Mode::AllExcept;
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "rest")["outboundTag"], "nls");
        assert_eq!(find(&r, "dns")["outboundTag"], DNS_OUT);
        assert_eq!(find(&r, "dns-internal")["outboundTag"], "nls");
        assert_eq!(find(&r, "site sberbank.ru")["outboundTag"], DIRECT);
        let ins = inbounds(&s, Caps::default(), &[]);
        let tun = ins.iter().find(|i| i["tag"] == TUN_TAG).unwrap();
        assert_eq!(tun["settings"]["dns"][0], TUN_DNS);
        assert_eq!(tun["settings"]["gateway"][0], TUN_NET);
        assert!(tun.get("sniffing").is_none(), "угадывания нет — адрес назначения не подменяется");
        assert!(tun["settings"].get("autoSystemWfpBlockLeak").is_none(), "брандмауэр/WFP не трогаем");
    }

    /// Сервер с портом — ещё и выход VPN (двойной клик): в «Всё, кроме…» порт другого сервера идёт через свой,
    /// а в «Всё через VPN» все порты — через выбранный (так задумано, пользователь 30.11).
    #[test]
    fn port_exit_vs_vpn_exit_by_mode() {
        let mut s = sample();
        s.vpn = Some("nl".into());
        s.mode = Mode::AllExcept;
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "port 18119")["outboundTag"], "nl");
        assert_eq!(find(&r, "port 18120")["outboundTag"], "gh7");
        assert_eq!(find(&r, "rest")["outboundTag"], "nl");
        s.mode = Mode::AllVpn;
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "ports")["outboundTag"], "nl");
        assert_eq!(find(&r, "rest")["outboundTag"], "nl");
    }

    /// DNS из перехвата — в DNS Shuntway; входы к выходам для шифрованного DNS; адреса сайтов из ответов — в правило.
    /// Xray принимает такой конфиг (`run -test`, если Xray есть).
    #[test]
    fn dns_forwarding_config() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        s.dns_port = 53530;
        s.dns_up.insert("gh1".into(), 40001);
        s.site_ips.insert("github.com".into(), ["140.82.121.3".to_string()].into_iter().collect());
        assert!(s.needs_dns());
        assert_eq!(s.dns_exits(), ["gh1"]);
        let r = rules(&s, &[]);
        assert_eq!(find(&r, "dns")["outboundTag"], DNS_SW);
        assert_eq!(find(&r, "dns-up gh1")["outboundTag"], "gh1");
        let ip = find(&r, "site-ip github.com");
        assert!(ip["ip"].as_array().unwrap().iter().any(|x| x == "140.82.121.3"));
        let pos = |t: &str| tags(&r).iter().position(|x| x == t).unwrap();
        assert!(pos("self") < pos("dns"), "запросы самой Shuntway к DNS-серверам — напрямую, раньше перехвата DNS");
        let c = full_config(&s, Caps::default(), &[]);
        let tun = c["inbounds"].as_array().unwrap().iter().find(|i| i["tag"] == TUN_TAG).unwrap().clone();
        assert_eq!(tun["settings"]["dns"][0], TUN_DNS);
        assert!(c["inbounds"].as_array().unwrap().iter().any(|i| i["tag"] == "dns-up-gh1" && i["port"] == 40001));
        assert!(c["outbounds"].as_array().unwrap().iter().any(|o| o["tag"] == DNS_SW && o["settings"]["redirect"] == "127.0.0.1:53530"));
        // Без правил сайтов в «Порты и программы» DNS не трогается.
        s.sites.clear();
        assert!(!s.needs_dns());
        assert_accepted("dns", &c);
    }

    /// «Всё через VPN»: соединение программы ровно на сервер и порт выхода VPN — прямо на него (через себя же
    /// нельзя); тот же адрес с другим портом — через VPN, как всё.
    #[test]
    fn exit_server_same_port_goes_direct() {
        let mut s = sample();
        s.mode = Mode::AllVpn;
        s.vpn = Some("nl".into()); // HTTP 203.0.113.10:8001
        let r = rules(&s, &[]);
        let x = find(&r, "exit-server 203.0.113.10:8001");
        assert_eq!((x["outboundTag"].as_str(), x["port"].as_str(), x["ip"][0].as_str()), (Some(DIRECT), Some("8001"), Some("203.0.113.10")));
        let pos = |tag: &str| tags(&r).iter().position(|t| t == tag).unwrap();
        assert!(pos("exit-server 203.0.113.10:8001") < pos("rest"));
        assert_eq!(tags(&r).iter().filter(|t| t.starts_with("exit-server")).count(), 1, "только выход VPN");
        assert!(!tags(&r).contains(&"dns-bypass".to_string()), "во «Всё через VPN» сайтов нет — блок не нужен");
        s.mode = Mode::PortsOnly;
        assert!(!tags(&rules(&s, &[])).iter().any(|t| t.starts_with("exit-server")));
    }

    /// Пока есть правила сайтов и включена настройка — шифрованный DNS известных серверов в блок; выключили — нет.
    #[test]
    fn dns_bypass_block() {
        let mut s = sample();
        s.mode = Mode::PortsPrograms;
        assert!(s.block_dns_bypass);
        let r = rules(&s, &[]);
        let b = find(&r, "dns-bypass");
        assert_eq!(b["outboundTag"], BLOCK);
        assert!(b["ip"].as_array().unwrap().iter().any(|x| x == "1.1.1.1"));
        let pos = |r: &[Value], tag: &str| tags(r).iter().position(|t| t == tag).unwrap();
        assert!(pos(&r, "self") < pos(&r, "dns-bypass"), "сама Shuntway — до блока");
        s.block_dns_bypass = false;
        assert!(!tags(&rules(&s, &[])).contains(&"dns-bypass".to_string()));
    }

    #[test]
    fn all_vpn_ignores_rules() {
        let mut s = sample();
        s.mode = Mode::AllVpn;
        let r = rules(&s, &[]);
        let t = tags(&r);
        assert!(!t.iter().any(|x| x.starts_with("program") || x.starts_with("site") || x.starts_with("port ")));
        assert_eq!(find(&r, "ports")["outboundTag"], "nls");
        // «Всё» — значит всё: никаких исключений, кроме технических (сам Xray и Shuntway, локальная сеть).
        assert!(!t.iter().any(|x| x.starts_with("proxy-servers")));
        assert_eq!(find(&r, "rest")["outboundTag"], "nls");
        // nls — SOCKS5: UDP не режется.
        assert!(!t.contains(&"rest udp".to_string()));
        // В Xray — только используемый выход VPN, а не все 502 прокси.
        assert_eq!(outbounds(&s, &[]).iter().filter(|o| o["protocol"] == "http" || o["protocol"] == "socks").count(), 1);
    }

    /// В Xray — только прокси, на которые ведут правила; остальные (сотни серверов подписок) не грузятся.
    #[test]
    fn only_used_outbounds() {
        let mut s = sample();
        s.mode = Mode::PortsOnly;
        let tags: Vec<String> = outbounds(&s, &[]).iter().map(|o| o["tag"].as_str().unwrap().to_string()).collect();
        assert_eq!(tags, ["direct", "block", "nl", "gh7"], "порты 18119 → nl, 18120 → gh7");
        // Занятый порт не открыт — и его выход не нужен.
        let tags: Vec<String> = outbounds(&s, &[18120]).iter().map(|o| o["tag"].as_str().unwrap().to_string()).collect();
        assert_eq!(tags, ["direct", "block", "nl"]);
        // Программы и сайты — только в режимах с перехватом.
        s.mode = Mode::PortsPrograms;
        let used = used_proxies(&s, &[]);
        assert!(used.contains("nls") && used.contains("gh1"), "{used:?}");
    }

    #[test]
    fn socks_with_blocked_udp_gets_udp_block_rule() {
        let mut s = sample();
        s.mode = Mode::AllVpn;
        if let Some(ProxyKind::Socks(x)) = s.proxy_mut("nls").map(|p| &mut p.kind) {
            x.block_udp = true;
        } else {
            panic!("nls — не SOCKS5");
        }
        let r = rules(&s, &[]);
        let t = tags(&r);
        // Как у HTTP: UDP — сразу в блок, правилом перед основным; TCP идёт в прокси.
        assert!(t.iter().position(|x| x == "rest udp") < t.iter().position(|x| x == "rest"));
        assert_eq!(find(&r, "rest udp")["outboundTag"], BLOCK);
        assert_eq!(find(&r, "rest udp")["network"], "udp");
        assert_eq!(find(&r, "rest")["outboundTag"], "nls");
    }

    #[test]
    fn vpn_missing_is_block() {
        let mut s = sample();
        s.mode = Mode::AllExcept;
        s.vpn = None;
        assert_eq!(find(&rules(&s, &[]), "rest")["outboundTag"], BLOCK);
    }

    #[test]
    fn busy_port_skipped() {
        let mut s = sample();
        s.mode = Mode::PortsOnly;
        let ins = inbounds(&s, Caps::default(), &[18119]);
        assert!(!ins.iter().any(|i| i["port"] == 18119));
        assert!(!tags(&rules(&s, &[18119])).contains(&"port 18119".to_string()));
    }

    #[test]
    fn lan_listen() {
        let mut s = sample();
        s.mode = Mode::PortsOnly;
        s.ports[0].listen = "0.0.0.0".into();
        let ins = inbounds(&s, Caps::default(), &[]);
        let p = ins.iter().find(|i| i["port"] == 18119).unwrap();
        assert_eq!(p["listen"], "0.0.0.0");
        assert!(p["settings"].get("ip").is_none());
        let r = rules(&s, &[]);
        assert_eq!(tags(&r)[0], "lan-port-loopback");
        assert_eq!(find(&r, "lan-port-loopback")["outboundTag"], BLOCK);
    }

    #[test]
    fn xhttp_extra_passed() {
        let mut s = sample();
        s.vpn = Some("nlx".into());
        s.mode = Mode::AllVpn;
        let o = outbounds(&s, &[]).into_iter().find(|o| o["tag"] == "nlx").expect("выход VLESS");
        let x = &o["streamSettings"]["xhttpSettings"];
        assert_eq!(x["path"], "/up");
        assert_eq!(x["mode"], "stream-one");
        assert_eq!(x["extra"]["xmux"]["maxConnections"], 2);
        assert_eq!(x["extra"]["xmux"]["hMaxReusableSecs"], "1800-3000");
        // Без extra — поля нет.
        let mut v = match &s.proxy("nlx").unwrap().kind { ProxyKind::Vless(v) => v.clone(), _ => unreachable!() };
        v.extra = Value::Null;
        assert!(vless_outbound("t", &v)["streamSettings"]["xhttpSettings"].get("extra").is_none());
    }

    /// Для живой проверки ссылки: конфиг «только порты», порт 18118 → прокси из `XD_TEST_VLESS`, файл — `XD_TEST_OUT`.
    /// Xray с этим конфигом запускает проверяющий (сценарий вне проекта); ссылка — секрет, в файлы проекта не пишется.
    #[test]
    #[ignore]
    fn live_link_config() {
        let link = std::env::var("XD_TEST_VLESS").expect("XD_TEST_VLESS");
        let out = std::env::var("XD_TEST_OUT").expect("XD_TEST_OUT");
        let p = crate::links::parse_link(&link).expect("ссылка разобрана");
        // По желанию — сам прокси в формате настроек (`XD_TEST_KIND`), как его сохранит «Вставить список».
        if let Ok(kind_out) = std::env::var("XD_TEST_KIND") {
            std::fs::write(kind_out, serde_json::to_string(&p.kind).unwrap()).unwrap();
        }
        let mut s = Settings::first_run();
        s.groups[0].proxies.push(Proxy { id: "t".into(), name: p.name, kind: p.kind, check: None, gone: false });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: "test".into(), target: Target::Proxy("t".into()), sites: false });
        s.mode = Mode::PortsOnly;
        s.enabled = true;
        std::fs::write(out, serde_json::to_string_pretty(&full_config(&s, Caps::default(), &[])).unwrap()).unwrap();
    }

    /// Проверка живым Xray (`run -test`, без запуска). Пропускается, если Xray нет.
    #[test]
    fn xray_accepts_config() {
        for mode in Mode::ALL {
            let mut s = sample();
            s.mode = mode;
            for (i, caps) in [Caps { ipv6: true }, Caps::default()].into_iter().enumerate() {
                assert_accepted(&format!("{mode:?}-{i}"), &full_config(&s, caps, &[]));
            }
        }
    }

    /// Обычные прокси и серверы подписок в прежней записи (`vnext`, `servers`): новый Xray принимает только плоскую.
    #[test]
    fn xray_accepts_servers() {
        let server = |proto: &str, settings: Value| {
            ProxyKind::Xray(crate::model::XrayOutbound::from_provider(&json!({ "protocol": proto, "settings": settings })).unwrap())
        };
        // Внутренняя сеть: VLESS без TLS на внешний адрес Xray не принимает.
        let id = "11111111-2222-3333-4444-555555555555";
        let plain = ProxyServer { address: "203.0.113.10".into(), port: 8001, user: "u".into(), pass: "p".into(), ..Default::default() };
        let kinds = [
            ("http", ProxyKind::Http(plain.clone())),
            ("socks", ProxyKind::Socks(plain)),
            ("sub-vless", server("vless", json!({ "vnext": [{ "address": "192.168.0.10", "port": 443, "users": [{ "id": id, "encryption": "none" }] }] }))),
            ("sub-vmess", server("vmess", json!({ "vnext": [{ "address": "192.168.0.10", "port": 443, "users": [{ "id": id, "security": "auto" }] }] }))),
            ("sub-trojan", server("trojan", json!({ "servers": [{ "address": "192.168.0.10", "port": 443, "password": "p" }] }))),
            ("sub-ss", server("shadowsocks", json!({ "servers": [{ "address": "192.168.0.10", "port": 443, "method": "aes-128-gcm", "password": "p" }] }))),
            ("sub-http", server("http", json!({ "servers": [{ "address": "192.168.0.10", "port": 8001, "users": [{ "user": "u", "pass": "p" }] }] }))),
            ("sub-socks", server("socks", json!({ "servers": [{ "address": "192.168.0.10", "port": 8001 }] }))),
            ("sub-flat", server("vless", json!({ "address": "192.168.0.10", "port": 443, "id": id, "encryption": "none" }))),
        ];
        for (name, kind) in kinds {
            let mut s = Settings::first_run();
            s.mode = Mode::PortsOnly;
            s.groups[0].proxies.push(Proxy { id: "v".into(), name: String::new(), kind, check: None, gone: false });
            s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: "t".into(), target: Target::Proxy("v".into()), sites: false });
            let c = full_config(&s, Caps::default(), &[]);
            let o = c["outbounds"].as_array().unwrap().iter().find(|o| o["tag"] == "v").unwrap();
            assert!(o["settings"]["address"].is_string(), "{name}: {o}");
            assert!(o["settings"].get("vnext").is_none() && o["settings"].get("servers").is_none(), "{name}: {o}");
            assert_accepted(name, &c);
        }
    }

    /// Mux: и прежняя запись (26.11.9), и новая (26.12.22); конфиг принимают обе версии.
    #[test]
    fn vless_mux() {
        let mut v = Vless { address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(), security: "tls".into(), sni: "example.org".into(), ..Default::default() };
        assert!(vless_outbound("t", &v)["settings"].get("multiplex").is_none());
        v.mux = true;
        let o = vless_outbound("t", &v);
        assert_eq!(o["mux"]["concurrency"], 8);
        assert_eq!(o["settings"]["multiplex"]["maxInnerConns"], 8);
        assert_eq!(o["settings"]["multiplex"]["xudpMaxInnerConns"], 16);
        let provider = XrayOutbound::from_provider(&json!({
            "protocol": "vmess", "mux": { "enabled": true, "concurrency": -1, "xudpConcurrency": 16 },
            "settings": { "vnext": [{ "address": "203.0.113.11", "port": 443, "users": [{ "id": "11111111-2222-3333-4444-555555555555", "security": "auto" }] }] },
            "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "example.org" } }
        })).unwrap();
        for (name, kind) in [("mux", ProxyKind::Vless(v)), ("mux-provider", ProxyKind::Xray(provider))] {
            let mut s = Settings::first_run();
            s.mode = Mode::PortsOnly;
            s.groups[0].proxies.push(Proxy { id: "v".into(), name: String::new(), kind, check: None, gone: false });
            s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: "t".into(), target: Target::Proxy("v".into()), sites: false });
            assert_accepted(name, &full_config(&s, Caps::default(), &[]));
        }
    }

    #[test]
    fn vless_fragment() {
        let mut v = Vless { address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(), security: "reality".into(), sni: "example.org".into(), public_key: "K".into(), ..Default::default() };
        assert!(vless_outbound("t", &v)["streamSettings"].get("finalmask").is_none());
        v.fragment = true;
        assert_eq!(vless_outbound("t", &v)["streamSettings"]["finalmask"]["tcp"][0]["settings"]["packets"], "tlshello");
        v.security = "none".into();
        assert!(vless_outbound("t", &v)["streamSettings"].get("finalmask").is_none(), "без TLS дробить нечего");
    }

    #[test]
    fn vless_outbound_encryption() {
        let mut v = Vless { address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(), security: "none".into(), ..Default::default() };
        assert_eq!(vless_outbound("t", &v)["settings"]["encryption"], "none");
        v.encryption = "none".into();
        assert_eq!(vless_outbound("t", &v)["settings"]["encryption"], "none");
        v.encryption = "mlkem768x25519plus.native.0rtt.TESTKEY".into();
        assert_eq!(vless_outbound("t", &v)["settings"]["encryption"], "mlkem768x25519plus.native.0rtt.TESTKEY");
    }

    #[test]
    fn vless_outbound_reality_pqv() {
        let mut v = Vless {
            address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
            security: "reality".into(), sni: "example.org".into(), public_key: "KEY".into(),
            ..Default::default()
        };
        assert!(vless_outbound("t", &v)["streamSettings"]["realitySettings"].get("mldsa65Verify").is_none());
        v.pqv = "MLDSA_VERIFY".into();
        assert_eq!(vless_outbound("t", &v)["streamSettings"]["realitySettings"]["mldsa65Verify"], "MLDSA_VERIFY");
    }

    #[test]
    fn vless_outbound_tls_ech_pcs_vcn() {
        let mut v = Vless {
            address: "example.org".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
            security: "tls".into(), sni: "example.org".into(),
            ..Default::default()
        };
        let t0 = &vless_outbound("t", &v)["streamSettings"]["tlsSettings"];
        assert!(t0.get("echConfigList").is_none());
        assert!(t0.get("pinnedPeerCertSha256").is_none());
        assert!(t0.get("verifyPeerCertByName").is_none());
        v.ech = "ECHCFG".into();
        v.pcs = "SHA256HEX".into();
        v.vcn = "cert.example.org".into();
        let o = vless_outbound("t", &v);
        let t1 = &o["streamSettings"]["tlsSettings"];
        assert_eq!(t1["echConfigList"], "ECHCFG");
        assert_eq!(t1["pinnedPeerCertSha256"], "SHA256HEX");
        assert_eq!(t1["verifyPeerCertByName"], "cert.example.org");
    }

    #[test]
    fn vless_outbound_grpc_params() {
        let mut v = Vless {
            address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
            network: "grpc".into(), security: "tls".into(), sni: "example.org".into(),
            path: "my.Service".into(),
            ..Default::default()
        };
        let g0 = &vless_outbound("t", &v)["streamSettings"]["grpcSettings"];
        assert_eq!(g0["serviceName"], "my.Service");
        assert!(g0.get("authority").is_none());
        assert!(g0.get("multiMode").is_none());
        v.authority = "auth.example.org".into();
        v.mode = "multi".into();
        let o = vless_outbound("t", &v);
        let g1 = &o["streamSettings"]["grpcSettings"];
        assert_eq!(g1["serviceName"], "my.Service");
        assert_eq!(g1["authority"], "auth.example.org");
        assert_eq!(g1["multiMode"], true);
    }

    #[test]
    fn vless_outbound_httpupgrade() {
        let v = Vless {
            address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
            network: "httpupgrade".into(), security: "tls".into(), sni: "example.org".into(),
            path: "/hu".into(), host: "cdn.example.org".into(),
            ..Default::default()
        };
        let o = vless_outbound("t", &v);
        assert_eq!(o["streamSettings"]["network"], "httpupgrade");
        assert_eq!(o["streamSettings"]["httpupgradeSettings"]["path"], "/hu");
        assert_eq!(o["streamSettings"]["httpupgradeSettings"]["host"], "cdn.example.org");
    }

    #[test]
    fn vless_outbound_raw_to_tcp() {
        let v = Vless {
            address: "203.0.113.10".into(), port: 443, id: "11111111-2222-3333-4444-555555555555".into(),
            network: "raw".into(), security: "none".into(),
            ..Default::default()
        };
        assert_eq!(vless_outbound("t", &v)["streamSettings"]["network"], "tcp");
    }

    #[test]
    fn xray_accepts_vless_variants() {
        let Some(xray) = test_xrays().into_iter().next() else { return };
        // Выход `xray mldsa65` (одноразовый тестовый ключ, не боевой).
        let mldsa = std::process::Command::new(&xray).arg("mldsa65").output().unwrap();
        let verify = String::from_utf8_lossy(&mldsa.stdout)
            .lines()
            .find_map(|l| l.strip_prefix("Verify: "))
            .expect("xray mldsa65 Verify")
            .trim()
            .to_string();
        let enc_out = std::process::Command::new(&xray).arg("vlessenc").output().unwrap();
        let enc_str = String::from_utf8_lossy(&enc_out.stdout)
            .lines()
            .filter_map(|l| l.strip_prefix("\"encryption\": \""))
            .find_map(|l| l.strip_suffix('"'))
            .expect("xray vlessenc encryption")
            .to_string();

        let id = "11111111-2222-3333-4444-555555555555";
        let cases = [
            ("reality-pqv", Vless {
                address: "203.0.113.10".into(), port: 443, id: id.into(),
                network: "tcp".into(), security: "reality".into(), sni: "example.org".into(),
                public_key: "K5vjuazZEU39lgfESGG0Bs9htZZ2PSiYIsRgqMKHTXU".into(), short_id: "ab12".into(),
                pqv: verify, fragment: true, ..Default::default()
            }),
            ("tls-ech-pcs", Vless {
                address: "example.org".into(), port: 443, id: id.into(),
                network: "tcp".into(), security: "tls".into(), sni: "example.org".into(),
                ech: "AEn+DQBFKwAgACAB".into(),
                pcs: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                ..Default::default()
            }),
            ("grpc-authority-multi", Vless {
                address: "203.0.113.10".into(), port: 443, id: id.into(),
                network: "grpc".into(), security: "tls".into(), sni: "example.org".into(),
                path: "my.Service".into(), authority: "auth.example.org".into(), mode: "multi".into(),
                ..Default::default()
            }),
            ("httpupgrade", Vless {
                address: "203.0.113.10".into(), port: 443, id: id.into(),
                network: "httpupgrade".into(), security: "tls".into(), sni: "example.org".into(),
                path: "/hu".into(), host: "cdn.example.org".into(),
                ..Default::default()
            }),
            ("vless-encryption", Vless {
                address: "203.0.113.10".into(), port: 443, id: id.into(),
                network: "tcp".into(), security: "none".into(), encryption: enc_str,
                ..Default::default()
            }),
        ];

        for (name, v) in cases {
            let mut s = Settings::first_run();
            s.mode = Mode::PortsOnly;
            s.groups[0].proxies.push(Proxy { id: "v".into(), name: String::new(), kind: ProxyKind::Vless(v), check: None, gone: false });
            s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: "t".into(), target: Target::Proxy("v".into()), sites: false });
            assert_accepted(name, &full_config(&s, Caps::default(), &[]));
        }
    }
}

/// Защита от утечек пропускает трафик через адаптер перехвата по его сети — она должна совпадать с `TUN_NET`.
#[cfg(test)]
#[test]
fn firewall_knows_tun_net() {
    let net = TUN_NET.split('/').next().unwrap().rsplit_once('.').unwrap().0;
    assert!(crate::firewall::tun_v4().starts_with(net), "{} vs {TUN_NET}", crate::firewall::tun_v4());
}
