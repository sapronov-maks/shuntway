//! Сборка конфига Xray из настроек и режима. Первое совпавшее правило решает:
//! [перехват: сам Xray → DNS → локальная сеть] → порты → программы (перехват) →
//! сайты (перехват) → остальное по режиму. «Всё через VPN» — порты и перехват на выход VPN, без правил.
//! Резервов нет: прокси не отвечает — соединение не устанавливается; неизвестное — в блок, не напрямую.
//! Системные настройки не трогаем: без правил WFP/брандмауэра; маршруты и адаптер — только у самого TUN Xray,
//! исчезают вместе с ним.

use crate::model::{parse_address, Address, Mode, Port, ProxyKind, Settings, Vless, BLOCK, DIRECT};
use serde_json::{json, Value};

/// Что умеет система / версия Xray.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caps {
    /// IPv6 в системе включён — TUN получает адрес IPv6 и маршрут ::/0.
    pub ipv6: bool,
}

pub const TUN_TAG: &str = "tun";
pub const DNS_OUT: &str = "dns-out";
pub const DNS_IN: &str = "dns-internal";

/// Локальные сети — в перехвате всегда напрямую (роутер, принтер, WSL).
pub const LAN: [&str; 11] = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10",
    "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "::1/128",
];

pub fn port_tag(p: &Port) -> String {
    format!("port-{}", p.port)
}

/// Узнавать домен по началу соединения (в перехвате). ECH прячет имя за `cloudflare-ech.com` — его не подставляем.
fn sniffing() -> Value {
    json!({ "enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": false, "domainsExcluded": ["cloudflare-ech.com"] })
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
    for p in live_ports(s, busy) {
        let mut settings = json!({ "auth": "noauth", "udp": true });
        if p.listen == "127.0.0.1" {
            settings["ip"] = json!("127.0.0.1");
        }
        // Один порт принимает и SOCKS5, и HTTP.
        v.push(json!({ "tag": port_tag(p), "protocol": "socks", "listen": p.listen, "port": p.port, "settings": settings }));
    }
    if s.needs_tun() {
        let mut gateway = vec!["172.19.0.1/30".to_string()];
        let mut routes = vec!["0.0.0.0/0".to_string()];
        if caps.ipv6 {
            gateway.push("fc00::19:1/126".into());
            routes.push("::/0".into());
        }
        let mut settings = json!({
            "name": "Shuntway", "mtu": 1500, "gateway": gateway,
            "autoSystemRoutingTable": routes, "autoOutboundsInterface": "auto"
        });
        if s.mode.uses_vpn() {
            // DNS системы — в перехват, оттуда через DNS Xray (DoH через выход VPN): работает и через HTTP-прокси.
            settings["dns"] = json!(["1.1.1.1"]);
        }
        v.push(json!({ "tag": TUN_TAG, "protocol": "tun", "port": 0, "settings": settings, "sniffing": sniffing() }));
    }
    v
}

fn vless_outbound(tag: &str, v: &Vless) -> Value {
    let network = if v.network.is_empty() { "tcp" } else { v.network.as_str() };
    let mut user = json!({ "id": v.id, "encryption": "none" });
    if !v.flow.is_empty() && !v.mux {
        user["flow"] = json!(v.flow);
    }
    let mut stream = json!({ "network": network, "security": v.security });
    match v.security.as_str() {
        "reality" => {
            stream["realitySettings"] = json!({
                "serverName": v.sni,
                "fingerprint": if v.fingerprint.is_empty() { "chrome" } else { v.fingerprint.as_str() },
                "publicKey": v.public_key, "shortId": v.short_id, "spiderX": v.spider_x
            });
        }
        "tls" => {
            let mut tls = json!({ "serverName": v.sni });
            if !v.fingerprint.is_empty() {
                tls["fingerprint"] = json!(v.fingerprint);
            }
            if !v.alpn.is_empty() {
                tls["alpn"] = json!(v.alpn.split(',').collect::<Vec<_>>());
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
        "grpc" => stream["grpcSettings"] = json!({ "serviceName": v.path }),
        _ => {}
    }
    let mut out = json!({
        "tag": tag, "protocol": "vless",
        "settings": { "vnext": [{ "address": v.address, "port": v.port, "users": [user] }] },
        "streamSettings": stream
    });
    if v.mux {
        out["mux"] = json!({ "enabled": true, "concurrency": 8, "xudpConcurrency": 16, "xudpProxyUDP443": "reject" });
    }
    out
}

pub fn proxy_outbound(tag: &str, kind: &ProxyKind) -> Value {
    match kind {
        ProxyKind::Vless(x) => vless_outbound(tag, x),
        ProxyKind::Http(p) | ProxyKind::Socks(p) => {
            let proto = if matches!(kind, ProxyKind::Http(_)) { "http" } else { "socks" };
            let mut server = json!({ "address": p.address, "port": p.port });
            if !p.user.is_empty() {
                server["users"] = json!([{ "user": p.user, "pass": p.pass }]);
            }
            let mut o = json!({ "tag": tag, "protocol": proto, "settings": { "servers": [server] } });
            if p.tls {
                o["streamSettings"] = json!({ "security": "tls", "tlsSettings": { "serverName": if p.sni.is_empty() { &p.address } else { &p.sni } } });
            }
            o
        }
    }
}

/// Все прокси: неиспользуемые выходы Xray соединений не открывают, а смена прокси у порта или правила
/// идёт без перезапуска (`adrules`), не обрывая загрузки на других портах.
pub fn outbounds(s: &Settings) -> Vec<Value> {
    let mut v = vec![
        json!({ "tag": DIRECT, "protocol": "freedom" }),
        json!({ "tag": BLOCK, "protocol": "blackhole" }),
    ];
    if s.needs_tun() {
        v.push(json!({ "tag": DNS_OUT, "protocol": "dns" }));
    }
    for p in s.proxies() {
        v.push(proxy_outbound(&p.id, &p.kind));
    }
    v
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
        let out = s.out_tag(&x.target);
        if !domains.is_empty() {
            push(s, r, json!({ "ruleTag": format!("site {}", x.domain), "inboundTag": inbound_tags, "domain": domains, "outboundTag": out }));
        }
        if !ips.is_empty() {
            push(s, r, json!({ "ruleTag": format!("site-ip {}", x.domain), "inboundTag": inbound_tags, "ip": ips, "outboundTag": out }));
        }
    }
}

/// Все правила — пересылаются в Xray целиком при каждой правке (`xray api adrules` без -append).
pub fn rules(s: &Settings, busy: &[u16]) -> Vec<Value> {
    let mut r = Vec::new();
    let tun = s.needs_tun();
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
        if s.mode.uses_vpn() {
            r.push(json!({ "ruleTag": "dns", "inboundTag": [TUN_TAG], "port": "53", "outboundTag": DNS_OUT }));
        }
        push(s, &mut r, json!({ "ruleTag": "dns-internal", "inboundTag": [DNS_IN], "outboundTag": default }));
        r.push(json!({ "ruleTag": "lan", "inboundTag": [TUN_TAG], "ip": LAN, "outboundTag": DIRECT }));
    }
    if s.mode == Mode::AllVpn {
        let tags: Vec<String> = ports.iter().map(|p| port_tag(p)).collect();
        if !tags.is_empty() {
            push(s, &mut r, json!({ "ruleTag": "ports", "inboundTag": tags, "outboundTag": default }));
        }
    } else {
        for p in &ports {
            push(s, &mut r, json!({ "ruleTag": format!("port {}", p.port), "inboundTag": [port_tag(p)], "outboundTag": s.out_tag(&p.target) }));
        }
        if tun && s.mode.uses_rules() {
            for p in &s.programs {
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
        "log": { "loglevel": "warning", "access": "none" },
        "api": { "tag": "api", "listen": format!("127.0.0.1:{}", s.api_port), "services": ["RoutingService"] },
        "inbounds": inbounds(s, caps, busy),
        "outbounds": outbounds(s),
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

    pub fn sample() -> Settings {
        let mut s = Settings::first_run();
        s.groups[0].proxies.push(Proxy { id: "nl".into(), name: String::new(), kind: http("203.0.113.10", 8001), check: None });
        s.groups[0].proxies.push(Proxy {
            id: "nls".into(), name: String::new(),
            kind: ProxyKind::Socks(ProxyServer { address: "203.0.113.10".into(), port: 8001, ..Default::default() }), check: None,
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
            check: None,
        });
        s.groups.push(Group { id: "g2".into(), name: "GitHub".into(), proxies: (1..=500).map(|i| Proxy { id: format!("gh{i}"), name: String::new(), kind: http("203.0.113.10", 8000 + i as u16), check: None }).collect() });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: "Browser".into(), target: Target::Proxy("nl".into()), sites: false });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18120, name: "Browser 2".into(), target: Target::Proxy("gh7".into()), sites: true });
        s.programs.push(Program { name: "Battle.net".into(), root: r"C:\Games\Battle.net".into(), files: vec![], target: Target::Proxy("nls".into()) });
        s.programs.push(Program { name: "Discord".into(), root: String::new(), files: vec![r"C:\D\Discord.exe".into()], target: Target::Port(18119) });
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
        assert_eq!(tun["settings"]["dns"][0], "1.1.1.1");
        assert!(tun["settings"].get("autoSystemWfpBlockLeak").is_none(), "брандмауэр/WFP не трогаем");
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
        assert_eq!(outbounds(&s).iter().filter(|o| o["protocol"] == "http" || o["protocol"] == "socks").count(), 502);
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
        let s = sample();
        let o = outbounds(&s).into_iter().find(|o| o["tag"] == "nlx").expect("выход VLESS");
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
        s.groups[0].proxies.push(Proxy { id: "t".into(), name: p.name, kind: p.kind, check: None });
        s.ports.push(Port { listen: "127.0.0.1".into(), port: 18118, name: "test".into(), target: Target::Proxy("t".into()), sites: false });
        s.mode = Mode::PortsOnly;
        s.enabled = true;
        std::fs::write(out, serde_json::to_string_pretty(&full_config(&s, Caps::default(), &[])).unwrap()).unwrap();
    }

    /// Проверка живым Xray (`run -test`, без запуска). Пропускается, если Xray нет.
    #[test]
    fn xray_accepts_config() {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let candidates = [
            format!(r"{local}\Shuntway\core\26.11.9\xray.exe"),
            format!(r"{local}\Shuntway\core\26.10.31\xray.exe"),
            r"C:\Users\u\Apps\xray\xray.exe".to_string(),
        ];
        let Some(xray) = candidates.iter().map(std::path::PathBuf::from).find(|p| p.exists()) else { return };
        let dir = std::env::temp_dir().join("shuntway-test");
        std::fs::create_dir_all(&dir).unwrap();
        for mode in Mode::ALL {
            let mut s = sample();
            s.mode = mode;
            for (i, caps) in [Caps { ipv6: true }, Caps::default()].into_iter().enumerate() {
                let f = dir.join(format!("{mode:?}-{i}.json"));
                std::fs::write(&f, serde_json::to_string_pretty(&full_config(&s, caps, &[])).unwrap()).unwrap();
                let out = std::process::Command::new(&xray).args(["run", "-test", "-c"]).arg(&f).output().unwrap();
                let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
                assert!(text.contains("Configuration OK"), "{mode:?}/{i}: {text}");
            }
        }
    }
}
