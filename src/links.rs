//! Разбор ссылок на выходы: vless://, http(s)://, socks(5)://.

use crate::model::{ProxyKind, ProxyServer, Vless};
use base64::Engine;
use percent_encoding::percent_decode_str;

#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub name: String,
    pub kind: ProxyKind,
}

pub fn parse_link(link: &str) -> Result<Parsed, String> {
    let link = link.trim();
    let (scheme, rest) = link.split_once("://").ok_or(t!("missing scheme (vless://, http://, socks://)", "нет схемы (vless://, http://, socks://)"))?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(rest),
        "http" | "https" => parse_proxy(rest, scheme.eq_ignore_ascii_case("https")).map(|(name, p)| Parsed { name, kind: ProxyKind::Http(p) }),
        "socks" | "socks5" => parse_proxy(rest, false).map(|(name, p)| Parsed { name, kind: ProxyKind::Socks(p) }),
        s if s.starts_with("happ") => Err(t!("encrypted Happ links are not supported", "зашифрованные ссылки Happ не читаются").into()),
        s => Err(tf!("protocol {s} is not supported", "протокол {s} не поддерживается")),
    }
}

fn decode(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// Делит «что-то#имя» и «что-то?запрос».
fn split_tail(rest: &str) -> (&str, Option<&str>, String) {
    let (rest, frag) = match rest.split_once('#') {
        Some((r, f)) => (r, decode(f)),
        None => (rest, String::new()),
    };
    match rest.split_once('?') {
        Some((r, q)) => (r, Some(q), frag),
        None => (rest, None, frag),
    }
}

/// «host:port», «[v6]:port».
fn host_port(s: &str) -> Result<(String, u16), String> {
    let s = s.trim_end_matches('/');
    let (host, port) = if let Some(v6) = s.strip_prefix('[') {
        let (h, p) = v6.split_once("]:").ok_or(t!("invalid IPv6 address", "неверный адрес IPv6"))?;
        (h.to_string(), p)
    } else {
        let (h, p) = s.rsplit_once(':').ok_or(t!("missing port", "нет порта"))?;
        (h.to_string(), p)
    };
    let port: u16 = port.parse().map_err(|_| tf!("invalid port \"{port}\"", "неверный порт «{port}»"))?;
    if host.is_empty() || port == 0 {
        return Err(t!("empty address or port", "пустой адрес или порт").into());
    }
    Ok((host, port))
}

fn parse_vless(rest: &str) -> Result<Parsed, String> {
    let (main, query, name) = split_tail(rest);
    let (uuid, addr) = main.split_once('@').ok_or(t!("missing user id", "нет id пользователя"))?;
    let (address, port) = host_port(addr)?;
    let mut v = Vless { address, port, id: decode(uuid), network: "tcp".into(), security: "none".into(), ..Default::default() };
    let mut extra = String::new();
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, val) = pair.split_once('=').unwrap_or((pair, ""));
        let val = decode(val);
        match k {
            "type" => v.network = if val == "raw" { "tcp".into() } else { val },
            "security" => v.security = val,
            "encryption" => v.encryption = val,
            "flow" => v.flow = val,
            "sni" | "serverName" => v.sni = val,
            "fp" => v.fingerprint = val,
            "pbk" => v.public_key = val,
            "sid" => v.short_id = val,
            "spx" => v.spider_x = val,
            "pqv" => v.pqv = val,
            "ech" => v.ech = val,
            "pcs" => v.pcs = val,
            "vcn" => v.vcn = val,
            "path" | "serviceName" => {
                if !val.is_empty() || v.path.is_empty() {
                    v.path = val;
                }
            }
            "host" => v.host = val,
            "authority" => v.authority = val,
            "mode" => v.mode = val,
            "alpn" => v.alpn = val,
            "extra" => extra = val,
            _ => {}
        }
    }
    // extra — объект JSON с настройками XHTTP (лимиты XMUX и пр.); для других транспортов не нужен.
    if v.network == "xhttp" && !extra.trim().is_empty() {
        match serde_json::from_str::<serde_json::Value>(&extra) {
            Ok(x) if x.is_object() => v.extra = x,
            _ => return Err(t!("extra parameter is not a JSON object", "параметр extra — не объект JSON").into()),
        }
    }
    if v.id.is_empty() {
        return Err(t!("empty id", "пустой id").into());
    }
    if v.security == "reality" && v.public_key.is_empty() {
        return Err(t!("Reality missing key (pbk)", "Reality без ключа (pbk)").into());
    }
    if (v.security == "reality" || v.security == "tls") && v.sni.is_empty() {
        return Err(t!("missing server name (sni)", "нет имени сервера (sni)").into());
    }
    let name = if name.is_empty() { v.address.clone() } else { name };
    Ok(Parsed { name, kind: ProxyKind::Vless(v) })
}

fn parse_proxy(rest: &str, tls: bool) -> Result<(String, ProxyServer), String> {
    let (main, _query, name) = split_tail(rest);
    let (cred, addr) = match main.rsplit_once('@') {
        Some((c, a)) => (Some(c), a),
        None => (None, main),
    };
    let (address, port) = host_port(addr)?;
    let mut p = ProxyServer { address: address.clone(), port, tls, ..Default::default() };
    if let Some(c) = cred {
        // socks:// иногда даёт «логин:пароль» в base64
        let c = if !c.contains(':') {
            base64::engine::general_purpose::STANDARD
                .decode(decode(c))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| c.to_string())
        } else {
            c.to_string()
        };
        let (u, pw) = c.split_once(':').unwrap_or((&c, ""));
        p.user = decode(u);
        p.pass = decode(pw);
    }
    let name = if name.is_empty() { format!("{address}:{port}") } else { name };
    Ok((name, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vless_reality_xhttp() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@example.org:8443?type=xhttp&security=reality&sni=a.example.org&fp=firefox&pbk=KEY&sid=ab12&path=%2Fx&mode=stream-one#%D0%9D%D0%9B").unwrap();
        assert_eq!(p.name, "НЛ");
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.port, 8443);
        assert_eq!(v.network, "xhttp");
        assert_eq!(v.path, "/x");
        assert_eq!(v.mode, "stream-one");
        assert_eq!(v.fingerprint, "firefox");
    }

    /// Ссылка VLESS + Reality + XHTTP (ключи выдуманные): лимиты XMUX — в параметре extra.
    #[test]
    fn vless_xhttp_extra() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?encryption=none&security=reality&sni=s.example.org&fp=chrome&pbk=KEY&sid=ab12&type=xhttp&path=%2Fxh%2Fp1&mode=stream-one&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A2%2C%22cMaxReuseTimes%22%3A0%2C%22hMaxRequestTimes%22%3A%22600-900%22%2C%22hMaxReusableSecs%22%3A%221800-3000%22%7D%7D#Demo-XHTTP").unwrap();
        assert_eq!(p.name, "Demo-XHTTP");
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.path, "/xh/p1");
        assert_eq!(v.extra["xmux"]["maxConnections"], 2);
        assert_eq!(v.extra["xmux"]["cMaxReuseTimes"], 0);
        assert_eq!(v.extra["xmux"]["hMaxRequestTimes"], "600-900");
        // Не JSON — ошибка; у TCP extra не берётся.
        assert!(parse_link("vless://id@h:1?type=xhttp&extra=%7Bbad").is_err());
        assert!(parse_link("vless://id@h:1?type=xhttp&extra=5").is_err());
        let ProxyKind::Vless(t) = parse_link("vless://id@h:1?type=tcp&extra=%7B%7D").unwrap().kind else { panic!() };
        assert!(t.extra.is_null());
    }

    #[test]
    fn vless_errors() {
        assert!(parse_link("vless://@h:1").is_err());
        assert!(parse_link("vless://id@h:1?security=reality").is_err());
        assert!(parse_link("vless://id@h:1?security=reality&pbk=K").is_err());
        assert!(parse_link("vless://id@h").is_err());
        assert!(parse_link("happ://crypt/xyz").is_err());
    }

    #[test]
    fn proxies() {
        let p = parse_link("http://u:p%40ss@1.2.3.4:3128#P1").unwrap();
        assert_eq!(p.name, "P1");
        let ProxyKind::Http(h) = p.kind else { panic!() };
        assert_eq!((h.user.as_str(), h.pass.as_str(), h.port), ("u", "p@ss", 3128));
        let p = parse_link("socks://dTpw@[::1]:1080").unwrap();
        let ProxyKind::Socks(s) = p.kind else { panic!() };
        assert_eq!((s.user.as_str(), s.pass.as_str(), s.address.as_str()), ("u", "p", "::1"));
    }

    #[test]
    fn vless_encryption() {
        let enc = "mlkem768x25519plus.native.1rtt.TESTKEY";
        let p = parse_link(&format!("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption={enc}&type=tcp")).unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.encryption, enc);
    }

    #[test]
    fn vless_reality_pqv() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=example.org&pbk=KEY&pqv=MLDSA_VERIFY_KEY").unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.pqv, "MLDSA_VERIFY_KEY");
    }

    #[test]
    fn vless_tls_ech_pcs_vcn() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@example.org:443?security=tls&sni=example.org&ech=ECHCFG&pcs=SHA256HEX&vcn=cert.example.org").unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.ech, "ECHCFG");
        assert_eq!(v.pcs, "SHA256HEX");
        assert_eq!(v.vcn, "cert.example.org");
    }

    #[test]
    fn vless_grpc_params() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=grpc&security=tls&sni=example.org&serviceName=my.Service&authority=auth.example.org&mode=multi&path=").unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.network, "grpc");
        assert_eq!(v.path, "my.Service");
        assert_eq!(v.authority, "auth.example.org");
        assert_eq!(v.mode, "multi");
    }

    #[test]
    fn vless_httpupgrade() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=httpupgrade&security=tls&sni=example.org&path=%2Fws&host=cdn.example.org").unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.network, "httpupgrade");
        assert_eq!(v.path, "/ws");
        assert_eq!(v.host, "cdn.example.org");
    }

    #[test]
    fn vless_raw_to_tcp() {
        let p = parse_link("vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=raw&security=reality&sni=example.org&pbk=KEY&flow=xtls-rprx-vision").unwrap();
        let ProxyKind::Vless(v) = p.kind else { panic!() };
        assert_eq!(v.network, "tcp");
        assert_eq!(v.flow, "xtls-rprx-vision");
    }
}
