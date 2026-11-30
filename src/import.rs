//! Разбор вставленного списка прокси для окна импорта.

use percent_encoding::percent_decode_str;
use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    Http,
    /// HTTP-прокси с TLS до самого прокси (`https://`).
    Https,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProxy {
    /// None — тип по строке не понять (`ip:порт`, `ip:порт:логин:пароль`, `логин:пароль@ip:порт`).
    pub kind: Option<ProxyKind>,
    pub address: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    /// Название из `…#Название` у строки со схемой; пусто — нет.
    pub name: String,
}

/// Разбирает многострочный список прокси.
/// Возвращает успешные записи (без дубликатов по kind+address+port+user) и ошибки `(номер_строки_с_1, причина)`.
pub fn parse_list(text: &str) -> (Vec<ParsedProxy>, Vec<(usize, String)>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut seen: HashSet<(Option<ProxyKind>, String, u16, String)> = HashSet::new();

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_line(line) {
            Ok(proxy) => {
                let key = (
                    proxy.kind,
                    proxy.address.to_ascii_lowercase(),
                    proxy.port,
                    proxy.user.clone(),
                );
                if seen.insert(key) {
                    out.push(proxy);
                }
            }
            Err(err) => errors.push((line_no, err)),
        }
    }

    (out, errors)
}

fn parse_line(line: &str) -> Result<ParsedProxy, String> {
    if let Some((scheme, rest)) = split_scheme(line) {
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "https" => ProxyKind::Https,
            "socks5" | "socks5h" | "socks" => ProxyKind::Socks5,
            other => return Err(tf!("unsupported scheme \"{other}\"", "неподдерживаемая схема «{other}»")),
        };
        // Ссылка: «…#Название» и «…?параметры» в конце — не часть адреса.
        let (rest, name) = match rest.split_once('#') {
            Some((r, n)) => (r, decode_pct(n).trim().to_string()),
            None => (rest, String::new()),
        };
        let rest = rest.split_once('?').map(|(r, _)| r).unwrap_or(rest);
        return parse_url_rest(kind, rest).map(|p| ParsedProxy { name, ..p });
    }

    if let Some((left, right)) = line.rsplit_once('@') {
        match parse_host_port(right) {
            Ok((address, port)) => {
                let Some((user, pass)) = left.split_once(':') else {
                    return Err(t!("expected user:pass@host:port", "ожидается формат логин:пароль@хост:порт").into());
                };
                if user.is_empty() {
                    return Err(t!("empty username", "пустой логин").into());
                }
                return Ok(ParsedProxy {
                    kind: None,
                    address,
                    port,
                    user: user.into(),
                    pass: pass.into(),
                    name: String::new(),
                });
            }
            Err(hp_err) => {
                // В `хост:порт:логин:пароль` символ `@` может встретиться внутри пароля.
                if let Ok(proxy) = parse_host_port_cred(line) {
                    return Ok(proxy);
                }
                return Err(hp_err);
            }
        }
    }

    parse_host_port_cred(line)
}

/// Выделяет `схема://остаток`, только если префикс до `://` — валидная схема URI.
fn split_scheme(line: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = line.split_once("://")?;
    let mut chars = scheme.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        Some((scheme, rest))
    } else {
        None
    }
}

fn decode_pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

fn parse_url_rest(kind: ProxyKind, rest: &str) -> Result<ParsedProxy, String> {
    let (cred, host_port_raw) = match rest.rsplit_once('@') {
        Some((c, hp)) => (Some(c), hp),
        None => (None, rest),
    };
    let host_port = host_port_raw.strip_suffix('/').unwrap_or(host_port_raw);
    let (address, port) = parse_host_port(host_port)?;

    let (user, pass) = match cred {
        Some(c) => {
            let (u, p) = c.split_once(':').unwrap_or((c, ""));
            let u = decode_pct(u);
            if u.is_empty() {
                return Err(t!("empty username", "пустой логин").into());
            }
            (u, decode_pct(p))
        }
        None => (String::new(), String::new()),
    };

    Ok(ParsedProxy {
        kind: Some(kind),
        address,
        port,
        user,
        pass,
        name: String::new(),
    })
}

fn parse_host_port_cred(s: &str) -> Result<ParsedProxy, String> {
    let (address, after_host) = if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(t!("unclosed IPv6 bracket", "незакрытая скобка IPv6").into());
        };
        let ip_str = &rest[..end];
        let ip: Ipv6Addr = ip_str.parse().map_err(|_| tf!("invalid IPv6 address \"{ip_str}\"", "неверный адрес IPv6 «{ip_str}»"))?;
        let after = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| t!("missing port", "нет порта").to_string())?;
        (ip.to_string(), after)
    } else {
        let (host, after) = s.split_once(':').ok_or_else(|| t!("missing port", "нет порта").to_string())?;
        (validate_non_v6_host(host)?, after)
    };

    let (port_str, user, pass) = match after_host.split_once(':') {
        None => (after_host, String::new(), String::new()),
        Some((port_str, cred)) => {
            let Some((u, p)) = cred.split_once(':') else {
                return Err(t!("expected host:port:user:pass", "ожидается формат хост:порт:логин:пароль").into());
            };
            if u.is_empty() {
                return Err(t!("empty username", "пустой логин").into());
            }
            (port_str, u.to_string(), p.to_string())
        }
    };

    let port = parse_port(port_str)?;
    Ok(ParsedProxy {
        kind: None,
        address,
        port,
        user,
        pass,
        name: String::new(),
    })
}

fn parse_host_port(s: &str) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_str, port_str)) = rest.split_once("]:") else {
            return Err(t!("invalid [IPv6]:port address", "неверный адрес [IPv6]:порт").into());
        };
        let ip: Ipv6Addr = ip_str.parse().map_err(|_| tf!("invalid IPv6 address \"{ip_str}\"", "неверный адрес IPv6 «{ip_str}»"))?;
        let port = parse_port(port_str)?;
        Ok((ip.to_string(), port))
    } else {
        let (host, port_str) = s.rsplit_once(':').ok_or_else(|| t!("missing port", "нет порта").to_string())?;
        let address = validate_non_v6_host(host)?;
        let port = parse_port(port_str)?;
        Ok((address, port))
    }
}

fn validate_non_v6_host(host: &str) -> Result<String, String> {
    if host.is_empty() {
        return Err(t!("empty address", "пустой адрес").into());
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(host.to_string());
    }
    if is_valid_domain(host) {
        return Ok(host.to_string());
    }
    Err(tf!("invalid host \"{host}\"", "неверный хост «{host}»"))
}

fn is_valid_domain(host: &str) -> bool {
    if host.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return false;
        }
    }
    // Отсекает битые IP вроде `999.999.999.999` и `192.168.1`.
    labels
        .last()
        .is_some_and(|tld| tld.chars().any(|c| c.is_ascii_alphabetic()))
}

fn parse_port(s: &str) -> Result<u16, String> {
    let port: u16 = s.parse().map_err(|_| tf!("invalid port \"{s}\"", "неверный порт «{s}»"))?;
    if port == 0 {
        return Err(t!("port must be 1–65535", "порт должен быть от 1 до 65535").into());
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_supported_formats() {
        let input = "\
            # комментарий\n\
            \n\
              1.2.3.4:8080  \n\
            5.6.7.8:3128:user1:pass1\n\
            user2:pass2@proxy.example.com:1080\n\
            http://10.0.0.1:8888/\n\
            http://u3:p3@9.9.9.9:3128/\n\
            socks5://[2001:db8::1]:1080\n\
            socks5h://u4:p4@my.host.org:1081\n\
            socks://[::1]:9050\n\
            [::1]:1082:u5:p5\n\
            u6:p6@[2001:db8::2]:1083\n\
        ";
        let (ok, err) = parse_list(input);
        assert!(err.is_empty(), "неожиданные ошибки: {err:?}");
        assert_eq!(ok.len(), 10);

        assert_eq!(
            ok[0],
            ParsedProxy { kind: None, address: "1.2.3.4".into(), port: 8080, user: "".into(), pass: "".into(), name: "".into() }
        );
        assert_eq!(
            ok[1],
            ParsedProxy { kind: None, address: "5.6.7.8".into(), port: 3128, user: "user1".into(), pass: "pass1".into(), name: "".into() }
        );
        assert_eq!(
            ok[2],
            ParsedProxy { kind: None, address: "proxy.example.com".into(), port: 1080, user: "user2".into(), pass: "pass2".into(), name: "".into() }
        );
        assert_eq!(
            ok[3],
            ParsedProxy { kind: Some(ProxyKind::Http), address: "10.0.0.1".into(), port: 8888, user: "".into(), pass: "".into(), name: "".into() }
        );
        assert_eq!(
            ok[4],
            ParsedProxy { kind: Some(ProxyKind::Http), address: "9.9.9.9".into(), port: 3128, user: "u3".into(), pass: "p3".into(), name: "".into() }
        );
        assert_eq!(
            ok[5],
            ParsedProxy { kind: Some(ProxyKind::Socks5), address: "2001:db8::1".into(), port: 1080, user: "".into(), pass: "".into(), name: "".into() }
        );
        assert_eq!(
            ok[6],
            ParsedProxy { kind: Some(ProxyKind::Socks5), address: "my.host.org".into(), port: 1081, user: "u4".into(), pass: "p4".into(), name: "".into() }
        );
        assert_eq!(
            ok[7],
            ParsedProxy { kind: Some(ProxyKind::Socks5), address: "::1".into(), port: 9050, user: "".into(), pass: "".into(), name: "".into() }
        );
        assert_eq!(
            ok[8],
            ParsedProxy { kind: None, address: "::1".into(), port: 1082, user: "u5".into(), pass: "p5".into(), name: "".into() }
        );
        assert_eq!(
            ok[9],
            ParsedProxy { kind: None, address: "2001:db8::2".into(), port: 1083, user: "u6".into(), pass: "p6".into(), name: "".into() }
        );
    }

    #[test]
    fn errors_and_line_numbers() {
        let input = "\
            # пропустить\n\
            https://1.2.3.4\n\
            1.2.3.4:0\n\
            1.2.3.4:65536\n\
            999.999.999.999:8080\n\
            ::1:8080\n\
            1.2.3.4:8080:onlyuser\n\
            ftp://1.2.3.4:21\n\
            onlyhost\n\
        ";
        let (ok, err) = parse_list(input);
        assert!(ok.is_empty());
        assert_eq!(err.len(), 8);
        assert_eq!(err[0], (2, "missing port".to_string()));
        assert_eq!(err[1].0, 3);
        assert_eq!(err[2].0, 4);
        assert_eq!(err[3].0, 5);
        assert_eq!(err[4].0, 6);
        assert_eq!(err[5].0, 7);
        assert_eq!(err[6].0, 8);
        assert_eq!(err[7].0, 9);
    }

    /// Ссылки с «#Название» и «?параметры» в конце; https:// — HTTP с TLS.
    #[test]
    fn link_names_and_https() {
        let (ok, err) = parse_list("http://u:p@1.2.3.4:8000#NL%20основной\nsocks5://5.6.7.8:1080#Мой\nhttps://9.9.9.9:443?x=1#S");
        assert!(err.is_empty(), "{err:?}");
        assert_eq!(ok[0], ParsedProxy { kind: Some(ProxyKind::Http), address: "1.2.3.4".into(), port: 8000, user: "u".into(), pass: "p".into(), name: "NL основной".into() });
        assert_eq!((ok[1].kind, ok[1].port, ok[1].name.as_str()), (Some(ProxyKind::Socks5), 1080, "Мой"));
        assert_eq!((ok[2].kind, ok[2].port, ok[2].name.as_str()), (Some(ProxyKind::Https), 443, "S"));
    }

    #[test]
    fn deduplication() {
        let input = "\
            1.2.3.4:8080:u:p1\n\
            1.2.3.4:8080:u:p2\n\
            http://u:p@1.2.3.4:8080\n\
            http://u:other@1.2.3.4:8080\n\
            socks5://u:p@1.2.3.4:8080\n\
            1.2.3.4:8080:u2:p1\n\
        ";
        let (ok, err) = parse_list(input);
        assert!(err.is_empty());
        // None/u, Http/u, Socks5/u, None/u2 — дубли по kind+address+port+user пропущены.
        assert_eq!(ok.len(), 4);
        assert_eq!(ok[0].pass, "p1");
        assert_eq!(ok[1].kind, Some(ProxyKind::Http));
        assert_eq!(ok[2].kind, Some(ProxyKind::Socks5));
        assert_eq!(ok[3].user, "u2");
    }

    #[test]
    fn password_with_colon_and_at_in_url() {
        let input = "\
            http://alice:p%40ss%3A123@1.2.3.4:3128\n\
            socks5://bob:pa:ss:word@proxy.test:1080\n\
            1.2.3.4:8080:carol:p@ss:with:colons\n\
        ";
        let (ok, err) = parse_list(input);
        assert!(err.is_empty(), "{err:?}");
        assert_eq!(ok.len(), 3);
        assert_eq!(ok[0].user, "alice");
        assert_eq!(ok[0].pass, "p@ss:123");
        assert_eq!(ok[1].user, "bob");
        assert_eq!(ok[1].pass, "pa:ss:word");
        assert_eq!(ok[2].user, "carol");
        assert_eq!(ok[2].pass, "p@ss:with:colons");
    }
}
