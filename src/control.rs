//! Команды из консоли (`shuntway-cli`): разбор слов команды, действие движка, ответ. Ответ — JSON
//! `{"ok", "text", "data"}`: `text` — для человека (на языке Shuntway), `data` — для скриптов (`--json`). Ссылки
//! подписок, ключи и пароли в ответах не показываются.
//!
//! Окно и консоль делают одно и то же (`App`, `engine`); окно после команды обновляется само (`Note::Changed`).

use crate::app::{sub_title, App};
use crate::engine::{self, app};
use crate::model::*;
use crate::subscription::{self, Client, Subscription};
use serde_json::{json, Value};

/// Справка по командам (показывает `shuntway-cli help`).
pub fn help() -> String {
    #[allow(unused_mut)]
    let mut h = help_common().to_string();
    #[cfg(target_os = "linux")]
    h.push_str(t!(
        "\n\nLinux server: shuntway-cli daemon — Shuntway without a window (systemd service);\nshuntway-cli unblock — remove permanent leak protection even if Shuntway is not running.",
        "\n\nСервер Linux: shuntway-cli daemon — Shuntway без окна (служба systemd);\nshuntway-cli unblock — снять постоянную защиту, даже если Shuntway не запущена."
    ));
    h
}

fn help_common() -> &'static str {
    t!(
        "Commands:
  status                      state, mode, VPN exit, ports, subscriptions
  on | off                    turn Shuntway on / off
  mode <ports|apps|all-except|all-vpn> [--via <proxy>]
                              switch mode; with --via also set the VPN exit and turn on
  vpn <proxy>                 use the proxy as the VPN exit (turns on)
  proxies [<group>]           groups and proxies (what to pass to --via)
  add <link>… [--group <g>]   add proxies (vless://, http://, socks5://…) to a group
  ports                       ports and where they lead
  port add <n> <via> [--name <s>] [--listen <ip>]
  port set <n> <via>          change where the port leads
  port rm <n>
  check <group|proxy>         check servers (waits for the result)
  subs                        subscriptions
  sub add <url> [--client happ|incy|shuntway|ua:<User-Agent>] [--hwid <id>]
  sub update [<name>]         update one subscription or all
  update                      update Xray (checked on current settings, rolled back if rejected)
  leak on|off                 permanent leak protection
  startup enable|wait [--mode <mode>]
                              on Shuntway start: turn on at once / wait for `on`
  log [<n>]                   last log lines (Shuntway and Xray)
  export <file> | import <file>
                              settings copy; import checks it with Xray before applying

<proxy>: name, <group>/<name>, <group>/auto (best server of the group) or id.
<via>: the same, or direct.
Add --json for machine-readable output.",
        "Команды:
  status                      состояние, режим, выход VPN, порты, подписки
  on | off                    включить / выключить Shuntway
  mode <ports|apps|all-except|all-vpn> [--via <прокси>]
                              сменить режим; с --via — ещё и выход VPN, и включить
  vpn <прокси>                сделать прокси выходом VPN (включает)
  proxies [<группа>]          группы и прокси (что передавать в --via)
  add <ссылка>… [--group <г>] добавить прокси (vless://, http://, socks5://…) в группу
  ports                       порты и куда ведут
  port add <n> <через> [--name <имя>] [--listen <ip>]
  port set <n> <через>        куда ведёт порт
  port rm <n>
  check <группа|прокси>       проверить серверы (ждёт итога)
  subs                        подписки
  sub add <ссылка> [--client happ|incy|shuntway|ua:<User-Agent>] [--hwid <id>]
  sub update [<название>]     обновить подписку или все
  update                      обновить Xray (проверяется на текущих настройках, при отказе — откат)
  leak on|off                 постоянная защита от утечек
  startup enable|wait [--mode <режим>]
                              при запуске Shuntway: сразу включаться / ждать «on»
  log [<n>]                   последние строки журнала (Shuntway и Xray)
  export <файл> | import <файл>
                              копия настроек; import сначала проверяет её Xray

<прокси>: название, <группа>/<название>, <группа>/auto (лучший сервер группы) или id.
<через>: то же или direct (напрямую).
--json — ответ для скриптов."
    )
}

/// Выполнить команду. `args` — слова после имени программы (без `--json`: формат выбирает консоль).
pub fn handle(args: &[String]) -> Value {
    let r = run(args);
    engine::changed();
    match r {
        Ok((text, data)) => json!({ "ok": true, "text": cli_hints(&text), "data": data }),
        Err(e) => json!({ "ok": false, "text": cli_hints(&e) }),
    }
}

/// Подсказки логики написаны для окна («Настройки → Общие → …»); в консоли — её команды.
pub fn cli_hints(text: &str) -> String {
    const MAP: [(&str, &str); 6] = [
        ("Settings → General → \"Check for updates\"", "shuntway-cli update"),
        ("Настройки → Общие → «Проверить обновления»", "shuntway-cli update"), // i18n: keep
        ("disable: Settings → General", "disable: shuntway-cli leak off"),
        ("снять: Настройки → Общие", "снять: shuntway-cli leak off"), // i18n: keep
        ("right-click a proxy → \"Enable\"", "shuntway-cli vpn <proxy>"),
        ("правый клик по прокси → «Включить»", "shuntway-cli vpn <прокси>"), // i18n: keep
    ];
    MAP.iter().fold(text.to_string(), |t, (gui, cli)| t.replace(gui, cli))
}

type Out = Result<(String, Value), String>;

fn done(text: String) -> Out {
    Ok((text, Value::Null))
}

/// Слова команды: позиционные и `--ключ значение`.
struct Args<'a> {
    pos: Vec<&'a str>,
    opts: Vec<(&'a str, &'a str)>,
}

impl<'a> Args<'a> {
    fn parse(args: &'a [String]) -> Result<Args<'a>, String> {
        let mut pos = Vec::new();
        let mut opts = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if let Some(k) = a.strip_prefix("--") {
                let v = it.next().ok_or_else(|| tf!("--{k}: value missing", "--{k}: нет значения"))?;
                opts.push((k, v.as_str()));
            } else {
                pos.push(a.as_str());
            }
        }
        Ok(Args { pos, opts })
    }

    fn get(&self, i: usize) -> Option<&'a str> {
        self.pos.get(i).copied()
    }

    fn need(&self, i: usize, what: &str) -> Result<&'a str, String> {
        self.get(i).ok_or_else(|| tf!("{what} missing (see: shuntway-cli help)", "не указано: {what} (см. shuntway-cli help)"))
    }

    fn opt(&self, k: &str) -> Option<&'a str> {
        self.opts.iter().find(|(x, _)| *x == k).map(|(_, v)| *v)
    }

    /// Неизвестные ключи — ошибка, а не молчание.
    fn only(&self, keys: &[&str]) -> Result<(), String> {
        match self.opts.iter().find(|(k, _)| !keys.contains(k)) {
            Some((k, _)) => Err(tf!("unknown option --{k}", "неизвестный ключ --{k}")),
            None => Ok(()),
        }
    }
}

fn run(args: &[String]) -> Out {
    let a = Args::parse(args)?;
    let cmd = a.get(0).unwrap_or("status");
    match cmd {
        "help" => done(help()),
        "status" => status(),
        "on" | "off" => {
            a.only(&[])?;
            let r = app().set_enabled(cmd == "on");
            r.map(|m| (m, Value::Null))
        }
        "mode" => {
            a.only(&["via"])?;
            let m = mode_from(a.need(1, t!("mode", "режим"))?)?;
            let mut x = app();
            if m.uses_vpn() && a.opt("via").is_none() && x.s.vpn_tag() == BLOCK {
                return Err(tf!("this mode needs a VPN exit: shuntway-cli mode {} --via <proxy>", "этому режиму нужен выход VPN: shuntway-cli mode {} --via <прокси>", mode_key(m)));
            }
            match a.opt("via") {
                Some(v) => {
                    let id = proxy_id(&x, v)?;
                    x.switch(Some(m), Some(id))
                }
                None => x.set_mode(m),
            }
            .map(|m| (m, Value::Null))
        }
        "vpn" => {
            a.only(&[])?;
            let mut x = app();
            let id = proxy_id(&x, a.need(1, t!("proxy", "прокси"))?)?;
            let r = if x.s.enabled { x.switch(None, Some(id)) } else { x.use_as_vpn(&id) };
            r.map(|m| (m, Value::Null))
        }
        "proxies" => {
            a.only(&[])?;
            proxies(a.get(1))
        }
        "add" => {
            a.only(&["group"])?;
            add_proxies(&a)
        }
        "ports" => {
            a.only(&[])?;
            ports()
        }
        "port" => port(&a),
        "check" => {
            a.only(&[])?;
            check(a.need(1, t!("group or proxy", "группа или прокси"))?)
        }
        "subs" => {
            a.only(&[])?;
            subs()
        }
        "sub" => sub(&a),
        "update" => {
            a.only(&[])?;
            // Только Xray: сама Shuntway обновляется кнопкой в окне (там же — перезапуск).
            let u = engine::check_updates(None).ok_or(t!("update check is already running", "проверка обновлений уже идёт"))?;
            if u.bad { Err(u.text) } else { done(u.text) }
        }
        "leak" => {
            a.only(&[])?;
            let on = match a.need(1, "on|off")? {
                "on" => true,
                "off" => false,
                x => return Err(tf!("leak: on or off, not \"{x}\"", "leak: on или off, а не «{x}»")),
            };
            let r = app().set_firewall(on);
            r.map(|m| (m, Value::Null))
        }
        "startup" => {
            a.only(&["mode"])?;
            let on_start = match a.need(1, "enable|wait")? {
                "enable" => OnStart::Enable,
                "wait" => OnStart::Wait,
                x => return Err(tf!("startup: enable or wait, not \"{x}\"", "startup: enable или wait, а не «{x}»")),
            };
            let mode = a.opt("mode").map(mode_from).transpose()?;
            app().set_start(on_start, mode)?;
            let what = match on_start {
                OnStart::Enable => t!("turn on at once", "сразу включаться"),
                OnStart::Wait => t!("wait for \"on\"", "ждать «on»"),
            };
            let mode = mode.map(|m| tf!(", mode: {}", ", режим: {}", m.title())).unwrap_or_default();
            done(tf!("On start: {what}{mode}", "При запуске: {what}{mode}"))
        }
        "log" => {
            a.only(&[])?;
            let n = a.get(1).map(|n| n.parse::<usize>().map_err(|_| tf!("not a number: {n}", "не число: {n}"))).transpose()?.unwrap_or(50);
            let mut lines = app().log.tail(n);
            lines.reverse();
            Ok((lines.join("\n"), json!(lines)))
        }
        // Файл читает и пишет консоль (с правами пользователя), сюда идёт только содержимое: Shuntway с правами
        // администратора не трогает файлы по чужой просьбе.
        "export" => {
            a.only(&[])?;
            let v = serde_json::to_value(app().s.for_export()).map_err(|e| e.to_string())?;
            Ok((String::new(), v))
        }
        "import" => {
            a.only(&["settings"])?;
            let text = a.opt("settings").ok_or(t!("file missing", "не указан файл"))?;
            let v: Value = serde_json::from_str(text).map_err(|e| tf!("not Shuntway settings: {e}", "не настройки Shuntway: {e}"))?;
            let r = app().import_value(v);
            engine::fetch_new_subscriptions();
            engine::wake();
            r.map(|m| (m, Value::Null))
        }
        x => Err(tf!("unknown command \"{x}\" (see: shuntway-cli help)", "неизвестная команда «{x}» (см. shuntway-cli help)")),
    }
}

// ── Режим и цели

fn mode_key(m: Mode) -> &'static str {
    match m {
        Mode::PortsOnly => "ports",
        Mode::PortsPrograms => "apps",
        Mode::AllExcept => "all-except",
        Mode::AllVpn => "all-vpn",
    }
}

fn mode_from(s: &str) -> Result<Mode, String> {
    Mode::ALL
        .into_iter()
        .find(|m| mode_key(*m) == s)
        .ok_or_else(|| tf!("unknown mode \"{s}\": ports, apps, all-except, all-vpn", "неизвестный режим «{s}»: ports, apps, all-except, all-vpn"))
}

fn group_by<'s>(s: &'s Settings, name: &str) -> Result<&'s Group, String> {
    s.groups
        .iter()
        .find(|g| g.id == name)
        .or_else(|| s.groups.iter().find(|g| g.name.eq_ignore_ascii_case(name.trim())))
        .ok_or_else(|| tf!("no group \"{name}\"", "нет группы «{name}»"))
}

/// Прокси по словам пользователя: id, `<группа>/auto`, `<группа>/<название>` или название (одно на все группы).
fn proxy_id(a: &App, q: &str) -> Result<String, String> {
    let q = q.trim();
    if a.s.proxy(q).is_some() || a.s.auto_group(q).is_some() {
        return Ok(q.to_string());
    }
    let named = |g: &Group, name: &str| -> Vec<String> { g.proxies.iter().filter(|p| !p.gone && p.label().eq_ignore_ascii_case(name)).map(|p| p.id.clone()).collect() };
    let found: Vec<String> = match q.rsplit_once('/') {
        Some((g, name)) if a.s.groups.iter().any(|x| x.name.eq_ignore_ascii_case(g)) => {
            let g = group_by(&a.s, g)?;
            if name.eq_ignore_ascii_case("auto") {
                let id = subscription::auto_id(&g.id);
                return if a.s.auto_group(&id).is_some() {
                    Ok(id)
                } else {
                    Err(tf!("group \"{}\" has no Auto (turn it on in the group settings)", "у группы «{}» нет «Авто» (включается в настройках группы)", g.name))
                };
            }
            named(g, name)
        }
        _ => a.s.groups.iter().flat_map(|g| named(g, q)).collect(),
    };
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(tf!("no proxy \"{q}\" (list: shuntway-cli proxies)", "нет прокси «{q}» (список: shuntway-cli proxies)")),
        _ => Err(tf!("\"{q}\" is in several groups — write <group>/<name>", "«{q}» есть в нескольких группах — пишите <группа>/<название>")),
    }
}

/// «Через»: `direct` или прокси.
fn target_from(a: &App, q: &str) -> Result<Target, String> {
    if q.eq_ignore_ascii_case("direct") {
        return Ok(Target::Direct);
    }
    proxy_id(a, q).map(Target::Proxy)
}

fn target_label(a: &App, t: &Target) -> String {
    match t {
        Target::Direct => t!("direct", "напрямую").into(),
        Target::Proxy(id) => match (a.s.auto_group(id), a.proxy_label(id)) {
            (Some(g), _) => tf!("{}/auto", "{}/auto", g.name),
            (None, Some(l)) => match a.s.group_of(id) {
                Some(g) => format!("{}/{l}", g.name),
                None => l,
            },
            (None, None) => t!("no exit: server removed — choose a new one (block until then)", "нет выхода: сервер убран — выберите новый (до тех пор — блок)").into(),
        },
        Target::Port(n) => tf!("like port {n}", "как порт {n}"),
    }
}

fn target_key(t: &Target) -> Value {
    match t {
        Target::Direct => json!("direct"),
        Target::Proxy(id) => json!(id),
        Target::Port(n) => json!(format!("port:{n}")),
    }
}

// ── Состояние

fn ago(ts: u64) -> String {
    let s = engine::now_secs().saturating_sub(ts);
    match s {
        0..=119 => t!("just now", "только что").into(),
        120..=7199 => tf!("{} min ago", "{} мин назад", s / 60),
        7200..=172_799 => tf!("{} h ago", "{} ч назад", s / 3600),
        _ => tf!("{} days ago", "{} дн. назад", s / 86400),
    }
}

fn status() -> Out {
    let a = app();
    let state = match (a.s.enabled, &a.failure) {
        (false, _) => t!("Off", "Выключено").to_string(),
        (true, Some(e)) => tf!("Error: {e}", "Ошибка: {e}"),
        (true, None) => tf!("On · {}", "Включено · {}", a.s.mode.title()),
    };
    let mut out = vec![format!("Shuntway {} — {state}", crate::selfupdate::VERSION)];
    if !a.s.enabled {
        out.push(tf!("Mode: {}", "Режим: {}", a.s.mode.title()));
    }
    let vpn = a.s.vpn.as_ref().map(|id| target_label(&a, &Target::Proxy(id.clone())));
    if let Some(v) = &vpn {
        out.push(tf!("VPN exit: {v}", "Выход VPN: {v}"));
    }
    if a.s.firewall {
        out.push(t!("Permanent leak protection: on", "Постоянная защита от утечек: включена").into());
    }
    let eco = a.s.eco_on();
    if eco {
        out.push(t!("Economy mode: on (nothing in the background)", "Режим экономии: включён (в фоне ничего)").into());
    }
    let xray = a.s.core_version.clone().unwrap_or_else(|| t!("not downloaded", "не скачан").into());
    out.push(match &a.latest {
        Some(l) if a.s.core_version.as_ref().is_some_and(|c| crate::updater::newer(l, c)) => tf!("Xray {xray} ({l} available)", "Xray {xray} (доступна {l})"),
        _ => format!("Xray {xray}"),
    });
    let startup = match a.s.start.on_start {
        OnStart::Enable => "enable",
        OnStart::Wait => "wait",
    };
    out.push(match a.s.start.on_start {
        OnStart::Enable => t!("On start: turn on at once", "При запуске: сразу включаться").into(),
        OnStart::Wait => t!("On start: wait for \"on\"", "При запуске: ждать «on»").to_string(),
    });
    let (ports_text, ports_data) = ports_of(&a);
    if !a.s.ports.is_empty() {
        out.push(t!("Ports:", "Порты:").into());
        out.push(ports_text);
    }
    let (subs_text, subs_data) = subs_of(&a);
    if !a.s.subs.is_empty() {
        out.push(t!("Subscriptions:", "Подписки:").into());
        out.push(subs_text);
    }
    let data = json!({
        "version": crate::selfupdate::VERSION,
        "enabled": a.s.enabled,
        "mode": mode_key(a.s.mode),
        "error": a.failure,
        "vpn": a.s.vpn.as_ref().map(|id| json!({ "id": id, "label": vpn })),
        "leak_protection": a.s.firewall,
        "economy": eco,
        "xray": { "version": a.s.core_version, "latest": a.latest },
        "startup": startup,
        "ports": ports_data,
        "subscriptions": subs_data,
    });
    Ok((out.join("\n"), data))
}

fn ports_of(a: &App) -> (String, Value) {
    let mut lines = Vec::new();
    let mut data = Vec::new();
    for p in &a.s.ports {
        let via = target_label(a, &p.target);
        let name = if p.name.is_empty() { String::new() } else { format!(" ({})", p.name) };
        let busy = a.busy.get(&p.port).map(|who| tf!(" — busy: {who}", " — занят: {who}")).unwrap_or_default();
        lines.push(format!("  {}:{}{name} → {via}{busy}", p.listen, p.port));
        data.push(json!({ "port": p.port, "listen": p.listen, "name": p.name, "via": target_key(&p.target), "via_label": via, "busy": a.busy.get(&p.port) }));
    }
    (lines.join("\n"), Value::Array(data))
}

fn ports() -> Out {
    let a = app();
    if a.s.ports.is_empty() {
        return Ok((t!("No ports", "Портов нет").into(), json!([])));
    }
    Ok(ports_of(&a))
}

fn subs_of(a: &App) -> (String, Value) {
    let mut lines = Vec::new();
    let mut data = Vec::new();
    for x in &a.s.subs {
        let mut parts = vec![sub_title(x)];
        parts.push(if x.updated > 0 { tf!("updated {}", "обновлена {}", ago(x.updated)) } else { t!("never updated", "не обновлялась").into() });
        if x.info.expire > 0 {
            let days = x.info.expire.saturating_sub(engine::now_secs()) / 86400;
            parts.push(tf!("expires in {days} days", "до конца {days} дн."));
        }
        if !x.error.is_empty() {
            parts.push(tf!("error: {}", "ошибка: {}", x.error));
        }
        lines.push(format!("  {}", parts.join(" · ")));
        // Ссылка — секрет: в ответе её нет.
        data.push(json!({ "id": x.id, "name": sub_title(x), "updated": x.updated, "expire": x.info.expire, "error": x.error }));
    }
    (lines.join("\n"), Value::Array(data))
}

fn subs() -> Out {
    let a = app();
    if a.s.subs.is_empty() {
        return Ok((t!("No subscriptions", "Подписок нет").into(), json!([])));
    }
    Ok(subs_of(&a))
}

fn proxies(group: Option<&str>) -> Out {
    let a = app();
    let busy = engine::busy();
    let groups: Vec<&Group> = match group {
        Some(g) => vec![group_by(&a.s, g)?],
        None => a.s.groups.iter().collect(),
    };
    let mut lines = Vec::new();
    let mut data = Vec::new();
    for g in groups {
        lines.push(format!("{}:", g.name));
        let auto = subscription::auto_id(&g.id);
        if a.s.auto_group(&auto).is_some() {
            let pick = g.auto_pick().map(|p| p.label()).unwrap_or_else(|| t!("not chosen yet", "ещё не выбран").into());
            lines.push(tf!("  auto → {pick}", "  auto → {pick}"));
        }
        let mut items = Vec::new();
        for p in g.proxies.iter().filter(|p| !p.gone) {
            let state = if busy.checking.contains(&p.id) {
                t!("checking…", "проверяется…").to_string()
            } else {
                match &p.check {
                    Some(c) if c.ok => tf!("{} ms {}", "{} мс {}", c.ms, c.country),
                    Some(_) => t!("not responding", "не отвечает").into(),
                    None => t!("not checked", "не проверен").into(),
                }
            };
            lines.push(format!("  {} · {} · {}", p.label(), p.kind.type_name(), state.trim_end()));
            items.push(json!({ "id": p.id, "name": p.label(), "type": p.kind.type_name(), "ok": p.check.as_ref().map(|c| c.ok), "ms": p.check.as_ref().map(|c| c.ms) }));
        }
        data.push(json!({ "id": g.id, "name": g.name, "auto": a.s.auto_group(&auto).is_some().then_some(auto), "proxies": items }));
    }
    if lines.is_empty() {
        return Ok((t!("No proxies", "Прокси нет").into(), json!([])));
    }
    Ok((lines.join("\n"), Value::Array(data)))
}

// ── Действия

fn add_proxies(a: &Args) -> Out {
    let links: Vec<&str> = a.pos[1..].to_vec();
    if links.is_empty() {
        return Err(t!("no links (see: shuntway-cli help)", "нет ссылок (см. shuntway-cli help)").into());
    }
    let mut x = app();
    // Без --group — в первую свою группу (обычно «Мои VPN»), как «+ Добавить прокси» в окне; своих нет — «Прокси».
    let first_own = x.s.groups.iter().find(|g| g.sub.is_empty()).map(|g| g.name.clone());
    let name_owned = a.opt("group").map(str::to_string).or(first_own).unwrap_or_else(|| t!("Proxies", "Прокси").into());
    let name = name_owned.as_str();
    let gid = match group_by(&x.s, name) {
        Ok(g) => g.id.clone(),
        Err(_) => {
            x.add_group(name)?;
            group_by(&x.s, name)?.id.clone()
        }
    };
    if !x.s.groups.iter().any(|g| g.id == gid && g.sub.is_empty()) {
        return Err(t!("subscription groups are filled by the subscription", "группы подписки заполняет сама подписка").into());
    }
    let (n, updated, errs) = x.paste_list(&gid, &links.join("\n"), None)?;
    for e in &errs {
        x.log.push(tf!("paste: {e}", "вставка: {e}"));
    }
    let mut text = tf!("Proxies added: {n}", "Добавлено прокси: {n}");
    if updated > 0 {
        text.push_str(&tf!(", password updated: {updated}", ", обновлён пароль: {updated}"));
    }
    if !errs.is_empty() {
        text.push('\n');
        text.push_str(&errs.join("\n"));
        if n == 0 && updated == 0 {
            return Err(text);
        }
    }
    done(text)
}

fn port(a: &Args) -> Out {
    let sub = a.need(1, "add|set|rm")?;
    let num = |i: usize| -> Result<u16, String> {
        let s = a.need(i, t!("port", "порт"))?;
        s.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| tf!("not a port number: {s}", "не номер порта: {s}"))
    };
    match sub {
        "add" => {
            a.only(&["name", "listen"])?;
            let n = num(2)?;
            let mut x = app();
            let t = target_from(&x, a.need(3, t!("where to (proxy or direct)", "куда (прокси или direct)"))?)?;
            let r = x.add_port(a.opt("listen").unwrap_or("127.0.0.1"), n, a.opt("name").unwrap_or(""), t);
            drop(x);
            engine::wake();
            r.map(|m| (tf!("Port added: {m}", "Порт добавлен: {m}"), Value::Null))
        }
        "set" => {
            a.only(&[])?;
            let n = num(2)?;
            let mut x = app();
            let t = target_from(&x, a.need(3, t!("where to (proxy or direct)", "куда (прокси или direct)"))?)?;
            let p = x.s.port(n).cloned().ok_or(t!("port not found", "порт не найден"))?;
            let label = target_label(&x, &t);
            x.update_port(n, &p.listen, n, &p.name, t)?;
            drop(x);
            engine::wake();
            done(tf!("Port {n} → {label}", "Порт {n} → {label}"))
        }
        "rm" => {
            a.only(&[])?;
            let n = num(2)?;
            let r = app().remove_port(n);
            engine::wake();
            r.map(|m| (m, Value::Null))
        }
        x => Err(tf!("port: add, set or rm, not \"{x}\"", "port: add, set или rm, а не «{x}»")),
    }
}

fn check(q: &str) -> Out {
    let (group, proxy) = {
        let a = app();
        match group_by(&a.s, q) {
            Ok(g) => (Some(g.id.clone()), None),
            Err(_) => (None, Some(proxy_id(&a, q)?)),
        }
    };
    if let Some(gid) = group {
        return engine::check_group(&gid, false, true).map(done).unwrap_or_else(|| Err(t!("the group is being checked already or is empty", "группа уже проверяется или пуста").into()));
    }
    let id = proxy.unwrap_or_default();
    if id.starts_with(subscription::AUTO_PREFIX) {
        return Err(t!("Auto is checked as a group: shuntway-cli check <group>", "«Авто» проверяется группой: shuntway-cli check <группа>").into());
    }
    match engine::check_proxy(&id) {
        Some(e) => Err(e),
        None => {
            let a = app();
            let c = a.s.proxy(&id).and_then(|p| p.check.clone());
            match c {
                Some(c) if c.ok => done(tf!("Responds: {} ms, exit {} {}", "Отвечает: {} мс, выход {} {}", c.ms, c.exit_ip, c.country)),
                _ => Err(a.check_errors.get(&id).cloned().unwrap_or_else(|| t!("not responding", "не отвечает").into())),
            }
        }
    }
}

fn sub(a: &Args) -> Out {
    match a.need(1, "add|update")? {
        "add" => {
            a.only(&["client", "hwid"])?;
            let url = a.need(2, t!("subscription link", "ссылка подписки"))?.trim().to_string();
            let (client, user_agent) = match a.opt("client").unwrap_or("happ") {
                "happ" => (Client::Happ, String::new()),
                "incy" => (Client::Incy, String::new()),
                "shuntway" => (Client::Shuntway, String::new()),
                c => match c.strip_prefix("ua:") {
                    Some(ua) if !ua.trim().is_empty() => (Client::Custom, ua.trim().to_string()),
                    _ => return Err(tf!("--client: happ, incy, shuntway or ua:<User-Agent>, not \"{c}\"", "--client: happ, incy, shuntway или ua:<User-Agent>, а не «{c}»")),
                },
            };
            if app().s.subs.iter().any(|x| x.url.trim() == url) {
                return Err(t!("this subscription is already added", "эта подписка уже добавлена").into());
            }
            let sub = Subscription { url, client, user_agent, hwid: a.opt("hwid").unwrap_or("").trim().to_string(), ..Default::default() };
            // Скачивание — без блокировки (сеть); добавление — одним действием.
            let fetched = subscription::fetch(&sub)?;
            let r = app().add_subscription(sub, &fetched, engine::now_secs());
            engine::wake();
            r.map(|m| (m, Value::Null))
        }
        "update" => {
            a.only(&[])?;
            let ids: Vec<String> = {
                let x = app();
                match a.get(2) {
                    Some(q) => vec![x
                        .s
                        .subs
                        .iter()
                        .find(|s| s.id == q || sub_title(s).eq_ignore_ascii_case(q))
                        .map(|s| s.id.clone())
                        .ok_or_else(|| tf!("no subscription \"{q}\"", "нет подписки «{q}»"))?],
                    None => x.s.subs.iter().map(|s| s.id.clone()).collect(),
                }
            };
            if ids.is_empty() {
                return Err(t!("No subscriptions", "Подписок нет").into());
            }
            let mut lines = Vec::new();
            let mut bad = false;
            for id in ids {
                let name = app().subscription(&id).map(|s| sub_title(&s)).unwrap_or_default();
                match engine::update_subscription(&id, true) {
                    Some(Ok(m)) => lines.push(format!("{name}: {m}")),
                    Some(Err(e)) => {
                        bad = true;
                        lines.push(format!("{name}: {e}"));
                    }
                    None => lines.push(tf!("{name}: already updating", "{name}: уже обновляется")),
                }
            }
            if bad { Err(lines.join("\n")) } else { done(lines.join("\n")) }
        }
        x => Err(tf!("sub: add or update, not \"{x}\"", "sub: add или update, а не «{x}»")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_split() {
        let v: Vec<String> = ["port", "add", "8119", "NL/auto", "--name", "work"].iter().map(|s| s.to_string()).collect();
        let a = Args::parse(&v).unwrap();
        assert_eq!(a.pos, ["port", "add", "8119", "NL/auto"]);
        assert_eq!(a.opt("name"), Some("work"));
        assert!(a.only(&["name"]).is_ok());
        assert!(a.only(&[]).is_err());
        let bad: Vec<String> = vec!["mode".into(), "--via".into()];
        assert!(Args::parse(&bad).is_err());
    }

    #[test]
    fn hints_for_console() {
        assert_eq!(cli_hints("Выключено. Постоянная защита включена — интернета нет (снять: Настройки → Общие)"), "Выключено. Постоянная защита включена — интернета нет (снять: shuntway-cli leak off)");
        assert_eq!(cli_hints("Xray is not installed — Settings → General → \"Check for updates\""), "Xray is not installed — shuntway-cli update");
    }

    #[test]
    fn modes_round_trip() {
        for m in Mode::ALL {
            assert_eq!(mode_from(mode_key(m)).unwrap(), m);
        }
        assert!(mode_from("vpn").is_err());
    }
}
