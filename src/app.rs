//! Состояние приложения и действия: настройки, включение и режимы, Xray, группы, прокси, порты, программы,
//! сайты, копия настроек. Окно и консоль только вызывают эти функции; само по себе (по расписанию) — `engine.rs`.

use crate::core::{self, Core, Log};
use crate::model::*;
use crate::xrayconf::{self, Caps};
use crate::subscription::{self, Fetched, Subscription};
use crate::{firewall, import, links, paths, sys, updater};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct App {
    /// DNS Shuntway для перехвата (`dns.rs`): работает, пока нужен (`Settings::needs_dns`).
    dns: Option<crate::dns::Server>,
    dns_plan: std::sync::Arc<std::sync::RwLock<crate::dns::Plan>>,
    /// Что делать с адресами сайта из списка (окно ставит: взять App и `add_site_ips`). Вызывается из потока DNS.
    pub on_site: Option<crate::dns::OnSite>,
    pub s: Settings,
    pub core: Core,
    pub log: Log,
    pub caps: Caps,
    /// Последняя проверка обновлений (кнопкой): последняя версия Xray.
    pub latest: Option<String>,
    /// Порты, которые не открылись: порт → кем занят.
    pub busy: BTreeMap<u16, String>,
    /// Ошибки последних проверок прокси: id → причина.
    pub check_errors: BTreeMap<String, String>,
    /// «Включено», а Xray не работает (не запустился или упал): причина. Окно и трей показывают «Ошибка».
    pub failure: Option<String>,
    /// Когда было последнее автоматическое восстановление после падения (не чаще раза в минуту).
    last_recover: Option<std::time::Instant>,
    /// «Авто» ушёл с сервера, который не ответил или пропал: соединения через него висят (Xray сам их не
    /// закрывает) — нужен перезапуск Xray (`restart_if_due`; один на проход проверок, сколько бы «Авто» ни ушло).
    restart_due: bool,
    /// Под какие пути программ последний раз ставилась защита — не пересобирать без нужды.
    fw_apps: Vec<String>,
    /// Временная защита, которая стоит сейчас (`firewall::guard_for`), под какие пути программ и с блоком
    /// шифрованного DNS или без.
    guard: (firewall::Guard, Vec<String>, bool),
    /// Маршруты сайтов в адаптер перехвата, которые стоят сейчас (`Settings::routes_only`).
    routes: std::collections::BTreeSet<(std::net::IpAddr, u8)>,
    /// Конфиг, который сейчас работает в Xray (после запуска или последнего применения на лету). Изменения
    /// применяются разницей (`Core::apply_live`); перезапуск — только если поменялись перехват или DNS.
    live: Option<serde_json::Value>,
    settings_path: PathBuf,
}

impl App {
    pub fn load() -> App {
        // Язык — до чтения настроек: сообщения при загрузке и группа первого запуска — на языке Windows.
        crate::i18n::set(Language::Auto);
        let log = Log::default();
        let settings_path = paths::settings_file();
        let s = match std::fs::read(&settings_path) {
            Ok(b) => {
                let parsed = serde_json::from_slice::<serde_json::Value>(&b).map_err(|e| e.to_string()).and_then(Settings::from_json);
                match parsed {
                    Ok(s) => {
                        if serde_json::from_slice::<serde_json::Value>(&b).map(|v| v.get("exits").is_some()).unwrap_or(false) {
                            // Старый формат: одноразовая копия перед первой перезаписью.
                            let bak = paths::settings_dir().join("settings.v1.bak.json");
                            if !bak.exists() {
                                let _ = std::fs::copy(&settings_path, &bak);
                            }
                            log.push(t!(
                                "settings migrated to new format (backup: settings.v1.bak.json)",
                                "настройки перенесены в новый формат (копия старых: settings.v1.bak.json)",
                            ));
                        }
                        s
                    }
                    Err(e) => {
                        let _ = std::fs::copy(&settings_path, paths::settings_dir().join("settings.broken.json"));
                        log.push(tf!(
                            "failed to read settings ({e}) — started fresh, backup: settings.broken.json",
                            "настройки не прочитались ({e}) — начаты заново, копия: settings.broken.json",
                        ));
                        Settings::first_run()
                    }
                }
            }
            Err(_) => Settings::first_run(),
        };
        crate::i18n::set(s.language);
        let mut app = App {
            s,
            core: Core::new(log.clone()),
            log,
            caps: Caps::default(),
            latest: None,
            busy: BTreeMap::new(),
            check_errors: BTreeMap::new(),
            failure: None,
            last_recover: None,
            restart_due: false,
            fw_apps: Vec::new(),
            guard: Default::default(),
            routes: Default::default(),
            live: None,
            dns: None,
            dns_plan: Default::default(),
            on_site: None,
            settings_path,
        };
        // Режим при запуске.
        if let Some(m) = app.s.start.mode {
            app.s.mode = m;
        }
        app.s.enabled = match app.s.start.on_start {
            OnStart::Enable => true,
            OnStart::Wait => false,
        } || std::env::args().any(|a| a == "--enable");
        app
    }

    pub fn save(&self) -> Result<(), String> {
        core::write_json(&self.settings_path, &serde_json::to_value(&self.s).unwrap())
    }

    pub fn exe(&self) -> Option<PathBuf> {
        self.s.core_version.as_ref().map(|v| paths::core_exe(v)).filter(|p| p.is_file())
    }

    /// Xray есть: своя копия (последняя установленная). Скачивается при первом запуске и кнопкой «Проверить обновления».
    pub fn ensure_core(&mut self) -> Result<PathBuf, String> {
        if let Some(exe) = self.exe() {
            return Ok(exe);
        }
        if let Some(v) = updater::installed().first().cloned() {
            self.s.core_version = Some(v);
            self.save()?;
            return self.exe().ok_or(t!("Xray is not downloaded", "Xray не скачан").into());
        }
        Err(t!(
            "Xray is not installed — Settings → General → \"Check for updates\"",
            "Xray не установлен — Настройки → Общие → «Проверить обновления»",
        )
        .into())
    }

    /// IPv6 в системе (чтение реестра, без запуска процессов).
    pub fn detect_caps(&mut self) {
        // IPv6 у перехвата — только если он реально есть (а не просто включён в Windows): иначе программы пойдут по
        // IPv6, которого у провайдера нет, — и не откроется ничего.
        self.caps.ipv6 = sys::ipv6_enabled() && sys::ipv6_internet();
    }

    /// Входы проверки «Авто» (`Settings::probe_ports`): у каждого где-то выбранного «Авто» — свой порт на 127.0.0.1
    /// (выдаёт система, держится, пока «Авто» выбран). Через него проверяется текущий сервер при смене сети.
    fn prepare_probes(&mut self) {
        if cfg!(test) {
            self.s.probe_ports.clear();
            return;
        }
        let used: Vec<String> = self.s.used_autos().iter().map(|g| g.id.clone()).collect();
        self.s.probe_ports.retain(|gid, _| used.contains(gid));
        for gid in used {
            if let std::collections::btree_map::Entry::Vacant(e) = self.s.probe_ports.entry(gid) {
                if let Ok(port) = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()) {
                    e.insert(port);
                }
            }
        }
    }

    /// DNS Shuntway: нужен — запустить (если ещё нет), выдать входы к выходам, обновить план; не нужен — остановить.
    fn prepare_dns(&mut self) -> Result<(), String> {
        if cfg!(test) || !self.s.needs_dns() {
            self.dns = None;
            self.s.dns_port = 0;
            self.s.dns_up.clear();
            return Ok(());
        }
        if self.dns.is_none() {
            let on: crate::dns::OnSite = match &self.on_site {
                Some(f) => f.clone(),
                None => std::sync::Arc::new(|_: &str, _: Vec<std::net::IpAddr>| {}),
            };
            self.dns = Some(crate::dns::start(self.dns_plan.clone(), on)?);
        }
        self.s.dns_port = self.dns.as_ref().map(|d| d.port).unwrap_or(0);
        let exits = self.s.dns_exits();
        self.s.dns_up.retain(|id, _| exits.contains(id));
        for id in exits {
            if let std::collections::btree_map::Entry::Vacant(e) = self.s.dns_up.entry(id) {
                let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).map_err(|e| e.to_string())?;
                e.insert(port);
            }
        }
        let s = &self.s;
        let route = |tag: String| -> crate::dns::Route {
            match (s.proxy(&tag), s.dns_up.get(&tag)) {
                (Some(p), Some(port)) => crate::dns::Route::Exit { id: tag.clone(), port: *port, ipv6: p.check.as_ref().and_then(|c| c.ipv6).unwrap_or(false) },
                _ => crate::dns::Route::Direct,
            }
        };
        // Все домены сайта (основной и дополнительные) — к его основному: адреса копятся у сайта (`add_site_ips`).
        let mut sites = Vec::new();
        if s.mode.uses_rules() {
            for x in &s.sites {
                let r = route(s.out_tag(&x.target));
                for a in x.all().filter_map(|t| parse_address(t)) {
                    if let Address::Domain(d) = a {
                        sites.push((d, x.domain.to_ascii_lowercase(), r.clone()));
                    }
                }
            }
        }
        let mut direct: Vec<String> = s.proxies().map(|p| p.kind.host().trim().to_ascii_lowercase()).filter(|h| !h.is_empty() && h.parse::<std::net::IpAddr>().is_err()).collect();
        direct.sort();
        direct.dedup();
        let plan = crate::dns::Plan {
            sites,
            direct,
            default: Some(if s.mode.uses_vpn() { route(s.vpn_tag()) } else { crate::dns::Route::Direct }),
            servers: sys::dns_servers(),
            block_bypass: s.block_dns_bypass,
        };
        if let Ok(mut p) = self.dns_plan.write() {
            *p = plan;
        }
        Ok(())
    }

    /// Адреса сайта из ответа DNS Shuntway (вызывается из потока DNS до ответа программе): новые — в правило на лету
    /// (≈80 мс), без проверки `run -test` и без записи настроек (адреса — только время работы).
    pub fn add_site_ips(&mut self, domain: &str, ips: Vec<std::net::IpAddr>) {
        let set = self.s.site_ips.entry(domain.to_ascii_lowercase()).or_default();
        let new: Vec<String> = ips.iter().map(|i| i.to_string()).filter(|i| !set.contains(i)).collect();
        if new.is_empty() {
            return;
        }
        set.extend(new.iter().cloned());
        // Не разрастаться: у CDN адреса меняются — держим не больше 256 на сайт; убираем прежние, не только что
        // пришедшие (иначе программа получила бы адрес без правила).
        while set.len() > 256 {
            let Some(old) = set.iter().find(|x| !new.contains(x)).cloned() else { break };
            set.remove(&old);
        }
        // Только правила (план DNS и серверы Windows не менялись).
        if self.s.enabled {
            if let Err(e) = self.apply_config(false) {
                self.log.push(tf!("site addresses not applied: {e}", "адреса сайта не применились: {e}"));
            }
        }
        self.sync_routes();
    }

    /// Конфиг без того, что меняется на лету (порты, выходы, правила): совпал у работающего и нового — хватает
    /// применения разницы, иначе (перехват, DNS, служебный порт) — перезапуск.
    fn fixed_part(c: &serde_json::Value) -> serde_json::Value {
        let mut c = c.clone();
        if let Some(ins) = c.get_mut("inbounds").and_then(|v| v.as_array_mut()) {
            ins.retain(|i| !i["tag"].as_str().is_some_and(|t| t.starts_with("port-") || t.starts_with("dns-up-") || t.starts_with("launch-") || t.starts_with("probe-")));
        }
        if let Some(o) = c.as_object_mut() {
            o.remove("outbounds");
        }
        if let Some(r) = c.get_mut("routing").and_then(|v| v.as_object_mut()) {
            r.remove("rules");
        }
        c
    }

    fn busy_list(&self) -> Vec<u16> {
        self.busy.keys().copied().collect()
    }

    /// Запуск (или перезапуск) Xray: старый останавливается, порты проверяются, занятые пропускаются.
    pub fn start(&mut self) -> Result<(), String> {
        #[cfg(all(target_os = "linux", not(test)))]
        linux_limits(&self.s)?;
        self.restart(true)
    }

    /// `precheck = false` — настройки уже проверены (`commit`): второй `run -test` не нужен.
    /// Итог запомнен в `failure`: «Включено», а Xray не работает — ошибка (кнопка остаётся «Включено»,
    /// повторное нажатие запускает снова).
    fn restart(&mut self, precheck: bool) -> Result<(), String> {
        // Адаптер перехвата создаётся заново — прежних маршрутов на нём нет.
        self.routes.clear();
        let r = self.restart_inner(precheck);
        let r = r.and(self.sync_guard());
        self.sync_routes();
        self.failure = if self.s.enabled && !cfg!(test) && !self.core.running() {
            Some(r.as_ref().err().cloned().unwrap_or_else(|| t!("Xray is not running", "Xray не запущен").into()))
        } else {
            None
        };
        r
    }

    fn restart_inner(&mut self, precheck: bool) -> Result<(), String> {
        if !self.s.enabled {
            self.core.stop();
            self.busy.clear();
            self.dns = None;
            return Ok(());
        }
        if cfg!(test) {
            // Тесты никогда не запускают Xray (перехват пустил бы весь трафик ноутбука).
            return Ok(());
        }
        let exe = self.ensure_core()?;
        // Linux, окно: для перехвата — та же версия Xray, но с правами на сеть, из системной папки (её ставит
        // системный помощник из официального выпуска: пользователь не может её подменить).
        #[cfg(target_os = "linux")]
        let exe = if self.s.needs_tun() && !sys::is_root() {
            let version = self.s.core_version.clone().ok_or(t!("Xray version is unknown — Settings → General → \"Check for updates\"", "версия Xray неизвестна — Настройки → Общие → «Проверить обновления»"))?;
            crate::helper::xray(&version)?
        } else {
            exe
        };
        // Защита — состояние Windows (её могли снять `--unblock` или вручную): сверка перед запуском, без опроса.
        self.sync_firewall();
        if self.s.firewall {
            // Путь Xray мог смениться (обновление, откат) — разрешение пересобирается под него до запуска.
            // Не вышло — не запускаем: новый Xray остался бы без сети при зелёном «Включено».
            let apps = self.firewall_apps(&exe);
            if apps != self.fw_apps {
                firewall::enable(&apps).map_err(|e| tf!("permanent protection: failed to allow Xray — {e}", "постоянная защита: разрешение для Xray не поставилось — {e}"))?;
                self.fw_apps = apps;
            }
        }
        // Проверка до остановки: не прошла — работающий Xray не трогаем. Занятые порты узнаются только после
        // остановки, но конфиг без части входов тоже верен — проверки с прежним списком хватает.
        if precheck {
            self.check(&self.s.clone())?;
        }
        self.core.stop();
        self.busy.clear();
        for p in &self.s.ports {
            if let Some(owner) = crate::check::port_busy(&p.listen, p.port) {
                self.log.push(tf!("port {} not opened: in use — {owner}", "порт {} не открыт: занят — {owner}", p.port));
                self.busy.insert(p.port, owner);
            }
        }
        for (p, n) in self.s.launch_ports().map(|(p, n)| (p.name.clone(), n)).collect::<Vec<_>>() {
            if let Some(owner) = crate::check::port_busy("127.0.0.1", n) {
                self.log.push(tf!("port {n} of \"{p}\" not opened: in use — {owner}", "порт {n} программы «{p}» не открыт: занят — {owner}"));
                self.busy.insert(n, owner);
            }
        }
        if crate::check::port_busy("127.0.0.1", self.s.api_port).is_some() {
            // Служебный порт занят (например, зарезервирован WSL) — берём любой свободный.
            // Номер от Windows не должен совпасть с портом пользователя (тот сейчас может быть свободен).
            let free = (0..20).find_map(|_| {
                let l = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
                let n = l.local_addr().ok()?.port();
                (self.s.port(n).is_none()).then_some(n)
            });
            if let Some(n) = free {
                self.log.push(tf!("service port {} busy — using {n}", "служебный порт {} занят — беру {n}", self.s.api_port));
                self.s.api_port = n;
                self.save()?;
            }
        }
        let busy = self.busy_list();
        self.live = None;
        // Сеть могла смениться (другой Wi-Fi, кабель, пробуждение) — IPv6 и DNS-серверы смотрим перед каждым запуском.
        self.detect_caps();
        self.prepare_dns()?;
        self.prepare_probes();
        // Linux: метка на соединениях Xray — только если он может её ставить (root или права на сеть).
        #[cfg(target_os = "linux")]
        sys::set_xray_marks(sys::net_rights(&exe));
        self.core.start(&exe, &self.s, self.caps, &busy)?;
        self.live = Some(xrayconf::full_config(&self.s, self.caps, &busy));
        Ok(())
    }

    /// Xray завершился сам (конец его вывода, `Core::on_exit`). Не наш запуск или остановлен нами — ничего.
    /// Иначе — один перезапуск; упал снова раньше чем через минуту — «Ошибка», ждём пользователя.
    /// Возвращает сообщение для окна.
    pub fn on_core_exit(&mut self, run_id: u64, reason: String) -> Option<(String, bool)> {
        if !self.core.is_current(run_id) {
            return None;
        }
        self.core.forget();
        self.routes.clear();
        self.log.push(tf!("Xray stopped unexpectedly: {reason}", "Xray остановился сам: {reason}"));
        // Блок DNS без перехвата оставил бы без DNS всё; полная защита остаётся — для этого она и есть.
        let _ = self.sync_guard();
        if !self.s.enabled {
            return None;
        }
        let recent = self.last_recover.map(|t| t.elapsed() < std::time::Duration::from_secs(60)).unwrap_or(false);
        if recent {
            self.failure = Some(tf!("Xray stopped again: {reason}", "Xray снова остановился: {reason}"));
            self.log.push(t!(
                "second crash within a minute — not restarting, click On",
                "второе падение за минуту — не перезапускаю, нажмите «Включено»",
            ));
            return Some((
                tf!(
                    "Xray stopped again — click \"Error — start\" in the window or \"Start again\" in tray. {reason}",
                    "Xray снова остановился — «Ошибка — запустить» в окне или «Запустить снова» в трее. {reason}",
                ),
                true,
            ));
        }
        self.last_recover = Some(std::time::Instant::now());
        self.log.push(t!("restarting Xray", "перезапускаю Xray"));
        match self.restart(true) {
            Ok(()) => Some((t!("Xray stopped and restarted", "Xray остановился и перезапущен").into(), true)),
            Err(e) => Some((tf!("Xray stopped and did not restart: {e}", "Xray остановился и не перезапустился: {e}"), true)),
        }
    }

    /// После любой правки: сохранить и применить — правила на лету, а если поменялись входы/выходы — перезапуск.
    pub fn apply(&mut self) -> Result<(), String> {
        self.apply_with(true)
    }

    fn apply_with(&mut self, precheck: bool) -> Result<(), String> {
        // Не сохранилось — всё равно применяем: иначе окно показало бы одно, а Xray делал другое.
        let saved = self.save().map_err(|e| tf!("failed to save settings: {e}", "настройки не сохранились: {e}"));
        let r = self.apply_now(precheck);
        // Режим или сайты могли смениться на лету, без перезапуска, — временная защита и маршруты под новое состояние.
        let g = self.sync_guard();
        self.sync_routes();
        r.and(g).and(saved)
    }

    fn apply_now(&mut self, precheck: bool) -> Result<(), String> {
        if !self.s.enabled {
            self.core.stop();
            self.failure = None;
            self.dns = None;
            return Ok(());
        }
        self.prepare_dns()?;
        self.prepare_probes();
        self.apply_config(precheck)
    }

    /// Применить конфиг (на лету, а если поменялось неизменяемое — перезапуск), не трогая DNS Shuntway.
    fn apply_config(&mut self, precheck: bool) -> Result<(), String> {
        let Some(cur) = self.live.clone().filter(|_| self.core.running()) else {
            return self.restart(precheck);
        };
        // Новые порты: занятость проверяется до открытия (на лету занятый порт Xray просто не откроет).
        let open: Vec<String> = cur["inbounds"].as_array().into_iter().flatten().filter_map(|i| i["tag"].as_str().map(String::from)).collect();
        self.busy.retain(|n, _| self.s.port(*n).is_some() || self.s.launch_ports().any(|(_, x)| x == *n));
        for p in self.s.ports.clone() {
            if !open.contains(&xrayconf::port_tag(&p)) && !self.busy.contains_key(&p.port) {
                if let Some(owner) = crate::check::port_busy(&p.listen, p.port) {
                    self.log.push(tf!("port {} not opened: in use — {owner}", "порт {} не открыт: занят — {owner}", p.port));
                    self.busy.insert(p.port, owner);
                }
            }
        }
        for (name, n) in self.s.launch_ports().map(|(p, n)| (p.name.clone(), n)).collect::<Vec<_>>() {
            if !open.contains(&xrayconf::launch_tag(n)) && !self.busy.contains_key(&n) {
                if let Some(owner) = crate::check::port_busy("127.0.0.1", n) {
                    self.log.push(tf!("port {n} of \"{name}\" not opened: in use — {owner}", "порт {n} программы «{name}» не открыт: занят — {owner}"));
                    self.busy.insert(n, owner);
                }
            }
        }
        let next = xrayconf::full_config(&self.s, self.caps, &self.busy_list());
        if next == cur {
            return Ok(());
        }
        if Self::fixed_part(&next) != Self::fixed_part(&cur) {
            return self.restart(precheck);
        }
        match self.core.apply_live(self.s.api_port, &cur, &next) {
            Ok(()) => {
                self.live = Some(next);
                Ok(())
            }
            Err(e) => {
                self.log.push(tf!("{e} — restarting", "{e} — перезапуск"));
                self.restart(precheck)
            }
        }
    }

    /// Проверка настроек текущим Xray (`run -test`), без запуска.
    pub fn check(&self, next: &Settings) -> Result<(), String> {
        let Some(exe) = self.exe() else { return Ok(()) };
        let f = paths::run_dir().join("check.json");
        // Со всеми портами, без учёта занятых: при запуске часть может освободиться и попасть в конфиг.
        // Конфиг без части входов тоже верен — проверки полного хватает.
        core::write_json(&f, &xrayconf::full_config(next, self.caps, &[]))?;
        let r = core::test_config(&exe, &f);
        let _ = std::fs::remove_file(&f);
        r
    }

    /// Применить новые настройки целиком: Xray проверил — сохраняем и применяем; нет — ничего не меняется.
    fn commit(&mut self, mut next: Settings) -> Result<(), String> {
        next.eco_forget_if_broken();
        next.drop_unused_gone();
        #[cfg(all(target_os = "linux", not(test)))]
        linux_limits(&next)?;
        // Включаемся — Xray нужен сразу (своя копия или из папки пользователя), чтобы проверить до сохранения.
        if next.enabled && !cfg!(test) {
            self.ensure_core()?;
        }
        // Проверяем и при «Выключено», если Xray есть: непроверенное не сохраняется. Для Xray ничего не меняется
        // (настройки «Авто» нигде не выбранной группы, названия и т. п.) — проверять нечего.
        let busy = self.busy_list();
        let same = xrayconf::full_config(&next, self.caps, &busy) == xrayconf::full_config(&self.s, self.caps, &busy);
        let checked = self.exe().is_some() && !same;
        if checked {
            self.check(&next)?;
        }
        self.s = next;
        self.apply_with(!checked)
    }

    // ── Включение и режим

    pub fn set_enabled(&mut self, on: bool) -> Result<String, String> {
        self.s.enabled = on;
        // Ручное включение/выключение — новый отсчёт: следующее падение снова перезапускается само.
        self.last_recover = None;
        if on {
            self.apply().map(|_| tf!("On: {}", "Включено: {}", self.s.mode.title()))
        } else {
            // Сначала остановить, потом сохранить: при ошибке записи Xray всё равно выключен.
            self.core.stop();
            self.busy.clear();
            self.failure = None;
            self.routes.clear();
            self.dns = None;
            let _ = self.sync_guard();
            self.log.push(t!("turned off by user", "выключено пользователем"));
            self.save().map_err(|e| tf!("Off, but failed to save settings: {e}", "Выключено, но настройки не сохранились: {e}"))?;
            Ok(if self.s.firewall {
                t!(
                    "Off. Permanent protection is on — no internet (disable: Settings → General)",
                    "Выключено. Постоянная защита включена — интернета нет (снять: Настройки → Общие)",
                )
                .into()
            } else {
                t!("Off", "Выключено").into()
            })
        }
    }

    pub fn set_mode(&mut self, mode: Mode) -> Result<String, String> {
        let mut next = self.s.clone();
        next.mode = mode;
        if mode.uses_vpn() && next.vpn_tag() == BLOCK {
            return Err(t!(
                "Select a VPN exit first: right-click a proxy → \"Enable\"",
                "Сначала выберите выход VPN: правый клик по прокси → «Включить»",
            )
            .into());
        }
        self.commit(next)?;
        self.log.push(tf!("mode: \"{}\"", "режим: «{}»", mode.title()));
        Ok(tf!("Mode: {}", "Режим: {}", mode.title()))
    }

    /// «Включить» в меню прокси: этот прокси — выход VPN, приложение включается. Режим не меняется:
    /// «всё через прокси» — переключением режима.
    pub fn use_as_vpn(&mut self, proxy_id: &str) -> Result<String, String> {
        let name = self.proxy_label(proxy_id).ok_or(t!("proxy not found", "прокси не найден"))?;
        let mut next = self.s.clone();
        next.vpn = Some(proxy_id.to_string());
        next.enabled = true;
        self.commit(next)?;
        Ok(tf!("On · VPN exit: {name}", "Включено · выход VPN: {name}"))
    }

    /// Кнопка «Переключить»: выбранный режим и/или выделенный сервер (или «Авто») — одним применением, Xray не
    /// дёргается дважды. Режим с выходом VPN без выхода — ошибка, как у `set_mode`.
    pub fn switch(&mut self, mode: Option<Mode>, vpn: Option<String>) -> Result<String, String> {
        let mut next = self.s.clone();
        let mut parts = Vec::new();
        if let Some(id) = &vpn {
            let name = self.proxy_label(id).ok_or(t!("proxy not found", "прокси не найден"))?;
            next.vpn = Some(id.clone());
            parts.push(tf!("VPN exit: {name}", "выход VPN: {name}"));
        }
        if let Some(m) = mode {
            next.mode = m;
            if m.uses_vpn() && next.vpn_tag() == BLOCK {
                return Err(t!(
                    "Select a VPN exit first: right-click a proxy → \"Enable\"",
                    "Сначала выберите выход VPN: правый клик по прокси → «Включить»",
                )
                .into());
            }
            parts.insert(0, tf!("mode: {}", "режим: {}", m.title()));
        }
        next.enabled = true;
        self.commit(next)?;
        let msg = parts.join(" · ");
        self.log.push(msg.clone());
        Ok(tf!("Switched · {msg}", "Переключено · {msg}"))
    }

    // ── Группы

    pub fn add_group(&mut self, name: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(t!("enter group name", "укажите название группы").into());
        }
        let id = self.s.new_id(&format!("g-{}", latin(name)));
        self.s.groups.push(Group { id: id.clone(), name: name.into(), ..Default::default() });
        self.save()?;
        Ok(id)
    }

    pub fn rename_group(&mut self, id: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(t!("enter group name", "укажите название группы").into());
        }
        let g = self.s.groups.iter_mut().find(|g| g.id == id).ok_or(t!("group not found", "группа не найдена"))?;
        g.name = name.into();
        self.save()
    }

    /// Удалить группу с её прокси. Что шло через них — в блок (не тихо напрямую).
    pub fn remove_group(&mut self, id: &str) -> Result<String, String> {
        let mut next = self.s.clone();
        let Some(i) = next.groups.iter().position(|g| g.id == id) else { return Ok(String::new()) };
        let g = next.groups.remove(i);
        // Группа подписки вернулась бы при следующем обновлении — её раздел больше не берём.
        if let Some(sub) = next.subs.iter_mut().find(|x| x.id == g.sub) {
            if !sub.off.contains(&g.section) {
                sub.off.push(g.section.clone());
            }
        }
        self.commit(next)?;
        for p in &g.proxies {
            self.check_errors.remove(&p.id);
        }
        Ok(tf!("Group \"{}\" deleted ({} proxies)", "Группа «{}» удалена ({} прокси)", g.name, g.proxies.len()))
    }

    // ── Подписки (скачивание — `subscription::fetch` в фоне, здесь — только результат)

    /// Новая подписка из окна: сначала скачать (`subscription::fetch`), удалось — сюда. Не удалось — подписка не
    /// создаётся (ошибка остаётся в окне добавления).
    pub fn add_subscription(&mut self, mut sub: Subscription, f: &Fetched, now: u64) -> Result<String, String> {
        if self.s.subs.iter().any(|x| x.url.trim() == sub.url.trim()) {
            return Err(t!("this subscription is already added", "эта подписка уже добавлена").into());
        }
        let mut next = self.s.clone();
        sub.id = (1..).map(|n| format!("sub{n}")).find(|id| !next.subs.iter().any(|x| &x.id == id)).unwrap();
        sub.updated = now;
        sub.tried = now;
        sub.error.clear();
        let id = sub.id.clone();
        if self.s.eco_on() {
            sub.every = subscription::Every::Manual;
        }
        next.subs.push(sub);
        let m = subscription::merge(&mut next, &id, f);
        self.eco_keep(&mut next);
        self.commit(next)?;
        Ok(self.sub_message(&id, &m, f.skipped))
    }

    /// Подписка по id (копия — для скачивания в фоне).
    pub fn subscription(&self, id: &str) -> Option<Subscription> {
        self.s.subs.iter().find(|x| x.id == id).cloned()
    }

    /// Итог обновления подписки. Ошибка — серверы остаются прежними, у подписки запоминается причина.
    pub fn apply_fetched(&mut self, id: &str, r: Result<Fetched, String>, now: u64) -> Result<String, String> {
        if !self.s.subs.iter().any(|x| x.id == id) {
            return Ok(String::new());
        }
        let f = match r {
            Ok(f) => f,
            Err(e) => {
                let sub = self.s.subs.iter_mut().find(|x| x.id == id).unwrap();
                sub.tried = now;
                sub.error = e.clone();
                let title = sub_title(sub);
                // Файл настроек не переписываем: ошибка и время попытки — в памяти (на диск — со следующей записью).
                return Err(tf!("Subscription \"{title}\": {e}", "Подписка «{title}»: {e}"));
            }
        };
        let mut next = self.s.clone();
        let m = subscription::merge(&mut next, id, &f);
        self.eco_keep(&mut next);
        let sub = next.subs.iter_mut().find(|x| x.id == id).unwrap();
        sub.tried = now;
        sub.updated = now;
        sub.error.clear();
        // Серверы не поменялись — ни Xray, ни файл настроек не трогаем: время обновления, срок и трафик — в памяти
        // (на диск уйдут со следующей записью настроек). Раз в час переписывать 200 КБ ради времени — незачем.
        let same = next.groups == self.s.groups && next.subs.iter().find(|x| x.id == id).map(|x| (&x.sections, &x.layout, &x.off)) == self.s.subs.iter().find(|x| x.id == id).map(|x| (&x.sections, &x.layout, &x.off));
        if same {
            self.s = next;
        } else {
            self.commit(next)?;
        }
        Ok(self.sub_message(id, &m, f.skipped))
    }

    fn sub_message(&self, id: &str, m: &subscription::Merged, skipped: usize) -> String {
        let title = self.s.subs.iter().find(|x| x.id == id).map(sub_title).unwrap_or_default();
        let groups = self.s.groups.iter().filter(|g| g.sub == id).count();
        let mut msg = tf!(
            "Subscription \"{title}\": groups {groups}, servers {}, new {}, changed {}",
            "Подписка «{title}»: групп {groups}, серверов {}, новых {}, изменилось {}",
            m.servers, m.added, m.changed
        );
        if m.removed > 0 {
            msg += &tf!(", removed {}", ", удалено {}", m.removed);
        }
        if m.gone > 0 {
            msg += &tf!(
                "; {} of them are selected in ports, apps, sites or as the VPN exit — left grey (\"gone from subscription\"), Shuntway will ask what to do",
                "; {} из них выбраны в портах, программах, сайтах или выходе VPN — оставлены серыми («нет в подписке»), Shuntway спросит, что с ними делать",
                m.gone
            );
        }
        if skipped > 0 {
            msg += &tf!("; not supported: {skipped}", "; не поддерживаются: {skipped}");
        }
        msg
    }

    /// Настройки подписки из окна. Сменились ссылка, ID устройства, «кем представляться» или разделы — окно
    /// сразу обновляет подписку (`subscription::fetch` → `apply_fetched`).
    /// Возвращает, нужно ли скачать подписку заново: поменялись ссылка, ID устройства или «кем представляться»
    /// (интервал, «через порт» и галочки разделов скачивания не требуют — снятая галочка убирает раздел сразу).
    pub fn set_subscription(&mut self, sub: Subscription) -> Result<bool, String> {
        let url = sub.url.trim().to_string();
        if url.is_empty() {
            return Err(t!("enter the subscription link", "укажите ссылку подписки").into());
        }
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(t!("the link must start with https://", "ссылка должна начинаться с https://").into());
        }
        if self.s.subs.iter().any(|x| x.id != sub.id && x.url.trim() == url) {
            return Err(t!("this subscription is already added", "эта подписка уже добавлена").into());
        }
        let cur = self.s.subs.iter_mut().find(|x| x.id == sub.id).ok_or(t!("subscription not found", "подписка не найдена"))?;
        let refetch = cur.url.trim() != url || cur.hwid.trim() != sub.hwid.trim() || cur.client != sub.client || cur.user_agent.trim() != sub.user_agent.trim();
        cur.url = url;
        cur.client = sub.client;
        cur.user_agent = sub.user_agent.trim().to_string();
        cur.hwid = sub.hwid.trim().to_string();
        cur.every = sub.every;
        cur.via_port = sub.via_port;
        cur.off = sub.off;
        cur.check_after = sub.check_after;
        self.s.eco_forget_if_broken();
        self.save()?;
        Ok(refetch)
    }

    /// Удалить подписку со всеми её группами. Что шло через её серверы — в блок (не тихо напрямую).
    pub fn remove_subscription(&mut self, id: &str) -> Result<String, String> {
        let mut next = self.s.clone();
        let Some(i) = next.subs.iter().position(|x| x.id == id) else { return Ok(String::new()) };
        let sub = next.subs.remove(i);
        let gone: Vec<Group> = next.groups.iter().filter(|g| g.sub == id).cloned().collect();
        next.groups.retain(|g| g.sub != id);
        self.commit(next)?;
        for p in gone.iter().flat_map(|g| g.proxies.iter()) {
            self.check_errors.remove(&p.id);
        }
        Ok(tf!("Subscription \"{}\" deleted", "Подписка «{}» удалена", sub_title(&sub)))
    }

    /// Подписки, которым пора обновиться, и когда следующая (unix-время) — для одного таймера в окне.
    pub fn subs_due(&self, now: u64) -> (Vec<String>, Option<u64>) {
        let mut due = Vec::new();
        let mut next: Option<u64> = None;
        for x in &self.s.subs {
            let Some(t) = x.due() else { continue };
            if t <= now {
                due.push(x.id.clone());
            } else {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        (due, next)
    }

    // ── Прокси

    /// Подпись прокси: своё название или адрес.
    pub fn proxy_label(&self, id: &str) -> Option<String> {
        if self.s.auto_group(id).is_some() {
            return Some(t!("Auto — best server", "Авто — лучший сервер").into());
        }
        self.s.proxy(id).map(Proxy::label)
    }

    /// «Вставить список»: строки прокси и ссылки vless://. `unknown` — тип для строк без схемы.
    /// Возвращает (добавлено, обновлён пароль, ошибки по строкам).
    pub fn paste_list(&mut self, group_id: &str, text: &str, unknown: Option<import::ProxyKind>) -> Result<(usize, usize, Vec<String>), String> {
        let mut next = self.s.clone();
        if !next.groups.iter().any(|g| g.id == group_id) {
            return Err(t!("group not found", "группа не найдена").into());
        }
        let mut errors = Vec::new();
        // vless:// — своим разбором; на их месте в общем списке — пустые строки, чтобы номера строк в ошибках
        // совпадали с тем, что вставлено.
        let is_vless = |l: &str| l.trim_start().to_ascii_lowercase().starts_with("vless://");
        let plain: Vec<&str> = text.lines().map(|l| if is_vless(l) { "" } else { l }).collect();
        let vless: Vec<(usize, &str)> = text.lines().enumerate().filter(|(_, l)| is_vless(l)).map(|(i, l)| (i + 1, l)).collect();
        let (parsed, errs) = import::parse_list(&plain.join("\n"));
        let mut numbered: Vec<(usize, String)> = errs;
        let mut kinds: Vec<(String, ProxyKind)> = Vec::new();
        let mut need_type = 0;
        for p in parsed {
            let srv = ProxyServer { address: p.address.clone(), port: p.port, user: p.user, pass: p.pass, ..Default::default() };
            let kind = match p.kind.or(unknown) {
                Some(import::ProxyKind::Http) => ProxyKind::Http(srv),
                Some(import::ProxyKind::Https) => ProxyKind::Http(ProxyServer { tls: true, ..srv }),
                Some(import::ProxyKind::Socks5) => ProxyKind::Socks(srv),
                None => {
                    need_type += 1;
                    continue;
                }
            };
            kinds.push((p.name, kind));
        }
        if need_type > 0 {
            return Err(tf!("{need_type} lines have no type — select HTTP or SOCKS5", "у {need_type} строк не указан тип — выберите HTTP или SOCKS5"));
        }
        for (n, l) in vless {
            match links::parse_link(l) {
                Ok(p) => kinds.push((p.name, p.kind)),
                Err(e) => numbered.push((n, e)),
            }
        }
        numbered.sort_by_key(|(n, _)| *n);
        errors.extend(numbered.into_iter().map(|(n, e)| tf!("line {n}: {e}", "строка {n}: {e}")));
        // Повторы того, что уже есть в группе, не добавляем. Тот же прокси (тип, адрес, порт, логин) с другим
        // паролем — обновляем пароль на месте (id тот же — порты и правила не сбиваются).
        let mut added = 0;
        let mut updated = 0;
        // Прокси, добавленные или обновлённые этой вставкой: повтор в том же списке не считается обновлением.
        let mut touched: Vec<String> = Vec::new();
        for (name, kind) in kinds {
            let group = next.groups.iter_mut().find(|g| g.id == group_id).unwrap();
            if group.proxies.iter().any(|p| p.kind == kind) {
                continue;
            }
            if let Some(p) = group.proxies.iter_mut().find(|p| same_login(&p.kind, &kind)) {
                let new_pass = server(&kind).map(|s| s.pass.clone()).unwrap_or_default();
                let old = match &mut p.kind {
                    ProxyKind::Http(s) | ProxyKind::Socks(s) => s,
                    ProxyKind::Vless(_) | ProxyKind::Xray(_) => continue,
                };
                if old.pass != new_pass && !touched.contains(&p.id) {
                    old.pass = new_pass;
                    p.check = None;
                    touched.push(p.id.clone());
                    updated += 1;
                }
                continue;
            }
            let id = next.new_id(&kind.endpoint());
            touched.push(id.clone());
            next.groups.iter_mut().find(|g| g.id == group_id).unwrap().proxies.push(Proxy { id, name, kind, check: None, gone: false });
            added += 1;
        }
        if added == 0 && updated == 0 {
            // Сохранять нечего — диалог остаётся открытым с текстом.
            return Err(if errors.is_empty() {
                t!("nothing new — all proxies are already in the group", "ничего нового — все прокси уже в группе").into()
            } else {
                tf!("unrecognized lines: {} — {}", "не распознано строк: {} — {}", errors.len(), errors.iter().take(3).cloned().collect::<Vec<_>>().join("; "))
            });
        }
        self.commit(next)?;
        let upd = if updated > 0 { tf!(", password updated: {updated}", ", обновлён пароль: {updated}") } else { String::new() };
        self.log.push(tf!("proxies added: {added}{upd}", "добавлено прокси: {added}{upd}"));
        Ok((added, updated, errors))
    }

    /// Добавить один прокси, введённый вручную. Тот же прокси (тип, адрес, порт, логин) уже в группе — ошибка,
    /// без молчаливой замены: поменять его — «Изменить…».
    pub fn add_proxy(&mut self, group_id: &str, name: &str, kind: ProxyKind) -> Result<String, String> {
        let mut next = self.s.clone();
        let group = next.groups.iter().find(|g| g.id == group_id).ok_or(t!("group not found", "группа не найдена"))?;
        if let Some(p) = group.proxies.iter().find(|p| p.kind == kind || same_login(&p.kind, &kind)) {
            let label = if p.name.is_empty() { p.kind.endpoint() } else { p.name.clone() };
            return Err(tf!("Already in the group: {label} — to change it, use \"Edit…\"", "Уже есть в группе: {label} — изменить его можно через «Изменить…»"));
        }
        let id = next.new_id(&kind.endpoint());
        let label = if name.trim().is_empty() { kind.endpoint() } else { name.trim().to_string() };
        next.groups.iter_mut().find(|g| g.id == group_id).unwrap().proxies.push(Proxy { id, name: name.trim().to_string(), kind, check: None, gone: false });
        self.commit(next)?;
        self.log.push(tf!("proxy added: {label}", "добавлен прокси: {label}"));
        Ok(tf!("Proxy added: {label}", "Добавлен прокси: {label}"))
    }

    /// Изменить прокси на месте (id сохраняется — порты и правила не сбиваются).
    pub fn update_proxy(&mut self, id: &str, name: &str, kind: ProxyKind) -> Result<(), String> {
        let mut next = self.s.clone();
        let p = next.proxy_mut(id).ok_or(t!("proxy not found", "прокси не найден"))?;
        p.name = name.trim().to_string();
        if p.kind != kind {
            p.kind = kind;
            p.check = None;
        }
        self.commit(next)
    }

    pub fn rename_proxy(&mut self, id: &str, name: &str) -> Result<(), String> {
        let p = self.s.proxy_mut(id).ok_or(t!("proxy not found", "прокси не найден"))?;
        p.name = name.trim().to_string();
        self.save()
    }

    /// Удалить прокси. Что шло через них — в блок; был выходом VPN — тоже блок, не напрямую.
    pub fn remove_proxies(&mut self, ids: &[String]) -> Result<String, String> {
        let mut next = self.s.clone();
        let mut n = 0;
        for g in &mut next.groups {
            let before = g.proxies.len();
            g.proxies.retain(|p| !ids.contains(&p.id));
            n += before - g.proxies.len();
        }
        self.commit(next)?;
        for id in ids {
            self.check_errors.remove(id);
        }
        Ok(tf!("Proxies deleted: {n}", "Удалено прокси: {n}"))
    }

    pub fn move_proxies(&mut self, ids: &[String], to_group: &str) -> Result<(), String> {
        if !self.s.groups.iter().any(|g| g.id == to_group) {
            return Err(t!("group not found", "группа не найдена").into());
        }
        let mut moved = Vec::new();
        for g in &mut self.s.groups {
            let (go, stay): (Vec<Proxy>, Vec<Proxy>) = g.proxies.drain(..).partition(|p| ids.contains(&p.id));
            g.proxies = stay;
            moved.extend(go);
        }
        self.s.groups.iter_mut().find(|g| g.id == to_group).unwrap().proxies.extend(moved);
        self.save()
    }

    /// «Заменить везде на…»: (порты, программы, сайты, VPN) — что изменится, и сама замена.
    pub fn replace_everywhere(&mut self, from: &str, to: &str) -> Result<String, String> {
        if self.s.proxy(to).is_none() && self.s.auto_group(to).is_none() {
            return Err(t!("new proxy not found", "новый прокси не найден").into());
        }
        let (a, b, c, vpn) = self.s.usage(from);
        let mut next = self.s.clone();
        next.replace_everywhere(from, to);
        self.commit(next)?;
        let vpn_str = if vpn { t!(", VPN exit", ", выход VPN") } else { "" };
        Ok(tf!("Replaced: ports {a}, apps {b}, sites {c}{vpn_str}", "Заменено: портов {a}, программ {b}, сайтов {c}{vpn_str}"))
    }

    pub fn set_check(&mut self, id: &str, c: Check, err: Option<String>) {
        match err {
            Some(e) => {
                self.check_errors.insert(id.to_string(), e);
            }
            None => {
                self.check_errors.remove(id);
            }
        }
        // Тот же сервер (настройки целиком) в других группах и разделах — тот же результат. Один проход; сначала
        // дешёвое сравнение адреса, целиком — только у совпавших.
        let Some(kind) = self.s.proxy(id).map(|p| p.kind.clone()) else { return };
        let err = self.check_errors.get(id).cloned();
        let mut copies = Vec::new();
        let mut v6_changed = false;
        for p in self.s.groups.iter_mut().flat_map(|g| g.proxies.iter_mut()).filter(|p| p.kind == kind) {
            // Лёгкая проверка не знает адреса выхода и страны — оставляем от прошлой полной.
            let mut c = match (&p.check, c.light && c.ok) {
                (Some(old), true) => Check { exit_ip: old.exit_ip.clone(), country: old.country.clone(), colo: old.colo.clone(), ..c.clone() },
                _ => c.clone(),
            };
            if c.ipv6.is_none() {
                c.ipv6 = p.check.as_ref().and_then(|o| o.ipv6);
            }
            v6_changed |= p.check.as_ref().and_then(|o| o.ipv6) != c.ipv6;
            p.check = Some(c);
            copies.push(p.id.clone());
        }
        let dns_exit = copies.iter().any(|x| self.s.dns_up.contains_key(x));
        for x in copies {
            match &err {
                Some(e) => self.check_errors.insert(x, e.clone()),
                None => self.check_errors.remove(&x),
            };
        }
        if v6_changed && dns_exit && self.dns.is_some() {
            let _ = self.prepare_dns();
        }
    }

    // ── Автовыбор («Авто» группы — один её сервер, который выбирает Shuntway по проверкам)

    /// Настройки автовыбора группы из окна. Выключить, пока «Авто» где-то выбран, нельзя — сначала другой выход
    /// (иначе трафик молча ушёл бы в блок).
    pub fn set_group_auto(&mut self, gid: &str, on: bool, a: AutoSettings) -> Result<String, String> {
        let auto = subscription::auto_id(gid);
        let (ports, programs, sites, vpn) = self.s.usage(&auto);
        if !on && (ports + programs + sites > 0 || vpn) {
            let vpn_str = if vpn { t!(", VPN exit", ", выход VPN") } else { "" };
            return Err(tf!(
                "\"Auto\" is selected: ports {ports}, apps {programs}, sites {sites}{vpn_str} — choose another exit there first",
                "«Авто» выбран: портов {ports}, программ {programs}, сайтов {sites}{vpn_str} — сначала выберите там другой выход"
            ));
        }
        let mut next = self.s.clone();
        let g = next.groups.iter_mut().find(|g| g.id == gid).ok_or(t!("group not found", "группа не найдена"))?;
        g.auto = on;
        g.autosel = AutoSettings { pick: g.autosel.pick.clone(), checked: g.autosel.checked, ..a };
        // Выключили у родителя (заголовок подписки) — выключается и у разделов под ним; включение — только у самого.
        let (done, skipped) = if on { (Vec::new(), Vec::new()) } else { auto_off(&mut next, &self.s.children(gid)) };
        self.commit(next)?;
        Ok(auto_off_message(&done, &skipped))
    }

    /// Автовыбор во всех разделах подписки: включить (с настройками по умолчанию, где был выключен) или выключить
    /// (кроме разделов, чей «Авто» где-то выбран).
    pub fn set_sub_auto(&mut self, sub_id: &str, on: bool) -> Result<String, String> {
        let ids: Vec<String> = self.s.groups.iter().filter(|g| g.sub == sub_id).map(|g| g.id.clone()).collect();
        let mut next = self.s.clone();
        if on {
            let mut n = 0;
            for g in next.groups.iter_mut().filter(|g| g.sub == sub_id && !g.auto) {
                g.auto = true;
                if g.autosel.every == 0 && g.autosel.is_default() {
                    g.autosel = AutoSettings::on();
                }
                n += 1;
            }
            self.commit(next)?;
            return Ok(tf!("Auto exit on in sections: {n}", "Выход «Авто» включён в разделах: {n}"));
        }
        let (done, skipped) = auto_off(&mut next, &ids);
        self.commit(next)?;
        Ok(auto_off_message(&done, &skipped))
    }

    /// «Закрепить для «Авто»»: «Авто» группы встаёт на этот сервер и уходит с него, только если тот перестанет
    /// отвечать (или — с «и на более быстрый» — найдётся заметно быстрее при следующей проверке).
    pub fn pin_auto(&mut self, proxy_id: &str) -> Result<String, String> {
        let g = self.s.group_of(proxy_id).ok_or(t!("proxy not found", "прокси не найден"))?;
        if !g.auto {
            return Err(t!("Auto exit is off in this group", "у этой группы выключен выход «Авто»").into());
        }
        if g.proxies.iter().any(|p| p.id == proxy_id && p.gone) {
            return Err(t!("this server is gone from the subscription", "этого сервера больше нет в подписке").into());
        }
        let gid = g.id.clone();
        let mut next = self.s.clone();
        next.groups.iter_mut().find(|g| g.id == gid).unwrap().autosel.pick = proxy_id.to_string();
        self.commit(next)?;
        let label = self.proxy_label(proxy_id).unwrap_or_default();
        Ok(tf!("\"Auto\" pinned to {label}", "«Авто» закреплён на {label}"))
    }

    /// Где выбран прокси или «Авто» (в любом режиме): «порт 8120», «Telegram», «сайт github.com», «VPN».
    pub fn places(&self, id: &str) -> Vec<String> {
        let is = |t: &Target| matches!(t, Target::Proxy(x) if x == id);
        let mut out: Vec<String> = self.s.ports.iter().filter(|p| is(&p.target)).map(|p| tf!("port {}", "порт {}", p.port)).collect();
        out.extend(self.s.programs.iter().filter(|p| is(&p.target)).map(|p| p.name.clone()));
        out.extend(self.s.sites.iter().filter(|x| is(&x.target)).map(|x| tf!("site {}", "сайт {}", x.domain)));
        if self.s.vpn.as_deref() == Some(id) {
            out.push("VPN".into());
        }
        out
    }

    /// Пропавший из подписки сервер (или «Авто» пропавшего раздела), на котором правила: `to_auto` — на «Авто» его
    /// раздела (включит «Авто», если выключено); иначе «Без правила»: правила программ (с перехватом) и сайтов
    /// удаляются, порт и «Ярлык с прокси» — напрямую, выход VPN — не выбран. Другой выход — «Заменить везде на…».
    pub fn resolve_gone(&mut self, id: &str, to_auto: bool) -> Result<String, String> {
        let mut next = self.s.clone();
        let label = self.proxy_label(id).unwrap_or_else(|| id.to_string());
        if to_auto {
            let g = next.groups.iter_mut().find(|g| g.proxies.iter().any(|p| p.id == id)).ok_or(t!("group not found", "группа не найдена"))?;
            if !g.proxies.iter().any(|p| !p.gone) {
                return Err(t!("no servers left in this section", "в этом разделе не осталось серверов").into());
            }
            if !g.auto {
                g.auto = true;
                if g.autosel.is_default() {
                    g.autosel = AutoSettings::on();
                }
            }
            let auto = subscription::auto_id(&g.id);
            next.replace_everywhere(id, &auto);
        } else {
            let is = |t: &Target| matches!(t, Target::Proxy(x) if x == id);
            next.programs.retain(|p| !(is(&p.target) && p.launch.is_none()));
            next.programs.iter_mut().filter(|p| is(&p.target)).for_each(|p| p.target = Target::Direct);
            next.sites.retain(|x| !is(&x.target));
            next.ports.iter_mut().filter(|p| is(&p.target)).for_each(|p| p.target = Target::Direct);
            if next.vpn.as_deref() == Some(id) {
                next.vpn = None;
            }
            self.commit(next)?;
            let msg = tf!("\"{label}\": rules removed", "«{label}»: правила сняты");
            self.log.push(msg.clone());
            return Ok(msg);
        }
        self.commit(next)?;
        let msg = tf!("\"{label}\" replaced with the section's \"Auto\"", "«{label}» заменён на «Авто» раздела");
        self.log.push(msg.clone());
        Ok(msg)
    }

    /// Группа «Назначенные»: серверы (и «Авто»), которые где-то выбраны, и где именно — «порт 8120», «Telegram»,
    /// «сайт github.com», «VPN»; у сервера, выбранного сейчас «Авто», — «Авто «группа»». Порядок — как в группах.
    pub fn assigned(&self) -> Vec<(String, Vec<String>)> {
        let mut uses: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let add = |uses: &mut BTreeMap<String, Vec<String>>, id: &str, place: String| uses.entry(id.to_string()).or_default().push(place);
        let target = |t: &Target| match t {
            Target::Proxy(id) => Some(id.clone()),
            Target::Port(n) => match self.s.port(*n).map(|p| &p.target) {
                Some(Target::Proxy(id)) => Some(id.clone()),
                _ => None,
            },
            Target::Direct => None,
        };
        // Только то, что действует в текущем режиме (включено или нет): порты — кроме «Всё через VPN», программы
        // с перехватом и сайты — в режимах с правилами, «Ярлык с прокси» — всегда, выход VPN — в «Всё…».
        let mode = self.s.mode;
        for p in self.s.ports.iter().filter(|_| mode != Mode::AllVpn) {
            if let Some(id) = target(&p.target) {
                add(&mut uses, &id, tf!("port {}", "порт {}", p.port));
            }
        }
        for p in self.s.programs.iter().filter(|p| p.launch.is_some() || mode.uses_rules()) {
            if let Some(id) = target(&p.target) {
                add(&mut uses, &id, p.name.clone());
            }
        }
        for x in self.s.sites.iter().filter(|_| mode.uses_sites()) {
            if let Some(id) = target(&x.target) {
                add(&mut uses, &id, tf!("site {}", "сайт {}", x.domain));
            }
        }
        if let Some(id) = self.s.vpn.as_ref().filter(|_| mode.uses_vpn()) {
            add(&mut uses, id, "VPN".into());
        }
        // Текущий сервер «Авто» отдельной строкой не показывается (как на телефоне): он виден в строке «Авто» («→ …»).
        let mut out = Vec::new();
        for g in &self.s.groups {
            let auto = subscription::auto_id(&g.id);
            if let Some(w) = uses.remove(&auto) {
                out.push((auto, w));
            }
            for p in &g.proxies {
                if let Some(w) = uses.remove(&p.id) {
                    out.push((p.id.clone(), w));
                }
            }
        }
        out
    }

    /// «Не давать программам обходить DNS Shuntway» (окно «Сайты»).
    pub fn set_block_dns_bypass(&mut self, on: bool) -> Result<String, String> {
        let mut next = self.s.clone();
        next.block_dns_bypass = on;
        self.commit(next)?;
        Ok(String::new())
    }

    /// «Отлавливать подключения»: Xray выводит журнал соединений (включение и выключение — перезапуск Xray).
    pub fn set_capture(&mut self, on: bool) -> Result<(), String> {
        if self.s.capture == on {
            return Ok(());
        }
        let mut next = self.s.clone();
        next.capture = on;
        self.commit(next)?;
        if !on {
            core::conns_clear();
        }
        Ok(())
    }

    /// «Режим экономии» кнопкой: включить — всё, что Shuntway делает сама, выключено («Авто» заменён сервером, на
    /// котором он сейчас); выключить — вернуть, что было до него.
    pub fn set_eco(&mut self, on: bool) -> Result<String, String> {
        if on == self.s.eco_on() && (on || self.s.eco.is_none()) {
            return Ok(String::new());
        }
        let next = if on { self.s.with_eco() } else { self.s.without_eco() };
        let moved = next.eco.as_ref().map_or(0, |e| e.moved.len());
        let capture = self.s.capture;
        self.commit(next)?;
        if capture && !self.s.capture {
            core::conns_clear();
        }
        let msg = if !on {
            t!("Economy mode off: settings are back as before", "Режим экономии выключен: настройки — как были до него").into()
        } else if moved > 0 {
            tf!(
                "Economy mode on. \"Auto\" replaced with its current server in {moved} places",
                "Режим экономии включён. «Авто» заменён сервером, на котором он был, мест: {moved}"
            )
        } else {
            t!("Economy mode on", "Режим экономии включён").into()
        };
        self.log.push(msg.clone());
        Ok(msg)
    }

    /// «Искать новую версию раз в сутки».
    pub fn set_update_check(&mut self, on: bool) -> Result<(), String> {
        self.s.update_check = on;
        self.s.eco_forget_if_broken();
        self.save()
    }

    /// Подписку обновили при экономии: разделы, где провайдер даёт автовыбор, появляются без «Авто» (оно вернётся
    /// при выключении экономии).
    fn eco_keep(&self, next: &mut Settings) {
        if !self.s.eco_on() {
            return;
        }
        let mut ids = Vec::new();
        for g in next.groups.iter_mut().filter(|g| g.auto) {
            g.auto = false;
            ids.push(g.id.clone());
        }
        if let Some(e) = next.eco.as_mut() {
            e.autos.extend(ids);
        }
    }

    /// Соединение для журнала: «откуда → куда → через что» словами окна.
    pub fn conn_text(&self, c: &core::Conn) -> String {
        let from = if c.inbound == xrayconf::TUN_TAG {
            t!("interception", "перехват").to_string()
        } else if let Some(n) = c.inbound.strip_prefix("port-").and_then(|n| n.parse::<u16>().ok()) {
            match self.s.port(n).map(|p| p.name.trim()).filter(|n| !n.is_empty()) {
                Some(name) => tf!("port {n} ({name})", "порт {n} ({name})"),
                None => tf!("port {n}", "порт {n}"),
            }
        } else if let Some(n) = c.inbound.strip_prefix("launch-").and_then(|n| n.parse::<u16>().ok()) {
            self.s.launch_ports().find(|(_, x)| *x == n).map(|(p, _)| p.name.clone()).unwrap_or_else(|| tf!("port {n}", "порт {n}"))
        } else {
            c.inbound.clone()
        };
        let via = match c.outbound.as_str() {
            crate::model::DIRECT => t!("direct", "напрямую").to_string(),
            crate::model::BLOCK => t!("blocked", "блок").to_string(),
            id => self.s.proxy(id).map(|p| p.label()).unwrap_or_else(|| id.to_string()),
        };
        format!("{from} → {} → {via}", c.dest)
    }

    /// Вид окна (свёрнутые пункты, ширина списка групп) — только сохранить.
    pub fn set_view(&mut self, v: View) -> Result<(), String> {
        self.s.view = v;
        self.save()
    }

    /// Группы с выбранным где-то «Авто», которым пора на проверку, и когда следующая (unix-время) — для одного
    /// таймера в окне. «Авто» нигде не выбран или «не проверять» — группы здесь нет.
    pub fn autos_due(&self, now: u64) -> (Vec<String>, Option<u64>) {
        let mut due = Vec::new();
        let mut next: Option<u64> = None;
        for g in self.s.used_autos() {
            if g.autosel.every == 0 {
                continue;
            }
            let t = g.autosel.checked + g.autosel.every as u64 * 60;
            if t <= now {
                due.push(g.id.clone());
            } else {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        (due, next)
    }

    /// «Авто» группы выбран, а группу ещё ни разу не проверяли — выбирать не из чего: окно сразу запускает проверку.
    pub fn auto_needs_check(&self, gid: &str) -> bool {
        self.s.groups.iter().find(|g| g.id == gid).is_some_and(|g| g.auto && g.proxies.iter().filter(|p| !p.gone).all(|p| p.check.is_none()))
    }

    /// Группы подписки, где «Авто» где-то выбран: после обновления подписки окно их проверяет (серверы могли смениться).
    pub fn sub_autos_in_use(&self, sub_id: &str) -> Vec<String> {
        self.s.used_autos().into_iter().filter(|g| g.sub == sub_id).map(|g| g.id.clone()).collect()
    }

    /// Проверка группы закончилась (результаты уже записаны `set_check`): запомнить время и при нужде переключить
    /// «Авто». Текущий не отвечает — на лучший из отвечающих; «и на более быстрый» — ещё и когда другой заметно
    /// быстрее (на 30 % и не меньше чем на 50 мс), чтобы выход не прыгал между почти равными. Переключение — заменой
    /// правил, без перезапуска Xray. Возвращает сообщение о переключении.
    pub fn auto_checked(&mut self, gid: &str, now: u64) -> Result<Option<String>, String> {
        self.auto_switch(gid, Some(now))
    }

    /// Выбор «Авто» по уже записанным результатам. `stamp` — время проверки группы (следующая по интервалу — от
    /// него); `None` — проверяли не группу, а один текущий сервер (смена сети): срок проверки группы прежний.
    fn auto_switch(&mut self, gid: &str, stamp: Option<u64>) -> Result<Option<String>, String> {
        let Some(g) = self.s.groups.iter().find(|g| g.id == gid) else { return Ok(None) };
        let alive = |p: &&Proxy| !p.gone && p.check.as_ref().is_some_and(|c| c.ok);
        let ms = |p: &Proxy| p.check.as_ref().map(|c| c.ms).unwrap_or(u32::MAX);
        let best = g.proxies.iter().filter(alive).min_by_key(|p| ms(p)).map(|p| p.id.clone());
        let cur = g.proxies.iter().find(|p| p.id == g.autosel.pick && !p.gone);
        // Уходим с сервера, на котором соединения могли повиснуть (не ответил, пропал из группы или подписки), —
        // после перехода перезапуск Xray. «На более быстрый» при живом текущем — на лету: старые соединения работают.
        let mut dead = false;
        let switch_to = match (cur, &best) {
            (_, None) => None,
            (None, Some(b)) => {
                dead = true;
                Some(b.clone())
            }
            (Some(c), Some(b)) if !c.check.as_ref().is_some_and(|x| x.ok) => {
                dead = true;
                Some(b.clone())
            }
            (Some(c), Some(b)) if g.autosel.faster && b != &c.id => {
                let (cm, bm) = (ms(c), ms(self.s.proxy(b).unwrap()));
                (bm as u64 * 10 <= cm as u64 * 7 && cm.saturating_sub(bm) >= 50).then(|| b.clone())
            }
            _ => None,
        };
        let name = g.name.clone();
        let used = self.s.used_autos().iter().any(|x| x.id == gid);
        let mut next = self.s.clone();
        let ng = next.groups.iter_mut().find(|g| g.id == gid).unwrap();
        if let Some(now) = stamp {
            ng.autosel.checked = now;
        }
        let Some(to) = switch_to.filter(|to| *to != ng.autosel.pick) else {
            // Выбор прежний, но действующий сервер мог смениться: пока выбранный не отвечал, трафик шёл на запасной
            // (`auto_pick`), а теперь выбранный снова жив — Xray под него (на лету; не изменилось — ничего).
            if used {
                self.commit(next)?;
            } else {
                self.s = next;
                self.save()?;
            }
            return Ok(None);
        };
        let first = ng.autosel.pick.is_empty();
        ng.autosel.pick = to.clone();
        // «Авто» нигде не выбран — только запомнить; выбран — правила на лету (выходы те же, Xray не перезапускается).
        if used {
            self.commit(next)?;
        } else {
            self.s = next;
            self.save()?;
        }
        if first || !used {
            return Ok(None);
        }
        self.restart_due |= dead;
        let label = self.proxy_label(&to).unwrap_or_default();
        let ms = self.s.proxy(&to).and_then(|p| p.check.as_ref()).map(|c| c.ms).unwrap_or(0);
        let msg = tf!("Auto \"{name}\": switched to {label} ({ms} ms)", "Авто «{name}»: переключено на {label} ({ms} мс)");
        self.log.push(msg.clone());
        Ok(Some(msg))
    }

    /// Текущие серверы где-то выбранных «Авто» и входы проверки к ним: (группа, id сервера, порт).
    pub fn probe_targets(&self) -> Vec<(String, String, u16)> {
        self.s
            .used_autos()
            .iter()
            .filter_map(|g| {
                let port = *self.s.probe_ports.get(&g.id)?;
                let server = g.auto_pick()?.id.clone();
                Some((g.id.clone(), server, port))
            })
            .collect()
    }

    /// Текущий сервер «Авто» не ответил на проверке (смена сети, выход из сна): записать и уйти на лучший по прошлой
    /// проверке (группа заново не проверяется), с перезапуском Xray. Других отвечающих нет — остаёмся.
    pub fn auto_failed(&mut self, gid: &str, server: &str, c: Check, err: Option<String>) -> Result<Option<String>, String> {
        self.set_check(server, c, err);
        self.auto_switch(gid, None)
    }

    /// Пункт трея «Сменить сервер»: «Авто» — на лучший из остальных по прошлой проверке (без новой проверки), с
    /// перезапуском Xray (соединения через прежний могли повиснуть). Отвечающих по прошлой проверке нет — ничего.
    pub fn auto_next(&mut self, gid: &str) -> Result<String, String> {
        let g = self.s.groups.iter().find(|g| g.id == gid).ok_or(t!("group not found", "группа не найдена"))?;
        let name = g.name.clone();
        let cur = g.auto_pick().map(|p| p.id.clone()).unwrap_or_default();
        let to = g
            .proxies
            .iter()
            .filter(|p| !p.gone && p.id != cur && p.check.as_ref().is_some_and(|c| c.ok))
            .min_by_key(|p| p.check.as_ref().map(|c| c.ms).unwrap_or(u32::MAX))
            .map(|p| p.id.clone())
            .ok_or_else(|| tf!("Auto \"{name}\": no other responding servers — check the group", "Авто «{name}»: других отвечающих серверов нет — проверьте группу"))?;
        let mut next = self.s.clone();
        next.groups.iter_mut().find(|g| g.id == gid).unwrap().autosel.pick = to.clone();
        self.commit(next)?;
        self.restart_due = true;
        let label = self.proxy_label(&to).unwrap_or_default();
        let msg = tf!("Auto \"{name}\": switched to {label}", "Авто «{name}»: переключено на {label}");
        self.log.push(msg.clone());
        Ok(msg)
    }

    /// Перезапуск Xray, если «Авто» ушёл с упавшего сервера (`restart_due`): рвутся все соединения, и висящие
    /// через прежний сервер, — программы переподключаются уже через новый. Выключено или Xray не работает — нечего.
    pub fn restart_if_due(&mut self) -> Result<(), String> {
        if !std::mem::take(&mut self.restart_due) || !self.s.enabled || cfg!(test) || !self.core.running() {
            return Ok(());
        }
        self.log.push(t!(
            "restarting Xray: connections through the previous server are dropped, programs reconnect",
            "перезапуск Xray: соединения через прежний сервер оборваны, программы переподключатся",
        ));
        self.restart(false)
    }

    /// Строка для «Копировать»: есть порт — `127.0.0.1:порт`, нет — прокси целиком с логином и паролем.
    pub fn copy_text(&self, proxy_id: &str) -> Option<String> {
        if let Some(p) = self.s.ports.iter().find(|p| p.target == Target::Proxy(proxy_id.to_string())) {
            let host = if p.listen == "0.0.0.0" { "127.0.0.1" } else { p.listen.as_str() };
            return Some(format!("{host}:{}", p.port));
        }
        self.s.proxy(proxy_id).and_then(|p| p.kind.url())
    }

    // ── Порты

    /// Следующий свободный номер для нового порта (мимо служебного и занятых).
    pub fn suggest_port(&self) -> u16 {
        let start = self.s.ports.iter().map(|p| p.port).max().map(|m| m.saturating_add(1)).unwrap_or(18118).max(18118);
        (start..=u16::MAX)
            .find(|n| *n != self.s.api_port && self.s.port(*n).is_none() && crate::check::port_busy("127.0.0.1", *n).is_none())
            .unwrap_or(start)
    }

    fn validate_port(&self, listen: &str, port: u16, ignore: Option<u16>) -> Result<(), String> {
        if port == 0 {
            return Err(t!("port must be 1–65535", "порт — от 1 до 65535").into());
        }
        if listen != "127.0.0.1" && listen != "0.0.0.0" {
            return Err(t!("address must be 127.0.0.1 (this PC only) or 0.0.0.0 (entire network)", "адрес — 127.0.0.1 (только этот компьютер) или 0.0.0.0 (вся сеть)").into());
        }
        if port == self.s.api_port {
            return Err(t!("port is used by the app service port", "порт занят служебным портом приложения").into());
        }
        if Some(port) != ignore && self.s.port(port).is_some() {
            return Err(tf!("port {port} already exists", "порт {port} уже есть"));
        }
        if let Some((p, _)) = self.s.launch_ports().find(|(_, n)| *n == port) {
            return Err(tf!("port {port} is used by the shortcut of \"{}\"", "порт {port} занят ярлыком программы «{}»", p.name));
        }
        Ok(())
    }

    pub fn add_port(&mut self, listen: &str, port: u16, name: &str, target: Target) -> Result<String, String> {
        self.validate_port(listen, port, None)?;
        if matches!(target, Target::Port(_)) {
            return Err(t!("port must route via proxy or direct", "порт идёт через прокси или напрямую").into());
        }
        let mut next = self.s.clone();
        next.ports.push(Port { listen: listen.into(), port, name: name.trim().into(), target, sites: false });
        self.commit(next)?;
        Ok(format!("{listen}:{port}"))
    }

    pub fn update_port(&mut self, old: u16, listen: &str, port: u16, name: &str, target: Target) -> Result<(), String> {
        self.validate_port(listen, port, Some(old))?;
        if matches!(target, Target::Port(_)) {
            return Err(t!("port must route via proxy or direct", "порт идёт через прокси или напрямую").into());
        }
        let mut next = self.s.clone();
        let p = next.ports.iter_mut().find(|p| p.port == old).ok_or(t!("port not found", "порт не найден"))?;
        p.listen = listen.into();
        p.port = port;
        p.name = name.trim().into();
        p.target = target;
        // Правила «как порт N» идут за портом и при смене номера.
        if old != port {
            for t in next.programs.iter_mut().map(|x| &mut x.target).chain(next.sites.iter_mut().map(|x| &mut x.target)) {
                if *t == Target::Port(old) {
                    *t = Target::Port(port);
                }
            }
        }
        self.commit(next)
    }

    pub fn remove_port(&mut self, port: u16) -> Result<String, String> {
        let mut next = self.s.clone();
        next.ports.retain(|p| p.port != port);
        self.commit(next)?;
        Ok(tf!("Port {port} deleted", "Порт {port} удалён"))
    }

    /// Порт по кнопке «Дать порт…»/«+ Порт» с прокси: возвращает адрес для буфера обмена.
    pub fn give_port(&mut self, proxy_id: &str, listen: &str, port: u16, name: &str) -> Result<String, String> {
        if self.s.proxy(proxy_id).is_none() {
            return Err(t!("proxy not found", "прокси не найден").into());
        }
        self.add_port(listen, port, name, Target::Proxy(proxy_id.into()))
    }

    // ── Программы

    pub fn add_program(&mut self, p: Program) -> Result<String, String> {
        if p.root.is_empty() && p.files.is_empty() {
            return Err(t!("nothing selected to capture", "не выбрано, что ловить").into());
        }
        let mut next = self.s.clone();
        let mut p = normalize_program(p);
        let name = p.name.clone();
        self.unique_program_name(&name, None)?;
        give_launch_port(&next, &mut p, None);
        next.programs.push(p.clone());
        self.commit(next)?;
        self.log.push(tf!("app added: {name}", "программа добавлена: {name}"));
        let lnk = self.sync_shortcuts(None, Some(&p));
        Ok(match lnk {
            Ok(true) => tf!("{name} added, shortcut \"{name} Shuntway\" is on the desktop", "{name} добавлена, ярлык «{name} Shuntway» — на рабочем столе"),
            Ok(false) => tf!("{name} added", "{name} добавлена"),
            Err(e) => tf!("{name} added, but the shortcut was not created: {e}", "{name} добавлена, но ярлык не создан: {e}"),
        })
    }

    pub fn update_program(&mut self, index: usize, p: Program) -> Result<(), String> {
        let mut next = self.s.clone();
        let mut p = normalize_program(p);
        self.unique_program_name(&p.name, Some(index))?;
        let old = next.programs.get(index).cloned().ok_or(t!("app not found", "программа не найдена"))?;
        give_launch_port(&next, &mut p, Some(index));
        next.programs[index] = p.clone();
        self.commit(next)?;
        self.log.push(tf!("app changed: {}", "программа изменена: {}", p.name));
        self.sync_shortcuts(Some(&old), Some(&p)).map(|_| ()).map_err(|e| tf!("saved, but the shortcut was not updated: {e}", "сохранено, но ярлык не обновился: {e}"))
    }

    /// Ярлыки программы с «Ярлыком с прокси»: на рабочем столе и (по галке) в меню «Пуск».
    fn launch_lnks(p: &Program) -> Vec<PathBuf> {
        let Some(l) = &p.launch else { return Vec::new() };
        let file: String = p.name.chars().map(|c| if "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
        let file = format!("{} Shuntway.lnk", file.trim());
        let mut v: Vec<PathBuf> = sys::shell_folder(true).map(|d| d.join(&file)).into_iter().collect();
        if l.start_menu {
            v.extend(sys::shell_folder(false).map(|d| d.join(&file)));
        }
        v
    }

    /// Привести ярлыки к новому виду программы: лишние (была с ярлыком, переименована, убрана галка «Пуск») —
    /// удалить, нужные — создать заново (путь Shuntway и иконка могли смениться). Ok(true) — ярлык есть.
    fn sync_shortcuts(&mut self, old: Option<&Program>, new: Option<&Program>) -> Result<bool, String> {
        if cfg!(test) {
            return Ok(new.is_some_and(|p| p.launch.is_some()));
        }
        let want = new.map(Self::launch_lnks).unwrap_or_default();
        for f in old.map(Self::launch_lnks).unwrap_or_default() {
            if !want.contains(&f) {
                let _ = std::fs::remove_file(&f);
            }
        }
        let (Some(p), Some(l)) = (new, new.and_then(|p| p.launch.as_ref())) else { return Ok(false) };
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        for f in &want {
            Self::write_shortcut(f, &me, p, l)?;
        }
        self.log.push(tf!("shortcut \"{} Shuntway\" created", "ярлык «{} Shuntway» создан", p.name));
        Ok(!want.is_empty())
    }

    fn write_shortcut(lnk: &Path, me: &Path, p: &Program, l: &Launch) -> Result<(), String> {
        let desc = tf!("{} via Shuntway", "{} через Shuntway", p.name);
        sys::create_shortcut(lnk, me, &format!("--run \"{}\"", p.name), Path::new(&l.exe), &desc)
    }

    /// После установки в Program Files: перенаправить существующие «Ярлыки с прокси», указывающие на прежний exe,
    /// на установленный exe (имена, аргументы и иконки те же).
    #[cfg(windows)]
    pub fn retarget_shortcuts(&mut self, old_exe: &Path) -> usize {
        if cfg!(test) {
            return 0;
        }
        let Ok(me) = std::env::current_exe() else { return 0 };
        let norm = |p: &Path| {
            std::fs::canonicalize(p)
                .map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase())
                .unwrap_or_else(|_| p.to_string_lossy().to_lowercase())
        };
        let old = norm(old_exe);
        let mut count = 0;
        for p in self.s.programs.clone() {
            let Some(l) = &p.launch else { continue };
            for f in Self::launch_lnks(&p) {
                if !f.is_file() || !sys::shortcut_target(&f).is_some_and(|t| norm(&t) == old) {
                    continue;
                }
                match Self::write_shortcut(&f, &me, &p, l) {
                    Ok(()) => count += 1,
                    Err(e) => self.log.push(tf!("shortcut \"{} Shuntway\" not updated: {e}", "ярлык «{} Shuntway» не обновился: {e}", p.name)),
                }
            }
        }
        if count > 0 {
            self.log.push(tf!("proxy shortcuts updated: {count}", "обновлено ярлыков с прокси: {count}"));
        }
        count
    }

    /// «Пересоздать ярлык» в меню программы (удалили ярлык, сменилась папка Shuntway).
    pub fn recreate_shortcut(&mut self, index: usize) -> Result<String, String> {
        let p = self.s.programs.get(index).cloned().ok_or(t!("app not found", "программа не найдена"))?;
        match self.sync_shortcuts(None, Some(&p))? {
            true => Ok(tf!("Shortcut \"{} Shuntway\" is on the desktop", "Ярлык «{} Shuntway» — на рабочем столе", p.name)),
            false => Err(t!("this app is intercepted, it has no shortcut", "эта программа под перехватом, ярлыка у неё нет").into()),
        }
    }

    /// Имя программы — её правило в Xray («program <имя>»): два одинаковых имени дали бы два одинаковых правила.
    fn unique_program_name(&self, name: &str, skip: Option<usize>) -> Result<(), String> {
        let taken = self.s.programs.iter().enumerate().any(|(i, x)| Some(i) != skip && x.name.trim().eq_ignore_ascii_case(name.trim()));
        if taken {
            return Err(tf!("app \"{}\" already exists — choose another name", "программа «{}» уже есть — дайте другое имя", name.trim()));
        }
        Ok(())
    }

    pub fn set_program_target(&mut self, index: usize, target: Target) -> Result<(), String> {
        let mut next = self.s.clone();
        next.programs.get_mut(index).ok_or(t!("app not found", "программа не найдена"))?.target = target;
        self.commit(next)
    }

    pub fn remove_program(&mut self, index: usize) -> Result<(), String> {
        let mut next = self.s.clone();
        let old = (index < next.programs.len()).then(|| next.programs.remove(index));
        self.commit(next)?;
        if let Some(o) = &old {
            self.log.push(tf!("app deleted: {}", "программа удалена: {}", o.name));
        }
        let _ = self.sync_shortcuts(old.as_ref(), None);
        Ok(())
    }

    // ── Сайты

    /// Сайт: основной домен/IP и ещё (по одному в строке). Неверные строки — ошибкой, ничего не сохраняется.
    pub fn set_site(&mut self, index: Option<usize>, domain: &str, extra: &str, target: Target) -> Result<String, String> {
        let main = match parse_address(domain) {
            Some(Address::Domain(d)) | Some(Address::Ip(d)) => d,
            None => return Err(tf!("\"{}\" is not a domain or IP", "«{}» — не домен и не IP", domain.trim())),
        };
        let mut more = Vec::new();
        for l in extra.lines().map(str::trim).filter(|l| !l.is_empty()) {
            match parse_address(l) {
                Some(Address::Domain(d)) | Some(Address::Ip(d)) => {
                    if d != main && !more.contains(&d) {
                        more.push(d)
                    }
                }
                None => return Err(tf!("\"{l}\" is not a domain or IP", "«{l}» — не домен и не IP")),
            }
        }
        let mut next = self.s.clone();
        let site = Site { domain: main.clone(), extra: more, target };
        if next.sites.iter().enumerate().any(|(i, x)| Some(i) != index && x.domain == main) {
            return Err(tf!("{main} already exists", "{main} уже есть"));
        }
        match index {
            Some(i) => *next.sites.get_mut(i).ok_or(t!("site not found", "сайт не найден"))? = site,
            None => next.sites.push(site),
        }
        self.commit(next)?;
        self.log.push(if index.is_some() { tf!("site changed: {main}", "сайт изменён: {main}") } else { tf!("site added: {main}", "сайт добавлен: {main}") });
        Ok(main)
    }

    pub fn set_site_target(&mut self, index: usize, target: Target) -> Result<(), String> {
        let mut next = self.s.clone();
        next.sites.get_mut(index).ok_or(t!("site not found", "сайт не найден"))?.target = target;
        self.commit(next)
    }

    pub fn remove_site(&mut self, index: usize) -> Result<(), String> {
        let mut next = self.s.clone();
        let old = (index < next.sites.len()).then(|| next.sites.remove(index));
        self.commit(next)?;
        if let Some(o) = old {
            self.log.push(tf!("site deleted: {}", "сайт удалён: {}", o.domain));
        }
        Ok(())
    }

    /// Маршруты сайтов в адаптер перехвата под текущее состояние (`Settings::routes_only`): недостающие — поставить,
    /// лишние — снять. Адаптер только что создан — подождать его (до 5 с). Не поставился маршрут — в журнал (сайт
    /// пойдёт напрямую, как без Shuntway).
    fn sync_routes(&mut self) {
        if cfg!(test) {
            return;
        }
        let want = if self.s.enabled && self.s.routes_only() && self.core.running() { self.s.site_nets(self.caps.ipv6) } else { Default::default() };
        if want == self.routes {
            return;
        }
        let name = xrayconf::TUN_NAME;
        if !want.is_empty() {
            for _ in 0..50 {
                if sys::adapter_exists(name) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        for (ip, bits) in self.routes.difference(&want).copied().collect::<Vec<_>>() {
            let _ = sys::route(name, ip, bits, false);
            self.routes.remove(&(ip, bits));
        }
        let mut errors = Vec::new();
        for (ip, bits) in want.difference(&self.routes).copied().collect::<Vec<_>>() {
            match sys::route(name, ip, bits, true) {
                Ok(()) => {
                    self.routes.insert((ip, bits));
                }
                Err(e) => errors.push(e),
            }
        }
        if let Some(e) = errors.first() {
            self.log.push(tf!("site routes not set ({}): {e}", "маршруты сайтов не поставились ({}): {e}", errors.len()));
        }
    }

    // ── Защита от утечек

    /// Временная защита под текущее состояние (`firewall::guard_for`): стоит другая — заменить. Не поставилась
    /// полная — ошибка для окна (режим «Всё…» без защиты); блок DNS — только в журнал (интернет работает).
    fn sync_guard(&mut self) -> Result<(), String> {
        if cfg!(test) {
            return Ok(());
        }
        // Linux: куда перенаправлять DNS программ (порт DNS Shuntway мог смениться — защита переставится).
        #[cfg(target_os = "linux")]
        if let Err(e) = firewall::set_dns_port(self.s.dns_port) {
            self.log.push(tf!("DNS redirection not set: {e}", "перенаправление DNS не поставилось: {e}"));
        }
        let mut want = firewall::guard_for(&self.s, self.core.running());
        // Только тестовый экземпляр (`--offscreen`): сравнение «с защитой / без» в живой проверке.
        if std::env::var_os("SHUNTWAY_TEST_NO_GUARD").is_some() && std::env::args().any(|a| a == "--offscreen") {
            want = firewall::Guard::Off;
        }
        let apps = if want == firewall::Guard::Off {
            Vec::new()
        } else {
            // Xray ещё не скачан — разрешён хотя бы сам Shuntway (скачать Xray).
            match self.exe() {
                Some(x) => self.firewall_apps(&x),
                None => std::env::current_exe().map(|p| vec![p.to_string_lossy().to_string()]).unwrap_or_default(),
            }
        };
        let doh = self.s.block_dns_bypass;
        if (want, &apps, doh) == (self.guard.0, &self.guard.1, self.guard.2) {
            return Ok(());
        }
        match firewall::set_temp(want, &apps, doh) {
            Ok(()) => {
                if want != self.guard.0 {
                    self.log.push(match want {
                        firewall::Guard::Off => t!("temporary protection removed", "временная защита снята"),
                        firewall::Guard::Dns => t!("temporary protection: DNS only via Shuntway", "временная защита: DNS только через Shuntway"),
                        firewall::Guard::Full => t!("temporary protection: internet via Xray only", "временная защита: интернет только через Xray"),
                    });
                }
                self.guard = (want, apps, doh);
                Ok(())
            }
            Err(e) => {
                self.log.push(tf!("temporary protection not set: {e}", "временная защита не поставилась: {e}"));
                if want == firewall::Guard::Full {
                    Err(tf!("leak protection was not set: {e}", "защита от утечек не поставилась: {e}"))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Кому можно в интернет мимо перехвата: Xray и сам Shuntway (проверки прокси, обновление Xray).
    /// Пути — настоящие (через ссылки и junction): Windows сверяет программу по реальному пути.
    fn firewall_apps(&self, xray: &Path) -> Vec<String> {
        let real = |p: &Path| {
            std::fs::canonicalize(p)
                .map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_string())
                .unwrap_or_else(|_| p.to_string_lossy().to_string())
        };
        let mut v = vec![real(xray)];
        v.extend(std::env::current_exe().ok().map(|p| real(&p)));
        v
    }

    /// Кнопка «Постоянная защита». Включить — интернет только через Xray (и при его падении, и при «Выключено»,
    /// и при закрытом приложении), пока не выключат здесь или `--unblock`. Выключить — фильтры снимаются целиком.
    pub fn set_firewall(&mut self, on: bool) -> Result<String, String> {
        if on {
            let exe = self.ensure_core()?;
            let apps = self.firewall_apps(&exe);
            firewall::enable(&apps)?;
            self.fw_apps = apps;
            self.s.firewall = true;
            self.log.push(t!("permanent protection enabled: internet via Xray only", "постоянная защита включена: в интернет только через Xray"));
            // «Только сайты» с постоянной защитой — перехват всего (`Settings::routes_only`): применить.
            self.apply()?;
            Ok(if self.s.enabled && self.failure.is_none() {
                t!("Permanent protection enabled: internet via Xray only", "Постоянная защита включена: в интернет только через Xray").into()
            } else {
                t!(
                    "Permanent protection enabled. Xray is not running — no internet until turned on",
                    "Постоянная защита включена. Xray сейчас не работает — интернета нет, пока не включите",
                )
                .into()
            })
        } else {
            firewall::disable()?;
            self.fw_apps.clear();
            self.s.firewall = false;
            self.log.push(t!("permanent protection disabled: filters removed", "постоянная защита выключена: фильтры сняты"));
            self.apply()?;
            Ok(t!("Permanent protection disabled", "Постоянная защита выключена").into())
        }
    }

    /// Сверка с Windows (фильтры могли снять `--unblock` или вручную). Только чтение WFP.
    pub fn sync_firewall(&mut self) {
        if let Ok(on) = firewall::is_on() {
            if !on {
                self.fw_apps.clear();
            }
            if on != self.s.firewall {
                self.s.firewall = on;
                let state = if on { t!("on", "стоит") } else { t!("off", "снята") };
                self.log.push(tf!("permanent protection is {state} in the system", "постоянная защита в системе: {state}"));
                let _ = self.save();
            }
        }
    }

    // ── Запуск и копия настроек

    pub fn set_autostart(&mut self, on: bool) -> Result<(), String> {
        sys::set_autostart(on)?;
        self.s.start.autostart = on;
        self.log.push(if on { t!("autostart on", "автозапуск включён") } else { t!("autostart off", "автозапуск выключен") });
        self.save()
    }

    pub fn set_start(&mut self, on_start: OnStart, mode: Option<Mode>) -> Result<(), String> {
        self.s.start.on_start = on_start;
        self.s.start.mode = mode;
        self.save()
    }

    /// Язык из файла настроек без загрузки всего приложения (для `--unblock`).
    pub fn saved_language() -> Language {
        std::fs::read(paths::settings_file())
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| serde_json::from_value(v.get("language")?.clone()).ok())
            .unwrap_or_default()
    }

    pub fn mark_update_check(&mut self, when: u64) -> Result<(), String> {
        self.s.last_update_check = when;
        self.save()
    }

    pub fn set_language(&mut self, lang: Language) -> Result<(), String> {
        self.s.language = lang;
        crate::i18n::set(lang);
        self.save()
    }

    /// Сохранить копию настроек (пароли своих прокси — открытым текстом; серверов подписок в ней нет).
    pub fn export(&self, path: &Path) -> Result<(), String> {
        core::write_json(path, &serde_json::to_value(self.s.for_export()).unwrap())
    }

    /// Загрузить копию: заменяет все группы, порты, программы, сайты и режим. Версия Xray и запуск — свои.
    pub fn import(&mut self, path: &Path) -> Result<String, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| tf!("not Shuntway settings: {e}", "не настройки Shuntway: {e}"))?;
        self.import_value(v)
    }

    /// Подписки, ещё ни разу не скачанные здесь (новая копия настроек — без серверов): скачать сразу, без срока.
    pub fn subs_to_fetch(&self) -> Vec<String> {
        self.s.subs.iter().filter(|x| x.updated == 0 && x.tried == 0).map(|x| x.id.clone()).collect()
    }

    /// Как `import`, но копия уже прочитана (из консоли).
    pub fn import_value(&mut self, v: serde_json::Value) -> Result<String, String> {
        let mut next = Settings::from_json(v)?;
        let mut seen = std::collections::HashSet::new();
        if let Some(p) = next.ports.iter().find(|p| !seen.insert(p.port)) {
            return Err(tf!("port {} appears twice in file", "в файле порт {} указан дважды", p.port));
        }
        next.core_version = self.s.core_version.clone();
        next.start = self.s.start.clone();
        next.api_port = self.s.api_port;
        next.enabled = self.s.enabled;
        // Защита — состояние Windows, а не копии настроек.
        next.firewall = self.s.firewall;
        next.language = self.s.language;
        next.last_update_check = self.s.last_update_check;
        let n = next.proxies().count();
        self.commit(next)?;
        let mut msg = tf!("Loaded: groups {}, proxies {n}, ports {}", "Загружено: групп {}, прокси {n}, портов {}", self.s.groups.len(), self.s.ports.len());
        if !self.subs_to_fetch().is_empty() {
            msg.push_str(t!(" · subscriptions are being downloaded", " · подписки скачиваются"));
        }
        self.log.push(tf!("settings copy loaded — {msg}", "загружена копия настроек — {msg}"));
        Ok(msg)
    }
}

/// Пути программы — с настоящим регистром (Xray сравнивает пути с учётом регистра).
/// Свой порт программе с ярлыком: прежний, если был; иначе первый свободный из 28100–28999, не занятый портами,
/// другими программами и служебным портом.
fn give_launch_port(s: &Settings, p: &mut Program, index: Option<usize>) {
    let Some(l) = p.launch.as_mut() else { return };
    if l.port == 0 {
        l.port = index.and_then(|i| s.programs.get(i)).and_then(|x| x.launch.as_ref()).map(|x| x.port).unwrap_or(0);
    }
    if l.port != 0 {
        return;
    }
    let used: Vec<u16> = s.ports.iter().map(|x| x.port).chain(s.launch_ports().map(|(_, n)| n)).chain([s.api_port]).collect();
    l.port = (28100..29000)
        .find(|n| !used.contains(n) && (cfg!(test) || crate::check::port_busy("127.0.0.1", *n).is_none()))
        .unwrap_or(0);
}

fn normalize_program(mut p: Program) -> Program {
    let fix = |s: &str| -> String {
        if !(s.contains('\\') || s.contains('/')) {
            return s.to_string();
        }
        std::fs::canonicalize(s)
            .map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_string())
            .unwrap_or_else(|_| s.to_string())
    };
    p.root = if p.root.is_empty() { String::new() } else { fix(&p.root) };
    p.files = p.files.iter().map(|f| fix(f)).collect();
    if p.name.trim().is_empty() {
        p.name = Path::new(if p.root.is_empty() { p.files.first().map(String::as_str).unwrap_or("") } else { &p.root })
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
    }
    p
}

fn server(k: &ProxyKind) -> Option<&ProxyServer> {
    match k {
        ProxyKind::Http(s) | ProxyKind::Socks(s) => Some(s),
        ProxyKind::Vless(_) | ProxyKind::Xray(_) => None,
    }
}

/// Тот же HTTP/SOCKS5-прокси (тип, адрес, порт, логин, TLS), пароль может отличаться.
fn same_login(a: &ProxyKind, b: &ProxyKind) -> bool {
    match (a, b) {
        (ProxyKind::Http(x), ProxyKind::Http(y)) | (ProxyKind::Socks(x), ProxyKind::Socks(y)) => {
            x.address.eq_ignore_ascii_case(&y.address) && x.port == y.port && x.user == y.user && x.tls == y.tls
        }
        _ => false,
    }
}

/// Латиница для id.
/// Выключить автовыбор у групп `ids`; группы, чей «Авто» где-то выбран, пропускаются (иначе трафик ушёл бы в блок).
/// Возвращает (выключены, пропущены) — названия.
fn auto_off(s: &mut Settings, ids: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut done, mut skipped) = (Vec::new(), Vec::new());
    for id in ids {
        let (a, b, c, vpn) = s.usage(&subscription::auto_id(id));
        let Some(g) = s.groups.iter_mut().find(|g| &g.id == id && g.auto) else { continue };
        if a + b + c > 0 || vpn {
            skipped.push(g.name.clone());
        } else {
            g.auto = false;
            done.push(g.name.clone());
        }
    }
    (done, skipped)
}

fn auto_off_message(done: &[String], skipped: &[String]) -> String {
    let mut msg = String::new();
    if !done.is_empty() {
        msg = tf!("Auto exit off also in: {}", "Выход «Авто» выключен и в: {}", done.join(", "));
    }
    if !skipped.is_empty() {
        if !msg.is_empty() {
            msg.push_str(". ");
        }
        msg += &tf!(
            "Left on (\"Auto\" is selected somewhere): {}",
            "Оставлен включённым (его «Авто» где-то выбран): {}",
            skipped.join(", ")
        );
    }
    msg
}

/// Название подписки: от провайдера, иначе адрес сайта из ссылки.
/// Linux: перехват (режимы с программами и сайтами, «Всё…») и защита от утечек у окна (не root) — только в своей
/// группе процессов (её делает systemd пользователя при запуске окна): по ней защита отличает трафик Shuntway от
/// остальных программ. Права root окно получает само (помощник, пароль). Тесты логики — без этого, как в Windows.
#[cfg(all(target_os = "linux", not(test)))]
fn linux_limits(s: &Settings) -> Result<(), String> {
    if (s.needs_tun() || s.firewall) && !sys::is_root() && sys::own_cgroup().is_none() {
        return Err(t!(
            "Interception and leak protection need a systemd user session (start Shuntway from the applications menu)",
            "Перехвату и защите от утечек нужен сеанс systemd пользователя (запустите Shuntway из меню программ)",
        )
        .into());
    }
    Ok(())
}

pub fn sub_title(s: &Subscription) -> String {
    if !s.info.title.is_empty() {
        return s.info.title.clone();
    }
    let host = s.url.split("://").nth(1).unwrap_or(&s.url).split(['/', '?', '#']).next().unwrap_or("");
    host.to_string()
}

fn latin(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_ips_keep_newest_when_full() {
        let mut a = test_app();
        let ip = |i: u32| std::net::IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
        a.add_site_ips("Example.org", (0..256).map(ip).collect());
        assert_eq!(a.s.site_ips["example.org"].len(), 256);
        // Полный список: новый адрес остаётся (вытесняется прежний), а не теряется.
        a.add_site_ips("example.org", vec![ip(1000)]);
        let set = &a.s.site_ips["example.org"];
        assert_eq!(set.len(), 256);
        assert!(set.contains(&ip(1000).to_string()));
        // Уже известные адреса — ничего не меняется.
        let before = set.clone();
        a.add_site_ips("example.org", vec![ip(1000), ip(5)]);
        assert_eq!(a.s.site_ips["example.org"], before);
    }
    fn test_app() -> App {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("shuntway-app-test-{}-{n}.json", std::process::id()));
        let log = Log::default();
        App {
            s: Settings::first_run(),
            core: Core::new(log.clone()),
            log,
            caps: Caps::default(),
            latest: None,
            busy: BTreeMap::new(),
            check_errors: BTreeMap::new(),
            failure: None,
            last_recover: None,
            restart_due: false,
            fw_apps: Vec::new(),
            guard: Default::default(),
            routes: Default::default(),
            live: None,
            dns: None,
            dns_plan: Default::default(),
            on_site: None,
            settings_path: path,
        }
    }

    fn sub_fetched(addrs: &[(&str, &str)]) -> Fetched {
        let servers = addrs
            .iter()
            .map(|(key, addr)| subscription::Server {
                key: key.to_string(),
                kind: ProxyKind::Socks(ProxyServer { address: addr.to_string(), port: 1080, ..Default::default() }),
            })
            .collect();
        Fetched { sections: vec![subscription::Section { name: "Germany".into(), servers, balancer: true, dup_of: None }], ..Default::default() }
    }

    fn auto_app() -> (App, String, Vec<String>) {
        let mut a = test_app();
        let ids: Vec<String> = (1..=3).map(|i| format!("p{i}")).collect();
        let proxies = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Proxy {
                id: id.clone(),
                name: String::new(),
                kind: ProxyKind::Socks(ProxyServer { address: format!("203.0.113.{}", i + 1), port: 1080, ..Default::default() }),
                check: None,
                gone: false,
            })
            .collect();
        a.s.groups = vec![Group { id: "g".into(), name: "G".into(), proxies, auto: true, autosel: AutoSettings::on(), ..Default::default() }];
        // Включено, «Всё, кроме…»: действуют и порты, и сайты, и выход VPN.
        a.s.enabled = true;
        a.s.mode = Mode::AllExcept;
        (a, subscription::auto_id("g"), ids)
    }

    fn set_ms(a: &mut App, id: &str, ms: Option<u32>) {
        let c = match ms {
            Some(ms) => Check { ok: true, ms, ..Default::default() },
            None => Check { ok: false, ..Default::default() },
        };
        a.set_check(id, c, None);
    }

    #[test]
    fn auto_switches_only_on_failure_by_default() {
        let (mut a, auto, ids) = auto_app();
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        set_ms(&mut a, &ids[0], Some(300));
        set_ms(&mut a, &ids[1], Some(80));
        set_ms(&mut a, &ids[2], Some(120));
        // Первый выбор — лучший, без сообщения.
        assert_eq!(a.auto_checked("g", 1000).unwrap(), None);
        assert_eq!(a.s.groups[0].autosel.pick, ids[1]);
        assert_eq!(a.s.groups[0].autosel.checked, 1000);
        assert_eq!(a.s.out_tag(&Target::Proxy(auto.clone())), ids[1]);
        // Стал быстрее другой — по умолчанию остаёмся.
        set_ms(&mut a, &ids[0], Some(20));
        assert_eq!(a.auto_checked("g", 2000).unwrap(), None);
        assert_eq!(a.s.groups[0].autosel.pick, ids[1]);
        // Текущий упал — на лучший из живых, с сообщением.
        set_ms(&mut a, &ids[1], None);
        let msg = a.auto_checked("g", 3000).unwrap().unwrap();
        assert!(msg.contains("203.0.113.1"), "{msg}");
        assert_eq!(a.s.out_tag(&Target::Proxy(auto.clone())), ids[0]);
        // Упали все — выбор остаётся прежним (не на что переключать).
        for id in &ids {
            set_ms(&mut a, id, None);
        }
        assert_eq!(a.auto_checked("g", 4000).unwrap(), None);
        assert_eq!(a.s.groups[0].autosel.pick, ids[0]);
    }

    #[test]
    fn auto_faster_needs_real_gain() {
        let (mut a, auto, ids) = auto_app();
        a.s.vpn = Some(auto.clone());
        a.s.groups[0].autosel.faster = true;
        set_ms(&mut a, &ids[0], Some(200));
        a.auto_checked("g", 1).unwrap();
        assert_eq!(a.s.groups[0].autosel.pick, ids[0]);
        // На 20 мс быстрее — не повод.
        set_ms(&mut a, &ids[1], Some(180));
        assert_eq!(a.auto_checked("g", 2).unwrap(), None);
        // Вдвое быстрее — переходим.
        set_ms(&mut a, &ids[2], Some(90));
        assert!(a.auto_checked("g", 3).unwrap().is_some());
        assert_eq!(a.s.vpn_tag(), ids[2]);
    }

    /// Уход «Авто» с упавшего или пропавшего сервера — перезапуск Xray (висящие соединения); «на более быстрый» при
    /// живом текущем и первый выбор — без перезапуска.
    #[test]
    fn auto_restart_only_when_leaving_dead() {
        let (mut a, auto, ids) = auto_app();
        a.s.vpn = Some(auto.clone());
        a.s.groups[0].autosel.faster = true;
        set_ms(&mut a, &ids[0], Some(200));
        a.auto_checked("g", 1).unwrap();
        assert!(!a.restart_due, "первый выбор");
        set_ms(&mut a, &ids[1], Some(90));
        assert!(a.auto_checked("g", 2).unwrap().is_some());
        assert_eq!(a.s.groups[0].autosel.pick, ids[1]);
        assert!(!a.restart_due, "на более быстрый — текущий жив");
        set_ms(&mut a, &ids[1], None);
        assert!(a.auto_checked("g", 3).unwrap().is_some());
        assert!(a.restart_due, "текущий не ответил");
        a.restart_if_due().unwrap();
        assert!(!a.restart_due, "перезапуск один");
        // Текущий пропал из подписки (серый) — уход с перезапуском.
        set_ms(&mut a, &ids[1], Some(50));
        let pick = a.s.groups[0].autosel.pick.clone();
        a.s.groups[0].proxies.iter_mut().find(|p| p.id == pick).unwrap().gone = true;
        assert!(a.auto_checked("g", 4).unwrap().is_some());
        assert!(a.restart_due, "пропал");
        // «Авто» нигде не выбран — переход только запоминается, Xray не трогаем.
        a.restart_due = false;
        a.s.vpn = None;
        let pick = a.s.groups[0].autosel.pick.clone();
        set_ms(&mut a, &pick, None);
        a.auto_checked("g", 5).unwrap();
        assert!(!a.restart_due, "не выбран");
    }

    /// Смена сети: текущий не ответил — на лучший по прошлой проверке, перезапуск; срок проверки группы прежний.
    /// «Сменить сервер» в трее — на лучший из остальных, перезапуск; других отвечающих нет — отказ.
    #[test]
    fn auto_failed_and_next() {
        let (mut a, auto, ids) = auto_app();
        a.s.vpn = Some(auto.clone());
        set_ms(&mut a, &ids[0], Some(100));
        set_ms(&mut a, &ids[1], Some(200));
        set_ms(&mut a, &ids[2], Some(300));
        a.auto_checked("g", 1000).unwrap();
        assert_eq!(a.s.groups[0].autosel.pick, ids[0]);
        let failed = Check { ok: false, ..Default::default() };
        assert!(a.auto_failed("g", &ids[0], failed, Some("timeout".into())).unwrap().is_some());
        assert_eq!(a.s.groups[0].autosel.pick, ids[1]);
        assert_eq!(a.s.groups[0].autosel.checked, 1000, "проверяли не группу");
        assert!(a.restart_due);
        a.restart_due = false;
        // Трей: остальные — ids[0] не отвечает, ids[2] отвечает.
        assert!(a.auto_next("g").unwrap().contains("203.0.113.3"));
        assert_eq!(a.s.vpn_tag(), ids[2]);
        assert!(a.restart_due);
        a.restart_due = false;
        set_ms(&mut a, &ids[1], None);
        assert!(a.auto_next("g").is_err(), "других отвечающих нет");
        assert_eq!(a.s.vpn_tag(), ids[2]);
        assert!(!a.restart_due);
    }

    /// Фоновая проверка «Авто» — только когда он действует: Shuntway включена и режим использует эту цель.
    #[test]
    fn autos_only_when_active() {
        let (mut a, auto, _) = auto_app();
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        assert_eq!(a.autos_due(10_000).0, ["g"]);
        a.s.enabled = false;
        assert!(a.autos_due(10_000).0.is_empty(), "выключено — ничего");
        a.s.enabled = true;
        a.s.mode = Mode::AllVpn;
        assert!(a.autos_due(10_000).0.is_empty(), "«Всё через VPN»: порты идут через выход VPN, «Авто» порта не действует");
        a.s.vpn = Some(auto.clone());
        assert_eq!(a.autos_due(10_000).0, ["g"]);
        a.s.mode = Mode::PortsOnly;
        a.s.ports.clear();
        assert!(a.autos_due(10_000).0.is_empty(), "«Только порты»: выход VPN не действует");
    }

    #[test]
    fn auto_off_refused_while_used_and_due() {
        let (mut a, auto, _) = auto_app();
        // Нигде не выбран — в фоне ничего.
        assert_eq!(a.autos_due(10_000), (vec![], None));
        a.s.sites.push(Site { domain: "example.org".into(), extra: vec![], target: Target::Proxy(auto.clone()) });
        assert_eq!(a.autos_due(10_000).0, ["g"]);
        a.s.groups[0].autosel.checked = 10_000;
        assert_eq!(a.autos_due(10_000), (vec![], Some(10_000 + 15 * 60)));
        // «Не проверять» — тоже ничего.
        a.s.groups[0].autosel.every = 0;
        assert_eq!(a.autos_due(99_999), (vec![], None));
        let err = a.set_group_auto("g", false, AutoSettings::default()).unwrap_err();
        assert!(err.contains('1'), "{err}");
        a.s.sites.clear();
        a.set_group_auto("g", false, AutoSettings::default()).unwrap();
        assert!(a.s.auto_group(&auto).is_none());
        assert_eq!(a.s.out_tag(&Target::Proxy(auto)), BLOCK);
    }

    #[test]
    fn eco_on_off_restores() {
        let (mut a, auto, ids) = auto_app();
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        a.s.sites.push(Site { domain: "example.org".into(), extra: vec![], target: Target::Proxy(auto.clone()) });
        a.s.vpn = Some(auto.clone());
        a.s.groups[0].autosel.pick = ids[1].clone();
        a.s.subs.push(Subscription { id: "sub1".into(), url: "https://example.org/s".into(), ..Default::default() });
        assert!(!a.s.eco_on());
        let msg = a.set_eco(true).unwrap();
        assert!(a.s.eco_on(), "{:?}", a.s.eco_break());
        assert!(msg.contains('3'), "{msg}");
        // «Авто» заменён сервером, на котором он был; в фоне — ничего.
        assert_eq!(a.s.ports[0].target, Target::Proxy(ids[1].clone()));
        assert_eq!(a.s.vpn.as_deref(), Some(ids[1].as_str()));
        assert!(!a.s.groups[0].auto);
        assert_eq!(a.s.subs[0].every, subscription::Every::Manual);
        assert!(!a.s.update_check);
        assert_eq!(a.autos_due(99_999), (vec![], None));
        assert!(a.subs_due(99_999).0.is_empty() && a.subs_due(99_999).1.is_none());
        // Сайт за время экономии перевели на «Напрямую» — туда «Авто» не возвращается.
        a.s.sites[0].target = Target::Direct;
        a.set_eco(false).unwrap();
        assert!(!a.s.eco_on());
        assert!(a.s.eco.is_none());
        assert_eq!(a.s.ports[0].target, Target::Proxy(auto.clone()));
        assert_eq!(a.s.vpn, Some(auto.clone()));
        assert_eq!(a.s.sites[0].target, Target::Direct);
        assert!(a.s.groups[0].auto);
        assert_eq!(a.s.groups[0].autosel.every, 15, "настройки «Авто» — прежние");
        assert_eq!(a.s.subs[0].every, subscription::Every::Provider);
        assert!(a.s.update_check);
    }

    #[test]
    fn eco_broken_by_hand_forgets() {
        let (mut a, _, _) = auto_app();
        a.set_eco(true).unwrap();
        assert!(a.s.eco.is_some());
        a.set_group_auto("g", true, AutoSettings::on()).unwrap();
        assert!(!a.s.eco_on());
        assert!(a.s.eco.is_none(), "нарушили — прежнее забыто");
        assert!(a.s.eco_break().unwrap().contains('G'));
        // Поиск версии — тоже нарушение.
        a.set_group_auto("g", false, AutoSettings::default()).unwrap();
        a.set_eco(true).unwrap();
        a.set_update_check(true).unwrap();
        assert!(!a.s.eco_on() && a.s.eco.is_none());
    }

    #[test]
    fn eco_off_with_nothing_to_restore() {
        let mut a = test_app();
        a.s.update_check = false;
        assert!(a.s.eco_on());
        a.set_eco(false).unwrap();
        assert!(!a.s.eco_on(), "выключение кнопкой всегда снимает галочку");
    }

    #[test]
    fn eco_new_subscription_without_auto() {
        let mut a = test_app();
        a.set_eco(true).unwrap();
        let sub = Subscription { url: "https://example.org/s".into(), ..Default::default() };
        a.add_subscription(sub, &sub_fetched(&[("de1", "203.0.113.1")]), 100).unwrap();
        assert!(a.s.eco_on(), "{:?}", a.s.eco_break());
        let g = a.s.groups.iter().find(|g| !g.sub.is_empty()).unwrap().id.clone();
        a.set_eco(false).unwrap();
        assert!(a.s.groups.iter().find(|x| x.id == g).unwrap().auto, "автовыбор провайдера вернулся");
        assert_eq!(a.s.subs[0].every, subscription::Every::Provider);
    }

    #[test]
    fn gone_server_resolved() {
        let mut a = test_app();
        a.add_subscription(Subscription { url: "https://example.org/s".into(), ..Default::default() }, &sub_fetched(&[("de1", "203.0.113.1"), ("de2", "203.0.113.2")]), 100).unwrap();
        let g = a.s.groups.iter().find(|g| !g.sub.is_empty()).unwrap().clone();
        let (sid, de2) = (g.sub.clone(), g.proxies[1].id.clone());
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(de2.clone()), sites: false });
        a.s.sites.push(Site { domain: "example.org".into(), extra: vec![], target: Target::Proxy(de2.clone()) });
        a.s.vpn = Some(de2.clone());
        let msg = a.apply_fetched(&sid, Ok(sub_fetched(&[("de1", "203.0.113.1")])), 200).unwrap();
        assert!(msg.contains("1"), "{msg}");
        assert_eq!(a.s.gone_used(), std::slice::from_ref(&de2));
        assert_eq!(a.places(&de2).len(), 3);
        // «На «Авто» раздела»: правила — на «Авто», серый сервер убран.
        a.resolve_gone(&de2, true).unwrap();
        let auto = subscription::auto_id(&g.id);
        assert_eq!(a.s.ports[0].target, Target::Proxy(auto.clone()));
        assert_eq!(a.s.vpn.as_deref(), Some(auto.as_str()));
        assert!(a.s.proxy(&de2).is_none() && a.s.gone_used().is_empty());
        // «Без правила»: сайт удалён, порт — напрямую, выход VPN — не выбран.
        a.s.ports[0].target = Target::Proxy(g.proxies[0].id.clone());
        a.s.sites[0].target = Target::Proxy(g.proxies[0].id.clone());
        a.s.vpn = Some(g.proxies[0].id.clone());
        a.apply_fetched(&sid, Ok(sub_fetched(&[("de3", "203.0.113.3")])), 300).unwrap();
        let de1 = g.proxies[0].id.clone();
        assert_eq!(a.s.gone_used(), std::slice::from_ref(&de1));
        a.resolve_gone(&de1, false).unwrap();
        assert_eq!(a.s.ports[0].target, Target::Direct);
        assert!(a.s.sites.is_empty() && a.s.vpn.is_none() && a.s.proxy(&de1).is_none());
    }

    #[test]
    fn pin_auto_keeps_until_failure() {
        let (mut a, auto, ids) = auto_app();
        a.s.vpn = Some(auto.clone());
        set_ms(&mut a, &ids[0], Some(50));
        set_ms(&mut a, &ids[1], Some(300));
        a.auto_checked("g", 1).unwrap();
        assert_eq!(a.s.vpn_tag(), ids[0]);
        a.pin_auto(&ids[1]).unwrap();
        assert_eq!(a.s.vpn_tag(), ids[1]);
        // Медленнее, но отвечает — остаётся на закреплённом.
        assert_eq!(a.auto_checked("g", 2).unwrap(), None);
        assert_eq!(a.s.vpn_tag(), ids[1]);
        set_ms(&mut a, &ids[1], None);
        assert!(a.auto_checked("g", 3).unwrap().is_some());
        assert_eq!(a.s.vpn_tag(), ids[0]);
        a.s.groups[0].auto = false;
        assert!(a.pin_auto(&ids[0]).is_err());
    }

    #[test]
    fn switch_mode_and_exit_at_once() {
        let (mut a, auto, ids) = auto_app();
        a.s.mode = Mode::PortsOnly;
        // В режим «всё через VPN» без выхода — нельзя; с выходом в том же нажатии — можно.
        assert!(a.switch(Some(Mode::AllVpn), None).is_err());
        a.switch(Some(Mode::AllVpn), Some(ids[1].clone())).unwrap();
        assert_eq!((a.s.mode, a.s.vpn.clone()), (Mode::AllVpn, Some(ids[1].clone())));
        a.switch(None, Some(auto.clone())).unwrap();
        assert_eq!(a.s.vpn, Some(auto));
        assert!(a.s.enabled);
    }

    /// Заголовок подписки — родитель разделов под ним, подписка — всех: выключение каскадом, включение — только у себя.
    #[test]
    fn auto_off_cascades_to_children() {
        let mut a = test_app();
        let sec = |name: &str, addr: &str| subscription::Section {
            name: name.into(),
            servers: vec![
                subscription::Server { key: "a".into(), kind: ProxyKind::Socks(ProxyServer { address: addr.into(), port: 1, ..Default::default() }) },
                subscription::Server { key: "b".into(), kind: ProxyKind::Socks(ProxyServer { address: addr.into(), port: 2, ..Default::default() }) },
            ],
            balancer: true,
            dup_of: None,
        };
        let f = Fetched { sections: vec![sec("⬇️ VPN ⬇️", "203.0.113.1"), sec("DE", "203.0.113.2"), sec("FR", "203.0.113.3")], ..Default::default() };
        a.add_subscription(Subscription { url: "https://example.org/s".into(), ..Default::default() }, &f, 1).unwrap();
        let gid = |a: &App, n: &str| a.s.groups.iter().find(|g| g.name == n).unwrap().id.clone();
        let (hdr, de, fr) = (gid(&a, "⬇️ VPN ⬇️"), gid(&a, "DE"), gid(&a, "FR"));
        assert_eq!(a.s.children(&hdr), [de.clone(), fr.clone()]);
        // «Авто» FR выбран для порта — его каскад не выключает.
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(subscription::auto_id(&fr)), sites: false });
        let msg = a.set_group_auto(&hdr, false, AutoSettings::on()).unwrap();
        assert!(msg.contains("DE") && msg.contains("FR"), "{msg}");
        let auto = |a: &App, id: &str| a.s.groups.iter().find(|g| g.id == id).unwrap().auto;
        assert!(!auto(&a, &hdr) && !auto(&a, &de) && auto(&a, &fr));
        // Включили у ребёнка — только у него; у родителя — только у родителя.
        a.set_group_auto(&de, true, AutoSettings::on()).unwrap();
        assert!(auto(&a, &de) && !auto(&a, &hdr));
        a.set_group_auto(&hdr, true, AutoSettings::on()).unwrap();
        assert!(auto(&a, &hdr) && auto(&a, &de));
        // Подписка — родитель всех.
        let sub = a.s.subs[0].id.clone();
        a.set_sub_auto(&sub, false).unwrap();
        assert!(!auto(&a, &hdr) && !auto(&a, &de) && auto(&a, &fr));
        a.set_sub_auto(&sub, true).unwrap();
        assert!(auto(&a, &hdr) && auto(&a, &de) && auto(&a, &fr));
    }

    #[test]
    fn check_result_goes_to_all_copies() {
        let (mut a, _, ids) = auto_app();
        let kind = a.s.proxy(&ids[0]).unwrap().kind.clone();
        a.s.groups.push(Group { id: "g2".into(), name: "G2".into(), proxies: vec![Proxy { id: "copy".into(), name: String::new(), kind, check: None, gone: false }], ..Default::default() });
        a.set_check(&ids[0], Check { ok: true, ms: 77, ..Default::default() }, None);
        assert_eq!(a.s.proxy("copy").unwrap().check.as_ref().unwrap().ms, 77);
        assert!(a.s.proxy(&ids[1]).unwrap().check.is_none(), "другой сервер не трогается");
        a.set_check(&ids[0], Check::default(), Some("timeout".into()));
        assert_eq!(a.check_errors.get("copy").map(String::as_str), Some("timeout"));
    }

    #[test]
    fn assigned_lists_where_used() {
        let (mut a, auto, ids) = auto_app();
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(ids[1].clone()), sites: false });
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18120, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        a.s.sites.push(Site { domain: "example.org".into(), extra: vec![], target: Target::Port(18119) });
        a.s.vpn = Some(ids[1].clone());
        a.s.groups[0].autosel.pick = ids[2].clone();
        let got = a.assigned();
        let find = |id: &str| got.iter().find(|x| x.0 == id).map(|x| x.1.join(", ")).unwrap_or_default();
        assert_eq!(got[0].0, auto, "«Авто» — первым, как в группе");
        assert!(find(&auto).contains("18120"));
        let p1 = find(&ids[1]);
        assert!(p1.contains("18119") && p1.contains("example.org") && p1.contains("VPN"), "{p1}");
        assert!(got.iter().all(|x| x.0 != ids[2]), "текущий сервер «Авто» — не отдельной строкой");
        assert!(got.iter().all(|x| x.0 != ids[0]), "не используемый — не в списке");
        // Только действующее в режиме: «Порты и программы» — без выхода VPN; «Только порты» — ещё и без сайтов;
        // «Всё через VPN» — без портов.
        a.s.mode = Mode::PortsPrograms;
        let p1 = a.assigned().into_iter().find(|x| x.0 == ids[1]).unwrap().1.join(", ");
        assert!(p1.contains("example.org") && !p1.contains("VPN"), "{p1}");
        a.s.mode = Mode::PortsOnly;
        let p1 = a.assigned().into_iter().find(|x| x.0 == ids[1]).unwrap().1.join(", ");
        assert!(p1.contains("18119") && !p1.contains("example.org"), "{p1}");
        a.s.mode = Mode::AllVpn;
        let got = a.assigned();
        assert_eq!(got.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), [ids[1].as_str()], "{got:?}");
    }

    #[test]
    fn view_folds_defaults() {
        let v = View::default();
        assert!(v.open("sub:sub1"));
        assert!(!v.open("hdr:sub1:Reserve"));
        let mut v = v;
        v.folds.insert("hdr:sub1:Reserve".into(), true);
        assert!(v.open("hdr:sub1:Reserve"));
    }

    #[test]
    fn light_check_keeps_exit_info() {
        let (mut a, _, ids) = auto_app();
        a.set_check(&ids[0], Check { ok: true, ms: 150, exit_ip: "198.51.100.9".into(), country: "NL".into(), ..Default::default() }, None);
        a.set_check(&ids[0], Check { ok: true, ms: 40, light: true, ..Default::default() }, None);
        let c = a.s.proxy(&ids[0]).unwrap().check.clone().unwrap();
        assert_eq!((c.ms, c.exit_ip.as_str(), c.country.as_str(), c.light), (40, "198.51.100.9", "NL", true));
    }

    #[test]
    fn subscription_add_update_remove() {
        let mut a = test_app();
        let sub = Subscription { url: "https://example.org/sub/abc".into(), ..Default::default() };
        let msg = a.add_subscription(sub.clone(), &sub_fetched(&[("de", "203.0.113.1"), ("de-2", "203.0.113.2")]), 100).unwrap();
        assert!(msg.contains("example.org"), "{msg}");
        assert!(a.add_subscription(sub, &sub_fetched(&[]), 100).is_err(), "та же ссылка — второй раз нельзя");
        let id = a.s.subs[0].id.clone();
        let g = a.s.groups.iter().find(|g| g.sub == id).unwrap().clone();
        assert!(g.auto);
        // Порт на «Авто», VPN — на сервер «de». Не проверяли — «Авто» идёт через первый.
        let auto = subscription::auto_id(&g.id);
        a.s.ports.push(Port { listen: "127.0.0.1".into(), port: 18119, name: String::new(), target: Target::Proxy(auto.clone()), sites: false });
        a.s.vpn = Some(g.proxies[0].id.clone());
        assert_eq!(a.s.out_tag(&Target::Proxy(auto.clone())), g.proxies[0].id);
        assert!(a.auto_needs_check(&g.id));
        // Ошибка обновления: серверы прежние, причина запомнена.
        assert!(a.apply_fetched(&id, Err("no connection".into()), 200).is_err());
        assert_eq!(a.s.subs[0].error, "no connection");
        assert_eq!(a.s.subs[0].updated, 100);
        assert_eq!(a.s.proxies().filter(|p| !p.id.is_empty()).count(), 2);
        // Провайдер сменил адрес «de» — VPN остаётся на нём.
        a.apply_fetched(&id, Ok(sub_fetched(&[("de", "203.0.113.9"), ("de-2", "203.0.113.2")])), 300).unwrap();
        assert!(a.s.subs[0].error.is_empty());
        assert_eq!(a.s.proxy(a.s.vpn.as_deref().unwrap()).unwrap().kind.endpoint(), "203.0.113.9:1080");
        // Удалили группу подписки — раздел больше не берётся.
        a.remove_group(&g.id).unwrap();
        assert_eq!(a.s.subs[0].off, ["Germany"]);
        a.apply_fetched(&id, Ok(sub_fetched(&[("de", "203.0.113.9")])), 400).unwrap();
        assert!(a.s.groups.iter().all(|x| x.sub != id));
        // Срок обновления: как просит провайдер, не сказал — раз в сутки.
        assert_eq!(a.subs_due(400 + 3600).0.len(), 0);
        assert_eq!(a.subs_due(400 + 24 * 3600).0, std::slice::from_ref(&id));
        a.remove_subscription(&id).unwrap();
        assert!(a.s.subs.is_empty());
        assert_eq!(a.s.out_tag(&Target::Proxy(auto)), BLOCK);
    }

    #[test]
    fn paste_and_copy() {
        let mut a = test_app();
        let g = a.s.groups[0].id.clone();
        let err = a.paste_list(&g, "1.2.3.4:8000:u:p", None).unwrap_err();
        assert!(err.contains("type"));
        let (n, _, errs) = a.paste_list(&g, "1.2.3.4:8000:u:p\nsocks5://u2:p2@5.6.7.8:1080\nмусор", Some(import::ProxyKind::Http)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(errs.len(), 1);
        let e2 = a.paste_list(&g, "1.2.3.4:8000:u:p", Some(import::ProxyKind::Http)).unwrap_err();
        assert!(e2.contains("nothing new"), "повтор не добавляется: {e2}");
        assert!(a.paste_list(&g, "мусор", None).unwrap_err().contains("unrecognized"));
        // Другой регистр адреса с тем же паролем — не «обновление».
        a.paste_list(&g, "Proxy.Example.com:3128:u:p", Some(import::ProxyKind::Http)).unwrap();
        assert!(a.paste_list(&g, "proxy.example.com:3128:u:p", Some(import::ProxyKind::Http)).is_err());
        let id = a.s.groups[0].proxies[0].id.clone();
        assert_eq!(a.copy_text(&id).unwrap(), "http://u:p@1.2.3.4:8000");
        // Новый пароль у того же прокси — обновляется на месте, не второй строкой.
        let (n3, u3, _) = a.paste_list(&g, "1.2.3.4:8000:u:NEW", Some(import::ProxyKind::Http)).unwrap();
        assert_eq!((n3, u3), (0, 1));
        assert_eq!(a.s.groups[0].proxies.len(), 3);
        assert_eq!(a.s.groups[0].proxies[0].id, id);
        assert_eq!(a.copy_text(&id).unwrap(), "http://u:NEW@1.2.3.4:8000");
        // Один прокси дважды в одной вставке (без типа и с типом, разные пароли) — одна строка, не «добавлен и обновлён».
        let (n4, u4, _) = a.paste_list(&g, "9.9.9.9:80:u:p1\nhttp://u:p2@9.9.9.9:80", Some(import::ProxyKind::Http)).unwrap();
        assert_eq!((n4, u4), (1, 0));
        a.add_port("127.0.0.1", 18130, "x", Target::Proxy(id.clone())).unwrap();
        assert_eq!(a.copy_text(&id).unwrap(), "127.0.0.1:18130");
    }

    #[test]
    fn ports_rules() {
        let mut a = test_app();
        a.add_port("127.0.0.1", 8119, "", Target::Direct).unwrap(); // порты 8119 и выше — обычные
        assert!(a.add_port("10.0.0.1", 18131, "", Target::Direct).is_err());
        a.add_port("127.0.0.1", 18131, "", Target::Direct).unwrap();
        a.s.programs.push(Program { name: "A".into(), root: "C:\\A".into(), files: vec![], target: Target::Port(18131), launch: None });
        a.update_port(18131, "127.0.0.1", 18132, "", Target::Direct).unwrap();
        assert_eq!(a.s.programs[0].target, Target::Port(18132));
    }

    #[test]
    fn sites_validate() {
        let mut a = test_app();
        assert!(a.set_site(None, "https://x.com/a", "", Target::Direct).is_err());
        assert_eq!(a.set_site(None, "www.GitHub.com", "githubassets.com\n140.82.112.0/20", Target::Direct).unwrap(), "github.com");
        assert_eq!(a.s.sites[0].extra.len(), 2);
        assert!(a.set_site(None, "github.com", "", Target::Direct).is_err());
    }

    #[test]
    fn mode_needs_vpn() {
        let mut a = test_app();
        assert!(a.set_mode(Mode::AllVpn).is_err());
        a.s.groups[0].proxies.push(Proxy { id: "nl".into(), name: String::new(), kind: ProxyKind::Socks(ProxyServer { address: "1.1.1.1".into(), port: 1, ..Default::default() }), check: None, gone: false });
        a.use_as_vpn("nl").unwrap_or_default();
        assert_eq!(a.s.vpn.as_deref(), Some("nl"));
        assert_eq!(a.s.mode, Mode::PortsPrograms, "режим не меняется");
        assert!(a.s.enabled);
    }
}
