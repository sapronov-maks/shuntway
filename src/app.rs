//! Состояние приложения и действия: настройки, включение и режимы, Xray, группы, прокси, порты, программы,
//! сайты, копия настроек. Интерфейс только вызывает эти функции. В фоне ничего не делается: всё — по действию.

use crate::core::{self, Core, Log};
use crate::model::*;
use crate::xrayconf::{self, Caps};
use crate::{firewall, import, links, paths, sys, updater};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct App {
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
    /// Под какие пути программ последний раз ставилась защита — не пересобирать без нужды.
    fw_apps: Vec<String>,
    /// Отпечаток входов/выходов: изменился — нужен перезапуск, иначе хватает замены правил.
    structure: String,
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
            fw_apps: Vec::new(),
            structure: String::new(),
            settings_path,
        };
        // Режим при запуске.
        if let Some(m) = app.s.start.mode {
            app.s.mode = m;
        }
        app.s.fit_os();
        app.s.enabled = match app.s.start.on_start {
            OnStart::Enable => true,
            OnStart::Wait => false,
        };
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
            return self.exe().ok_or(t!("no Xray executable", "нет файла Xray").into());
        }
        Err(t!(
            "Xray is not installed — Settings → General → \"Check for updates\"",
            "Xray не установлен — Настройки → Общие → «Проверить обновления»",
        )
        .into())
    }

    /// IPv6 в системе (чтение реестра, без запуска процессов).
    pub fn detect_caps(&mut self) {
        self.caps.ipv6 = sys::ipv6_enabled();
    }

    /// Возможности для конфига: IPv6 — при запуске приложения; метка соединений — по правам текущего Xray (Linux).
    fn caps_now(&self) -> Caps {
        Caps { mark: self.exe().and_then(|e| sys::xray_mark(&e)), ..self.caps }
    }

    fn fingerprint(&self) -> String {
        let busy: Vec<u16> = self.busy.keys().copied().collect();
        let caps = self.caps_now();
        format!("{}|{}", serde_json::Value::Array(xrayconf::inbounds(&self.s, caps, &busy)), serde_json::Value::Array(xrayconf::outbounds_for(&self.s, caps)))
    }

    fn busy_list(&self) -> Vec<u16> {
        self.busy.keys().copied().collect()
    }

    /// Запуск (или перезапуск) Xray: старый останавливается, порты проверяются, занятые пропускаются.
    pub fn start(&mut self) -> Result<(), String> {
        self.restart(true)
    }

    /// `precheck = false` — настройки уже проверены (`commit`): второй `run -test` не нужен.
    /// Итог запомнен в `failure`: «Включено», а Xray не работает — ошибка (кнопка остаётся «Включено»,
    /// повторное нажатие запускает снова).
    fn restart(&mut self, precheck: bool) -> Result<(), String> {
        let r = self.restart_inner(precheck);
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
            return Ok(());
        }
        if cfg!(test) {
            // Тесты никогда не запускают Xray (перехват пустил бы весь трафик ноутбука).
            return Ok(());
        }
        let exe = self.ensure_core()?;
        // Перехват в Linux: Xray нужны права на сеть — один раз на версию, система спросит пароль администратора.
        if self.s.needs_tun() && sys::grant_tun_rights(&exe)? {
            self.log.push(t!("Xray got network rights for interception", "Xray получил права на сеть для перехвата"));
        }
        // Защита — состояние Windows (её могли снять `--unblock` или вручную): сверка перед запуском, без опроса.
        self.sync_firewall();
        if self.s.firewall {
            // Путь Xray мог смениться (обновление, откат) — разрешение пересобирается под него до запуска.
            // Не вышло — не запускаем: новый Xray остался бы без сети при зелёном «Включено».
            let apps = self.firewall_apps(&exe);
            if apps != self.fw_apps {
                firewall::enable(&apps).map_err(|e| tf!("leak protection: failed to allow Xray — {e}", "защита от утечек: разрешение для Xray не поставилось — {e}"))?;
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
        self.caps = self.caps_now();
        self.core.start(&exe, &self.s, self.caps, &busy)?;
        self.structure = self.fingerprint();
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
        self.log.push(tf!("Xray stopped unexpectedly: {reason}", "Xray остановился сам: {reason}"));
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
        r.and(saved)
    }

    fn apply_now(&mut self, precheck: bool) -> Result<(), String> {
        if !self.s.enabled {
            self.core.stop();
            self.failure = None;
            return Ok(());
        }
        if !self.core.running() || self.fingerprint() != self.structure {
            return self.restart(precheck);
        }
        match self.core.apply_rules(&self.s, &self.busy_list()) {
            Ok(()) => Ok(()),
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
        core::write_json(&f, &xrayconf::full_config(next, self.caps_now(), &[]))?;
        let r = core::test_config(&exe, &f);
        let _ = std::fs::remove_file(&f);
        r
    }

    /// Применить новые настройки целиком: Xray проверил — сохраняем и применяем; нет — ничего не меняется.
    fn commit(&mut self, mut next: Settings) -> Result<(), String> {
        next.fit_os();
        // Включаемся — Xray нужен сразу (своя копия или из папки пользователя), чтобы проверить до сохранения.
        if next.enabled && !cfg!(test) {
            self.ensure_core()?;
        }
        // Проверяем и при «Выключено», если Xray есть: непроверенное не сохраняется.
        let checked = self.exe().is_some();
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
            self.log.push(t!("turned off by user", "выключено пользователем"));
            self.save().map_err(|e| tf!("Off, but failed to save settings: {e}", "Выключено, но настройки не сохранились: {e}"))?;
            Ok(if self.s.firewall {
                t!(
                    "Off. Leak protection is on — no internet (disable: Settings → General)",
                    "Выключено. Защита от утечек включена — интернета нет (снять: Настройки → Общие)",
                )
                .into()
            } else {
                t!("Off", "Выключено").into()
            })
        }
    }

    pub fn set_mode(&mut self, mode: Mode) -> Result<String, String> {
        if !mode.supported() {
            return Err(tf!("\"{}\" is not available on this system yet", "«{}» в этой системе пока недоступен", mode.title()));
        }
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

    // ── Группы

    pub fn add_group(&mut self, name: &str) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(t!("enter group name", "укажите название группы").into());
        }
        let id = self.s.new_id(&format!("g-{}", latin(name)));
        self.s.groups.push(Group { id: id.clone(), name: name.into(), proxies: vec![] });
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
        self.commit(next)?;
        for p in &g.proxies {
            self.check_errors.remove(&p.id);
        }
        Ok(tf!("Group \"{}\" deleted ({} proxies)", "Группа «{}» удалена ({} прокси)", g.name, g.proxies.len()))
    }

    // ── Прокси

    /// Подпись прокси: своё название или адрес.
    pub fn proxy_label(&self, id: &str) -> Option<String> {
        self.s.proxy(id).map(|p| if p.name.is_empty() { p.kind.endpoint() } else { p.name.clone() })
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
                    ProxyKind::Vless(_) => continue,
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
            next.groups.iter_mut().find(|g| g.id == group_id).unwrap().proxies.push(Proxy { id, name, kind, check: None });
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
        if self.s.proxy(to).is_none() {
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
        if let Some(p) = self.s.proxy_mut(id) {
            p.check = Some(c);
        }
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
        let p = normalize_program(p);
        let name = p.name.clone();
        self.unique_program_name(&name, None)?;
        next.programs.push(p);
        self.commit(next)?;
        Ok(tf!("{name} added", "{name} добавлена"))
    }

    pub fn update_program(&mut self, index: usize, p: Program) -> Result<(), String> {
        let mut next = self.s.clone();
        let p = normalize_program(p);
        self.unique_program_name(&p.name, Some(index))?;
        let slot = next.programs.get_mut(index).ok_or(t!("app not found", "программа не найдена"))?;
        *slot = p;
        self.commit(next)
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
        if index < next.programs.len() {
            next.programs.remove(index);
        }
        self.commit(next)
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
        Ok(main)
    }

    pub fn set_site_target(&mut self, index: usize, target: Target) -> Result<(), String> {
        let mut next = self.s.clone();
        next.sites.get_mut(index).ok_or(t!("site not found", "сайт не найден"))?.target = target;
        self.commit(next)
    }

    pub fn remove_site(&mut self, index: usize) -> Result<(), String> {
        let mut next = self.s.clone();
        if index < next.sites.len() {
            next.sites.remove(index);
        }
        self.commit(next)
    }

    // ── Защита от утечек (по кнопке)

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

    /// Кнопка «Защита от утечек». Включить — интернет только через Xray (и при его падении, и при «Выключено»,
    /// и при закрытом приложении), пока не выключат здесь или `--unblock`. Выключить — фильтры снимаются целиком.
    pub fn set_firewall(&mut self, on: bool) -> Result<String, String> {
        if on {
            let exe = self.ensure_core()?;
            let apps = self.firewall_apps(&exe);
            firewall::enable(&apps)?;
            self.fw_apps = apps;
            self.s.firewall = true;
            self.log.push(t!("leak protection enabled: internet via Xray only", "защита включена: в интернет только через Xray"));
            self.save()?;
            // Linux: Xray мог получить права только сейчас — перезапуск с меткой соединений (иначе его не пустит).
            if self.s.enabled && self.core.running() && self.fingerprint() != self.structure {
                self.restart(false)?;
            }
            Ok(if self.s.enabled && self.failure.is_none() {
                t!("Leak protection enabled: internet via Xray only", "Защита включена: в интернет только через Xray").into()
            } else {
                t!(
                    "Leak protection enabled. Xray is not running — no internet until turned on",
                    "Защита включена. Xray сейчас не работает — интернета нет, пока не включите",
                )
                .into()
            })
        } else {
            firewall::disable()?;
            self.fw_apps.clear();
            self.s.firewall = false;
            self.log.push(t!("leak protection disabled: filters removed", "защита выключена: фильтры сняты"));
            self.save()?;
            Ok(t!("Leak protection disabled", "Защита выключена").into())
        }
    }

    /// Сверка с системой (фильтры могли снять `--unblock` или вручную). Только чтение: WFP / файл в /etc/shuntway.
    pub fn sync_firewall(&mut self) {
        if let Ok(on) = firewall::is_on() {
            if !on {
                self.fw_apps.clear();
            }
            if on != self.s.firewall {
                self.s.firewall = on;
                let state = if on { t!("on", "стоит") } else { t!("off", "снята") };
                self.log.push(if cfg!(windows) {
                    tf!("leak protection: in Windows it is {state}", "защита: в Windows она {state}")
                } else {
                    tf!("leak protection: in the system it is {state}", "защита: в системе она {state}")
                });
                let _ = self.save();
            }
        }
    }

    // ── Запуск и копия настроек

    pub fn set_autostart(&mut self, on: bool) -> Result<(), String> {
        sys::set_autostart(on)?;
        self.s.start.autostart = on;
        self.save()
    }

    pub fn set_start(&mut self, on_start: OnStart, mode: Option<Mode>) -> Result<(), String> {
        self.s.start.on_start = on_start;
        self.s.start.mode = mode.filter(|m| m.supported());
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

    /// Сохранить копию настроек (пароли прокси — открытым текстом).
    pub fn export(&self, path: &Path) -> Result<(), String> {
        core::write_json(path, &serde_json::to_value(&self.s).unwrap())
    }

    /// Загрузить копию: заменяет все группы, порты, программы, сайты и режим. Версия Xray и запуск — свои.
    pub fn import(&mut self, path: &Path) -> Result<String, String> {
        let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| tf!("not Shuntway settings: {e}", "не настройки Shuntway: {e}"))?;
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
        Ok(tf!("Loaded: groups {}, proxies {n}, ports {}", "Загружено: групп {}, прокси {n}, портов {}", self.s.groups.len(), self.s.ports.len()))
    }
}

/// Пути программы — с настоящим регистром (Xray сравнивает пути с учётом регистра).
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
        ProxyKind::Vless(_) => None,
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
fn latin(name: &str) -> String {
    name.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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
            fw_apps: Vec::new(),
            structure: String::new(),
            settings_path: path,
        }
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
        a.s.programs.push(Program { name: "A".into(), root: "C:\\A".into(), files: vec![], target: Target::Port(18131) });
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
        a.s.groups[0].proxies.push(Proxy { id: "nl".into(), name: String::new(), kind: ProxyKind::Socks(ProxyServer { address: "1.1.1.1".into(), port: 1, ..Default::default() }), check: None });
        // Режим не меняется (кроме приведения к возможностям ОС: в Linux пока только «Только порты»).
        let mut want = a.s.clone();
        want.fit_os();
        a.use_as_vpn("nl").unwrap_or_default();
        assert_eq!(a.s.vpn.as_deref(), Some("nl"));
        assert_eq!(a.s.mode, want.mode, "режим не меняется");
        assert!(a.s.enabled);
    }
}
