//! Движок Shuntway: состояние (`App`) и всё, что идёт само, без окна, — запуск Xray при старте (первый раз —
//! скачать), обновление подписок, проверки «Авто», суточная проверка обновлений, реакция на падение Xray. Окно (и
//! консоль) вызывают его действия и показывают результат; о переменах движок сообщает через `Note`.
//!
//! Всё по расписанию — в одном потоке (`scheduler`): он спит до ближайшего срока, его будят `wake` (настройки
//! поменялись) и окончания проверок. Долгое (сеть) — без блокировки `App`: её берут только на чтение и запись итога.

use crate::app::App;
use crate::model::*;
use crate::{check, core, paths, selfupdate, subscription, updater, xrayconf};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::Duration;

/// О чём движок сообщает окну. Вызывается из любого потока — окно само переносит в свой.
pub enum Note {
    /// Состояние изменилось — показать заново.
    Changed,
    /// Пришёл результат одной из многих проверок — показать заново, можно пачкой (с задержкой).
    Progress,
    /// Сообщение пользователю: текст, ошибка ли.
    Message(String, bool),
    /// Суточная проверка нашла обновления (поставить — по кнопке).
    UpdatesFound,
}

/// Что сейчас идёт: проверяются прокси (id), группы (id), обновляются подписки (id).
#[derive(Default, Clone)]
pub struct Busy {
    pub checking: HashSet<String>,
    pub groups: HashSet<String>,
    pub subs: HashSet<String>,
}

/// Итог «Проверить обновления».
pub struct Updated {
    pub text: String,
    pub bad: bool,
    /// Новая Shuntway уже на месте exe — перезапуститься.
    pub restart: bool,
}

static APP: OnceLock<Mutex<App>> = OnceLock::new();
static NOTIFY: OnceLock<fn(Note)> = OnceLock::new();
static BUSY: LazyLock<Mutex<Busy>> = LazyLock::new(Mutex::default);
/// Последний выпуск Shuntway с прошлой проверки.
static SELF_LATEST: Mutex<Option<selfupdate::Release>> = Mutex::new(None);
/// Идёт проверка или установка обновлений: вторая не запускается, суточная — откладывается.
static UPDATING: AtomicBool = AtomicBool::new(false);
/// Папка версий Xray могла измениться (скачана новая): окну пересчитать «прежнюю версию».
static XRAY_DIRS_CHANGED: AtomicBool = AtomicBool::new(false);
/// Разбудить расписание: настройки поменялись или проверка закончилась.
static WAKE: Mutex<bool> = Mutex::new(false);
static WAKE_CV: Condvar = Condvar::new();

const DAY: u64 = 24 * 60 * 60;

/// Состояние и связи: DNS Shuntway → правило сайта, выход Xray → разбор. Один раз, до всего остального.
pub fn init(app: App, notify: fn(Note)) {
    APP.set(Mutex::new(app)).ok();
    NOTIFY.set(notify).ok();
    let mut a = self::app();
    // DNS Shuntway (перехват): адреса сайта из списка — в правило до ответа программе. Зовётся из потока DNS.
    a.on_site = Some(Arc::new(|domain: &str, ips: Vec<std::net::IpAddr>| self::app().add_site_ips(domain, ips)));
    // Xray завершился: вызывается в потоке чтения его вывода — там и разбираемся, без опроса.
    a.core.on_exit = Some(|run_id, reason| {
        if let Some((m, bad)) = self::app().on_core_exit(run_id, reason) {
            note(Note::Message(m, bad));
        }
        note(Note::Changed);
    });
}

/// Состояние поменяли не из окна (консоль): окну показать заново.
pub fn changed() {
    note(Note::Changed);
}

fn note(n: Note) {
    if let Some(f) = NOTIFY.get() {
        f(n);
    }
}

pub fn app() -> MutexGuard<'static, App> {
    APP.get().expect("engine::init").lock().unwrap_or_else(|e| e.into_inner())
}

/// `App`, если не занят долгим действием (окно не ждёт — обновится позже).
pub fn try_app() -> Option<MutexGuard<'static, App>> {
    match APP.get()?.try_lock() {
        Ok(a) => Some(a),
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Идут проходы проверок нескольких групп по очереди (расписание, «Назначенные»): перезапуск Xray после ухода «Авто»
/// с упавшего — один, в конце прохода (`restart_when_idle`).
static BATCHES: AtomicUsize = AtomicUsize::new(0);

/// Проход проверок нескольких групп: перезапуск Xray (если «Авто» ушёл с упавшего) — после всех.
fn batch<T>(f: impl FnOnce() -> T) -> T {
    BATCHES.fetch_add(1, Ordering::SeqCst);
    let r = f();
    BATCHES.fetch_sub(1, Ordering::SeqCst);
    restart_when_idle();
    r
}

/// «Авто» ушёл с упавшего сервера — перезапуск Xray, когда закончились все идущие проверки групп: один на всех.
fn restart_when_idle() {
    if BATCHES.load(Ordering::SeqCst) > 0 || !busy_mut().groups.is_empty() {
        return;
    }
    let r = app().restart_if_due();
    if let Err(e) = r {
        app().log.push(e);
    }
    note(Note::Changed);
}

fn busy_mut() -> MutexGuard<'static, Busy> {
    BUSY.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn busy() -> Busy {
    busy_mut().clone()
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn self_latest() -> Option<selfupdate::Release> {
    SELF_LATEST.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// По последней проверке есть что ставить.
pub fn update_available(a: &App) -> bool {
    let xray = matches!((&a.latest, &a.s.core_version), (Some(l), Some(c)) if updater::newer(l, c));
    xray || self_latest().map(|r| selfupdate::is_newer(&r)).unwrap_or(false)
}

/// Идёт проверка или установка обновлений.
pub fn updating() -> bool {
    UPDATING.load(Ordering::SeqCst)
}

/// Папка версий Xray изменилась с прошлого вызова.
pub fn take_xray_dirs_changed() -> bool {
    XRAY_DIRS_CHANGED.swap(false, Ordering::Relaxed)
}

/// Настройки поменялись (подписки, «Авто», выбор выхода): расписанию пересчитать сроки.
pub fn wake() {
    *WAKE.lock().unwrap_or_else(|e| e.into_inner()) = true;
    WAKE_CV.notify_all();
}

/// Спать `d` или пока не разбудят.
fn sleep(d: Duration) {
    let g = WAKE.lock().unwrap_or_else(|e| e.into_inner());
    let (mut g, _) = WAKE_CV.wait_timeout_while(g, d, |woken| !*woken).unwrap_or_else(|e| e.into_inner());
    *g = false;
}

// ── Старт и расписание

/// Старт: своего Xray нет (первый запуск) — скачать; Xray запускается, только если включено. Сразу после этого —
/// расписание (подписки могут качаться через порт Shuntway, «Авто» проверяет через Xray — им нужен работающий Xray).
pub fn startup() {
    std::thread::spawn(|| {
        first_run_xray();
        let r = {
            let mut a = app();
            a.detect_caps();
            if a.s.enabled { a.start() } else { Ok(()) }
        };
        if let Err(e) = r {
            app().log.push(e.clone());
            note(Note::Message(e, true));
        }
        note(Note::Changed);
        watch_network();
        scheduler();
    });
}

// ── Смена сети и выход из сна

/// События сети от системы (`sys::watch_network`): `true` — после сна.
static NET_EVENTS: OnceLock<Mutex<std::sync::mpsc::Sender<bool>>> = OnceLock::new();

fn on_net_event(slept: bool) {
    if let Some(tx) = NET_EVENTS.get() {
        let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send(slept);
    }
}

/// Сменилась сеть или компьютер проснулся — проверить текущие серверы выбранных «Авто». Без таймеров: поток ждёт
/// события; пачку событий (переподключение Wi-Fi — их десятки) собирает 5 с тишины. Сеть та же (отпечаток прежний:
/// служебные адреса, свой адаптер перехвата) и не спали — ничего; сети нет — ждём, пока появится.
fn watch_network() {
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    if NET_EVENTS.set(Mutex::new(tx)).is_err() {
        return;
    }
    crate::sys::watch_network(on_net_event);
    std::thread::spawn(move || {
        let mut last = crate::sys::net_fingerprint();
        while let Ok(mut slept) = rx.recv() {
            loop {
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(s) => slept |= s,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
            let now = crate::sys::net_fingerprint();
            if now.is_empty() || (now == last && !slept) {
                last = now;
                continue;
            }
            last = now;
            check_current_autos(if slept { t!("after sleep", "после сна") } else { t!("network changed", "сменилась сеть") });
        }
    });
}

/// Пункт трея «Сменить сервер»: «Авто» группы — на лучший из остальных по прошлой проверке, с перезапуском Xray.
pub fn auto_next(gid: &str) -> Result<String, String> {
    let r = app().auto_next(gid);
    restart_when_idle();
    note(Note::Changed);
    r
}

/// Проверка текущего сервера каждого выбранного «Авто» через рабочий Xray и тот же выход (вход `probe-<группа>`).
/// Не ответил — сразу ещё раз; снова нет — «Авто» уходит на лучший по прошлой проверке (группа заново не
/// проверяется) и Xray перезапускается (соединения через упавший висят). Выключено, экономия — ничего.
pub fn check_current_autos(why: &str) {
    let targets = {
        let a = app();
        if !a.s.enabled || a.s.eco.is_some() {
            return;
        }
        a.probe_targets()
    };
    if targets.is_empty() {
        return;
    }
    batch(|| {
        for (gid, server, port) in targets {
            // Группу сейчас проверяют целиком — её «Авто» решит та проверка.
            if busy_mut().groups.contains(&gid) {
                continue;
            }
            let mut r = check::via_port(port);
            if !r.0.ok {
                std::thread::sleep(Duration::from_secs(1));
                r = check::via_port(port);
            }
            let mut a = app();
            if r.0.ok {
                a.set_check(&server, r.0, r.1);
                continue;
            }
            let label = a.proxy_label(&server).unwrap_or_default();
            a.log.push(tf!("{why}: Auto server {label} is not responding", "{why}: сервер «Авто» {label} не отвечает"));
            if let Err(e) = a.auto_failed(&gid, &server, r.0, r.1) {
                a.log.push(e);
            }
        }
    });
    note(Note::Changed);
}

/// Подписки, «Авто» и суточная проверка обновлений — по срокам (подошёл срок — сразу, иначе ждём ближайший).
fn scheduler() {
    loop {
        let now = now_secs();
        let (subs, subs_next, autos, autos_next, last_update, update_check) = {
            let a = app();
            let (subs, subs_next) = a.subs_due(now);
            let (autos, autos_next) = a.autos_due(now);
            let autos: Vec<(String, bool)> = autos.into_iter().map(|gid| (gid.clone(), group_light(&a, &gid))).collect();
            (subs, subs_next, autos, autos_next, a.s.last_update_check, a.s.update_check)
        };
        for id in subs {
            std::thread::spawn(move || update_subscription(&id, false));
        }
        // По очереди, одним потоком: у групп одной подписки серверы общие — следующая берёт готовые результаты.
        if !autos.is_empty() {
            std::thread::spawn(move || {
                batch(|| {
                    for (gid, light) in autos {
                        check_group(&gid, light, false);
                    }
                })
            });
        }
        // Поиск новой версии раз в сутки — если не выключен («Режим экономии» — только кнопкой).
        let update_at = update_check.then_some(last_update + DAY);
        if update_at.is_some_and(|t| t <= now) && !UPDATING.swap(true, Ordering::SeqCst) {
            std::thread::spawn(background_update_check);
        }
        // Идущее (сроки уже прошли) разбудит по окончании; ближайший будущий срок — не чаще раза в минуту.
        let next = [subs_next, autos_next, update_at].into_iter().flatten().min().unwrap_or(now + 3600);
        sleep(Duration::from_secs(next.saturating_sub(now).clamp(60, 3600)));
    }
}

fn group_light(a: &App, gid: &str) -> bool {
    a.s.groups.iter().find(|g| g.id == gid).is_some_and(|g| g.autosel.light)
}

// ── Проверки прокси

/// Проверка группы: все её прокси, потом «Авто» (если включён) выбирает лучший. Ждёт окончания. Сообщение — для
/// проверки по кнопке (`manual`); `None` — группа уже проверяется или проверять нечего.
pub fn check_group(gid: &str, light: bool, manual: bool) -> Option<String> {
    let (done, ok, checked, switched) = check_group_counts(gid, light, manual)?;
    let mut msg = checked_message(done, ok, checked);
    if let Some(s) = switched {
        msg.push_str(" · ");
        msg.push_str(&s);
    }
    Some(msg)
}

/// Как `check_group`, итогом: (проверено, отвечают, разных серверов, сообщение о переключении «Авто»).
fn check_group_counts(gid: &str, light: bool, manual: bool) -> Option<(usize, usize, usize, Option<String>)> {
    if !busy_mut().groups.insert(gid.to_string()) {
        return None;
    }
    let found = {
        let a = app();
        a.s.groups.iter().find(|g| g.id == gid).map(|g| {
            let items: Vec<(String, ProxyKind)> = g.proxies.iter().filter(|p| !p.gone).map(|p| (p.id.clone(), p.kind.clone())).collect();
            // IPv6 у серверов — по кнопке и когда о ком-то ещё не известно; фоновые и лёгкие проверки его не трогают.
            let unknown = g.proxies.iter().any(|p| !p.gone && p.check.as_ref().and_then(|c| c.ipv6).is_none());
            (items, a.exe(), g.auto, !light && (manual || unknown))
        })
    };
    let Some((items, exe, is_auto, v6)) = found.filter(|(items, ..)| !items.is_empty()) else {
        busy_mut().groups.remove(gid);
        return None;
    };
    let (done, ok, checked) = run_checks(items, exe, light, v6);
    let switched = if is_auto {
        match app().auto_checked(gid, now_secs()) {
            Ok(m) => m,
            Err(e) => {
                app().log.push(e);
                None
            }
        }
    } else {
        let _ = app().save();
        None
    };
    busy_mut().groups.remove(gid);
    restart_when_idle();
    note(Note::Changed);
    wake();
    Some((done, ok, checked, switched))
}

fn checked_message(done: usize, ok: usize, checked: usize) -> String {
    if checked < done {
        tf!("Checked {done} (different servers: {checked}), responding: {ok}", "Проверено {done} (разных серверов: {checked}), отвечают {ok}")
    } else {
        tf!("Checked {done}, responding: {ok}", "Проверено {done}, отвечают {ok}")
    }
}

/// Проверить прокси списком (ждёт окончания): одинаковые серверы — один раз, недавно проверенные — готовым
/// результатом. Итог: (проверено строк, отвечают, разных серверов).
fn run_checks(items: Vec<(String, ProxyKind)>, exe: Option<std::path::PathBuf>, light: bool, v6: bool) -> (usize, usize, usize) {
    let ids: Vec<String> = items.iter().map(|(id, _)| id.clone()).collect();
    busy_mut().checking.extend(ids.iter().cloned());
    note(Note::Changed);
    let done = Arc::new(AtomicUsize::new(0));
    let ok = Arc::new(AtomicUsize::new(0));
    // Одинаковые серверы (в подписках их много: «Авто — выбор» и разделы стран, повторы внутри раздела) —
    // проверяются один раз, результат — всем копиям; проверенный недавно в другой группе — берётся готовым.
    let now = now_secs();
    let mut copies: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    let mut unique: Vec<(String, ProxyKind)> = Vec::new();
    let mut key_of: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut distinct: HashSet<String> = HashSet::new();
    for (id, kind) in items {
        let key = serde_json::to_string(&kind).unwrap_or_else(|_| id.clone());
        distinct.insert(key.clone());
        if let Some((c, e)) = recent_check(&key, now, light, v6) {
            done.fetch_add(1, Ordering::Relaxed);
            if c.ok {
                ok.fetch_add(1, Ordering::Relaxed);
            }
            app().set_check(&id, c, e);
            busy_mut().checking.remove(&id);
            continue;
        }
        let list = copies.entry(key.clone()).or_default();
        if list.is_empty() {
            key_of.insert(id.clone(), key);
            unique.push((id.clone(), kind));
        }
        list.push(id);
    }
    let checked = distinct.len();
    let (done_c, ok_c) = (done.clone(), ok.clone());
    core::check_group(exe.as_deref(), unique, light, v6, move |id, c, e| {
        let key = key_of.get(&id).cloned().unwrap_or_default();
        remember_check(&key, &c, &e, light);
        for copy in copies.get(&key).cloned().unwrap_or_else(|| vec![id.clone()]) {
            done_c.fetch_add(1, Ordering::Relaxed);
            if c.ok {
                ok_c.fetch_add(1, Ordering::Relaxed);
            }
            app().set_check(&copy, c.clone(), e.clone());
            busy_mut().checking.remove(&copy);
        }
        note(Note::Progress);
    });
    for id in &ids {
        busy_mut().checking.remove(id);
    }
    (done.load(Ordering::Relaxed), ok.load(Ordering::Relaxed), checked)
}

/// «Проверить все» в «Назначенных»: выбранные где-то серверы, а «Авто» среди них — своей группой целиком.
pub fn check_assigned() -> Option<String> {
    const KEY: &str = "\u{0}assigned";
    if !busy_mut().groups.insert(KEY.to_string()) {
        return None;
    }
    let (items, autos, exe) = {
        let a = app();
        let mut items = Vec::new();
        let mut autos = Vec::new();
        for (id, _) in a.assigned() {
            if let Some(gid) = id.strip_prefix(subscription::AUTO_PREFIX) {
                autos.push(gid.to_string());
            } else if let Some(p) = a.s.proxy(&id).filter(|p| !p.gone) {
                items.push((id.clone(), p.kind.clone()));
            }
        }
        (items, autos, a.exe())
    };
    let (mut done, mut ok, mut checked) = if items.is_empty() { (0, 0, 0) } else { run_checks(items, exe, false, false) };
    busy_mut().groups.remove(KEY);
    let mut switched = Vec::new();
    batch(|| {
        for gid in autos {
            if let Some((d, o, c, sw)) = check_group_counts(&gid, false, true) {
                done += d;
                ok += o;
                checked += c;
                switched.extend(sw);
            }
        }
    });
    note(Note::Changed);
    wake();
    if done == 0 {
        return None;
    }
    let mut msg = checked_message(done, ok, checked);
    for s in switched {
        msg.push_str(" · ");
        msg.push_str(&s);
    }
    Some(msg)
}

/// Недавние проверки по серверу (ключ — его настройки целиком): та же проверка в другой группе в течение 2 минут
/// берёт готовый результат. Лёгкая (только подключение) не заменяет полную; без IPv6 — не заменяет проверку с ним.
/// Запись: когда (unix-время), лёгкая ли, результат, ошибка.
type Recent = (u64, bool, Check, Option<String>);
static RECENT: LazyLock<Mutex<std::collections::HashMap<String, Recent>>> = LazyLock::new(Default::default);
const RECENT_SECS: u64 = 120;

fn recent_check(key: &str, now: u64, light: bool, v6: bool) -> Option<(Check, Option<String>)> {
    let r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    let (at, was_light, c, e) = r.get(key)?;
    (now.saturating_sub(*at) <= RECENT_SECS && (light || !*was_light) && (!v6 || c.ipv6.is_some())).then(|| (c.clone(), e.clone()))
}

fn remember_check(key: &str, c: &Check, e: &Option<String>, light: bool) {
    let now = now_secs();
    let mut r = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    r.retain(|_, (at, ..)| now.saturating_sub(*at) <= RECENT_SECS);
    r.insert(key.to_string(), (now, light, c.clone(), e.clone()));
}

/// «Авто» выбран, а группу ещё ни разу не проверяли — выбирать не из чего: проверить сразу (в фоне).
pub fn check_auto_if_new(target: Option<&Target>) {
    wake();
    if let Some(Target::Proxy(id)) = target {
        if let Some(gid) = id.strip_prefix(subscription::AUTO_PREFIX) {
            if app().auto_needs_check(gid) {
                let gid = gid.to_string();
                std::thread::spawn(move || check_group(&gid, false, false));
            }
        }
    }
}

/// Проверка одного прокси: напрямую, а если у него есть порт и приложение включено — ещё и через порт.
/// В «Всё через VPN» порт ведёт в выход VPN, а не в свой прокси: через порт не проверяем (иначе прокси
/// запишется IP выхода VPN). Ждёт окончания; `Some` — что не так (для сообщения).
pub fn check_proxy(id: &str) -> Option<String> {
    if id.starts_with(subscription::AUTO_PREFIX) {
        return None;
    }
    let (kind, port, enabled, all_vpn, exe) = {
        let a = app();
        let p = a.s.proxy(id).filter(|p| !p.gone)?;
        // Порт занят чужой программой — его ответ не про этот прокси.
        let port = a.s.ports.iter().find(|x| x.target == Target::Proxy(id.to_string()) && !a.busy.contains_key(&x.port)).map(|x| x.port);
        // Порт ведёт в свой прокси, если режим не «Всё через VPN» или этот прокси и есть выход VPN.
        let all_vpn = a.s.mode == Mode::AllVpn && a.s.vpn.as_deref() != Some(id);
        // «Ошибка» (Xray не работает) — порт не отвечает, проверять через него нечего.
        (p.kind.clone(), port, a.s.enabled && a.failure.is_none(), all_vpn, a.exe())
    };
    busy_mut().checking.insert(id.to_string());
    note(Note::Changed);
    // VLESS и HTTPS-прокси напрямую не проверить — только через порт.
    let vless = matches!(&kind, ProxyKind::Vless(_) | ProxyKind::Xray(_) | ProxyKind::Http(ProxyServer { tls: true, .. }));
    // Проверка по кнопке — заодно IPv6 у сервера, параллельно (как у проверки группы).
    let probe = kind.url().filter(|_| !vless).map(|u| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(check::ipv6_via(&u));
        });
        rx
    });
    let (mut c, e) = check::proxy(&kind);
    if let Some(rx) = probe {
        c.ipv6 = rx.recv_timeout(Duration::from_secs(6)).ok();
    }
    let direct_ok = c.ok;
    if !vless {
        app().set_check(id, c, e.clone());
    }
    let mut msg = None;
    // VLESS / HTTPS без рабочего порта (нет порта, выключено, «Всё через VPN») — временным Xray.
    let temp = vless && !(port.is_some() && enabled && !all_vpn);
    match (port, enabled) {
        _ if temp => match &exe {
            Some(x) => {
                let (pc, pe) = core::check_via_temp_xray(x, &kind);
                let ok = pc.ok;
                app().set_check(id, pc, pe.clone());
                if !ok {
                    msg = pe;
                }
            }
            None => msg = Some(tf!("{} is checked via Xray, and it is not downloaded yet", "{} проверяется через Xray, а он ещё не скачан", kind.type_name())),
        },
        (Some(_), true) if all_vpn => {}
        (Some(port), true) if direct_ok || vless => {
            let probe = vless.then(|| std::thread::spawn(move || check::ipv6_via(&format!("http://127.0.0.1:{port}"))));
            let (mut pc, pe) = check::via_port(port);
            if let Some(h) = probe {
                pc.ipv6 = h.join().ok();
            }
            if vless {
                let ok = pc.ok;
                app().set_check(id, pc, pe.clone());
                if !ok {
                    msg = Some(tf!("Port {port}: {}", "Порт {port}: {}", pe.unwrap_or_default()));
                }
            } else if !pc.ok {
                msg = Some(tf!("Proxy responds, but port {port} does not: {}", "Прокси отвечает, а порт {port} — нет: {}", pe.unwrap_or_default()));
            }
        }
        _ => {}
    }
    if msg.is_none() && !direct_ok && !vless {
        msg = e;
    }
    let _ = app().save();
    busy_mut().checking.remove(id);
    note(Note::Changed);
    msg
}

// ── Подписки

/// Скачать подписку и применить. Ждёт окончания; `None` — уже обновляется или такой нет. Фоновое
/// (`manual` = false) пишет итог в журнал. Удалось — группы подписки с выбранным «Авто» проверяются заново
/// (серверы могли смениться), если у подписки не снята галочка «Проверять серверы после обновления».
pub fn update_subscription(id: &str, manual: bool) -> Option<Result<String, String>> {
    if !busy_mut().subs.insert(id.to_string()) {
        return None;
    }
    let Some(sub) = app().subscription(id) else {
        busy_mut().subs.remove(id);
        return None;
    };
    note(Note::Changed);
    let fetched = subscription::fetch(&sub);
    let (res, autos) = {
        let mut a = app();
        let res = a.apply_fetched(id, fetched, now_secs());
        let autos: Vec<(String, bool)> =
            if res.is_ok() && sub.check_after { a.sub_autos_in_use(id).into_iter().map(|gid| (gid.clone(), group_light(&a, &gid))).collect() } else { Vec::new() };
        if !manual {
            match &res {
                Ok(m) if !m.is_empty() => a.log.push(m.clone()),
                Err(e) => a.log.push(e.clone()),
                _ => {}
            }
        }
        (res, autos)
    };
    busy_mut().subs.remove(id);
    note(Note::Changed);
    wake();
    for (gid, light) in autos {
        std::thread::spawn(move || check_group(&gid, light, false));
    }
    Some(res)
}

/// После загрузки копии настроек: скачать подписки, которых здесь ещё нет (в копии нет их серверов), — каждую в фоне.
pub fn fetch_new_subscriptions() {
    for id in app().subs_to_fetch() {
        std::thread::spawn(move || update_subscription(&id, false));
    }
}

// ── Обновления: Xray и сама Shuntway. «Проверить обновления» ставит всё новое; раз в сутки — только проверка и
// подсказка (`Note::UpdatesFound`), без установки.

/// Узнать последние выпуски Xray и Shuntway, запомнить. Ошибки — в журнал и списком.
fn fetch_latest() -> (Option<updater::Release>, Vec<String>) {
    let mut errors = Vec::new();
    let xray = match updater::latest() {
        Ok(r) => {
            app().latest = Some(r.version.clone());
            Some(r)
        }
        Err(e) => {
            errors.push(tf!("Xray: {e}", "Xray: {e}"));
            None
        }
    };
    // Самообновление — у Windows-версии и у окна Linux из AppImage; Linux-сервер (`shuntway-cli`) обновляют вручную.
    if selfupdate::supported() {
        match selfupdate::latest() {
            Ok(r) => *SELF_LATEST.lock().unwrap_or_else(|e| e.into_inner()) = r,
            Err(e) => errors.push(tf!("Shuntway: {e}", "Shuntway: {e}")),
        }
    }
    let mut a = app();
    for e in &errors {
        a.log.push(tf!("update check: {e}", "проверка обновлений: {e}"));
    }
    let _ = a.mark_update_check(now_secs());
    (xray, errors)
}

/// «Проверить обновления»: ставит всё новое — сначала Xray (проверка на текущих настройках, откат при неудаче),
/// потом Shuntway (замена `exe`; без него — только Xray). Ждёт окончания; `None` — проверка уже идёт.
pub fn check_updates(exe: Option<&Path>) -> Option<Updated> {
    if UPDATING.swap(true, Ordering::SeqCst) {
        return None;
    }
    let (xray, mut notes) = fetch_latest();
    let mut bad = !notes.is_empty();
    if let Some(rel) = xray {
        let current = app().s.core_version.clone();
        if current.as_deref().map(|c| updater::newer(&rel.version, c)).unwrap_or(true) {
            let r = install_version(&rel);
            // Новая версия могла остаться в папке и при неудаче (не приняла настройки) — пересчитать «прежнюю».
            XRAY_DIRS_CHANGED.store(true, Ordering::Relaxed);
            match r {
                Ok(m) => notes.insert(0, m),
                Err(e) => {
                    bad = true;
                    notes.insert(0, e);
                }
            }
        } else {
            notes.insert(0, tf!("Xray {} is up to date", "Xray {} — последняя", rel.version));
        }
    }
    let mut restart = false;
    if let (Some(rel), Some(exe)) = (self_latest(), exe) {
        if selfupdate::is_newer(&rel) {
            match selfupdate::install(&rel, exe) {
                Ok(()) => {
                    app().log.push(tf!("Shuntway updated to {} — restarting", "Shuntway обновлена до {} — перезапуск", rel.version));
                    restart = true;
                }
                Err(e) => {
                    bad = true;
                    app().log.push(tf!("Shuntway update: {e}", "обновление Shuntway: {e}"));
                    notes.push(tf!("Shuntway {} was not installed: {e}", "Shuntway {} не установилась: {e}", rel.version));
                }
            }
        } else {
            notes.push(tf!("Shuntway {} is up to date", "Shuntway {} — последняя", selfupdate::VERSION));
        }
    }
    UPDATING.store(false, Ordering::SeqCst);
    note(Note::Changed);
    wake();
    Some(Updated { text: notes.join(" · "), bad, restart })
}

/// Суточная проверка (флаг `UPDATING` уже поставлен расписанием).
fn background_update_check() {
    let (_, errors) = fetch_latest();
    UPDATING.store(false, Ordering::SeqCst);
    if !errors.is_empty() {
        // Нет сети или GitHub не ответил — повтор через час, а не через сутки.
        let _ = app().mark_update_check(now_secs().saturating_sub(DAY - 3600));
    }
    if update_available(&app()) {
        note(Note::UpdatesFound);
    }
    note(Note::Changed);
    wake();
}

/// Первый запуск: своего Xray ещё нет — скачать последний (как «Проверить обновления», но без запуска Xray).
fn first_run_xray() {
    if app().exe().is_some() || !updater::installed().is_empty() {
        return;
    }
    note(Note::Message(t!("Downloading Xray…", "Скачиваю Xray…").into(), false));
    let r = updater::latest().and_then(|rel| updater::install(&rel).map(|_| rel.version));
    let msg = match r {
        Ok(v) => {
            let mut a = app();
            a.latest = Some(v.clone());
            a.s.core_version = Some(v.clone());
            let _ = a.save();
            a.log.push(tf!("Xray {v} downloaded", "Xray {v} скачан"));
            Note::Message(tf!("Xray {v} downloaded", "Xray {v} скачан"), false)
        }
        Err(e) => {
            app().log.push(tf!("Xray download: {e}", "скачивание Xray: {e}"));
            Note::Message(
                tf!(
                    "Xray was not downloaded ({e}) — Settings → General → \"Check for updates\"",
                    "Xray не скачался ({e}) — Настройки → Общие → «Проверить обновления»"
                ),
                true,
            )
        }
    };
    XRAY_DIRS_CHANGED.store(true, Ordering::Relaxed);
    note(msg);
    note(Note::Changed);
}

/// Скачать, проверить на текущих настройках, переключиться. Не прошло — остаёмся на прежней.
fn install_version(rel: &updater::Release) -> Result<String, String> {
    let exe = updater::install(rel)?;
    let mut a = app();
    let cfg = paths::run_dir().join("update-test.json");
    let busy: Vec<u16> = a.busy.keys().copied().collect();
    // Конфиг — под проверяемую версию: запись части выходов от неё зависит (`xrayconf::outbounds`).
    let next = Settings { core_version: Some(rel.version.clone()), ..a.s.clone() };
    core::write_json(&cfg, &xrayconf::full_config(&next, a.caps, &busy))?;
    let tested = core::test_config(&exe, &cfg);
    let _ = std::fs::remove_file(&cfg);
    if let Err(e) = tested {
        a.log.push(tf!("Xray {} rejected settings — keeping previous: {e}", "Xray {} не принял настройки — остаёмся на прежней: {e}", rel.version));
        return Err(tf!("Xray {} rejected settings, previous version kept", "Xray {} не принял настройки, оставлена прежняя версия", rel.version));
    }
    let prev = a.s.core_version.replace(rel.version.clone());
    if let Err(e) = a.start() {
        a.s.core_version = prev;
        let _ = a.start();
        return Err(tf!("Xray {} failed to start ({e}) — reverted to previous", "Xray {} не запустился ({e}) — вернулась прежняя", rel.version));
    }
    a.save()?;
    updater::prune(&rel.version);
    a.log.push(tf!("Xray updated to {}", "Xray обновлён до {}", rel.version));
    Ok(tf!("Xray updated to {}", "Xray обновлён до {}", rel.version))
}
