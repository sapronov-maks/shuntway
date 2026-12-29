//! Shuntway: окно, трей, связь окна с логикой. Вся работа — в `app.rs`, а то, что идёт само (старт Xray,
//! подписки, «Авто», суточная проверка обновлений, падение Xray), — в `engine.rs`; окно вызывает их в фоновых
//! потоках и обновляется по их сообщениям (`Note`). Команды консоли (`shuntway-cli`) приходят по каналу — `control.rs`.
//! Контракт окна — docs/UI-CONTRACT.md.

#![windows_subsystem = "windows"]

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::OnceLock;
use std::time::Duration;
use shuntway::app::{sub_title, App};
use shuntway::model::*;
use shuntway::engine::{self, app, Note};
use shuntway::{check, core, countries, import, paths, procs, selfupdate, subscription, sys, t, tf, updater, xrayconf};
#[cfg(windows)]
use shuntway::winsys;

// Linux: системное у окна (трей, диалоги, буфер обмена, окно, запуск) — `gui_linux.rs`; здесь — общее и Windows.
#[cfg(target_os = "linux")]
mod gui_linux;
#[cfg(target_os = "linux")]
use gui_linux::*;

slint::include_modules!();

/// Тестовый режим (`--offscreen`): окно за пределами экрана, снимки по каналу — для проверки вида без помех.
static OFFSCREEN: OnceLock<bool> = OnceLock::new();
/// «Поддержать» (шапка, Настройки → Общие): страница на GitHub Pages, ветка `gh-pages`.
const SUPPORT_URL: &str = "https://sapronov-maks.github.io/shuntway/support.html";
/// Ссылка «GitHub» в нижней строке окна.
const GITHUB_URL: &str = "https://github.com/sapronov-maks/shuntway";

/// Ссылка — в браузере по умолчанию. Через explorer.exe: браузер открывается от имени пользователя,
/// а не от администратора, как сама программа.
#[cfg(windows)]
fn open_in_browser(url: &str) {
    if let Err(e) = std::process::Command::new("explorer.exe").arg(url).spawn() {
        show_message(tf!("Failed to open the browser: {e}", "Не открылся браузер: {e}"), true);
    }
}
/// Путь своего exe — запомнен при старте: обновление переименовывает запущенный exe, после этого
/// `current_exe` может отдавать уже другое имя.
static EXE: OnceLock<std::path::PathBuf> = OnceLock::new();

#[cfg(windows)]
thread_local! {
    /// Установка в Program Files не удалась — причина для журнала (журнал появляется позже).
    static INSTALL_ERROR: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Старт в трее (`--tray`) сразу после установки: вопрос «удалить исходный файл» ждёт первого открытия окна.
    static PENDING_DELETE_SOURCE: RefCell<Option<std::path::PathBuf>> = const { RefCell::new(None) };
}

fn offscreen() -> bool {
    *OFFSCREEN.get().unwrap_or(&false)
}

/// Что открыто в окне-диалоге (контекст для кнопки «ОК»).
#[derive(Default, Clone)]
enum Ctx {
    #[default]
    None,
    Paste(String),
    /// Порт: изменить (номер) или новый.
    Port { edit: Option<u16> },
    NewGroup,
    RenameGroup(String),
    RenameProxy(String),
    /// «Изменить прокси»: id и разобранная новая ссылка VLESS (если вставлена и верна).
    EditProxy(String, Option<Box<Vless>>),
    PickProgram(usize),
    PickSite(usize),
    PickPort(u16),
    Replace(String),
    Program { edit: Option<usize> },
    Site { edit: Option<usize> },
    DeleteGroup(String),
    DeleteSub(String),
    DeleteProxy(String),
    SubSettings(String),
    GroupSettings(String),
    Import(std::path::PathBuf),
    FirewallOn,
    /// «Режим экономии»: включить (с вопросом, что перестанет).
    EcoOn,
    /// Сервер (или «Авто» раздела) пропал из подписки, а на нём правила: что с ними делать.
    Gone(String),
    /// Linux: согласие поставить системный помощник; что делать после — `HELPER_THEN`.
    #[cfg(target_os = "linux")]
    Helper,
    /// Linux без трея (GNOME без расширения): закрытие окна — выход, с вопросом.
    #[cfg(target_os = "linux")]
    Quit,
    /// Windows: Shuntway установлена в Program Files — удалить исходный (скачанный) файл.
    #[cfg(windows)]
    DeleteSource(std::path::PathBuf),
}

/// Состояние окна выбора программы.
#[derive(Default)]
struct Picker {
    groups: Vec<procs::Group>,
    open: HashSet<usize>,
    selected: Option<usize>,
    name: String,
    /// Путь, по которому строится цепочка папок (обычно главный exe).
    path_segments: Vec<String>,
    /// Сколько первых сегментов — корень (0 — корня нет).
    root_len: usize,
    /// (путь, подсказка, общий, добавлен)
    caught: Vec<(String, String, bool, bool)>,
    search: String,
}

#[derive(Default)]
struct Ui {
    ctx: Ctx,
    /// Что показывать в общем списке «через»: порты, «Напрямую».
    targets_ports: bool,
    targets_direct: bool,
    se_via_ports: Vec<u16>,
    picker: Picker,
    /// Отложенный режим (пока Shuntway включён): применяется кнопкой «Переключить».
    pending_mode: Option<Mode>,
    refresh_pending: bool,
    /// Логика занята — повтор `refresh` уже назначен (второй не заводим).
    refresh_retry: bool,
    /// «Прежняя версия» Xray для окна: (текущая версия, на которой посчитано; прежняя). Папка версий читается
    /// заново, только когда сменилась текущая или после обновления (`engine::take_xray_dirs_changed`), а не при каждом обновлении окна.
    xray_previous: Option<(Option<String>, String)>,
    /// «Режим экономии» при прошлом обновлении окна: выключился не кнопкой — сказать, что его выключило.
    prev_eco: Option<bool>,
    /// Пропавшее из подписки, о чём уже спросили в этом окне (не спрашивать снова до щелчка по серверу).
    gone_asked: HashSet<String>,
    /// Отсортированные таблицы: строка в окне → номер в настройках («ports», «programs», «sites»).
    order: std::collections::HashMap<&'static str, Vec<usize>>,
}

/// Номер строки таблицы в окне → номер в настройках (таблица может быть отсортирована).
fn row_index(table: &str, i: i32) -> i32 {
    UI.with(|u| u.borrow().order.get(table).and_then(|o| o.get(i as usize)).map(|&x| x as i32).unwrap_or(i))
}

/// Отсортировать строки таблицы по `View::sort` и запомнить, какая строка окна — какая в настройках.
fn sorted_rows<T>(a: &App, table: &'static str, rows: Vec<T>, key: impl Fn(&T, &str) -> Option<SortKey>) -> Vec<T> {
    let sort = a.s.view.sort.get(table).cloned().unwrap_or_default();
    let mut rows: Vec<(usize, T)> = rows.into_iter().enumerate().collect();
    sort_rows(&mut rows, &sort, |(_, r), c| key(r, c));
    UI.with(|u| u.borrow_mut().order.insert(table, rows.iter().map(|(i, _)| *i).collect()));
    rows.into_iter().map(|(_, r)| r).collect()
}

/// Отклик из строки таблицы «Выходы»: только у отвечающих («123 мс»).
fn ping_key(r: &ProxyRow) -> Option<SortKey> {
    if r.state != 1 {
        return None;
    }
    r.ping.chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse::<u128>().ok().map(SortKey::Num)
}

/// Строки «Выходов» по колонке; «Авто» — всегда сверху.
fn sort_exits(a: &App, rows: &mut [ProxyRow]) {
    let sort = a.s.view.sort.get("exits").cloned().unwrap_or_default();
    sort_rows(rows, &sort, |r, c| {
        if r.kind == 1 {
            return Some(SortKey::Num(0));
        }
        match c {
            "addr" => SortKey::text(&r.addr),
            "used" => SortKey::text(&r.used_by),
            "ip" => SortKey::ip(&r.exit_ip),
            "type" => SortKey::text(&r.r#type),
            "country" => SortKey::text(&r.country),
            "ping" => ping_key(r),
            "port" => r.port.rsplit(':').next().and_then(|x| x.parse::<u128>().ok()).map(SortKey::Num),
            _ => None,
        }
    });
    // «Авто» — сверху при любом направлении: по убыванию его ключ 0 ушёл бы вниз среди чисел.
    if sort.starts_with('-') {
        let autos: Vec<ProxyRow> = rows.iter().filter(|r| r.kind == 1).cloned().collect();
        if !autos.is_empty() {
            let rest: Vec<ProxyRow> = rows.iter().filter(|r| r.kind != 1).cloned().collect();
            for (slot, r) in rows.iter_mut().zip(autos.into_iter().chain(rest)) {
                *slot = r;
            }
        }
    }
}

thread_local! {
    static WIN: RefCell<Option<AppWindow>> = const { RefCell::new(None) };
    #[cfg(windows)]
    static TRAY: RefCell<Option<tray_icon::TrayIcon>> = const { RefCell::new(None) };
    static TRAY_KEY: RefCell<String> = const { RefCell::new(String::new()) };
    static UI: RefCell<Ui> = RefCell::new(Ui::default());
    static PICK_TIMER: slint::Timer = slint::Timer::default();
    /// Таймер 2 с для открытого журнала подключений: работает, только пока есть окно и включена запись.
    static CONN_TIMER: slint::Timer = slint::Timer::default();
}

fn with_win(f: impl FnOnce(&AppWindow)) {
    WIN.with(|w| {
        if let Some(w) = w.borrow().as_ref() {
            f(w)
        }
    });
}

fn win_get<T: Default>(f: impl FnOnce(&AppWindow) -> T) -> T {
    WIN.with(|w| w.borrow().as_ref().map(f).unwrap_or_default())
}

fn model<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// Обновить список окна на месте: при том же числе строк меняются только изменившиеся (окно не перестраивает
/// весь список и не сбрасывает прокрутку); другое число строк — замена содержимого. `set` — если списка ещё нет.
fn sync_rows<T: Clone + PartialEq + 'static>(cur: ModelRc<T>, rows: Vec<T>, set: impl FnOnce(ModelRc<T>)) {
    let Some(vm) = cur.as_any().downcast_ref::<VecModel<T>>() else {
        set(model(rows));
        return;
    };
    if vm.row_count() != rows.len() {
        vm.set_vec(rows);
        return;
    }
    for (i, r) in rows.into_iter().enumerate() {
        if vm.row_data(i).as_ref() != Some(&r) {
            vm.set_row_data(i, r);
        }
    }
}

fn ss(s: impl AsRef<str>) -> SharedString {
    SharedString::from(s.as_ref())
}

fn ctx() -> Ctx {
    UI.with(|u| u.borrow().ctx.clone())
}

fn set_ctx(c: Ctx) {
    UI.with(|u| u.borrow_mut().ctx = c);
}

// ── Действия в фоне

/// Действие над логикой в фоне; по окончании — обновить окно и показать итог.
fn act<F>(f: F)
where
    F: FnOnce(&mut App) -> Result<String, String> + Send + 'static,
{
    run_bg(f, false);
}

/// Как `act`, но закрывает диалог только при успехе.
fn act_dialog<F>(f: F)
where
    F: FnOnce(&mut App) -> Result<String, String> + Send + 'static,
{
    run_bg(f, true);
}

fn run_bg<F>(f: F, dialog: bool)
where
    F: FnOnce(&mut App) -> Result<String, String> + Send + 'static,
{
    run_bg_after(f, dialog, || {});
}

/// Как `run_bg`, но после успешного выполнения вызывает `on_ok` в потоке окна (после `refresh`).
fn run_bg_after<F, A>(f: F, dialog: bool, on_ok: A)
where
    F: FnOnce(&mut App) -> Result<String, String> + Send + 'static,
    A: FnOnce() + Send + 'static,
{
    std::thread::spawn(move || {
        let r = {
            let mut a = app();
            let r = f(&mut a);
            if let Err(e) = &r {
                a.log.push(e.clone());
            }
            r
        };
        let _ = slint::invoke_from_event_loop(move || {
            let ok = r.is_ok();
            match r {
                Ok(m) => {
                    if dialog {
                        close_dialog();
                    }
                    show_message(m, false);
                }
                Err(e) => {
                    // Окно закрыто (действие из трея) — открыть, иначе ошибку негде показать.
                    if WIN.with(|w| w.borrow().is_none()) {
                        show_window();
                    }
                    show_message(e, true);
                }
            }
            refresh();
            if ok {
                on_ok();
            }
        });
    });
}

fn after_target_selected(target: Option<&Target>) {
    engine::check_auto_if_new(target);
}

fn show_message(text: String, bad: bool) {
    if text.is_empty() {
        return;
    }
    with_win(|w| {
        w.set_message(ss(&text));
        w.set_message_bad(bad);
    });
    let keep = text.clone();
    slint::Timer::single_shot(Duration::from_secs(if bad { 8 } else { 4 }), move || {
        with_win(|w| {
            if w.get_message().as_str() == keep {
                w.set_message(ss(""));
            }
        });
    });
}

fn close_dialog() {
    // Диалог закрыт во время «Указать окно» — ожидание клика тоже прекращается.
    PICK_TIMER.with(|t| t.stop());
    set_ctx(Ctx::None);
    with_win(|w| w.set_dialog(0));
}

/// Обновить окно не чаще раза в 250 мс (результаты 500 проверок приходят пачкой).
fn refresh_soon() {
    let first = UI.with(|u| !std::mem::replace(&mut u.borrow_mut().refresh_pending, true));
    if first {
        slint::Timer::single_shot(Duration::from_millis(250), || {
            UI.with(|u| u.borrow_mut().refresh_pending = false);
            refresh();
        });
    }
}

// ── Цели («через»)

fn target_key(t: &Target) -> String {
    match t {
        Target::Direct => "direct".into(),
        Target::Proxy(id) => format!("proxy:{id}"),
        Target::Port(n) => format!("port:{n}"),
    }
}

fn parse_target(key: &str) -> Option<Target> {
    if key == "direct" {
        return Some(Target::Direct);
    }
    if let Some(id) = key.strip_prefix("proxy:") {
        return Some(Target::Proxy(id.into()));
    }
    key.strip_prefix("port:").and_then(|n| n.parse().ok()).map(Target::Port)
}

fn target_label(a: &App, t: &Target) -> (String, String) {
    match t {
        Target::Direct => (t!("Direct", "Напрямую").into(), String::new()),
        Target::Proxy(id) => match a.proxy_label(id) {
            Some(l) => (l, a.s.group_of(id).or_else(|| a.s.auto_group(id)).map(|g| g.name.clone()).unwrap_or_default()),
            None => (t!("No exit", "Нет выхода").into(), t!("server removed — choose a new exit (blocked until then)", "сервер убран — выберите новый выход (до тех пор — блок)").into()),
        },
        Target::Port(n) => {
            let hint = a.s.port(*n).map(|p| {
                let (l, _) = target_label(a, &p.target);
                if p.name.is_empty() { format!("→ {l}") } else { format!("{} → {l}", p.name) }
            });
            (tf!("like port {n}", "как порт {n}"), hint.unwrap_or_else(|| t!("port missing — block", "порта нет — блок").into()))
        }
    }
}

fn proxy_hint(p: &Proxy) -> String {
    if p.gone {
        return t!("gone from subscription", "нет в подписке").into();
    }
    match &p.check {
        Some(c) if c.ok => tf!("{} · {} ms", "{} · {} мс", p.kind.type_name(), c.ms),
        Some(_) => tf!("{} · not responding", "{} · не отвечает", p.kind.type_name()),
        None => p.kind.type_name().to_string(),
    }
}

/// Название особой строки-группы «Назначенные» в левой панели.
const ASSIGNED_ID: &str = "__assigned";

fn targets(a: &App, ports: bool, direct: bool, search: &str) -> Vec<TargetRow> {
    let q = search.trim().to_lowercase();
    let hit = |l: &str, h: &str| q.is_empty() || l.to_lowercase().contains(&q) || h.to_lowercase().contains(&q);
    let row = |kind: i32, level: i32, key: String, label: String, hint: String| TargetRow {
        kind,
        level,
        key: ss(key),
        label: ss(label),
        hint: ss(hint),
    };
    let group_rows = |g: &Group, lvl: i32| -> Vec<TargetRow> {
        let mut rows: Vec<TargetRow> = Vec::new();
        let auto = subscription::auto_id(&g.id);
        if a.s.auto_group(&auto).is_some() {
            let l = t!("Auto — best server", "Авто — лучший сервер");
            let h = t!("Shuntway picks by checks", "Shuntway выбирает по проверкам");
            if hit(l, h) {
                rows.push(row(3, lvl, format!("proxy:{auto}"), l.into(), h.into()));
            }
        }
        rows.extend(
            g.proxies
                .iter()
                .map(|p| (p, p.label(), proxy_hint(p)))
                .filter(|(_, l, h)| hit(l, h))
                .map(|(p, l, h)| row(3, lvl, format!("proxy:{}", p.id), l, h)),
        );
        rows
    };
    let mut v = Vec::new();
    // «Напрямую» — первым, отдельно: под заголовком «Как порт» он выглядел бы одним из портов.
    let direct_lbl = t!("Direct", "Напрямую");
    let direct_hint = t!("bypass VPN", "мимо VPN");
    if direct && hit(direct_lbl, direct_hint) {
        v.push(row(2, 0, "direct".into(), direct_lbl.into(), direct_hint.into()));
    }
    if ports && !a.s.ports.is_empty() {
        let mut rows = Vec::new();
        for p in &a.s.ports {
            let (l, _) = target_label(a, &p.target);
            let label = if p.name.is_empty() { p.port.to_string() } else { format!("{} · {}", p.port, p.name) };
            let hint = format!("→ {l}");
            if hit(&label, &hint) {
                rows.push(row(1, 0, format!("port:{}", p.port), label, hint));
            }
        }
        if !rows.is_empty() {
            v.push(row(0, 0, String::new(), t!("LIKE PORT", "КАК ПОРТ").into(), String::new()));
            v.extend(rows);
        }
    }
    for g in a.s.groups.iter().filter(|g| g.sub.is_empty()) {
        let rows = group_rows(g, 0);
        if !rows.is_empty() {
            v.push(row(0, 0, String::new(), g.name.to_uppercase(), String::new()));
            v.extend(rows);
        }
    }
    for sub in &a.s.subs {
        let sub_groups: Vec<&Group> = a.s.groups.iter().filter(|g| g.sub == sub.id).collect();
        if sub_groups.is_empty() {
            continue;
        }
        let mut sub_rows = Vec::new();
        if sub.layout.is_empty() {
            for g in &sub_groups {
                let rows = group_rows(g, 1);
                if !rows.is_empty() {
                    sub_rows.push(row(0, 1, String::new(), g.name.clone(), String::new()));
                    sub_rows.extend(rows);
                }
            }
        } else {
            let mut used = HashSet::new();
            let mut in_header = false;
            let mut pending_header: Option<String> = None;
            for item in &sub.layout {
                if item.header {
                    in_header = true;
                    let own = sub_groups.iter().find(|g| g.section == item.name);
                    let own_rows = own
                        .map(|g| {
                            used.insert(g.id.as_str());
                            group_rows(g, 1)
                        })
                        .unwrap_or_default();
                    if !own_rows.is_empty() {
                        pending_header = None;
                        sub_rows.push(row(0, 1, String::new(), item.name.clone(), String::new()));
                        sub_rows.extend(own_rows);
                    } else {
                        pending_header = Some(item.name.clone());
                    }
                } else if let Some(g) = sub_groups.iter().find(|g| g.section == item.name) {
                    used.insert(g.id.as_str());
                    let lvl = if in_header { 2 } else { 1 };
                    let rows = group_rows(g, lvl);
                    if !rows.is_empty() {
                        if let Some(h) = pending_header.take() {
                            sub_rows.push(row(0, 1, String::new(), h, String::new()));
                        }
                        sub_rows.push(row(0, lvl, String::new(), g.name.clone(), String::new()));
                        sub_rows.extend(rows);
                    }
                }
            }
            for g in &sub_groups {
                if !used.contains(g.id.as_str()) {
                    let rows = group_rows(g, 1);
                    if !rows.is_empty() {
                        sub_rows.push(row(0, 1, String::new(), g.name.clone(), String::new()));
                        sub_rows.extend(rows);
                    }
                }
            }
        }
        if !sub_rows.is_empty() {
            v.push(row(0, 0, String::new(), sub_title(sub).to_uppercase(), String::new()));
            v.extend(sub_rows);
        }
    }
    v
}

fn fill_targets(w: &AppWindow, a: &App) {
    let (p, d) = UI.with(|u| {
        let u = u.borrow();
        (u.targets_ports, u.targets_direct)
    });
    sync_rows(w.get_targets(), targets(a, p, d, w.get_target_search().as_str()), |m| w.set_targets(m));
}

/// Подготовить общий список «через» для диалога.
fn open_targets(w: &AppWindow, a: &App, ports: bool, direct: bool, key: String) {
    UI.with(|u| {
        let mut u = u.borrow_mut();
        u.targets_ports = ports;
        u.targets_direct = direct;
    });
    w.set_target_search(ss(""));
    w.set_target_key(ss(key));
    fill_targets(w, a);
}

// ── Заполнение окна

fn port_state(a: &App, p: &Port) -> (i32, String) {
    if !a.s.enabled {
        (3, t!("app is off — port not responding", "приложение выключено — порт не отвечает").into())
    } else if a.failure.is_some() {
        (2, t!("not responding — Xray stopped (see log)", "не отвечает — Xray остановлен (см. журнал)").into())
    } else if let Some(owner) = a.busy.get(&p.port) {
        (2, tf!("port busy: {owner}", "порт занят: {owner}"))
    } else if a.s.mode == Mode::AllVpn {
        (1, t!("All via VPN mode: port routes via VPN exit", "режим «Всё через VPN»: порт идёт через выход VPN").into())
    } else {
        (1, t!("port active", "порт работает").into())
    }
}

fn country(code: &str) -> String {
    countries::country_name(code).map(String::from).unwrap_or_else(|| code.to_string())
}

fn refresh() {
    let Some(a) = engine::try_app() else {
        // Логика занята долгим действием — обновим, когда освободится. Один повтор на всех, кто просил обновить.
        let first = UI.with(|u| !std::mem::replace(&mut u.borrow_mut().refresh_retry, true));
        if first {
            slint::Timer::single_shot(Duration::from_millis(300), || {
                UI.with(|u| u.borrow_mut().refresh_retry = false);
                refresh();
            });
        }
        return;
    };
    update_tray(&a);
    let on = a.s.eco_on();
    let eco_broken = UI.with(|u| u.borrow_mut().prev_eco.replace(on)) == Some(true) && !on;
    let reason = if eco_broken { a.s.eco_break() } else { None };
    // Пропало из подписки, а на нём правила — спросить (один раз за окно; потом — щелчком по серому серверу).
    let gone = UI.with(|u| {
        let u = u.borrow();
        a.s.gone_used().into_iter().find(|id| !u.gone_asked.contains(id))
    });
    with_win(|w| fill(w, &a));
    sync_conn_timer(a.s.capture);
    drop(a);
    if let Some(id) = gone {
        let free = WIN.with(|w| w.borrow().as_ref().is_some_and(|w| w.get_dialog() == 0));
        if free {
            UI.with(|u| u.borrow_mut().gone_asked.insert(id.clone()));
            open_gone(&id);
        }
    }
    // Экономию выключило действие (включили «Авто», срок подписки…) — к сообщению действия добавить, что с ней.
    if let Some(reason) = reason {
        let text = tf!("Economy mode off: {reason}", "Режим экономии выключен: {reason}");
        let cur = WIN.with(|w| w.borrow().as_ref().map(|w| w.get_message().to_string())).unwrap_or_default();
        show_message(if cur.is_empty() { text } else { format!("{cur}. {text}") }, false);
    }
}

fn proxy_state(p: &Proxy) -> i32 {
    match &p.check {
        Some(c) if c.ok => 1,
        Some(_) => 2,
        None => 0,
    }
}

#[cfg(windows)]
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

#[cfg(windows)]
fn local_offset_secs() -> i64 {
    use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
    let (loc, utc) = unsafe { (GetLocalTime(), GetSystemTime()) };
    let to_secs = |t: windows::Win32::Foundation::SYSTEMTIME| {
        days_from_civil(t.wYear as i64, t.wMonth as i64, t.wDay as i64) * 86400
            + t.wHour as i64 * 3600
            + t.wMinute as i64 * 60
            + t.wSecond as i64
    };
    to_secs(loc) - to_secs(utc)
}

fn local_parts(ts: u64) -> (i64, u32, u32, u32, u32) {
    let s = ts as i64 + local_offset_secs();
    let days = s.div_euclid(86400);
    let rem = s.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32)
}

fn fmt_date(ts: u64) -> String {
    let (y, m, d, _, _) = local_parts(ts);
    format!("{d:02}.{m:02}.{y:04}")
}

fn fmt_datetime_short(ts: u64) -> String {
    let (_, m, d, hh, mm) = local_parts(ts);
    format!("{d:02}.{m:02} {hh:02}:{mm:02}")
}

fn fmt_time_hm(ts: u64) -> String {
    let (_, _, _, hh, mm) = local_parts(ts);
    format!("{hh:02}:{mm:02}")
}

fn fmt_bytes(n: u64) -> String {
    let units = [t!("B", "Б"), t!("KB", "КБ"), t!("MB", "МБ"), t!("GB", "ГБ"), t!("TB", "ТБ")];
    let ru = shuntway::i18n::ru();
    let mut v = n as f64;
    let mut idx = 0;
    while v >= 1024.0 && idx + 1 < units.len() {
        v /= 1024.0;
        idx += 1;
    }
    let unit = units[idx];
    if idx == 0 {
        return format!("{n} {unit}");
    }
    let mut s = format!("{v:.1}");
    if s.ends_with(".0") {
        s.truncate(s.len() - 2);
    }
    if ru {
        s = s.replace('.', ",");
    }
    format!("{s} {unit}")
}

fn sub_traffic_text(info: &subscription::Info) -> String {
    let used = info.upload.saturating_add(info.download);
    if info.total > 0 {
        tf!("traffic {} of {}", "трафик {} из {}", fmt_bytes(used), fmt_bytes(info.total))
    } else {
        tf!("traffic {} (unlimited)", "трафик {} (без лимита)", fmt_bytes(used))
    }
}

fn compute_switch(w: &AppWindow, a: &App, pending_mode: Option<Mode>) -> (Option<Mode>, Option<String>) {
    if !a.s.enabled || a.failure.is_some() {
        return (None, None);
    }
    let mode_change = pending_mode.filter(|&m| m != a.s.mode);
    let eff_mode = pending_mode.unwrap_or(a.s.mode);
    let vpn_change = if eff_mode.uses_vpn() { selected_exit(w, a) } else { None };
    (mode_change, vpn_change)
}

fn update_switch_ui(w: &AppWindow, a: &App) {
    let pending_mode = if !a.s.enabled || a.failure.is_some() {
        UI.with(|u| {
            u.borrow_mut().pending_mode = None;
        });
        None
    } else {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            if u.pending_mode == Some(a.s.mode) {
                u.pending_mode = None;
            }
            u.pending_mode
        })
    };
    let (m, v) = compute_switch(w, a, pending_mode);
    let eff = pending_mode.unwrap_or(a.s.mode);
    let mode_index = Mode::ALL.iter().position(|x| *x == eff).unwrap_or(2) as i32;
    w.set_mode(mode_index);
    w.set_switch_pending(m.is_some() || v.is_some());
}

fn build_sidebar_rows(a: &App) -> Vec<SidebarRow> {
    let mut rows = vec![SidebarRow {
        kind: 3,
        id: ss(ASSIGNED_ID),
        fold_key: ss(""),
        name: ss(t!("Assigned", "Назначенные")),
        count: a.assigned().len() as i32,
        sub: false,
        level: 0,
        open: false,
    }];
    for g in a.s.groups.iter().filter(|g| g.sub.is_empty()) {
        rows.push(SidebarRow {
            kind: 0,
            id: ss(&g.id),
            fold_key: ss(""),
            name: ss(&g.name),
            count: g.proxies.len() as i32,
            sub: false,
            level: 0,
            open: false,
        });
    }
    for sub in &a.s.subs {
        let sub_groups: Vec<&Group> = a.s.groups.iter().filter(|g| g.sub == sub.id).collect();
        let sub_key = format!("sub:{}", sub.id);
        let sub_open = a.s.view.open(&sub_key);
        rows.push(SidebarRow {
            kind: 1,
            id: ss(&sub.id),
            fold_key: ss(&sub_key),
            name: ss(sub_title(sub)),
            count: sub_groups.len() as i32,
            sub: true,
            level: 0,
            open: sub_open,
        });
        if !sub_open {
            continue;
        }
        if sub.layout.is_empty() {
            for g in &sub_groups {
                rows.push(SidebarRow {
                    kind: 0,
                    id: ss(&g.id),
                    fold_key: ss(""),
                    name: ss(&g.name),
                    count: g.proxies.len() as i32,
                    sub: true,
                    level: 1,
                    open: false,
                });
            }
        } else {
            let mut used = HashSet::new();
            let mut hdr_open: Option<bool> = None;
            for (i, item) in sub.layout.iter().enumerate() {
                if item.header {
                    let own = sub_groups.iter().find(|g| g.section == item.name);
                    let has_groups = sub.layout[i + 1..]
                        .iter()
                        .take_while(|x| !x.header)
                        .any(|x| sub_groups.iter().any(|g| g.section == x.name));
                    if has_groups || own.is_some() {
                        let key = format!("hdr:{}:{}", sub.id, item.name);
                        let open = a.s.view.open(&key);
                        if let Some(g) = own {
                            used.insert(g.id.as_str());
                        }
                        rows.push(SidebarRow {
                            kind: 2,
                            // Заголовок со своими серверами — ещё и группа: id группы (пусто — только заголовок).
                            id: ss(own.map(|g| g.id.as_str()).unwrap_or("")),
                            fold_key: ss(&key),
                            name: ss(&item.name),
                            count: own.map(|g| g.proxies.len() as i32).unwrap_or(-1),
                            sub: true,
                            level: 1,
                            open,
                        });
                        hdr_open = Some(open);
                    } else {
                        hdr_open = Some(false);
                    }
                } else if let Some(g) = sub_groups.iter().find(|g| g.section == item.name) {
                    used.insert(g.id.as_str());
                    if hdr_open.unwrap_or(true) {
                        let lvl = if hdr_open.is_some() { 2 } else { 1 };
                        rows.push(SidebarRow {
                            kind: 0,
                            id: ss(&g.id),
                            fold_key: ss(""),
                            name: ss(&g.name),
                            count: g.proxies.len() as i32,
                            sub: true,
                            level: lvl,
                            open: false,
                        });
                    }
                }
            }
            for g in &sub_groups {
                if !used.contains(g.id.as_str()) {
                    rows.push(SidebarRow {
                        kind: 0,
                        id: ss(&g.id),
                        fold_key: ss(""),
                        name: ss(&g.name),
                        count: g.proxies.len() as i32,
                        sub: true,
                        level: 1,
                        open: false,
                    });
                }
            }
        }
    }
    rows
}

fn fill_sub_page(w: &AppWindow, a: &App, sub: &subscription::Subscription, sub_updating: &HashSet<String>) {
    let groups_n = a.s.groups.iter().filter(|g| g.sub == sub.id).count();
    let proxies_n: usize = a.s.groups.iter().filter(|g| g.sub == sub.id).map(|g| g.proxies.len()).sum();
    let updating = sub_updating.contains(&sub.id);
    let mut parts = vec![tf!("{groups_n} groups · {proxies_n} proxies", "групп: {groups_n} · прокси: {proxies_n}")];
    if sub.info.expire > 0 {
        parts.push(tf!("until {}", "до {}", fmt_date(sub.info.expire)));
    } else {
        parts.push(t!("never expires", "бессрочно").into());
    }
    parts.push(sub_traffic_text(&sub.info));
    if updating {
        parts.push(t!("Updating…", "Обновляется…").into());
    } else if sub.updated > 0 {
        parts.push(tf!("updated {}", "обновлено {}", fmt_datetime_short(sub.updated)));
    } else {
        parts.push(t!("not updated yet", "ещё не обновлялась").into());
    }
    w.set_sp_title(ss(sub_title(sub)));
    w.set_sp_info(ss(parts.join(" · ")));
    w.set_sp_error(ss(if sub.error.is_empty() {
        String::new()
    } else {
        tf!("Update failed: {}", "Не обновилась: {}", sub.error)
    }));
    w.set_sp_announce(ss(&sub.info.announce));
    w.set_sp_support_url(ss(&sub.info.support_url));
    w.set_sp_updating(updating);
    w.set_sp_has_groups(a.s.groups.iter().any(|g| g.sub == sub.id));
    let items: Vec<SubLayoutRow> = if !sub.layout.is_empty() {
        sub.layout
            .iter()
            .map(|it| {
                let grp = a.s.groups.iter().find(|g| g.sub == sub.id && g.section == it.name);
                SubLayoutRow {
                    name: ss(&it.name),
                    header: it.header,
                    enabled: !sub.off.contains(&it.name),
                    group_id: ss(grp.map(|g| g.id.as_str()).unwrap_or("")),
                    auto: grp.is_some_and(|g| g.auto),
                }
            })
            .collect()
    } else {
        sub.sections
            .iter()
            .map(|s| {
                let grp = a.s.groups.iter().find(|g| g.sub == sub.id && g.section == *s);
                SubLayoutRow {
                    name: ss(s),
                    header: false,
                    enabled: !sub.off.contains(s),
                    group_id: ss(grp.map(|g| g.id.as_str()).unwrap_or("")),
                    auto: grp.is_some_and(|g| g.auto),
                }
            })
            .collect()
    };
    sync_rows(w.get_sp_items(), items, |m| w.set_sp_items(m));
}

fn auto_proxy_row(a: &App, g: &Group, auto_id: &str, addr: &str, used_by: String, vpn_live: bool) -> ProxyRow {
    let port = a.s.ports.iter().find(|x| x.target == Target::Proxy(auto_id.to_string()));
    let (ps, ph) = port.map(|x| port_state(a, x)).unwrap_or((0, String::new()));
    let pick_ping = match g.auto_pick() {
        Some(pick) => {
            let lbl = a.proxy_label(&pick.id).unwrap_or_default();
            match &pick.check {
                Some(c) if c.ok => tf!("→ {lbl} · {} ms", "→ {lbl} · {} мс", c.ms),
                _ => format!("→ {lbl}"),
            }
        }
        None => String::new(),
    };
    ProxyRow {
        id: ss(auto_id),
        kind: 1,
        addr: ss(addr),
        exit_ip: ss(""),
        r#type: ss(t!("Auto", "Авто")),
        country: ss(""),
        ping: ss(pick_ping),
        ping_hint: ss(t!("Shuntway picks by checks", "Shuntway выбирает по проверкам")),
        state: 0,
        port: ss(port.map(|x| format!("{}:{}", x.listen, x.port)).unwrap_or_default()),
        port_state: ps,
        port_hint: ss(ph),
        active: vpn_live && a.s.vpn.as_deref() == Some(auto_id),
        auto_pick: false,
        used_by: ss(used_by),
        copy_hint: ss(if port.is_some() { t!("Copy port address", "Копировать адрес порта") } else { t!("Assign a port first", "Сначала выдайте порт") }),
        checking: false,
    }
}

fn server_proxy_row(
    a: &App,
    g: &Group,
    p: &Proxy,
    auto_pick: bool,
    used_by: String,
    vpn_live: bool,
    checking: &HashSet<String>,
) -> ProxyRow {
    let base_addr = p.label();
    let addr = if p.gone {
        format!("{base_addr}{}", t!(" — gone from subscription", " — нет в подписке"))
    } else {
        base_addr
    };
    let c = p.check.clone().unwrap_or_default();
    let ctry = country(&c.country);
    let port = a.s.ports.iter().find(|x| x.target == Target::Proxy(p.id.clone()));
    let (ps, ph) = port.map(|x| port_state(a, x)).unwrap_or((0, String::new()));
    let st = proxy_state(p);
    let kind = if p.gone { 3 } else if !g.sub.is_empty() { 2 } else { 0 };
    ProxyRow {
        id: ss(&p.id),
        kind,
        addr: ss(addr),
        exit_ip: ss(&c.exit_ip),
        r#type: ss(p.kind.type_name()),
        country: ss(ctry),
        ping: ss(match st {
            1 => tf!("{} ms", "{} мс", c.ms),
            2 => a.check_errors.get(&p.id).cloned().unwrap_or_else(|| t!("not responding", "не отвечает").into()),
            _ => String::new(),
        }),
        ping_hint: ss(if st == 1 && c.light {
            t!("Light check: connection to the server only", "Лёгкая проверка: только подключение к серверу").into()
        } else if st == 1 && !c.colo.is_empty() {
            tf!("Cloudflare data center: {} — nearest to the proxy", "Дата-центр Cloudflare: {} — ближайший к прокси", c.colo)
        } else {
            String::new()
        }),
        state: st,
        port: ss(port.map(|x| format!("{}:{}", x.listen, x.port)).unwrap_or_default()),
        port_state: ps,
        port_hint: ss(ph),
        active: vpn_live && a.s.vpn.as_deref() == Some(p.id.as_str()),
        auto_pick,
        used_by: ss(used_by),
        copy_hint: ss(if port.is_some() {
            t!("Copy port address", "Копировать адрес порта")
        } else if p.kind.url().is_some() {
            t!("Copy proxy with credentials", "Копировать прокси с логином и паролем")
        } else {
            t!("Assign a port first", "Сначала выдайте порт")
        }),
        checking: checking.contains(&p.id),
    }
}

fn fill(w: &AppWindow, a: &App) {
    w.set_enabled(a.s.enabled);
    w.set_failed(a.s.enabled && a.failure.is_some());
    update_switch_ui(w, a);
    let sw = if a.s.view.sidebar == 0 { 280.0 } else { (a.s.view.sidebar as f32).clamp(220.0, 420.0) };
    w.set_sidebar_width(sw);
    apply_col_widths(w, &a.s.view);

    // Выходы
    let groups: Vec<GroupRow> = a.s.groups.iter().map(|g| GroupRow { id: ss(&g.id), name: ss(&g.name), count: g.proxies.len() as i32, sub: !g.sub.is_empty() }).collect();
    sync_rows(w.get_groups(), groups, |m| w.set_groups(m));
    sync_rows(w.get_sidebar_rows(), build_sidebar_rows(a), |m| w.set_sidebar_rows(m));

    let engine::Busy { checking, subs: sub_updating, .. } = engine::busy();
    let cur_sub_id = w.get_current_sub_id().to_string();
    let cur_sub = if cur_sub_id.is_empty() { None } else { a.s.subs.iter().find(|s| s.id == cur_sub_id) };
    if let Some(sub) = cur_sub {
        w.set_current_group_id(ss(""));
        w.set_group_is_assigned(false);
        w.set_group_auto(false);
        fill_sub_page(w, a, sub, &sub_updating);
    } else {
        w.set_current_sub_id(ss(""));
        let cur_gid = w.get_current_group_id().to_string();
        if cur_gid == ASSIGNED_ID {
            w.set_current_group_id(ss(ASSIGNED_ID));
            w.set_group_title(ss(t!("Assigned", "Назначенные")));
            w.set_group_is_sub(false);
            w.set_group_is_assigned(true);
            w.set_group_auto(false);
            w.set_sub_updating(false);
            w.set_sub_note(ss(""));
            w.set_sub_note_error(ss(""));
            w.set_auto_note(ss(""));
            let q = w.get_search().to_lowercase();
            let filter = w.get_filter();
            let vpn_live = a.s.mode.uses_vpn();
            let mut all_rows = Vec::new();
            let mut n_ok = 0;
            let mut n_bad = 0;
            for (id, places) in a.assigned() {
                let used_by = places.join(", ");
                if let Some(g) = a.s.auto_group(&id) {
                    let addr = tf!("Auto \"{}\"", "Авто «{}»", g.name);
                    all_rows.push((auto_proxy_row(a, g, &id, &addr, used_by, vpn_live), String::new()));
                } else if let Some(g) = a.s.group_of(&id) {
                    if let Some(p) = g.proxies.iter().find(|p| p.id == id) {
                        let auto_pick = g.auto && g.auto_pick().is_some_and(|x| x.id == p.id);
                        let row = server_proxy_row(a, g, p, auto_pick, used_by, vpn_live, &checking);
                        if row.state == 1 {
                            n_ok += 1;
                        } else if row.state == 2 {
                            n_bad += 1;
                        }
                        all_rows.push((row, p.kind.endpoint()));
                    }
                }
            }
            w.set_count_all(all_rows.len() as i32);
            w.set_count_ok(n_ok);
            w.set_count_bad(n_bad);
            let rows: Vec<ProxyRow> = all_rows
                .into_iter()
                .filter(|(r, _)| match filter {
                    1 => r.state == 1,
                    2 => r.state == 2,
                    _ => true,
                })
                .filter(|(r, ep)| {
                    q.is_empty()
                        || [r.addr.as_str(), r.used_by.as_str(), r.exit_ip.as_str(), r.country.as_str(), ep.as_str()]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&q))
                })
                .map(|(r, _)| r)
                .collect();
            let mut rows = rows;
            sort_exits(a, &mut rows);
            sync_rows(w.get_proxies(), rows, |m| w.set_proxies(m));
        } else {
        w.set_group_is_assigned(false);
        let selected_group = if cur_gid.is_empty() {
            a.s.groups.first()
        } else {
            a.s.groups.iter().find(|g| g.id == cur_gid).or_else(|| a.s.groups.first())
        };
        if let Some(g) = selected_group {
            w.set_current_group_id(ss(&g.id));
            w.set_group_title(ss(&g.name));
            w.set_group_auto(g.auto);
            let sub = if g.sub.is_empty() { None } else { a.s.subs.iter().find(|x| x.id == g.sub) };
            w.set_group_is_sub(sub.is_some());
        if let Some(sub) = sub {
            let updating = sub_updating.contains(&sub.id);
            w.set_sub_updating(updating);
            let mut parts = vec![tf!("Subscription \"{}\"", "Подписка «{}»", sub_title(sub))];
            if sub.info.expire > 0 {
                parts.push(tf!("until {}", "до {}", fmt_date(sub.info.expire)));
            }
            parts.push(sub_traffic_text(&sub.info));
            if updating {
                parts.push(t!("Updating…", "Обновляется…").into());
            } else if sub.updated > 0 {
                parts.push(tf!("updated {}", "обновлено {}", fmt_datetime_short(sub.updated)));
            } else {
                parts.push(t!("not updated yet", "ещё не обновлялась").into());
            }
            if !g.same_as.is_empty() {
                parts.push(tf!("same servers as \"{}\"", "те же серверы, что в «{}»", g.same_as));
            }
            w.set_sub_note(ss(parts.join(" · ")));
            w.set_sub_note_error(ss(if sub.error.is_empty() {
                String::new()
            } else {
                tf!("Update failed: {}", "Не обновилась: {}", sub.error)
            }));
        } else {
            w.set_sub_updating(false);
            w.set_sub_note(ss(""));
            w.set_sub_note_error(ss(""));
        }
        let auto_note = if g.auto {
            let pick_lbl = g.auto_pick().and_then(|p| a.proxy_label(&p.id)).unwrap_or_else(|| "—".into());
            if g.autosel.every == 0 {
                tf!("Auto: no background check · now {pick_lbl}", "Авто: без фоновой проверки · сейчас {pick_lbl}")
            } else {
                let mode_str = if g.autosel.light { t!("light", "лёгкая") } else { t!("full", "полная") };
                tf!(
                    "Auto: check every {} min, {mode_str} · now {pick_lbl}",
                    "Авто: проверка раз в {} мин, {mode_str} · сейчас {pick_lbl}",
                    g.autosel.every
                )
            }
        } else {
            String::new()
        };
        w.set_auto_note(ss(auto_note));
        let q = w.get_search().to_lowercase();
        let filter = w.get_filter();
        w.set_count_all(g.proxies.len() as i32);
        w.set_count_ok(g.proxies.iter().filter(|p| proxy_state(p) == 1).count() as i32);
        w.set_count_bad(g.proxies.iter().filter(|p| proxy_state(p) == 2).count() as i32);
        let vpn_live = a.s.mode.uses_vpn();
        let mut rows: Vec<ProxyRow> = Vec::new();
        let auto = subscription::auto_id(&g.id);
        let has_auto = a.s.auto_group(&auto).is_some();
        let auto_pick_id = if has_auto { g.auto_pick().map(|p| p.id.as_str()) } else { None };
        if filter == 0 && has_auto {
            let auto_addr = t!("Auto — best server", "Авто — лучший сервер");
            let auto_type = t!("Auto", "Авто");
            if q.is_empty() || auto_addr.to_lowercase().contains(&q) || auto_type.to_lowercase().contains(&q) {
                rows.push(auto_proxy_row(a, g, &auto, auto_addr, String::new(), vpn_live));
            }
        }
        rows.extend(
            g.proxies
                .iter()
                .filter(|p| match filter {
                    1 => proxy_state(p) == 1,
                    2 => proxy_state(p) == 2,
                    _ => true,
                })
                .filter_map(|p| {
                    let row = server_proxy_row(a, g, p, auto_pick_id == Some(p.id.as_str()), String::new(), vpn_live, &checking);
                    if !q.is_empty()
                        && ![row.addr.as_str(), row.exit_ip.as_str(), row.country.as_str(), p.kind.endpoint().as_str()]
                            .iter()
                            .any(|s| s.to_lowercase().contains(&q))
                    {
                        return None;
                    }
                    Some(row)
                }),
        );
        sort_exits(a, &mut rows);
        sync_rows(w.get_proxies(), rows, |m| w.set_proxies(m));
    } else {
        w.set_current_group_id(ss(""));
        w.set_group_title(ss(""));
        w.set_group_is_sub(false);
        w.set_group_is_assigned(false);
        w.set_group_auto(false);
        w.set_sub_updating(false);
        w.set_sub_note(ss(""));
        w.set_sub_note_error(ss(""));
        w.set_auto_note(ss(""));
        w.set_count_all(0);
        w.set_count_ok(0);
        w.set_count_bad(0);
        sync_rows(w.get_proxies(), vec![], |m| w.set_proxies(m));
    }
    }
    }

    // Программы
    let progs: Vec<ProgramRow> = a
        .s
        .programs
        .iter()
        .map(|p| {
            let (t, h) = target_label(a, &p.target);
            let path = if let Some(l) = &p.launch {
                tf!("shortcut \"{} Shuntway\" · {}", "ярлык «{} Shuntway» · {}", p.name, l.exe)
            } else if p.root.is_empty() {
                p.files.join(", ")
            } else if p.files.is_empty() {
                tf!("{} — entire folder", "{} — вся папка", p.root)
            } else {
                tf!("{} and {} more files", "{} и ещё файлов: {}", p.root, p.files.len())
            };
            let letter = p.name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
            ProgramRow { letter: ss(letter), name: ss(&p.name), path: ss(path), target: ss(t), target_hint: ss(h), launch: p.launch.is_some() }
        })
        .collect();
    let progs = sorted_rows(a, "programs", progs, |r, c| match c {
        "app" => SortKey::text(&r.name),
        "via" => SortKey::text(&r.target),
        _ => None,
    });
    sync_rows(w.get_programs(), progs, |m| w.set_programs(m));
    // Программы с ярлыком работают в любом режиме (как порты) — предупреждение только про перехват.
    w.set_programs_note(ss(if a.s.mode.uses_rules() || a.s.intercepted().next().is_none() {
        String::new()
    } else {
        tf!("App rules do not apply in \"{}\" mode", "В режиме «{}» правила программ не действуют", a.s.mode.title())
    }));

    // Сайты
    let sites: Vec<SiteRow> = a
        .s
        .sites
        .iter()
        .map(|x| {
            let (t, h) = target_label(a, &x.target);
            let extra = match x.extra.len() {
                0 => String::new(),
                1 => t!("and 1 address", "и 1 адрес").into(),
                n @ 2..=4 => tf!("and {n} addresses", "и {n} адреса"),
                n => tf!("and {n} addresses", "и {n} адресов"),
            };
            SiteRow { domain: ss(&x.domain), extra: ss(extra), target: ss(t), target_hint: ss(h) }
        })
        .collect();
    let sites = sorted_rows(a, "sites", sites, |r, c| match c {
        "domain" => SortKey::text(&r.domain),
        "via" => SortKey::text(&r.target),
        _ => None,
    });
    sync_rows(w.get_sites(), sites, |m| w.set_sites(m));
    w.set_dns_bypass_block(a.s.block_dns_bypass);
    w.set_sites_note(ss(if a.s.mode.uses_sites() {
        String::new()
    } else {
        tf!("Site rules do not apply in \"{}\" mode", "В режиме «{}» правила сайтов не действуют", a.s.mode.title())
    }));

    // Порты
    let ports: Vec<PortRow> = a
        .s
        .ports
        .iter()
        .map(|p| {
            let (st, hint) = port_state(a, p);
            let (proxy, group) = target_label(a, &p.target);
            let check = match &p.target {
                Target::Proxy(id) => a.s.proxy(id).or_else(|| a.s.auto_group(id).and_then(Group::auto_pick)).and_then(|x| x.check.as_ref()).filter(|c| c.ok),
                _ => None,
            };
            let exit_ip = check.map(|c| c.exit_ip.clone()).unwrap_or_default();
            let country_name = check.map(|c| country(&c.country)).unwrap_or_default();
            PortRow {
                addr: ss(format!("{}:{}", p.listen, p.port)),
                port: p.port as i32,
                name: ss(&p.name),
                proxy: ss(proxy),
                group: ss(group),
                exit_ip: ss(exit_ip),
                country: ss(country_name),
                state: st,
                hint: ss(hint),
            }
        })
        .collect();
    let ports = sorted_rows(a, "ports", ports, |r, c| match c {
        "addr" => Some(SortKey::Num(r.port as u128)),
        "name" => SortKey::text(&r.name),
        "proxy" => SortKey::text(&r.proxy),
        "group" => SortKey::text(&r.group),
        "ip" => SortKey::ip(&r.exit_ip),
        "country" => SortKey::text(&r.country),
        _ => None,
    });
    sync_rows(w.get_ports(), ports, |m| w.set_ports(m));
    let sort = |t: &str| ss(a.s.view.sort.get(t).cloned().unwrap_or_default());
    w.set_sort_exits(sort("exits"));
    w.set_sort_ports(sort("ports"));
    w.set_sort_programs(sort("programs"));
    w.set_sort_sites(sort("sites"));

    // Общие
    w.set_eco(a.s.eco_on());
    w.set_update_check(a.s.update_check);
    w.set_autostart(a.s.start.autostart);
    w.set_firewall(a.s.firewall);
    w.set_on_start(if a.s.start.on_start == OnStart::Enable { 0 } else { 1 });
    w.set_language(Language::ALL.iter().position(|l| *l == a.s.language).unwrap_or(0) as i32);
    w.set_start_mode(a.s.start.mode.and_then(|m| Mode::ALL.iter().position(|x| *x == m)).map(|i| i as i32).unwrap_or(-1));
    w.set_xray_version(ss(a.s.core_version.clone().unwrap_or_else(|| "—".into())));
    w.set_app_version(ss(selfupdate::VERSION));
    w.set_app_status(ss(match engine::self_latest() {
        Some(r) if selfupdate::is_newer(&r) => tf!("{} available", "доступна {}", r.version),
        Some(_) => t!("latest", "последняя").to_string(),
        None => String::new(),
    }));
    w.set_update_available(engine::update_available(a));
    w.set_xray_status(ss(match (&a.latest, &a.s.core_version) {
        (Some(l), Some(c)) if updater::newer(l, c) => tf!("{l} available", "доступна {l}"),
        (Some(_), _) => t!("latest", "последняя").to_string(),
        _ => String::new(),
    }));
    let previous = UI.with(|u| {
        let mut u = u.borrow_mut();
        let dirs_changed = engine::take_xray_dirs_changed();
        if dirs_changed || u.xray_previous.as_ref().map(|(cur, _)| cur) != Some(&a.s.core_version) {
            let prev = updater::installed().into_iter().find(|v| Some(v) != a.s.core_version.as_ref()).unwrap_or_default();
            u.xray_previous = Some((a.s.core_version.clone(), prev));
        }
        u.xray_previous.as_ref().map(|(_, p)| p.clone()).unwrap_or_default()
    });
    w.set_xray_previous(ss(previous));

    // Журнал — только когда открыт.
    if w.get_page() == 3 && w.get_settings_page() == 2 {
        fill_log(w, a);
    }
    if w.get_dialog() != 0 {
        fill_targets(w, a);
    }
}

fn fill_log(w: &AppWindow, a: &App) {
    let mut lines = a.log.tail(500);
    lines.reverse();
    // «Отлавливать подключения»: соединения — вперемешку с событиями, по времени (у них свой короткий список).
    let conns = core::conns();
    if !conns.is_empty() {
        lines.extend(conns.iter().map(|c| format!("{}  {}", c.time, a.conn_text(c))));
        lines.sort_by(|x, y| x.get(..8).cmp(&y.get(..8)));
    }
    w.set_capture(a.s.capture);
    let rows: Vec<LogRow> = lines
        .into_iter()
        .map(|l| {
            let (t, text) = l.split_once("  ").map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((String::new(), l.clone()));
            let low = text.to_lowercase();
            let bad = [
                "error", "warning", "failed", "rejected", "not responding", "not opened", "not installed",
                "not running", "not found", "in use", "busy", "timeout", "refused", "denied", "mismatch",
                "outlive", "killed externally", "stopped immediately", "stopped unexpectedly", "stopped again",
                "did not restart", "could not",
                "не открыт", "не отвечает", "не удалось", "не принял", "не запуст", "занят", "ошибк", // i18n: keep — старые строки журнала
            ]
            .iter()
            .any(|k| low.contains(k));
            LogRow { time: ss(t), text: ss(text), bad }
        })
        .collect();
    sync_rows(w.get_log(), rows, |m| w.set_log(m));
}

// ── Трей

#[cfg(windows)]
fn update_tray(a: &App) {
    let state = if !a.s.enabled { "off" } else if a.failure.is_some() || !a.busy.is_empty() { "bad" } else { "ok" };
    let upd = engine::update_available(a);
    let key = format!("{state}|{:?}|{}|{:?}|{}|{}|{upd}|{:?}", a.s.mode, a.s.enabled, a.failure, a.s.firewall, shuntway::i18n::ru(), tray_autos(a));
    let changed = TRAY_KEY.with(|k| {
        let mut k = k.borrow_mut();
        if *k == key { false } else { *k = key; true }
    });
    if !changed {
        return;
    }
    TRAY.with(|t| {
        let t = t.borrow();
        let Some(t) = t.as_ref() else { return };
        let _ = t.set_icon(Some(tray_icon_image(state)));
        let status = match (&a.failure, a.s.enabled) {
            (_, false) => t!("Off", "Выключено").to_string(),
            (Some(e), true) => tf!("error: {e}", "ошибка: {e}"),
            (None, true) => a.s.mode.title().to_string(),
        };
        let status = if a.s.firewall { tf!("permanent protection · {status}", "постоянная защита · {status}") } else { status };
        let status = if upd { tf!("{status} · update available", "{status} · есть обновление") } else { status };
        // Подсказка значка в Windows — до 127 знаков.
        let tip: String = format!("Shuntway — {status}").chars().take(120).collect();
        let _ = t.set_tooltip(Some(tip));
        t.set_menu(Some(Box::new(tray_menu(a))));
    });
}

#[cfg(windows)]
fn tray_icon_image(state: &str) -> tray_icon::Icon {
    let bytes: &[u8] = match state {
        "ok" => include_bytes!("../res/tray-ok.rgba"),
        "bad" => include_bytes!("../res/tray-bad.rgba"),
        _ => include_bytes!("../res/tray-off.rgba"),
    };
    tray_icon::Icon::from_rgba(bytes.to_vec(), 32, 32).expect("tray icon")
}

#[cfg(windows)]
fn tray_menu(a: &App) -> tray_icon::menu::Menu {
    use tray_icon::menu::*;
    let m = Menu::new();
    let _ = m.append(&MenuItem::with_id("open", t!("Open", "Открыть"), true, None));
    let _ = m.append(&PredefinedMenuItem::separator());
    if a.s.enabled && a.failure.is_some() {
        let _ = m.append(&MenuItem::with_id("retry", t!("Start again (Xray error)", "Запустить снова (ошибка Xray)"), true, None));
    }
    let _ = m.append(&CheckMenuItem::with_id("toggle", t!("On", "Включено"), true, a.s.enabled, None));
    let _ = m.append(&PredefinedMenuItem::separator());
    for (i, mode) in Mode::ALL.iter().enumerate() {
        let _ = m.append(&CheckMenuItem::with_id(format!("mode:{i}"), mode.title(), true, a.s.mode == *mode, None));
    }
    let autos = tray_autos(a);
    if !autos.is_empty() {
        let _ = m.append(&PredefinedMenuItem::separator());
        for (id, label) in autos {
            let _ = m.append(&MenuItem::with_id(id, label, true, None));
        }
    }
    let _ = m.append(&PredefinedMenuItem::separator());
    let _ = m.append(&MenuItem::with_id("quit", t!("Quit", "Выход"), true, None));
    m
}

#[cfg(windows)]
fn on_tray_event(ev: tray_icon::TrayIconEvent) {
    use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
        show_window();
    }
}

/// Пункты трея «Сменить сервер» — по одному на каждое где-то выбранное «Авто»: (id пункта, подпись).
fn tray_autos(a: &App) -> Vec<(String, String)> {
    let autos = a.s.used_autos();
    autos
        .iter()
        .map(|g| {
            let label = if autos.len() == 1 { t!("Change Auto server", "Сменить сервер «Авто»").to_string() } else { tf!("Change server: Auto \"{}\"", "Сменить сервер: Авто «{}»", g.name) };
            (format!("auto-next:{}", g.id), label)
        })
        .collect()
}

fn on_menu_event(id: &str) {
    if let Some(gid) = id.strip_prefix("auto-next:") {
        let gid = gid.to_string();
        // Перезапуск Xray — в фоне: окно и трей не ждут.
        std::thread::spawn(move || {
            let (msg, bad) = match engine::auto_next(&gid) {
                Ok(m) => (m, false),
                Err(e) => (e, true),
            };
            let _ = slint::invoke_from_event_loop(move || {
                // Окно закрыто (действие из трея) — открыть, иначе ошибку негде показать.
                if bad && WIN.with(|w| w.borrow().is_none()) {
                    show_window();
                }
                show_message(msg, bad);
                refresh();
            });
        });
        return;
    }
    match id {
        "open" => show_window(),
        "quit" => {
            let _ = slint::quit_event_loop();
        }
        _ => {
            #[cfg(windows)]
            {
                if id == "retry" {
                    act(|a| a.set_enabled(true));
                } else if id == "toggle" {
                    // Состояние читается уже в фоне: окно и трей не ждут, пока идёт перезапуск Xray.
                    act(|a| {
                        let on = !a.s.enabled;
                        a.set_enabled(on)
                    });
                } else if let Some(m) = id.strip_prefix("mode:").and_then(|i| i.parse::<usize>().ok()).and_then(|i| Mode::ALL.get(i).copied()) {
                    UI.with(|u| u.borrow_mut().pending_mode = None);
                    act(move |a| a.set_mode(m));
                }
            }
            #[cfg(target_os = "linux")]
            {
                let interception = app().s.mode != Mode::PortsOnly;
                if id == "retry" {
                    with_helper(interception, || act(|a| a.set_enabled(true)));
                } else if id == "toggle" {
                    let turning_on = !app().s.enabled;
                    // Состояние читается уже в фоне: окно и трей не ждут, пока идёт перезапуск Xray.
                    with_helper(turning_on && interception, || {
                        act(|a| {
                            let on = !a.s.enabled;
                            a.set_enabled(on)
                        })
                    });
                } else if let Some(m) = id.strip_prefix("mode:").and_then(|i| i.parse::<usize>().ok()).and_then(|i| Mode::ALL.get(i).copied()) {
                    UI.with(|u| u.borrow_mut().pending_mode = None);
                    let needs = m != Mode::PortsOnly && app().s.enabled;
                    with_helper(needs, move || act(move |a| a.set_mode(m)));
                }
            }
            // Галочки меню трея переключаются сами — вернуть настоящие после действия.
            TRAY_KEY.with(|k| k.borrow_mut().clear());
            refresh();
        }
    }
}

// ── Проверки

/// Проверка всей группы: `light` — только подключение; полная — одним временным Xray на всю группу.
/// Проверка группы в фоне; по кнопке (`manual`) — итог сообщением.
fn check_group_ui(gid: String, light: bool, manual: bool) {
    std::thread::spawn(move || {
        if let Some(msg) = engine::check_group(&gid, light, manual).filter(|_| manual) {
            let _ = slint::invoke_from_event_loop(move || show_message(msg, false));
        }
    });
}

/// Проверка одного прокси в фоне (`engine::check_proxy`); что не так — сообщением.
fn check_one(id: String) {
    std::thread::spawn(move || {
        if let Some(msg) = engine::check_proxy(&id) {
            let _ = slint::invoke_from_event_loop(move || show_message(msg, true));
        }
    });
}

// ── Обновления: Xray и сама Shuntway (`engine::check_updates`), только по кнопке.

/// «Проверить обновления»: ставит всё новое; Shuntway обновилась — перезапуск.
fn check_updates() {
    if engine::updating() {
        return;
    }
    show_message(t!("Checking for updates…", "Проверяю обновления…").into(), false);
    std::thread::spawn(|| {
        let Some(u) = engine::check_updates(EXE.get().map(|p| p.as_path())) else { return };
        let _ = slint::invoke_from_event_loop(move || {
            if u.restart {
                restart_app();
                return;
            }
            show_message(u.text, u.bad);
            refresh();
        });
    });
}

/// Новая версия уже на месте exe: запустить её и выйти. Она дождётся, пока этот процесс закроется (`--updated`).
fn restart_app() {
    let Some(exe) = EXE.get() else { return };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--updated");
    if !win_get(|w| w.window().is_visible()) {
        cmd.arg("--tray");
    }
    match cmd.spawn() {
        Ok(_) => {
            let _ = slint::quit_event_loop();
        }
        Err(e) => show_message(
            tf!("Updated, but restart failed ({e}) — quit and start Shuntway again", "Обновлено, но перезапуск не удался ({e}) — выйдите и запустите Shuntway снова"),
            true,
        ),
    }
}

#[cfg(windows)]
fn file_dialog(save: bool, filter: &str, title: &str, default_name: &str) -> Option<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::UI::Controls::Dialogs::*;
    let mut buf = [0u16; 1024];
    for (i, c) in default_name.encode_utf16().enumerate().take(buf.len() - 1) {
        buf[i] = c;
    }
    let filter: Vec<u16> = filter.encode_utf16().collect();
    let title: Vec<u16> = format!("{title}\0").encode_utf16().collect();
    let ext: Vec<u16> = "json\0".encode_utf16().collect();
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        lpstrFilter: PCWSTR(filter.as_ptr()),
        lpstrFile: PWSTR(buf.as_mut_ptr()),
        nMaxFile: buf.len() as u32,
        lpstrTitle: PCWSTR(title.as_ptr()),
        lpstrDefExt: if save { PCWSTR(ext.as_ptr()) } else { PCWSTR::null() },
        Flags: if save { OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR } else { OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR },
        ..Default::default()
    };
    unsafe {
        let ok = if save { GetSaveFileNameW(&mut ofn).as_bool() } else { GetOpenFileNameW(&mut ofn).as_bool() };
        if ok {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
            return Some(String::from_utf16_lossy(&buf[..len]));
        }
    }
    None
}

#[cfg(windows)]
fn browse_exe() -> Option<String> {
    let filter = format!("{}\0*.exe\0\0", t!("Apps (*.exe)", "Программы (*.exe)"));
    file_dialog(false, &filter, t!("Select app", "Выберите программу"), "")
}

#[cfg(windows)]
fn set_clipboard(text: &str) -> Result<(), String> {
    winsys::set_clipboard(text)
}

/// Ширины колонок таблиц, заданные пользователем (мышью), — в окно.
fn apply_col_widths(w: &AppWindow, v: &shuntway::model::View) {
    let px = |k: &str| v.cols.get(k).map(|&n| n as f32);
    type Setter = fn(&AppWindow, f32);
    let set: [(&str, Setter); 15] = [
        ("programs.app", AppWindow::set_prog_w_app),
        ("sites.domain", AppWindow::set_site_w_domain),
        ("exits.addr", AppWindow::set_exit_w_addr),
        ("exits.used", AppWindow::set_exit_w_used),
        ("exits.ip", AppWindow::set_exit_col_ip),
        ("exits.type", AppWindow::set_exit_col_type),
        ("exits.country", AppWindow::set_exit_col_country),
        ("exits.ping", AppWindow::set_exit_col_ping),
        ("exits.port", AppWindow::set_exit_col_port),
        ("ports.addr", AppWindow::set_port_w_addr),
        ("ports.name", AppWindow::set_port_w_name),
        ("ports.proxy", AppWindow::set_port_w_proxy),
        ("ports.group", AppWindow::set_port_w_group),
        ("ports.ip", AppWindow::set_port_w_ip),
        ("ports.country", AppWindow::set_port_w_country),
    ];
    for (k, f) in set {
        if let Some(n) = px(k) {
            f(w, n);
        }
    }
}

/// Выделение текста в ячейке таблицы: символы ячейки и какие из них выделены (рисует окно, собирает Shuntway).
#[derive(Default)]
struct CellSel {
    chars: Vec<String>,
    on: Vec<bool>,
}

thread_local! {
    static CELL_SEL: RefCell<CellSel> = RefCell::new(CellSel::default());
}

fn cell_sel_text() -> String {
    CELL_SEL.with(|s| {
        let s = s.borrow();
        s.chars.iter().zip(&s.on).filter(|(_, &on)| on).map(|(c, _)| c.as_str()).collect()
    })
}

fn copy(text: String) {
    match set_clipboard(&text) {
        Ok(()) => show_message(tf!("Copied: {}", "Скопировано: {}", mask_password(&text)), false),
        Err(e) => show_message(e, true),
    }
}

/// В сообщении пароль не показываем.
fn mask_password(text: &str) -> String {
    if text.contains('\n') {
        return t!("log", "журнал").into();
    }
    match (text.find("://"), text.rfind('@')) {
        (Some(s), Some(at)) if at > s => {
            let user = text[s + 3..at].split(':').next().unwrap_or("");
            format!("{}{user}:•••{}", &text[..s + 3], &text[at..])
        }
        _ => text.to_string(),
    }
}

// ── Выбор программы

fn picker_fill(w: &AppWindow) {
    UI.with(|u| {
        let u = u.borrow();
        let p = &u.picker;
        let q = p.search.trim().to_lowercase();
        let mut rows = Vec::new();
        for (i, g) in p.groups.iter().enumerate() {
            if !picker_matches(g, &q) {
                continue;
            }
            let open = p.open.contains(&i);
            let hint = match g.count {
                1 => t!("1 process", "1 процесс").to_string(),
                n @ 2..=4 => tf!("{n} processes", "{n} процесса"),
                n => tf!("{n} processes", "{n} процессов"),
            };
            rows.push(ProcRow { kind: 0, index: i as i32, name: ss(&g.name), hint: ss(hint), open, shared: false, selected: p.selected == Some(i) });
            if open {
                for f in &g.files {
                    let name = f.exe.rsplit(['\\', '/']).next().unwrap_or(&f.exe).to_string();
                    let hint = if f.shared { t!("shared file", "общий файл") } else if f.outside_root { t!("other folder", "другая папка") } else { "" };
                    rows.push(ProcRow { kind: 1, index: i as i32, name: ss(name), hint: ss(hint), open: false, shared: f.shared, selected: false });
                }
            }
        }
        w.set_procs(model(rows));
        let last = p.path_segments.len().saturating_sub(1);
        let crumbs: Vec<CrumbRow> =
            p.path_segments.iter().enumerate().map(|(i, s)| CrumbRow { label: ss(s), selected: p.root_len > 0 && i + 1 == p.root_len, last: i == last }).collect();
        w.set_crumbs(model(crumbs));
        let caught: Vec<CaughtRow> = p.caught.iter().map(|(path, hint, shared, added)| CaughtRow { path: ss(path), hint: ss(hint), shared: *shared, added: *added }).collect();
        w.set_caught(model(caught));
    });
}

/// Программа подходит под поиск (`q` — уже в нижнем регистре): по названию или по файлу.
fn picker_matches(g: &procs::Group, q: &str) -> bool {
    q.is_empty() || g.name.to_lowercase().contains(q) || g.files.iter().any(|f| f.exe.to_lowercase().contains(q))
}

#[cfg(windows)]
fn root_from(p: &Picker) -> String {
    if p.root_len == 0 {
        return String::new();
    }
    let segs = &p.path_segments[..p.root_len];
    let mut s = segs.join("\\");
    if segs.len() == 1 {
        s.push('\\');
    }
    s
}

fn root_hint() -> &'static str {
    t!("root", "корень")
}

/// Строка «корень» в «что ловится» — первой; остальные — отдельные файлы.
fn picker_set_root(p: &mut Picker) {
    let root = root_from(p);
    p.caught.retain(|(_, h, _, _)| h != root_hint());
    if !root.is_empty() {
        p.caught.insert(0, (tf!("{root} — all files inside", "{root} — все файлы внутри"), root_hint().into(), false, true));
    }
}

fn picker_from_exe(p: &mut Picker, exe: &str, root: &str) {
    p.path_segments = exe.split(['\\', '/']).filter(|s| !s.is_empty()).map(String::from).collect();
    let root_segs = root.split(['\\', '/']).filter(|s| !s.is_empty()).count();
    p.root_len = root_segs.min(p.path_segments.len().saturating_sub(1));
    p.caught.clear();
    picker_set_root(p);
}

fn picker_select(i: usize) {
    UI.with(|u| {
        let mut u = u.borrow_mut();
        let p = &mut u.picker;
        let Some(g) = p.groups.get(i).cloned() else { return };
        p.selected = Some(i);
        p.name = g.name.clone();
        picker_from_exe(p, &g.main_exe, &g.root);
        #[cfg(windows)]
        {
            let chromium = shuntway::launch::looks_chromium(std::path::Path::new(&g.main_exe));
            let _ = slint::invoke_from_event_loop(move || with_win(|w| w.set_prog_chromium(chromium as i32)));
        }
        // Своей папки нет (файл в общей, `/usr/bin/Telegram`) — ловится сам файл программы.
        if g.root.is_empty() {
            p.caught.push((g.main_exe.clone(), t!("app file", "файл программы").into(), false, true));
        }
        for f in g.files.iter().filter(|f| f.outside_root) {
            let hint = if f.shared { t!("will also match other apps", "поймает и другие программы") } else { t!("launched by app", "запущен программой") };
            p.caught.push((f.exe.clone(), hint.into(), f.shared, !f.shared));
        }
    });
    with_win(picker_fill);
}

fn open_program_dialog(w: &AppWindow, edit: Option<usize>) {
    let a = app();
    let mut picker = Picker { groups: procs::group(&procs::snapshot()), ..Default::default() };
    let mut key = String::new();
    if let Some(p) = edit.and_then(|i| a.s.programs.get(i)) {
        picker.name = p.name.clone();
        if let Some(l) = &p.launch {
            picker_from_exe(&mut picker, &l.exe, &p.root);
        } else if p.root.is_empty() {
            picker.path_segments = p.files.first().map(|f| f.split(['\\', '/']).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default();
        } else {
            let base = format!("{}\\…", p.root.trim_end_matches('\\'));
            picker_from_exe(&mut picker, &base, &p.root);
        }
        for f in &p.files {
            picker.caught.push((f.clone(), t!("file", "файл").into(), procs::is_shared_exe(f), true));
        }
        key = target_key(&p.target);
    }
    let launch = edit.and_then(|i| a.s.programs.get(i)).and_then(|p| p.launch.clone());
    w.set_prog_launch(launch.is_some() as i32);
    w.set_prog_chromium(launch.as_ref().is_some_and(|l| l.chromium) as i32);
    w.set_prog_start_menu(launch.as_ref().is_some_and(|l| l.start_menu));
    UI.with(|u| {
        let mut u = u.borrow_mut();
        u.picker = picker;
        u.ctx = Ctx::Program { edit };
    });
    w.set_prog_title(ss(if edit.is_some() { t!("Edit app", "Изменить программу") } else { t!("New app", "Новая программа") }));
    w.set_proc_search(ss(""));
    w.set_prog_warning(ss(""));
    open_targets(w, &a, true, true, key);
    drop(a);
    picker_fill(w);
    w.set_dialog(5);
}

/// Выход без UDP (HTTP(S)-прокси или SOCKS5 с «Блокировать UDP»): напрямую или через «как порт N», ведущий в такой прокси.
fn goes_without_udp(t: &Target) -> bool {
    let a = app();
    a.s.no_udp(&a.s.out_tag(t))
}

fn picker_program() -> Option<Program> {
    UI.with(|u| {
        let u = u.borrow();
        let p = &u.picker;
        let has_root = p.caught.iter().any(|(_, h, ..)| h == root_hint());
        let root = if has_root { root_from(p) } else { String::new() };
        let files: Vec<String> = p.caught.iter().filter(|(_, h, _, added)| *added && h != root_hint()).map(|(f, ..)| f.clone()).collect();
        if root.is_empty() && files.is_empty() {
            return None;
        }
        let exe = p.path_segments.join("\\");
        let launch = win_get(|w| (w.get_prog_launch() == 1).then(|| shuntway::model::Launch {
            exe: exe.clone(),
            chromium: w.get_prog_chromium() == 1,
            port: 0,
            start_menu: w.get_prog_start_menu(),
        }));
        Some(Program { name: p.name.clone(), root, files, target: Target::Direct, launch })
    })
}

/// «Указать окно»: ждём клика по окну другой программы — без ограничения по времени, Esc — отмена.
/// Пока ждём, раз в 50 мс смотрим кнопку мыши (только в это время; потом таймер останавливается).
#[cfg(windows)]
fn start_pick_window() {
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_ESCAPE, VK_LBUTTON};
    let down = |vk: u16| unsafe { (GetAsyncKeyState(vk as i32) as u16 & 0x8000) != 0 };
    show_message(t!("Click the target app window (Esc to cancel)", "Кликните по окну нужной программы (Esc — отмена)").into(), false);
    minimize_window();
    let was_down = std::cell::Cell::new(down(VK_LBUTTON.0));
    PICK_TIMER.with(|t| {
        t.start(slint::TimerMode::Repeated, Duration::from_millis(50), move || {
            if down(VK_ESCAPE.0) {
                PICK_TIMER.with(|t| t.stop());
                show_message(t!("Window selection cancelled", "Выбор окна отменён").into(), false);
                show_window();
                return;
            }
            let now = down(VK_LBUTTON.0);
            let pressed = now && !was_down.get();
            was_down.set(now);
            if !pressed {
                return;
            }
            let Some(pid) = procs::process_at_cursor() else { return };
            if pid == std::process::id() {
                return; // клик по своему окну — ждём дальше
            }
            PICK_TIMER.with(|t| t.stop());
            pick_window_pid(pid);
        });
    });
}

#[cfg(windows)]
fn pick_window_pid(pid: u32) {
    let snap = procs::snapshot();
    let exe = snap.iter().find(|p| p.pid == pid).map(|p| p.exe.clone()).unwrap_or_default();
    let found = UI.with(|u| {
        let mut u = u.borrow_mut();
        u.picker.groups = procs::group(&snap);
        u.picker.groups.iter().position(|g| g.files.iter().any(|f| f.exe.eq_ignore_ascii_case(&exe) && !f.outside_root))
    });
    match found {
        Some(i) => {
            UI.with(|u| {
                u.borrow_mut().picker.open.insert(i);
            });
            picker_select(i);
            show_message(tf!("Selected: {}", "Выбрано: {}", exe.rsplit('\\').next().unwrap_or(&exe)), false);
        }
        None => show_message(tf!("This window is not in the app list: {exe}", "Это окно не из списка программ: {exe}"), true),
    }
    show_window();
}

// ── Окно

/// Окно «Изменить прокси»: HTTP, HTTPS, SOCKS5 — поля; VLESS — новая ссылка и настройки клиента (Mux, режим XHTTP).
fn open_proxy_edit(id: &str) {
    let p = {
        let a = app();
        if a.s.group_of(id).is_some_and(|g| !g.sub.is_empty()) {
            show_message(t!("A subscription server changes only with the subscription update", "Сервер подписки меняется только обновлением подписки").into(), true);
            return;
        }
        let Some(p) = a.s.proxy(id).cloned() else { return };
        p
    };
    set_ctx(Ctx::EditProxy(id.to_string(), None));
    with_win(|w| {
        w.set_pe_name(ss(&p.name));
        w.set_pe_error(ss(""));
        w.set_pe_link(ss(""));
        match &p.kind {
            ProxyKind::Vless(v) => {
                w.set_pe_vless(true);
                pe_show_vless(w, v, true, true);
            }
            ProxyKind::Http(s) | ProxyKind::Socks(s) => {
                w.set_pe_vless(false);
                w.set_pe_type(match &p.kind {
                    ProxyKind::Socks(_) => 2,
                    _ if s.tls => 1,
                    _ => 0,
                });
                w.set_pe_address(ss(&s.address));
                w.set_pe_port(ss(s.port.to_string()));
                w.set_pe_user(ss(&s.user));
                w.set_pe_pass(ss(&s.pass));
                w.set_pe_block_udp(s.block_udp);
            }
            ProxyKind::Xray(_) => return,
        }
        w.set_dialog(8);
    });
}

const FP_PRESETS: [&str; 10] = ["chrome", "firefox", "safari", "edge", "ios", "android", "360", "qq", "random", "randomized"];

fn fp_to_ui(fp: &str) -> (i32, String) {
    let trimmed = fp.trim();
    match FP_PRESETS.iter().position(|&p| p == trimmed) {
        Some(i) => (i as i32, String::new()),
        None => (FP_PRESETS.len() as i32, trimmed.to_string()),
    }
}

fn fp_from_ui(idx: i32, custom: &str) -> String {
    if let Some(&preset) = FP_PRESETS.get(idx as usize) {
        preset.to_string()
    } else {
        custom.trim().to_string()
    }
}

/// Прокси из вкладки «Вручную» окна «Добавить прокси»: (название, прокси) или понятная ошибка для окна.
/// Тип: 0 HTTP, 1 HTTPS, 2 SOCKS5, 3 VLESS. VLESS — все параметры, которые уходят в Xray (`xrayconf::vless_outbound`).
fn manual_proxy(w: &AppWindow) -> Result<(String, ProxyKind), String> {
    let text = |s: SharedString| s.trim().to_string();
    let address = text(w.get_ma_address());
    if address.is_empty() || address.contains(char::is_whitespace) {
        return Err(t!("Enter address: IP or domain", "Укажите адрес: IP или домен").into());
    }
    let port_text = text(w.get_ma_port());
    let port = match port_text.parse::<u16>() {
        Ok(n) if n > 0 => n,
        _ => return Err(tf!("\"{port_text}\" is not a valid port (1–65535)", "«{port_text}» — не номер порта (1–65535)")),
    };
    let name = text(w.get_ma_name());
    let ty = w.get_ma_type();
    if ty < 3 {
        let srv = ProxyServer {
            address,
            port,
            user: text(w.get_ma_user()),
            pass: w.get_ma_pass().to_string(),
            tls: ty == 1,
            sni: if ty == 1 { text(w.get_ma_sni()) } else { String::new() },
            block_udp: ty == 2 && w.get_ma_block_udp(),
        };
        return Ok((name, if ty == 2 { ProxyKind::Socks(srv) } else { ProxyKind::Http(srv) }));
    }
    let id = text(w.get_ma_id());
    if id.is_empty() || id.contains(char::is_whitespace) {
        return Err(t!("Enter the user ID (UUID)", "Укажите ID пользователя (UUID)").into());
    }
    let security = ["reality", "tls", "none"][w.get_ma_security().clamp(0, 2) as usize];
    let network = ["tcp", "xhttp", "ws", "grpc", "httpupgrade"][w.get_ma_network().clamp(0, 4) as usize];
    let sni = text(w.get_ma_sni());
    let public_key = text(w.get_ma_pbk());
    if security == "reality" && (sni.is_empty() || public_key.is_empty()) {
        return Err(t!("Reality needs SNI and the public key", "Для Reality нужны SNI и публичный ключ").into());
    }
    let vision = network == "tcp" && w.get_ma_vision();
    if vision && security == "none" {
        return Err(t!("Vision works only with Reality or TLS", "Vision работает только с Reality или TLS").into());
    }
    let extra_text = text(w.get_ma_extra());
    let extra = if network == "xhttp" && !extra_text.is_empty() {
        match serde_json::from_str::<serde_json::Value>(&extra_text) {
            Ok(v) if v.is_object() => v,
            _ => return Err(t!("XHTTP extra must be a JSON object: {…}", "extra для XHTTP — объект JSON: {…}").into()),
        }
    } else {
        serde_json::Value::Null
    };
    let encryption = text(w.get_ma_encryption());
    let fp = fp_from_ui(w.get_ma_fp_idx(), &w.get_ma_fp());
    let v = Vless {
        address,
        port,
        id,
        flow: if vision { "xtls-rprx-vision".into() } else { String::new() },
        network: network.into(),
        security: security.into(),
        sni: if security == "none" { String::new() } else { sni },
        fingerprint: if security == "none" { String::new() } else { fp },
        public_key: if security == "reality" { public_key } else { String::new() },
        short_id: if security == "reality" { text(w.get_ma_sid()) } else { String::new() },
        spider_x: if security == "reality" { text(w.get_ma_spx()) } else { String::new() },
        pqv: if security == "reality" { text(w.get_ma_pqv()) } else { String::new() },
        path: if network == "tcp" { String::new() } else { text(w.get_ma_path()) },
        host: if matches!(network, "xhttp" | "ws" | "httpupgrade") { text(w.get_ma_host()) } else { String::new() },
        mode: match network {
            "xhttp" => ["auto", "packet-up", "stream-up", "stream-one"][w.get_ma_xmode().clamp(0, 3) as usize].into(),
            "grpc" if w.get_ma_grpc_multi() => "multi".into(),
            _ => String::new(),
        },
        authority: if network == "grpc" { text(w.get_ma_authority()) } else { String::new() },
        alpn: if security == "tls" { text(w.get_ma_alpn()) } else { String::new() },
        encryption: if encryption.is_empty() { "none".into() } else { encryption },
        ech: if security == "tls" { text(w.get_ma_ech()) } else { String::new() },
        pcs: if security == "tls" { text(w.get_ma_pcs()) } else { String::new() },
        vcn: String::new(),
        // Mux — только для TCP без Vision (с Vision сервер ждёт flow).
        mux: network == "tcp" && !vision && w.get_ma_mux(),
        fragment: security != "none" && w.get_ma_fragment(),
        extra,
    };
    Ok((name, ProxyKind::Vless(v)))
}

/// Сводка VLESS и переключатели под его транспорт. `own` — это сам прокси (берутся и его Mux, режим XHTTP и дробление).
fn pe_show_vless(w: &AppWindow, v: &Vless, own: bool, update_fp: bool) {
    let net = if v.network.is_empty() { "tcp" } else { v.network.as_str() };
    let vision = !v.flow.is_empty();
    let has_tls = matches!(v.security.as_str(), "reality" | "tls");
    let way = match (net, vision) {
        ("tcp", true) => "TCP + Vision".to_string(),
        ("tcp", false) => "TCP".to_string(),
        ("xhttp", _) => "XHTTP".to_string(),
        ("httpupgrade", _) => "HTTPUpgrade".to_string(),
        (n, _) => n.to_uppercase(),
    };
    let sec = match v.security.as_str() {
        "reality" => format!("Reality, {}", v.sni),
        "tls" => format!("TLS, {}", v.sni),
        _ => t!("no encryption", "без шифрования").to_string(),
    };
    // Настройки XHTTP из ссылки (extra): лимит соединений XMUX — числом, прочее — просто «есть».
    let extra = match v.extra.get("xmux") {
        _ if net != "xhttp" || !v.extra.is_object() => String::new(),
        Some(m) => match m.get("maxConnections") {
            Some(n) => tf!(" · XMUX: up to {} conn.", " · XMUX: до {} соед.", n.as_str().map(String::from).unwrap_or_else(|| n.to_string())),
            None => t!(" · XMUX from link", " · XMUX из ссылки").to_string(),
        },
        None => t!(" · extra settings from link", " · доп. настройки из ссылки").to_string(),
    };
    let enc = if !v.encryption.is_empty() && v.encryption != "none" { " · VLESS Encryption" } else { "" };
    let frag_on = if own { v.fragment } else { w.get_pe_fragment() };
    let frag = if has_tls && frag_on { t!(" · TLS split", " · дробление TLS") } else { "" };
    w.set_pe_summary(ss(format!("{} · {way} · {sec}{enc}{frag}{extra}", ProxyKind::Vless(v.clone()).endpoint())));
    w.set_pe_network(ss(net));
    w.set_pe_vision(vision);
    w.set_pe_tls(has_tls);
    if update_fp {
        let (idx, custom) = fp_to_ui(&v.fingerprint);
        w.set_pe_fp_idx(idx);
        w.set_pe_fp(ss(custom));
    }
    if own {
        w.set_pe_mux(v.mux);
        w.set_pe_fragment(v.fragment);
        w.set_pe_xmode(match v.mode.as_str() {
            "packet-up" => 1,
            "stream-up" => 2,
            "stream-one" => 3,
            _ => 0,
        });
    } else if net == "xhttp" && !v.mode.is_empty() {
        // Режим из новой ссылки — как выбор по умолчанию.
        w.set_pe_xmode(match v.mode.as_str() {
            "packet-up" => 1,
            "stream-up" => 2,
            "stream-one" => 3,
            _ => 0,
        });
    }
}

// ── Подписки

fn client_from_idx(i: i32) -> subscription::Client {
    match i {
        1 => subscription::Client::Incy,
        2 => subscription::Client::Shuntway,
        3 => subscription::Client::Custom,
        _ => subscription::Client::Happ,
    }
}

fn idx_from_client(c: subscription::Client) -> i32 {
    match c {
        subscription::Client::Happ => 0,
        subscription::Client::Incy => 1,
        subscription::Client::Shuntway => 2,
        subscription::Client::Custom => 3,
    }
}

/// Обновить подписку в фоне; по кнопке (`manual`) — итог сообщением.
fn update_subscription(id: String, manual: bool) {
    std::thread::spawn(move || {
        if let Some(r) = engine::update_subscription(&id, manual).filter(|_| manual) {
            let _ = slint::invoke_from_event_loop(move || match r {
                Ok(msg) => show_message(msg, false),
                Err(e) => show_message(e, true),
            });
        }
    });
}

fn open_sub_delete_confirm(sub_id: &str) {
    let (title, n) = {
        let a = app();
        let title = a.s.subs.iter().find(|x| x.id == sub_id).map(sub_title).unwrap_or_default();
        let n = a.s.groups.iter().filter(|g| g.sub == sub_id).count();
        (title, n)
    };
    open_confirm(
        tf!("Delete subscription \"{title}\" with all its groups ({n})?", "Удалить подписку «{title}» со всеми её группами ({n})?"),
        Ctx::DeleteSub(sub_id.to_string()),
    );
}

fn open_sub_settings_by_group(gid: &str) {
    let sub_id = app()
        .s
        .groups
        .iter()
        .find(|g| g.id == gid)
        .map(|g| g.sub.clone())
        .filter(|s| !s.is_empty());
    if let Some(id) = sub_id {
        open_sub_settings(&id);
    }
}

fn open_sub_settings(sub_id: &str) {
    let (sub, via_list) = {
        let a = app();
        let Some(sub) = a.subscription(sub_id) else { return };
        let ports: Vec<u16> = a.s.ports.iter().map(|p| p.port).collect();
        (sub, ports)
    };
    set_ctx(Ctx::SubSettings(sub.id.clone()));
    let mut via_ports = vec![0u16];
    let mut via_labels = vec![ss(t!("Direct", "Напрямую"))];
    for p in via_list {
        via_ports.push(p);
        via_labels.push(ss(tf!("Via port {p}", "Через порт {p}")));
    }
    let via_index = via_ports.iter().position(|&p| p == sub.via_port).unwrap_or(0) as i32;
    UI.with(|u| u.borrow_mut().se_via_ports = via_ports);

    let expire = if sub.info.expire > 0 {
        tf!("until {}", "до {}", fmt_date(sub.info.expire))
    } else {
        t!("never expires", "бессрочно").into()
    };
    let traffic = sub_traffic_text(&sub.info);
    let updated = if sub.updated > 0 {
        tf!("updated {}", "обновлено {}", fmt_datetime_short(sub.updated))
    } else {
        t!("not updated yet", "ещё не обновлялась").into()
    };
    let every_provider = if sub.info.interval > 0 {
        tf!("Provider (every {} h)", "Как просит провайдер (раз в {} ч)", sub.info.interval)
    } else {
        t!("Provider (daily)", "Как просит провайдер (раз в сутки)").into()
    };
    let every_idx = match sub.every {
        subscription::Every::Provider => 0,
        subscription::Every::Hours(3) => 1,
        subscription::Every::Hours(6) => 2,
        subscription::Every::Hours(12) => 3,
        subscription::Every::Hours(24) => 4,
        subscription::Every::Hours(_) => 0,
        subscription::Every::Manual => 5,
    };

    with_win(|w| {
        w.set_se_title(ss(tf!("Subscription \"{}\"", "Подписка «{}»", sub_title(&sub))));
        w.set_se_info(ss(format!("{expire} · {traffic} · {updated}")));
        w.set_se_sub_error(ss(if sub.error.is_empty() {
            String::new()
        } else {
            tf!("Update failed: {}", "Не обновилась: {}", sub.error)
        }));
        w.set_se_announce(ss(&sub.info.announce));
        w.set_se_support_url(ss(&sub.info.support_url));
        w.set_se_url(ss(&sub.url));
        w.set_se_client(idx_from_client(sub.client));
        w.set_se_ua(ss(&sub.user_agent));
        w.set_se_hwid(ss(&sub.hwid));
        w.set_se_every_provider(ss(every_provider));
        w.set_se_every(every_idx);
        w.set_se_via_labels(model(via_labels));
        w.set_se_via_index(via_index);
        w.set_se_check_after(sub.check_after);
        w.set_se_error(ss(""));
        w.set_dialog(9);
    });
}

const AUTO_EVERY: [u32; 5] = [0, 5, 15, 30, 60];

fn open_group_settings(gid: &str) {
    let (g, status, sub_link) = {
        let a = app();
        let Some(g) = a.s.groups.iter().find(|g| g.id == gid).cloned() else { return };
        let status = if g.autosel.checked == 0 {
            t!("This group has not been checked yet", "Группа ещё не проверялась").to_string()
        } else {
            let time_str = fmt_time_hm(g.autosel.checked);
            let pick_part = match g.auto_pick() {
                Some(p) => {
                    let lbl = a.proxy_label(&p.id).unwrap_or_default();
                    match &p.check {
                        Some(c) if c.ok => tf!("{lbl} · {} ms", "{lbl} · {} мс", c.ms),
                        _ => lbl,
                    }
                }
                None => "—".into(),
            };
            tf!("Now: {pick_part} · checked {time_str}", "Сейчас: {pick_part} · проверено {time_str}")
        };
        let sub_link = if g.sub.is_empty() {
            String::new()
        } else {
            a.s.subs
                .iter()
                .find(|s| s.id == g.sub)
                .map(|sub| tf!("Subscription \"{}\" — settings…", "Подписка «{}» — настроить…", sub_title(sub)))
                .unwrap_or_default()
        };
        (g, status, sub_link)
    };
    set_ctx(Ctx::GroupSettings(gid.to_string()));
    let every_idx = AUTO_EVERY
        .iter()
        .enumerate()
        .min_by_key(|(_, &v)| v.abs_diff(g.autosel.every))
        .map(|(i, _)| i as i32)
        .unwrap_or(2);
    let live_count = g.proxies.iter().filter(|p| !p.gone).count() as i32;
    with_win(|w| {
        w.set_gs_name(ss(&g.name));
        w.set_gs_auto(g.auto);
        w.set_gs_every(every_idx);
        w.set_gs_light(if g.autosel.light { 1 } else { 0 });
        w.set_gs_faster(if g.autosel.faster { 1 } else { 0 });
        w.set_gs_live_count(live_count);
        w.set_gs_status(ss(status));
        w.set_gs_sub_link(ss(sub_link));
        w.set_gs_error(ss(""));
        w.set_dialog(10);
    });
}

fn open_text(title: &str, value: &str, c: Ctx) {
    set_ctx(c);
    with_win(|w| {
        w.set_text_title(ss(title));
        w.set_text_value(ss(value));
        w.set_dialog(3);
    });
}

#[cfg(target_os = "linux")]
thread_local! {
    /// Что сделать после установки системного помощника (включить, переключить, постоянная защита).
    static HELPER_THEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Действие, которому в Linux нужен системный помощник (`needs`: перехват или защита). Помощник не поставлен —
/// сначала окно Shuntway с объяснением; «Установить» — один запрос пароля, затем действие. Фоновые действия сюда
/// не идут: пароль спрашивается только по нажатию пользователя.
fn with_helper(needs: bool, f: impl FnOnce() + 'static) {
    #[cfg(target_os = "linux")]
    if needs && !shuntway::sys::is_root() && !shuntway::helper::ready() {
        HELPER_THEN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
        if WIN.with(|w| w.borrow().is_none()) {
            show_window();
        }
        let update = shuntway::helper::outdated();
        let text = if update {
            t!(
                "Shuntway was updated and its system helper must be updated too. The system will ask for the administrator password once.",
                "Shuntway обновилась, и её системному помощнику тоже нужно обновиться. Система один раз спросит пароль администратора.",
            )
        } else {
            t!(
                "Interception and leak protection change network settings, which needs administrator rights. Shuntway will install a small system helper that does only this. The system will ask for the administrator password once — after that Shuntway turns on without it. Only you can use the helper; remove it with: shuntway --remove-helper",
                "Перехват и защита от утечек меняют сетевые настройки — на это нужны права администратора. Shuntway поставит небольшой системный помощник, который делает только это. Система один раз спросит пароль администратора — дальше Shuntway включается без него. Пользоваться помощником можете только вы; убрать: shuntway --remove-helper",
            )
        };
        open_confirm(text.into(), Ctx::Helper);
        with_win(|w| w.set_confirm_ok_text(ss(if update { t!("Update", "Обновить") } else { t!("Install", "Установить") })));
        return;
    }
    let _ = needs;
    f();
}

/// Выделенный в списке выход, если он другой и рабочий, — для «Включить» и «Переключить».
fn selected_exit(w: &AppWindow, a: &App) -> Option<String> {
    let sel = w.get_selected_proxy();
    let sel = sel.as_str();
    let live = !sel.is_empty() && (a.s.proxy(sel).is_some_and(|p| !p.gone) || a.s.auto_group(sel).is_some());
    (live && a.s.vpn.as_deref() != Some(sel)).then(|| sel.to_string())
}

/// Окно «пропал из подписки»: что через него идёт и что с этим делать.
fn open_gone(id: &str) {
    let (title, text, auto, auto_note) = {
        let a = app();
        let places = a.places(id).join(", ");
        let places = if places.is_empty() { t!("nothing", "ничего").to_string() } else { places };
        let sub_of = |g: Option<&Group>| g.and_then(|g| a.s.subs.iter().find(|x| x.id == g.sub)).map(sub_title).unwrap_or_default();
        if let Some(gid) = id.strip_prefix(subscription::AUTO_PREFIX) {
            let g = a.s.groups.iter().find(|g| g.id == gid);
            let name = g.map(|g| g.name.clone()).unwrap_or_default();
            let sub = sub_of(g);
            (
                tf!("Section \"{name}\" is gone from the subscription", "Раздел «{name}» пропал из подписки"),
                tf!(
                    "Section \"{name}\" is no longer in subscription \"{sub}\". Via its \"Auto\": {places}. Until you decide, nothing goes through it (blocked) and nothing goes direct.",
                    "Раздела «{name}» больше нет в подписке «{sub}». Через его «Авто»: {places}. Пока не решите, через него ничего не идёт (блок), напрямую — тоже."
                ),
                String::new(),
                String::new(),
            )
        } else {
            let label = a.proxy_label(id).unwrap_or_default();
            let g = a.s.group_of(id);
            let sub = sub_of(g);
            let (auto, note) = match g.filter(|g| g.proxies.iter().any(|p| !p.gone)) {
                Some(g) => (
                    tf!("To \"Auto\" of section \"{}\"", "На «Авто» раздела «{}»", g.name),
                    if g.auto { t!("the best server of the section", "лучший сервер раздела") } else { t!("turns \"Auto\" on in the section", "включит «Авто» в разделе") }.to_string(),
                ),
                None => (String::new(), String::new()),
            };
            (
                tf!("\"{label}\" is gone from the subscription", "«{label}» пропал из подписки"),
                tf!(
                    "It is no longer in subscription \"{sub}\". Via it: {places}. Until you decide, the rules stay on it (grey, \"gone from subscription\"), and it most likely no longer works.",
                    "Его больше нет в подписке «{sub}». Через него: {places}. Пока не решите, правила остаются на нём (серый, «нет в подписке»), а он, скорее всего, уже не работает."
                ),
                auto,
                note,
            )
        }
    };
    set_ctx(Ctx::Gone(id.to_string()));
    with_win(|w| {
        w.set_gone_title(ss(title));
        w.set_gone_text(ss(text));
        w.set_gone_auto(ss(auto));
        w.set_gone_auto_note(ss(auto_note));
        w.set_dialog(11);
    });
}

fn open_confirm(text: String, c: Ctx) {
    set_ctx(c);
    with_win(|w| {
        w.set_confirm_text(ss(text));
        w.set_confirm_ok_text(ss(t!("Confirm", "Подтвердить")));
        w.set_dialog(7);
    });
}

fn open_pick(title: &str, note: &str, ports: bool, direct: bool, key: String, c: Ctx) {
    set_ctx(c);
    with_win(|w| {
        let a = app();
        w.set_pick_title(ss(title));
        w.set_pick_note(ss(note));
        open_targets(w, &a, ports, direct, key);
        w.set_dialog(4);
    });
}

fn open_port_dialog(title: String, edit: Option<&Port>, proxy_key: String) {
    let suggest = if edit.is_none() { app().suggest_port() } else { 0 };
    set_ctx(Ctx::Port { edit: edit.map(|p| p.port) });
    with_win(|w| {
        let a = app();
        w.set_port_title(ss(title));
        w.set_port_is_new(edit.is_none());
        match edit {
            Some(p) => {
                w.set_port_listen(ss(&p.listen));
                w.set_port_number(ss(p.port.to_string()));
                w.set_port_name(ss(&p.name));
                w.set_port_status(ss(t!("Current port", "Текущий порт")));
            }
            None => {
                w.set_port_listen(ss("127.0.0.1"));
                w.set_port_number(ss(suggest.to_string()));
                w.set_port_name(ss(""));
                w.set_port_status(ss(tf!("Port {suggest} is free", "Порт {suggest} свободен")));
            }
        }
        w.set_port_status_ok(true);
        open_targets(w, &a, false, true, proxy_key);
        w.set_dialog(2);
    });
}

fn current_group_id() -> Option<String> {
    let gid = win_get(|w| w.get_current_group_id().to_string());
    if !gid.is_empty() && gid != ASSIGNED_ID {
        Some(gid)
    } else {
        app().s.groups.first().map(|g| g.id.clone())
    }
}

/// Язык окна — тот же, что у строк из Rust (`i18n`). Slint требует вызывать после создания окна.
fn apply_ui_language(lang: Language) {
    let code = if shuntway::i18n::resolve(lang) == Language::Ru { "ru" } else { "" };
    let _ = slint::select_bundled_translation(code);
}

/// Латинская буква клавиши, которая в текущей раскладке печатает `text` (русская «м» → «v», греческая «ω» → «v» и
/// т. д.): Slint узнаёт Ctrl+V и прочие сочетания только по латинской букве. Спрашиваем Windows (`VkKeyScanW` —
/// виртуальная клавиша символа в раскладке потока окна), поэтому подходит любая раскладка без таблиц. Латиница
/// (английская, испанская, …) и не буквы — None: их Slint понимает сам.
#[cfg(windows)]
fn latin_key(text: &str) -> Option<char> {
    let mut chars = text.chars();
    let c = chars.next()?;
    if chars.next().is_some() || c.is_ascii() || c.len_utf16() != 1 {
        return None;
    }
    let mut buf = [0u16; 1];
    c.encode_utf16(&mut buf);
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardLayoutList, VkKeyScanExW, VkKeyScanW, HKL};
    // Сначала — раскладка окна сейчас; нет такой буквы (раскладку только что переключили) — остальные установленные.
    let mut vk = unsafe { VkKeyScanW(buf[0]) };
    if vk == -1 {
        let mut list = [HKL::default(); 32];
        let n = unsafe { GetKeyboardLayoutList(Some(&mut list)) }.max(0) as usize;
        vk = list[..n.min(list.len())].iter().map(|&l| unsafe { VkKeyScanExW(buf[0], l) }).find(|&v| v != -1).unwrap_or(-1);
    }
    if vk == -1 {
        return None;
    }
    let code = (vk & 0xff) as u8;
    code.is_ascii_uppercase().then(|| code.to_ascii_lowercase() as char)
}

fn build_window() -> AppWindow {
    let w = AppWindow::new().expect("window");
    // Linux: имя приложения окна (Wayland app_id, X11 WM_CLASS) — по нему рабочий стол находит shuntway.desktop и
    // ставит свой значок в заголовок и панель задач (иначе — общий значок).
    #[cfg(target_os = "linux")]
    let _ = slint::set_xdg_app_id("shuntway");
    apply_ui_language(app().s.language);

    // Шапка
    // Ctrl + буква не латинской раскладки: повторить нажатие латинской буквой той же клавиши (Ctrl ещё зажат —
    // поле получит Ctrl+V и т. п.).
    w.on_latin_shortcut(|text| {
        let Some(c) = latin_key(text.as_str()) else { return false };
        slint::Timer::single_shot(Duration::ZERO, move || {
            with_win(|w| {
                let t: SharedString = c.to_string().into();
                w.window().dispatch_event(slint::platform::WindowEvent::KeyPressed { text: t.clone() });
                w.window().dispatch_event(slint::platform::WindowEvent::KeyReleased { text: t });
            });
        });
        true
    });
    w.on_set_dns_bypass_block(|on| act(move |a| a.set_block_dns_bypass(on)));
    w.on_gone_to_auto(|| {
        if let Ctx::Gone(id) = ctx() {
            run_bg_after(move |a| a.resolve_gone(&id, true), true, engine::wake);
        }
    });
    w.on_gone_none(|| {
        if let Ctx::Gone(id) = ctx() {
            run_bg_after(move |a| a.resolve_gone(&id, false), true, engine::wake);
        }
    });
    w.on_gone_other(|| {
        if let Ctx::Gone(id) = ctx() {
            let label = app().proxy_label(&id).unwrap_or_default();
            open_pick(&tf!("Instead of \"{label}\"", "Вместо «{label}»"), "", false, false, String::new(), Ctx::Replace(id));
        }
    });
    w.on_eco_set(|on| {
        if on {
            open_confirm(
                t!(
                    "Economy mode: Shuntway stops doing anything by itself. Subscriptions update only with the button, \"Auto\" turns off everywhere (where it is selected, the server it is on now stays), the new version is checked only with the button, connections are not captured. Turn it off — everything is back as before.",
                    "Режим экономии: Shuntway перестаёт что-либо делать сама. Подписки обновляются только кнопкой, «Авто» выключается везде (где оно выбрано, остаётся сервер, на котором оно сейчас), новая версия ищется только кнопкой, подключения не отлавливаются. Выключите — всё вернётся как было.",
                )
                .into(),
                Ctx::EcoOn,
            );
            with_win(|w| w.set_confirm_ok_text(ss(t!("Turn on", "Включить"))));
        } else {
            // Выключение кнопкой — не «нарушение»: своё сообщение, без «выключен: …».
            UI.with(|u| u.borrow_mut().prev_eco = Some(false));
            run_bg_after(|a| a.set_eco(false), false, engine::wake);
        }
    });
    w.on_update_check_set(|on| run_bg_after(move |a| a.set_update_check(on).map(|_| String::new()), false, engine::wake));
    w.on_set_enabled(|on| {
        UI.with(|u| u.borrow_mut().pending_mode = None);
        if !on {
            act(|a| a.set_enabled(false));
            return;
        }
        // Выделенный в списке выход — сразу им: иначе включалось бы прежним, а кнопка тут же предлагала «Переключить».
        let (needs, vpn) = {
            let a = app();
            let vpn = if a.s.mode.uses_vpn() { win_get(|w| selected_exit(w, &a)) } else { None };
            (a.s.mode != Mode::PortsOnly, vpn)
        };
        with_helper(needs, move || {
            act(move |a| match vpn {
                Some(id) => a.switch(None, Some(id)),
                None => a.set_enabled(true),
            })
        });
    });
    w.on_apply_switch(|| {
        let (mode_opt, vpn_opt, cur_mode) = {
            let a = app();
            let pending = UI.with(|u| u.borrow().pending_mode);
            let (m, v) = win_get(|w| compute_switch(w, &a, pending));
            (m, v, a.s.mode)
        };
        if mode_opt.is_none() && vpn_opt.is_none() {
            return;
        }
        UI.with(|u| u.borrow_mut().pending_mode = None);
        let vpn_target = vpn_opt.as_ref().map(|id| Target::Proxy(id.clone()));
        let needs = mode_opt.unwrap_or(cur_mode) != Mode::PortsOnly;
        with_helper(needs, move || run_bg_after(move |a| a.switch(mode_opt, vpn_opt), false, move || after_target_selected(vpn_target.as_ref())));
    });
    w.on_set_mode(|i| {
        let Some(m) = Mode::ALL.get(i as usize).copied() else { return };
        let (live, cur_mode) = {
            let a = app();
            (a.s.enabled && a.failure.is_none(), a.s.mode)
        };
        if !live {
            UI.with(|u| u.borrow_mut().pending_mode = None);
            act(move |a| a.set_mode(m));
            return;
        }
        UI.with(|u| {
            u.borrow_mut().pending_mode = if m == cur_mode { None } else { Some(m) };
        });
        let a = app();
        with_win(|w| update_switch_ui(w, &a));
    });
    w.on_page_changed(|p| {
        if p == 3 && win_get(|w| w.get_settings_page()) == 1 {
            sync_autostart();
        }
        refresh()
    });
    w.on_settings_page_changed(|p| {
        if p == 1 && win_get(|w| w.get_page()) == 3 {
            sync_autostart();
        }
        refresh()
    });
    w.on_close_dialog(close_dialog);

    // Выходы: группы и подписки
    w.on_select_group_id(|id| {
        with_win(|w| {
            w.set_current_sub_id(ss(""));
            w.set_current_group_id(id);
            w.set_selected_proxy(ss(""));
        });
        refresh();
    });
    w.on_select_sub(|id| {
        with_win(|w| {
            w.set_current_sub_id(id);
            w.set_current_group_id(ss(""));
            w.set_selected_proxy(ss(""));
        });
        refresh();
    });
    w.on_toggle_fold(|key| {
        let key = key.to_string();
        {
            let mut a = app();
            let mut v = a.s.view.clone();
            let open = !v.open(&key);
            v.folds.insert(key, open);
            if let Err(e) = a.set_view(v) {
                a.log.push(e);
            }
        }
        refresh();
    });
    // Выделение текста в ячейке таблицы.
    w.on_sel_begin(|text| {
        let chars: Vec<String> = text.chars().map(String::from).collect();
        CELL_SEL.with(|s| *s.borrow_mut() = CellSel { on: vec![false; chars.len()], chars: chars.clone() });
        with_win(|w| {
            w.set_sel_has(false);
            w.set_sel_chars(model(chars.into_iter().map(ss).collect::<Vec<_>>()));
        });
    });
    w.on_sel_char(|i, on| {
        let has = CELL_SEL.with(|s| {
            let mut s = s.borrow_mut();
            if let Some(x) = s.on.get_mut(i as usize) {
                *x = on;
            }
            s.on.iter().any(|&b| b)
        });
        with_win(|w| w.set_sel_has(has));
    });
    w.on_sel_copy(|| {
        let t = cell_sel_text();
        if !t.is_empty() {
            copy(t);
        }
    });
    w.on_copy_value(|t| copy(t.to_string()));
    w.on_sort_by(|table, col| {
        {
            let mut a = app();
            let mut v = a.s.view.clone();
            v.sort_click(table.as_str(), col.as_str());
            if let Err(e) = a.set_view(v) {
                a.log.push(e);
            }
        }
        refresh();
    });
    w.on_col_saved(|key, px| {
        let mut a = app();
        let mut v = a.s.view.clone();
        v.cols.insert(key.to_string(), px.clamp(40, 2000) as u32);
        if let Err(e) = a.set_view(v) {
            a.log.push(e);
        }
    });
    w.on_sidebar_resized(|px| {
        let width = px.clamp(220, 420) as u32;
        let mut a = app();
        let mut v = a.s.view.clone();
        v.sidebar = width;
        if let Err(e) = a.set_view(v) {
            a.log.push(e);
        }
    });
    w.on_sub_update(|id| update_subscription(id.to_string(), true));
    w.on_sub_settings(|id| open_sub_settings(id.as_str()));
    w.on_sub_delete_id(|id| open_sub_delete_confirm(id.as_str()));
    w.on_sub_auto_all(|sub_id, on| {
        let sub_id = sub_id.to_string();
        run_bg_after(move |a| a.set_sub_auto(&sub_id, on), false, engine::wake);
    });
    w.on_sp_open_support(|| {
        let url = win_get(|w| w.get_sp_support_url().trim().to_string());
        if url.starts_with("https://") || url.starts_with("http://") {
            open_in_browser(&url);
        }
    });
    w.on_sp_auto_all(|on| {
        let sub_id = win_get(|w| w.get_current_sub_id().to_string());
        if sub_id.is_empty() {
            return;
        }
        run_bg_after(move |a| a.set_sub_auto(&sub_id, on), false, engine::wake);
    });
    w.on_sp_toggle_auto(|gid, on| {
        let gid = gid.to_string();
        std::thread::spawn(move || {
            let r = {
                let mut a = app();
                let cur = a.s.groups.iter().find(|g| g.id == gid).map(|g| g.autosel.clone()).unwrap_or_default();
                let settings = if on && cur.is_default() { AutoSettings::on() } else { cur };
                a.set_group_auto(&gid, on, settings)
            };
            let _ = slint::invoke_from_event_loop(move || {
                match r {
                    Ok(m) => show_message(m, false),
                    Err(e) => show_message(e, true),
                }
                refresh();
                engine::wake();
            });
        });
    });
    w.on_sp_toggle_section(|name| {
        let sub_id = win_get(|w| w.get_current_sub_id().to_string());
        if sub_id.is_empty() {
            return;
        }
        let sec = name.to_string();
        let (was_on, gid) = {
            let a = app();
            let Some(sub) = a.subscription(&sub_id) else { return };
            let gid = a.s.groups.iter().find(|g| g.sub == sub_id && g.section == sec).map(|g| g.id.clone());
            (!sub.off.contains(&sec), gid)
        };
        if was_on {
            if let Some(gid) = gid {
                run_bg_after(move |a| a.remove_group(&gid), false, engine::wake);
                return;
            }
            let res = {
                let mut a = app();
                let Some(mut sub) = a.subscription(&sub_id) else { return };
                if !sub.off.contains(&sec) {
                    sub.off.push(sec);
                }
                a.set_subscription(sub)
            };
            if let Err(e) = res {
                show_message(e, true);
                return;
            }
            refresh();
            return;
        }
        let res = {
            let mut a = app();
            let Some(mut sub) = a.subscription(&sub_id) else { return };
            sub.off.retain(|s| s != &sec);
            a.set_subscription(sub)
        };
        if let Err(e) = res {
            show_message(e, true);
            return;
        }
        refresh();
        update_subscription(sub_id, true);
    });
    w.on_add_group(|| open_text(t!("New group", "Новая группа"), "", Ctx::NewGroup));
    w.on_group_rename(|id| {
        let name = app().s.groups.iter().find(|g| g.id == id.as_str()).map(|g| g.name.clone()).unwrap_or_default();
        open_text(t!("Rename group", "Переименовать группу"), &name, Ctx::RenameGroup(id.to_string()));
    });
    w.on_group_delete(|id| {
        let (name, n, is_sub) = app()
            .s
            .groups
            .iter()
            .find(|g| g.id == id.as_str())
            .map(|g| (g.name.clone(), g.proxies.len(), !g.sub.is_empty()))
            .unwrap_or_default();
        let msg = if is_sub {
            tf!(
                "Delete group \"{name}\" ({n} proxies)? This subscription section will no longer be fetched.",
                "Удалить группу «{name}» ({n} прокси)? Раздел подписки больше не будет браться.",
            )
        } else {
            tf!(
                "Delete group \"{name}\" and its proxies ({n})? Traffic using them will lose internet.",
                "Удалить группу «{name}» и прокси в ней ({n})? Что шло через них, останется без сети.",
            )
        };
        open_confirm(msg, Ctx::DeleteGroup(id.to_string()));
    });
    w.on_group_sub_update(|gid| {
        let sub_id = app().s.groups.iter().find(|g| g.id == gid.as_str()).map(|g| g.sub.clone()).unwrap_or_default();
        if !sub_id.is_empty() {
            update_subscription(sub_id, true);
        }
    });
    w.on_group_sub_settings(|gid| open_sub_settings_by_group(gid.as_str()));
    w.on_group_sub_delete(|gid| {
        let sub_id = app().s.groups.iter().find(|g| g.id == gid.as_str()).map(|g| g.sub.clone()).unwrap_or_default();
        if !sub_id.is_empty() {
            open_sub_delete_confirm(&sub_id);
        }
    });
    w.on_group_settings(|gid| open_group_settings(gid.as_str()));
    w.on_group_settings_sub(|| {
        let Ctx::GroupSettings(gid) = ctx() else { return };
        close_dialog();
        open_sub_settings_by_group(&gid);
    });
    w.on_group_settings_ok(|| {
        let Ctx::GroupSettings(gid) = ctx() else { return };
        let (name, on, every_idx, light_idx, faster_idx) = win_get(|w| {
            (w.get_gs_name().to_string(), w.get_gs_auto(), w.get_gs_every(), w.get_gs_light(), w.get_gs_faster())
        });
        if name.trim().is_empty() {
            with_win(|w| w.set_gs_error(ss(t!("enter group name", "укажите название группы"))));
            return;
        }
        let autosel = AutoSettings {
            every: AUTO_EVERY[every_idx.clamp(0, 4) as usize],
            light: light_idx == 1,
            faster: faster_idx == 1,
            ..Default::default()
        };
        std::thread::spawn(move || {
            let r = (|| -> Result<(bool, String), String> {
                let mut a = app();
                let msg = a.set_group_auto(&gid, on, autosel)?;
                if a.s.groups.iter().find(|g| g.id == gid).is_some_and(|g| g.name != name.trim()) {
                    a.rename_group(&gid, &name)?;
                }
                let used = a.s.used_autos().iter().any(|g| g.id == gid);
                Ok((used && a.auto_needs_check(&gid), msg))
            })();
            let _ = slint::invoke_from_event_loop(move || match r {
                Ok((needs_check, msg)) => {
                    close_dialog();
                    if !msg.is_empty() {
                        show_message(msg, false);
                    }
                    refresh();
                    engine::wake();
                    if needs_check {
                        check_group_ui(gid, false, false);
                    }
                }
                Err(e) => with_win(|w| w.set_gs_error(ss(e))),
            });
        });
    });

    // Выходы: таблица
    w.on_search_edited(|_| refresh());
    w.on_filter_changed(|i| {
        with_win(|w| w.set_filter(i));
        refresh();
    });
    w.on_select_proxy(|id| {
        // Серый «нет в подписке» с правилами — спросить, что с ними делать.
        if app().s.gone_used().iter().any(|x| x == id.as_str()) {
            open_gone(id.as_str());
            return;
        }
        with_win(|w| w.set_selected_proxy(id));
        let a = app();
        with_win(|w| update_switch_ui(w, &a));
    });
    w.on_check_proxy(|id| check_one(id.to_string()));
    w.on_proxy_check(|id| check_one(id.to_string()));
    w.on_check_all(|| {
        // «Назначенные» — свои серверы, а «Авто» среди них — своей группой (не первая группа списка).
        if win_get(|w| w.get_current_group_id() == ASSIGNED_ID) {
            std::thread::spawn(|| {
                if let Some(msg) = engine::check_assigned() {
                    let _ = slint::invoke_from_event_loop(move || show_message(msg, false));
                }
            });
        } else if let Some(gid) = current_group_id() {
            check_group_ui(gid, false, true);
        }
    });
    w.on_open_paste(|| {
        let gid = current_group_id().unwrap_or_default();
        set_ctx(Ctx::Paste(gid));
        let hwid = subscription::default_hwid();
        with_win(|w| {
            w.set_paste_tab(0);
            w.set_paste_text(ss(""));
            w.set_paste_error(ss(""));
            // Вкладка «Вручную» — каждый раз с чистыми полями.
            w.set_ma_type(0);
            for f in [AppWindow::set_ma_name, AppWindow::set_ma_address, AppWindow::set_ma_port, AppWindow::set_ma_user, AppWindow::set_ma_pass, AppWindow::set_ma_sni, AppWindow::set_ma_id, AppWindow::set_ma_pbk, AppWindow::set_ma_sid, AppWindow::set_ma_spx, AppWindow::set_ma_pqv, AppWindow::set_ma_path, AppWindow::set_ma_host, AppWindow::set_ma_authority, AppWindow::set_ma_alpn, AppWindow::set_ma_ech, AppWindow::set_ma_pcs, AppWindow::set_ma_extra, AppWindow::set_ma_error] {
                f(w, ss(""));
            }
            w.set_ma_encryption(ss("none"));
            w.set_ma_fp_idx(0);
            w.set_ma_fp(ss(""));
            w.set_ma_block_udp(false);
            w.set_ma_fragment(false);
            w.set_ma_security(0);
            w.set_ma_network(0);
            w.set_ma_vision(true);
            w.set_ma_mux(false);
            w.set_ma_grpc_multi(false);
            w.set_ma_xmode(0);
            // Вкладка «Подписка»
            w.set_sub_url(ss(""));
            w.set_sub_client(0);
            w.set_sub_ua(ss(""));
            w.set_sub_hwid(ss(&hwid));
            w.set_sub_error(ss(""));
            w.set_sub_busy(false);
            w.set_dialog(1);
        });
    });
    w.on_manual_ok(|| {
        let Ctx::Paste(gid) = ctx() else { return };
        if gid.is_empty() {
            with_win(|w| w.set_ma_error(ss(t!("Create a group first", "Сначала создайте группу"))));
            return;
        }
        let r = win_get(|w| Some(manual_proxy(w))).unwrap_or_else(|| Err(String::new()));
        let (name, kind) = match r {
            Ok(x) => x,
            Err(e) => {
                with_win(|w| w.set_ma_error(ss(e)));
                return;
            }
        };
        std::thread::spawn(move || {
            let r = app().add_proxy(&gid, &name, kind);
            let _ = slint::invoke_from_event_loop(move || {
                match r {
                    Ok(m) => {
                        close_dialog();
                        show_message(m, false);
                    }
                    Err(e) => with_win(|w| w.set_ma_error(ss(e))),
                }
                refresh();
            });
        });
    });
    w.on_paste_ok(|| {
        let Ctx::Paste(gid) = ctx() else { return };
        if gid.is_empty() {
            with_win(|w| w.set_paste_error(ss(t!("Create a group first", "Сначала создайте группу"))));
            return;
        }
        let (text, ty) = win_get(|w| (w.get_paste_text().to_string(), w.get_paste_type()));
        let unknown = match ty {
            1 => Some(import::ProxyKind::Http),
            2 => Some(import::ProxyKind::Socks5),
            _ => None,
        };
        std::thread::spawn(move || {
            let r = app().paste_list(&gid, &text, unknown);
            let _ = slint::invoke_from_event_loop(move || {
                match r {
                    Ok((n, updated, errs)) => {
                        close_dialog();
                        {
                            let a = app();
                            for e in &errs {
                                a.log.push(tf!("paste: {e}", "вставка: {e}"));
                            }
                        }
                        let upd = if updated > 0 { tf!(", password updated: {updated}", ", обновлён пароль: {updated}") } else { String::new() };
                        let tail = if errs.is_empty() { String::new() } else { tf!(", unrecognized lines: {} (see log)", ", не распознано строк: {} (см. журнал)", errs.len()) };
                        show_message(tf!("Proxies added: {n}{upd}{tail}", "Добавлено прокси: {n}{upd}{tail}"), !errs.is_empty());
                    }
                    Err(e) => with_win(|w| w.set_paste_error(ss(e))),
                }
                refresh();
            });
        });
    });
    w.on_sub_add_ok(|| {
        if win_get(|w| w.get_sub_busy()) {
            return;
        }
        let (url, client_idx, ua, hwid) = win_get(|w| {
            (
                w.get_sub_url().trim().to_string(),
                w.get_sub_client(),
                w.get_sub_ua().trim().to_string(),
                w.get_sub_hwid().trim().to_string(),
            )
        });
        if app().s.subs.iter().any(|x| x.url.trim() == url) {
            with_win(|w| w.set_sub_error(ss(t!("this subscription is already added", "эта подписка уже добавлена"))));
            return;
        }
        let sub = subscription::Subscription {
            url: url.clone(),
            client: client_from_idx(client_idx),
            user_agent: ua,
            hwid,
            ..Default::default()
        };
        with_win(|w| {
            w.set_sub_busy(true);
            w.set_sub_error(ss(""));
        });
        std::thread::spawn(move || {
            let res = subscription::fetch(&sub).and_then(|fetched| {
                let mut a = app();
                let msg = a.add_subscription(sub, &fetched, engine::now_secs())?;
                let sid = a.s.subs.iter().find(|x| x.url.trim() == url).map(|x| x.id.clone());
                let gid = sid.as_deref().and_then(|id| a.s.groups.iter().find(|g| g.sub == id).map(|g| g.id.clone()));
                Ok((msg, sid, gid))
            });
            let _ = slint::invoke_from_event_loop(move || {
                with_win(|w| w.set_sub_busy(false));
                match res {
                    Ok((msg, sid, gid)) => {
                        close_dialog();
                        with_win(|w| {
                            if let Some(id) = gid {
                                w.set_current_sub_id(ss(""));
                                w.set_current_group_id(ss(id));
                            } else if let Some(id) = sid {
                                w.set_current_sub_id(ss(id));
                                w.set_current_group_id(ss(""));
                            }
                            w.set_selected_proxy(ss(""));
                        });
                        show_message(msg, false);
                        refresh();
                        engine::wake();
                    }
                    Err(e) => with_win(|w| w.set_sub_error(ss(e))),
                }
            });
        });
    });

    // Меню прокси
    w.on_proxy_enable(|id| {
        if !app().s.mode.uses_vpn() {
            show_message(
                t!(
                    "In \"Ports only\" and \"Ports and apps\" modes each port and app has its own exit — select the server there (Settings → Ports, Apps)",
                    "В режимах «Только порты» и «Порты и программы» у каждого порта и программы свой выход — сервер выбирается у них (Настройки → Порты, Программы)"
                )
                .into(),
                true,
            );
            return;
        }
        let id = id.to_string();
        let t = Target::Proxy(id.clone());
        run_bg_after(move |a| a.use_as_vpn(&id), false, move || after_target_selected(Some(&t)));
    });
    w.on_proxy_pin_auto(|id| {
        let id = id.to_string();
        act(move |a| a.pin_auto(&id));
    });
    w.on_proxy_copy(|id| {
        let a = app();
        match a.copy_text(id.as_str()) {
            Some(t) => {
                drop(a);
                copy(t);
            }
            None => {
                let is_vless = matches!(a.s.proxy(id.as_str()).map(|p| &p.kind), Some(ProxyKind::Vless(_)));
                drop(a);
                let msg = if is_vless {
                    t!("VLESS can only be copied via a port: \"Give port…\"", "VLESS копируется только через порт: «Дать порт…»")
                } else {
                    t!("This exit can only be copied via a port: \"Assign port…\"", "Этот выход копируется только через порт: «Дать порт…»")
                };
                show_message(msg.into(), true);
            }
        }
    });
    w.on_proxy_give_port(|id| {
        let name = app().proxy_label(id.as_str()).unwrap_or_default();
        open_port_dialog(tf!("Port for {name}", "Порт для {name}"), None, format!("proxy:{id}"));
    });
    // «Удалить порт N» в меню сервера: тот же порт, что в «Настройки → Порты» (там тоже без подтверждения).
    w.on_proxy_remove_port(|id| {
        let target = Target::Proxy(id.to_string());
        let Some(n) = app().s.ports.iter().find(|p| p.target == target).map(|p| p.port) else { return };
        run_bg_after(move |a| a.remove_port(n), false, engine::wake);
    });
    w.on_proxy_rename(|id| {
        if id.starts_with(subscription::AUTO_PREFIX) {
            return;
        }
        let name = {
            let a = app();
            let Some(p) = a.s.proxy(id.as_str()) else { return };
            if p.gone {
                return;
            }
            p.name.clone()
        };
        open_text(t!("Proxy name (empty = address)", "Название прокси (пусто — адрес)"), &name, Ctx::RenameProxy(id.to_string()));
    });
    w.on_proxy_edit(|id| open_proxy_edit(id.as_str()));
    w.on_pe_link_edited(|text| {
        let Ctx::EditProxy(id, _) = ctx() else { return };
        let text = text.trim().to_string();
        let parsed = if text.is_empty() {
            Ok(None)
        } else {
            match shuntway::links::parse_link(&text) {
                Ok(shuntway::links::Parsed { kind: ProxyKind::Vless(v), .. }) => Ok(Some(Box::new(v))),
                Ok(_) => Err(t!("vless:// link required", "нужна ссылка vless://").to_string()),
                Err(e) => Err(e),
            }
        };
        let (link, err) = match parsed {
            Ok(v) => (v, String::new()),
            Err(e) => (None, e),
        };
        let has_link = link.is_some();
        // Что показывать (TCP/XHTTP, Vision) — по новой ссылке, нет её — по текущему прокси.
        let shown = link.as_deref().cloned().or_else(|| match app().s.proxy(&id).map(|p| p.kind.clone()) {
            Some(ProxyKind::Vless(v)) => Some(v),
            _ => None,
        });
        set_ctx(Ctx::EditProxy(id, link));
        let update_fp = has_link || err.is_empty();
        with_win(|w| {
            if let Some(v) = &shown {
                pe_show_vless(w, v, false, update_fp);
                if has_link && !v.flow.is_empty() {
                    w.set_pe_mux(false);
                }
            }
            w.set_pe_error(ss(&err));
        });
    });
    w.on_proxy_edit_ok(|| {
        let Ctx::EditProxy(id, link) = ctx() else { return };
        let Some(cur) = app().s.proxy(&id).map(|p| p.kind.clone()) else { return };
        let (name, pe_fp_idx, pe_fp, vals) = win_get(|w| {
            (
                w.get_pe_name().to_string(),
                w.get_pe_fp_idx(),
                w.get_pe_fp().to_string(),
                (w.get_pe_type(), w.get_pe_address().trim().to_string(), w.get_pe_port().trim().to_string(), w.get_pe_user().to_string(), w.get_pe_pass().to_string(), w.get_pe_link().trim().to_string(), w.get_pe_mux(), w.get_pe_fragment(), w.get_pe_xmode(), w.get_pe_block_udp()),
            )
        });
        let (ty, address, port, user, pass, link_text, mux, fragment, xmode, block_udp) = vals;
        let kind = match cur {
            ProxyKind::Vless(old) => {
                if !link_text.is_empty() && link.is_none() {
                    with_win(|w| w.set_pe_error(ss(t!("Could not parse link — fix or clear the field", "Ссылка не разобрана — исправьте или очистите поле"))));
                    return;
                }
                let mut v = link.map(|b| *b).unwrap_or(old);
                // Настройки клиента: Mux — только для TCP без Vision; режим XHTTP — только для XHTTP; дробление — только с TLS/Reality.
                v.mux = mux && v.network == "tcp" && v.flow.is_empty();
                let has_tls = matches!(v.security.as_str(), "reality" | "tls");
                v.fragment = fragment && has_tls;
                if has_tls {
                    v.fingerprint = fp_from_ui(pe_fp_idx, &pe_fp);
                }
                if v.network == "xhttp" {
                    v.mode = ["auto", "packet-up", "stream-up", "stream-one"][xmode.clamp(0, 3) as usize].to_string();
                }
                ProxyKind::Vless(v)
            }
            ProxyKind::Http(old) | ProxyKind::Socks(old) => {
                let port = match port.parse::<u16>() {
                    Ok(n) if n > 0 => n,
                    _ => {
                        with_win(|w| w.set_pe_error(ss(tf!("\"{port}\" is not a valid port (1–65535)", "«{port}» — не номер порта (1–65535)"))));
                        return;
                    }
                };
                if address.is_empty() || address.contains(char::is_whitespace) {
                    with_win(|w| w.set_pe_error(ss(t!("Enter address: IP or domain", "Укажите адрес: IP или домен"))));
                    return;
                }
                // Имя сервера для TLS (sni) в окне не правится — остаётся прежним.
                let srv = ProxyServer { address, port, user: user.trim().to_string(), pass, tls: ty == 1, sni: old.sni, block_udp: false };
                if ty == 2 {
                    ProxyKind::Socks(ProxyServer { tls: false, block_udp, ..srv })
                } else {
                    ProxyKind::Http(srv)
                }
            }
            ProxyKind::Xray(_) => return,
        };
        act_dialog(move |a| a.update_proxy(&id, &name, kind).map(|_| t!("Proxy saved", "Прокси сохранён").to_string()));
    });
    w.on_proxy_move(|id, gid| {
        let (id, gid) = (id.to_string(), gid.to_string());
        act(move |a| a.move_proxies(&[id], &gid).map(|_| t!("Moved", "Перенесено").to_string()));
    });
    w.on_proxy_replace(|id| {
        if id.starts_with(subscription::AUTO_PREFIX) {
            return;
        }
        let note = {
            let a = app();
            let (p, g, s, vpn) = a.s.usage(id.as_str());
            let vpn_str = if vpn { t!(", VPN exit", ", выход VPN") } else { "" };
            tf!("Currently used by: ports {p}, apps {g}, sites {s}{vpn_str}", "Сейчас используется: портов {p}, программ {g}, сайтов {s}{vpn_str}")
        };
        open_pick(t!("Replace everywhere with…", "Заменить везде на…"), &note, false, false, String::new(), Ctx::Replace(id.to_string()));
    });
    w.on_proxy_delete(|id| {
        if id.starts_with(subscription::AUTO_PREFIX) {
            return;
        }
        let label = {
            let a = app();
            if a.s.group_of(id.as_str()).is_some_and(|g| !g.sub.is_empty()) && a.s.proxy(id.as_str()).is_some_and(|p| !p.gone) {
                return;
            }
            a.proxy_label(id.as_str()).unwrap_or_default()
        };
        open_confirm(
            tf!(
                "Delete proxy {label}? Traffic using it will lose internet.",
                "Удалить прокси {label}? Что шло через него, останется без сети.",
            ),
            Ctx::DeleteProxy(id.to_string()),
        );
    });

    // Настройки подписки (диалог 9)
    w.on_se_open_support(|| {
        let url = win_get(|w| w.get_se_support_url().trim().to_string());
        if url.starts_with("https://") || url.starts_with("http://") {
            open_in_browser(&url);
        }
    });
    w.on_se_reset_hwid(|| {
        let hwid = subscription::default_hwid();
        with_win(|w| w.set_se_hwid(ss(&hwid)));
    });
    w.on_se_delete(|| {
        let Ctx::SubSettings(sub_id) = ctx() else { return };
        open_sub_delete_confirm(&sub_id);
    });
    w.on_se_save(|| {
        let Ctx::SubSettings(sub_id) = ctx() else { return };
        let Some(mut sub) = app().subscription(&sub_id) else {
            close_dialog();
            return;
        };
        let (url, client_idx, ua, hwid, every_idx, via_idx) = win_get(|w| {
            (
                w.get_se_url().to_string(),
                w.get_se_client(),
                w.get_se_ua().to_string(),
                w.get_se_hwid().to_string(),
                w.get_se_every(),
                w.get_se_via_index(),
            )
        });
        sub.url = url;
        sub.client = client_from_idx(client_idx);
        sub.user_agent = ua;
        sub.hwid = hwid;
        sub.every = match every_idx {
            1 => subscription::Every::Hours(3),
            2 => subscription::Every::Hours(6),
            3 => subscription::Every::Hours(12),
            4 => subscription::Every::Hours(24),
            5 => subscription::Every::Manual,
            _ => subscription::Every::Provider,
        };
        sub.via_port = UI.with(|u| u.borrow().se_via_ports.get(via_idx.max(0) as usize).copied().unwrap_or(0));
        sub.check_after = win_get(|w| w.get_se_check_after());
        let refetch = match app().set_subscription(sub) {
            Ok(r) => r,
            Err(e) => {
                with_win(|w| w.set_se_error(ss(e)));
                return;
            }
        };
        close_dialog();
        refresh();
        engine::wake();
        if refetch {
            update_subscription(sub_id, true);
        }
    });

    // Общий список «через»
    w.on_target_search_edited(|_| {
        with_win(|w| {
            let a = app();
            fill_targets(w, &a);
        })
    });

    // Окно «Текст»
    w.on_text_ok(|| {
        let value = win_get(|w| w.get_text_value().to_string());
        match ctx() {
            Ctx::NewGroup => act_dialog(move |a| a.add_group(&value).map(|_| t!("Group created", "Группа создана").into())),
            Ctx::RenameGroup(id) => act_dialog(move |a| a.rename_group(&id, &value).map(|_| String::new())),
            Ctx::RenameProxy(id) => act_dialog(move |a| a.rename_proxy(&id, &value).map(|_| String::new())),
            _ => close_dialog(),
        }
    });

    // Окно «Подтверждение»
    w.on_confirm_ok(|| match ctx() {
        Ctx::DeleteGroup(id) => {
            with_win(|w| {
                w.set_current_group_id(ss(""));
                w.set_current_sub_id(ss(""));
            });
            run_bg_after(move |a| a.remove_group(&id), true, engine::wake);
        }
        Ctx::DeleteSub(id) => {
            with_win(|w| {
                w.set_current_group_id(ss(""));
                w.set_current_sub_id(ss(""));
            });
            std::thread::spawn(move || {
                let r = app().remove_subscription(&id);
                let _ = slint::invoke_from_event_loop(move || {
                    match r {
                        Ok(m) => {
                            close_dialog();
                            show_message(m, false);
                        }
                        Err(e) => show_message(e, true),
                    }
                    refresh();
                    engine::wake();
                    engine::wake();
                });
            });
        }
        Ctx::DeleteProxy(id) => run_bg_after(move |a| a.remove_proxies(&[id]), true, engine::wake),
        Ctx::Import(path) => run_bg_after(move |a| a.import(&path), true, || {
            engine::fetch_new_subscriptions();
            engine::wake();
            engine::wake();
        }),
        Ctx::EcoOn => run_bg_after(|a| a.set_eco(true), true, engine::wake),
        Ctx::FirewallOn => {
            close_dialog();
            with_helper(true, || act(|a| a.set_firewall(true)));
        }
        #[cfg(windows)]
        Ctx::DeleteSource(path) => {
            close_dialog();
            match std::fs::remove_file(&path) {
                Ok(()) => show_message(t!("Source file deleted", "Исходный файл удалён").into(), false),
                Err(e) => show_message(tf!("{}: {e}", "{}: {e}", path.display()), true),
            }
        }
        #[cfg(target_os = "linux")]
        Ctx::Quit => {
            close_dialog();
            let _ = slint::quit_event_loop();
        }
        #[cfg(target_os = "linux")]
        Ctx::Helper => {
            close_dialog();
            show_message(t!("Waiting for the administrator password…", "Ждём пароль администратора…").into(), false);
            std::thread::spawn(move || {
                let r = shuntway::helper::install();
                let _ = slint::invoke_from_event_loop(move || match r {
                    // Отложенное действие хранится в потоке окна — здесь же и выполняется.
                    Ok(()) => {
                        show_message(t!("System helper installed", "Системный помощник установлен").into(), false);
                        if let Some(f) = HELPER_THEN.with(|h| h.borrow_mut().take()) {
                            f();
                        }
                    }
                    Err(e) => {
                        HELPER_THEN.with(|h| h.borrow_mut().take());
                        show_message(e, true);
                    }
                });
            });
        }
        _ => close_dialog(),
    });

    // Окно «Выбор через»
    w.on_pick_ok(|| {
        let key = win_get(|w| w.get_target_key().to_string());
        let Some(t) = parse_target(&key) else {
            show_message(t!("Select an item in the list", "Выберите строку в списке").into(), true);
            return;
        };
        let t2 = t.clone();
        match ctx() {
            Ctx::PickProgram(i) => run_bg_after(move |a| a.set_program_target(i, t).map(|_| String::new()), true, move || after_target_selected(Some(&t2))),
            Ctx::PickSite(i) => run_bg_after(move |a| a.set_site_target(i, t).map(|_| String::new()), true, move || after_target_selected(Some(&t2))),
            Ctx::PickPort(n) => run_bg_after(
                move |a| {
                    let p = a.s.port(n).cloned().ok_or(t!("port not found", "порт не найден"))?;
                    a.update_port(n, &p.listen, n, &p.name, t).map(|_| String::new())
                },
                true,
                move || after_target_selected(Some(&t2)),
            ),
            Ctx::Replace(from) => {
                if let Target::Proxy(to) = t {
                    let t2 = Target::Proxy(to.clone());
                    run_bg_after(move |a| a.replace_everywhere(&from, &to), true, move || after_target_selected(Some(&t2)));
                }
            }
            _ => close_dialog(),
        }
    });

    // Окно «Порт»
    w.on_port_listen_changed(|| {
        // Отложенно (адрес меняется и из кода при открытии окна): занятость порта — по новому адресу.
        slint::Timer::single_shot(Duration::ZERO, || {
            if matches!(ctx(), Ctx::Port { .. }) {
                with_win(|w| w.invoke_port_number_edited(w.get_port_number()));
            }
        });
    });
    w.on_port_number_edited(|text| {
        let listen = win_get(|w| w.get_port_listen().to_string());
        let own = matches!(ctx(), Ctx::Port { edit: Some(n) } if text.trim() == n.to_string());
        let (status, ok) = match text.trim().parse::<u16>() {
            Err(_) | Ok(0) => (tf!("\"{text}\" is not a port number", "«{text}» — не номер порта"), false),
            Ok(_) if own => (t!("Current port", "Текущий порт").to_string(), true),
            Ok(n) if n == app().s.api_port => (tf!("Port {n} is the app service port", "Порт {n} — служебный порт приложения"), false),
            Ok(n) if app().s.port(n).is_some() => (tf!("Port {n} already exists", "Порт {n} уже есть"), false),
            Ok(n) => match check::port_busy(if listen.trim().is_empty() { "127.0.0.1" } else { listen.trim() }, n) {
                None => (tf!("Port {n} is free", "Порт {n} свободен"), true),
                Some(o) => (tf!("Port {n} is busy: {o}", "Порт {n} занят: {o}"), false),
            },
        };
        with_win(|w| {
            w.set_port_status(ss(status));
            w.set_port_status_ok(ok);
        });
    });
    w.on_port_ok(|| {
        let Ctx::Port { edit } = ctx() else { return };
        let (listen, number, name, key) =
            win_get(|w| (w.get_port_listen().to_string(), w.get_port_number().to_string(), w.get_port_name().to_string(), w.get_target_key().to_string()));
        let Ok(port) = number.trim().parse::<u16>() else {
            show_message(tf!("\"{number}\" is not a port number", "«{number}» — не номер порта"), true);
            return;
        };
        let Some(target) = parse_target(&key) else {
            show_message(t!("Select a proxy for the port", "Выберите прокси для порта").into(), true);
            return;
        };
        let listen = listen.trim().to_string();
        let target2 = target.clone();
        std::thread::spawn(move || {
            let r = match edit {
                Some(old) => app().update_port(old, &listen, port, &name, target).map(|_| None),
                None => app().add_port(&listen, port, &name, target).map(Some),
            };
            let _ = slint::invoke_from_event_loop(move || {
                let ok = r.is_ok();
                match r {
                    Ok(Some(addr)) => {
                        close_dialog();
                        let host = addr.replacen("0.0.0.0", "127.0.0.1", 1);
                        match set_clipboard(&host) {
                            Ok(()) => show_message(tf!("Port created, {host} copied", "Порт создан, {host} скопирован"), false),
                            Err(e) => show_message(tf!("Port created ({host}), failed to copy: {e}", "Порт создан ({host}), но не скопирован: {e}"), true),
                        }
                    }
                    Ok(None) => {
                        close_dialog();
                        show_message(t!("Port saved", "Порт сохранён").into(), false);
                    }
                    Err(e) => show_message(e, true),
                }
                refresh();
                if ok {
                    after_target_selected(Some(&target2));
                }
            });
        });
    });

    // Программы
    w.on_add_program(|| with_win(|w| open_program_dialog(w, None)));
    w.on_program_edit(|i| {
        let i = row_index("programs", i);
        with_win(|w| open_program_dialog(w, Some(i as usize)))
    });
    w.on_program_change(|i| {
        let i = row_index("programs", i);
        let key = app().s.programs.get(i as usize).map(|p| target_key(&p.target)).unwrap_or_default();
        open_pick(t!("Via", "Через"), "", true, true, key, Ctx::PickProgram(i as usize));
    });
    w.on_program_open_folder(|i| {
        let i = row_index("programs", i);
        let dir = app().s.programs.get(i as usize).map(|p| {
            if p.root.is_empty() {
                p.files.first().and_then(|f| std::path::Path::new(f).parent().map(|d| d.to_string_lossy().to_string())).unwrap_or_default()
            } else {
                p.root.clone()
            }
        });
        if let Some(d) = dir.filter(|d| !d.is_empty()) {
            #[cfg(windows)]
            let _ = std::process::Command::new("explorer.exe").arg(d).spawn();
            #[cfg(target_os = "linux")]
            open_external(&d);
        }
    });
    w.on_program_delete(|i| {
        let i = row_index("programs", i);
        run_bg_after(move |a| a.remove_program(i as usize).map(|_| t!("App deleted", "Программа удалена").into()), false, engine::wake)
    });
    w.on_proc_search_edited(|t| {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            let p = &mut u.picker;
            p.search = t.to_string();
            // Выбранная программа скрыта поиском — выбор снимается: «Добавить» не должен добавить невидимое.
            let q = p.search.trim().to_lowercase();
            if p.selected.and_then(|i| p.groups.get(i)).is_some_and(|g| !picker_matches(g, &q)) {
                p.selected = None;
                p.name.clear();
                p.path_segments.clear();
                p.root_len = 0;
                p.caught.clear();
            }
        });
        with_win(picker_fill);
    });
    w.on_proc_toggle(|i| {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            let i = i as usize;
            if !u.picker.open.remove(&i) {
                u.picker.open.insert(i);
            }
        });
        with_win(picker_fill);
    });
    w.on_proc_select(|i| picker_select(i as usize));
    w.on_crumb_select(|i| {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            let p = &mut u.picker;
            let i = i as usize;
            if i + 1 < p.path_segments.len() {
                // Linux: общая папка (`/usr/bin`) корнем быть не может — в ней все программы системы.
                #[cfg(target_os = "linux")]
                if procs::shared_folder(&format!("/{}", p.path_segments[..=i].join("/"))) {
                    show_message(t!("A shared folder holds many apps — it cannot be the app root", "В общей папке много программ — корнем программы она быть не может").into(), true);
                    return;
                }
                p.root_len = i + 1;
                picker_set_root(p);
            }
        });
        with_win(picker_fill);
    });
    w.on_caught_add(|i| {
        UI.with(|u| {
            if let Some(c) = u.borrow_mut().picker.caught.get_mut(i as usize) {
                c.3 = true;
            }
        });
        with_win(picker_fill);
    });
    w.on_caught_remove(|i| {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            if (i as usize) < u.picker.caught.len() {
                let (_, hint, ..) = u.picker.caught.remove(i as usize);
                // Убран корень — снимается и подсветка папки в «Корне программы».
                if hint == root_hint() {
                    u.picker.root_len = 0;
                }
            }
        });
        with_win(picker_fill);
    });
    w.on_add_file(|| {
        if let Some(f) = browse_exe() {
            UI.with(|u| {
                let shared = procs::is_shared_exe(&f);
                let hint = if shared { t!("will also match other apps", "поймает и другие программы") } else { t!("file", "файл") };
                u.borrow_mut().picker.caught.push((f, hint.into(), shared, true));
            });
            with_win(picker_fill);
        }
    });
    w.on_browse_exe(|| {
        if let Some(f) = browse_exe() {
            UI.with(|u| {
                let mut u = u.borrow_mut();
                let p = &mut u.picker;
                p.selected = None;
                p.name = std::path::Path::new(&f).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                let root = procs::program_root(&f);
                picker_from_exe(p, &f, &root);
            });
            with_win(picker_fill);
        }
    });
    #[cfg(windows)]
    w.on_pick_window(start_pick_window);
    w.on_program_shortcut(|i| {
        let i = row_index("programs", i);
        run_bg_after(move |a| a.recreate_shortcut(i as usize), false, || {})
    });
    w.on_target_changed(|key| {
        // Отложенно: выбор меняется и из кода, пока заняты настройки или состояние окна.
        let key = key.to_string();
        slint::Timer::single_shot(Duration::ZERO, move || {
            if !matches!(ctx(), Ctx::Program { .. }) {
                return;
            }
            let warn = parse_target(&key)
                .filter(goes_without_udp)
                .map(|_| t!("No UDP via this exit (HTTP proxy or UDP blocked): voice and UDP in games will not work", "UDP через этот выход не идёт (HTTP-прокси или UDP заблокирован): голос и UDP в играх не пройдут"))
                .unwrap_or("");
            with_win(|w| w.set_prog_warning(ss(warn)));
        });
    });
    w.on_prog_ok(|| {
        let Ctx::Program { edit } = ctx() else { return };
        let key = win_get(|w| w.get_target_key().to_string());
        let Some(target) = parse_target(&key) else {
            show_message(t!("Select \"Via\"", "Выберите «через»").into(), true);
            return;
        };
        let Some(mut p) = picker_program() else {
            show_message(t!("Select an app", "Выберите программу").into(), true);
            return;
        };
        #[cfg(windows)]
        if let Some(l) = &p.launch {
            if let Err(e) = shuntway::launch::check_exe(&l.exe) {
                show_message(e, true);
                return;
            }
        }
        let no_udp = goes_without_udp(&target);
        p.target = target.clone();
        run_bg_after(
            move |a| {
                let r = match edit {
                    Some(i) => a.update_program(i, p).map(|_| t!("App saved", "Программа сохранена").to_string()),
                    None => a.add_program(p),
                }?;
                Ok(if no_udp { tf!("{r}. No UDP via this exit: voice and UDP in games will not work", "{r}. UDP через этот выход не идёт: голос и UDP в играх не пройдут") } else { r })
            },
            true,
            move || after_target_selected(Some(&target)),
        );
    });

    // Сайты
    w.on_add_site(|| {
        set_ctx(Ctx::Site { edit: None });
        with_win(|w| {
            let a = app();
            w.set_site_title(ss(t!("New site", "Новый сайт")));
            w.set_site_domain(ss(""));
            w.set_site_extra(ss(""));
            open_targets(w, &a, true, true, String::new());
            w.set_dialog(6);
        });
    });
    w.on_site_edit(|i| {
        let i = row_index("sites", i);
        let Some(x) = app().s.sites.get(i as usize).cloned() else { return };
        set_ctx(Ctx::Site { edit: Some(i as usize) });
        with_win(|w| {
            let a = app();
            w.set_site_title(ss(t!("Site domains", "Домены сайта")));
            w.set_site_domain(ss(&x.domain));
            w.set_site_extra(ss(x.extra.join("\n")));
            open_targets(w, &a, true, true, target_key(&x.target));
            w.set_dialog(6);
        });
    });
    w.on_site_change(|i| {
        let i = row_index("sites", i);
        let key = app().s.sites.get(i as usize).map(|x| target_key(&x.target)).unwrap_or_default();
        open_pick(t!("Via", "Через"), "", true, true, key, Ctx::PickSite(i as usize));
    });
    w.on_site_delete(|i| {
        let i = row_index("sites", i);
        run_bg_after(move |a| a.remove_site(i as usize).map(|_| t!("Site deleted", "Сайт удалён").into()), false, engine::wake)
    });
    w.on_site_ok(|| {
        let Ctx::Site { edit } = ctx() else { return };
        let (d, e, key) = win_get(|w| (w.get_site_domain().to_string(), w.get_site_extra().to_string(), w.get_target_key().to_string()));
        let Some(target) = parse_target(&key) else {
            show_message(t!("Select \"Via\"", "Выберите «через»").into(), true);
            return;
        };
        let t2 = target.clone();
        run_bg_after(move |a| a.set_site(edit, &d, &e, target).map(|d| tf!("{d} saved", "{d} сохранён")), true, move || after_target_selected(Some(&t2)));
    });

    // Порты
    w.on_add_port(|| open_port_dialog(t!("New port", "Новый порт").into(), None, String::new()));
    w.on_port_edit(|i| {
        let i = row_index("ports", i);
        let Some(p) = app().s.ports.get(i as usize).cloned() else { return };
        let key = target_key(&p.target);
        open_port_dialog(tf!("Port {}", "Порт {}", p.port), Some(&p), key);
    });
    w.on_port_change_proxy(|i| {
        let i = row_index("ports", i);
        let Some(p) = app().s.ports.get(i as usize).cloned() else { return };
        open_pick(
            &tf!("Proxy for port {}", "Прокси для порта {}", p.port),
            t!("Apps on this port will continue working at the same address", "Программы на этом порту продолжат работать на том же адресе"),
            false,
            true,
            target_key(&p.target),
            Ctx::PickPort(p.port),
        );
    });
    w.on_port_check(|i| {
        let i = row_index("ports", i);
        let info = {
            let a = app();
            a.s.ports.get(i as usize).map(|p| (p.port, a.s.enabled, a.failure.is_some()))
        };
        let Some((port, enabled, failed)) = info else { return };
        if !enabled {
            show_message(t!("App is off — port not responding", "Приложение выключено — порт не отвечает").into(), true);
            return;
        }
        if failed {
            show_message(t!("Xray stopped — port not responding (see log)", "Xray остановлен — порт не отвечает (см. журнал)").into(), true);
            return;
        }
        show_message(tf!("Checking port {port}…", "Проверяю порт {port}…"), false);
        std::thread::spawn(move || {
            let (c, e) = check::via_port(port);
            let _ = slint::invoke_from_event_loop(move || {
                if c.ok {
                    show_message(tf!("Port {port}: {} ms, exit {} {}", "Порт {port}: {} мс, выход {} {}", c.ms, c.exit_ip, country(&c.country)), false);
                } else {
                    show_message(tf!("Port {port}: {}", "Порт {port}: {}", e.unwrap_or_default()), true);
                }
            });
        });
    });
    w.on_port_copy(|i| {
        let i = row_index("ports", i);
        let addr = app().s.ports.get(i as usize).map(|p| format!("{}:{}", if p.listen == "0.0.0.0" { "127.0.0.1" } else { p.listen.as_str() }, p.port));
        if let Some(a) = addr {
            copy(a);
        }
    });
    w.on_port_delete(|i| {
        let i = row_index("ports", i);
        let Some(n) = app().s.ports.get(i as usize).map(|p| p.port) else { return };
        run_bg_after(move |a| a.remove_port(n), false, engine::wake);
    });

    // Общие
    w.on_set_firewall(|on| {
        if on {
            open_confirm(
                t!(
                    "Enable permanent leak protection? While it is on, internet is routed via Xray only in any mode: if Xray crashes, the app is off or closed, and after a restart or a power failure until Shuntway starts, there will be no internet (local network still works). Disable using the same switch.",
                    "Включить постоянную защиту от утечек? Пока она включена, в интернет можно только через Xray в любом режиме: если Xray упал, приложение выключено или закрыто, а после перезагрузки или сбоя питания — пока Shuntway не запустится, интернета не будет (локальная сеть работает). Снять — этим же переключателем.",
                )
                .into(),
                Ctx::FirewallOn,
            );
        } else {
            act(|a| a.set_firewall(false));
        }
    });
    w.on_set_autostart(|on| {
        act(move |a| {
            a.set_autostart(on).map(|_| {
                if on {
                    #[cfg(windows)]
                    let text = t!("Will start on Windows logon", "Будет запускаться при входе в Windows");
                    #[cfg(target_os = "linux")]
                    let text = t!("Will start at sign-in", "Будет запускаться при входе в систему");
                    text.into()
                } else {
                    t!("Autostart disabled", "Автозапуск выключен").into()
                }
            })
        })
    });
    w.on_set_on_start(|i| {
        act(move |a| {
            let m = a.s.start.mode;
            a.set_start(if i == 0 { OnStart::Enable } else { OnStart::Wait }, m).map(|_| String::new())
        })
    });
    w.on_set_start_mode(|i| {
        act(move |a| {
            let on = a.s.start.on_start;
            let m = if i < 0 { None } else { Mode::ALL.get(i as usize).copied() };
            a.set_start(on, m).map(|_| String::new())
        })
    });
    w.on_set_language(|i| {
        let lang = Language::ALL.get(i as usize).copied().unwrap_or_default();
        // Сразу, не дожидаясь сохранения в фоне: refresh ниже уже на новом языке.
        shuntway::i18n::set(lang);
        act(move |a| a.set_language(lang).map(|_| String::new()));
        apply_ui_language(lang);
        // Трей и строки из Rust — заново на новом языке.
        TRAY_KEY.with(|k| k.borrow_mut().clear());
        refresh();
    });
    w.on_check_updates(check_updates);
    w.on_open_support(|| open_in_browser(SUPPORT_URL));
    w.on_open_github(|| open_in_browser(GITHUB_URL));
    w.on_xray_rollback(|| {
        act(|a| {
            let prev = updater::installed().into_iter().find(|v| Some(v) != a.s.core_version.as_ref()).ok_or(t!("no previous version", "нет прежней версии"))?;
            // Прежняя версия сначала проверяет текущие настройки (`run -test`) — и при «Выключено», когда запуска нет.
            let cfg = paths::run_dir().join("rollback-test.json");
            let busy: Vec<u16> = a.busy.keys().copied().collect();
            // Конфиг — под проверяемую версию: запись части выходов от неё зависит (`xrayconf::outbounds`).
            let next = Settings { core_version: Some(prev.clone()), ..a.s.clone() };
            core::write_json(&cfg, &xrayconf::full_config(&next, a.caps, &busy))?;
            let tested = core::test_config(&paths::core_exe(&prev), &cfg);
            let _ = std::fs::remove_file(&cfg);
            if let Err(e) = tested {
                a.log.push(tf!("Xray {prev} rejected settings — rollback skipped: {e}", "Xray {prev} не принял настройки — откат не сделан: {e}"));
                return Err(tf!("Xray {prev} rejected current settings — keeping previous version", "Xray {prev} не принял текущие настройки — остаётся прежняя версия"));
            }
            let cur = a.s.core_version.replace(prev.clone());
            if let Err(e) = a.start() {
                a.s.core_version = cur;
                let _ = a.start();
                return Err(tf!("Xray {prev} failed to start: {e}", "Xray {prev} не запустился: {e}"));
            }
            a.save()?;
            Ok(tf!("Rolled back to Xray {prev}", "Откат на Xray {prev}"))
        })
    });
    w.on_export_settings(|| {
        let filter = format!("{}\0*.json\0\0", t!("Settings (*.json)", "Настройки (*.json)"));
        if let Some(path) = file_dialog(true, &filter, t!("Save settings backup", "Сохранить копию настроек"), "shuntway-settings.json") {
            let r = app().export(std::path::Path::new(&path));
            match r {
                Ok(()) => show_message(tf!("Saved: {path}", "Сохранено: {path}"), false),
                Err(e) => show_message(e, true),
            }
        }
    });
    w.on_import_settings(|| {
        let filter = format!("{}\0*.json\0\0", t!("Settings (*.json)", "Настройки (*.json)"));
        if let Some(path) = file_dialog(false, &filter, t!("Load settings backup", "Загрузить копию настроек"), "") {
            open_confirm(
                tf!(
                    "Load {path}? All groups, proxies, ports, apps, and sites will be replaced.",
                    "Загрузить {path}? Все группы, прокси, порты, программы и сайты заменятся.",
                ),
                Ctx::Import(path.into()),
            );
        }
    });

    // Журнал
    w.on_capture_set(|on| act(move |a| a.set_capture(on).map(|_| String::new())));
    w.on_log_copy(|| {
        let a = app();
        let mut lines = a.log.tail(500);
        lines.reverse();
        lines.extend(core::conns().iter().map(|c| format!("{}  {}", c.time, a.conn_text(c))));
        lines.sort_by(|x, y| x.get(..8).cmp(&y.get(..8)));
        drop(a);
        // Переводы строк — как в системе: в Windows блокнот иначе склеит строки.
        copy(lines.join(if cfg!(windows) { "\r\n" } else { "\n" }));
    });
    w.on_log_clear(|| {
        app().log.clear();
        core::conns_clear();
        refresh();
    });

    w.window().on_close_requested(|| {
        // Linux: у рабочего стола нет трея (GNOME без расширения) — окно некуда спрятать, оно сворачивается.
        // Значок спрятать некуда — закрыть окно значит выйти: спросить (свернуть — кнопкой окна).
        #[cfg(target_os = "linux")]
        if !tray_available() {
            open_confirm(
                t!(
                    "This desktop has no tray icon, so closing the window quits Shuntway: interception and protection turn off. To keep Shuntway running, minimize the window instead.",
                    "На этом рабочем столе нет значка в трее, поэтому закрыть окно — значит выйти из Shuntway: перехват и защита выключатся. Чтобы Shuntway работала дальше, сверните окно.",
                )
                .into(),
                Ctx::Quit,
            );
            with_win(|w| w.set_confirm_ok_text(ss(t!("Quit", "Выйти"))));
            return slint::CloseRequestResponse::KeepWindowShown;
        }
        // Закрытое окно уничтожается — в трее остаются только иконка и Xray; таймеры окна останавливаются.
        PICK_TIMER.with(|t| t.stop());
        CONN_TIMER.with(|t| t.stop());
        slint::Timer::single_shot(Duration::from_millis(50), || {
            WIN.with(|w| w.borrow_mut().take());
            CONN_TIMER.with(|t| t.stop());
        });
        slint::CloseRequestResponse::HideWindow
    });
    w
}

/// Таймер 2 с для открытого журнала подключений: работает, только пока есть окно и включена запись.
fn sync_conn_timer(capture: bool) {
    let want = capture && WIN.with(|w| w.borrow().is_some());
    CONN_TIMER.with(|t| {
        if !want {
            t.stop();
        } else if !t.running() {
            t.start(slint::TimerMode::Repeated, Duration::from_secs(2), || {
                with_win(|w| {
                    if w.get_page() == 3 && w.get_settings_page() == 2 && w.window().is_visible() {
                        if let Some(a) = engine::try_app() {
                            fill_log(w, &a);
                        }
                    }
                });
            });
        }
    });
}

#[cfg(windows)]
fn open_delete_source(src: std::path::PathBuf) {
    let dir = winsys::install_dir().map(|d| d.display().to_string()).unwrap_or_default();
    open_confirm(
        tf!(
            "Shuntway is installed to {dir}; shortcuts are on the desktop and in the Start menu. The downloaded file {} is no longer needed — delete it?",
            "Shuntway установлена в {dir}, ярлыки — на рабочем столе и в меню «Пуск». Скачанный файл {} больше не нужен — удалить его?",
            src.display()
        ),
        Ctx::DeleteSource(src),
    );
    with_win(|w| w.set_confirm_ok_text(ss(t!("Delete", "Удалить"))));
}

/// Галочки «Автозапуск» и «Защита от утечек» — по Windows (задачу и фильтры могли снять вручную). Один запрос
/// `schtasks` и одно чтение WFP, только когда открыты «Настройки → Общие»; в фоне не опрашиваем.
fn sync_autostart() {
    std::thread::spawn(|| {
        {
            // Под блокировкой: переключатели не вклинятся между запросом и записью.
            let mut a = app();
            a.sync_firewall();
            if let Some(on) = sys::autostart_on() {
                if a.s.start.autostart != on {
                    a.s.start.autostart = on;
                    let _ = a.save();
                    #[cfg(windows)]
                    {
                        let st = if on { t!("task exists", "есть задача") } else { t!("no task", "задачи нет") };
                        a.log.push(tf!("autostart: in Task Scheduler {st}", "автозапуск: в Планировщике {st}"));
                    }
                    #[cfg(target_os = "linux")]
                    {
                        let st = if on { t!("on", "включён") } else { t!("off", "выключен") };
                        a.log.push(tf!("autostart: in the system it is {st}", "автозапуск: в системе он {st}"));
                    }
                }
            }
        }
        let _ = slint::invoke_from_event_loop(refresh);
    });
}

fn show_window() {
    let exists = WIN.with(|w| w.borrow().is_some());
    if !exists {
        let w = build_window();
        WIN.with(|x| *x.borrow_mut() = Some(w));
    }
    #[cfg(windows)]
    if win_get(|w| w.get_dialog() == 0) {
        if let Some(src) = PENDING_DELETE_SOURCE.with(|p| p.borrow_mut().take()) {
            if src.is_file() {
                open_delete_source(src);
            }
        }
    }
    TRAY_KEY.with(|k| k.borrow_mut().clear());
    refresh();
    with_win(|w| {
        if offscreen() {
            w.window().set_position(slint::PhysicalPosition::new(-20000, -20000));
        }
        let _ = w.show();
        if !exists {
            // Размер — в логических пикселях после показа: до показа масштаб экрана ещё неизвестен.
            w.window().set_size(slint::LogicalSize::new(1100.0, 700.0));
            if !offscreen() {
                dark_title_bar();
                slint::Timer::single_shot(Duration::from_millis(300), dark_title_bar);
            }
        }
        if !offscreen() {
            bring_to_front();
        }
    });
}

/// Окно — поверх остальных (клик по значку в трее даёт приложению право вывести окно вперёд).
#[cfg(windows)]
fn bring_to_front() {
    use windows::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW, IsIconic};
    unsafe {
        if let Some(hwnd) = own_hwnd() {
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// Главное окно приложения: окно верхнего уровня этого процесса с заголовком «Shuntway» (по одному заголовку
/// нашлась бы и чужая папка или вкладка с таким именем).
#[cfg(windows)]
fn own_hwnd() -> Option<windows::Win32::Foundation::HWND> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId};
    unsafe extern "system" fn each(hwnd: HWND, l: LPARAM) -> BOOL {
        let found = &mut *(l.0 as *mut Option<HWND>);
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == std::process::id() {
            let mut buf = [0u16; 32];
            let n = GetWindowTextW(hwnd, &mut buf) as usize;
            if String::from_utf16_lossy(&buf[..n]) == "Shuntway" {
                *found = Some(hwnd);
                return BOOL(0);
            }
        }
        BOOL(1)
    }
    let mut found: Option<HWND> = None;
    unsafe {
        let _ = EnumWindows(Some(each), LPARAM(&mut found as *mut _ as isize));
    }
    found
}

/// Свернуть главное окно (на время «Указать окно»: иначе оно закрывает нужную программу).
#[cfg(windows)]
fn minimize_window() {
    use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_MINIMIZE};
    if offscreen() {
        return;
    }
    if let Some(hwnd) = own_hwnd() {
        unsafe {
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
        }
    }
}

/// Тёмный заголовок окна, как у Windows 11 в тёмной теме.
#[cfg(windows)]
fn dark_title_bar() {
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE};
    unsafe {
        if let Some(hwnd) = own_hwnd() {
            let on: i32 = 1;
            let _ = DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &on as *const _ as *const _, 4);
            let color: u32 = 0x00181514;
            let _ = DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &color as *const _ as *const _, 4);
        }
    }
}

#[cfg(windows)]
fn single_instance() -> bool {
    use windows::core::w;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::CreateMutexW;
    unsafe {
        let Ok(h) = CreateMutexW(None, true, w!("Local\\Shuntway-single")) else { return false };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // Закрыть свою ручку: иначе мьютекс жил бы и после выхода первого экземпляра (ожидание `--updated`).
            let _ = windows::Win32::Foundation::CloseHandle(h);
            return false;
        }
        // Мьютекс держим до конца процесса: ручку не закрываем (HANDLE сам не закрывается, Windows закроет при выходе).
        let _ = h;
    }
    true
}

/// После обновления новая версия ждёт, пока старая выйдет (она останавливает Xray и освобождает порты и канал).
fn single_instance_wait(wait: Duration) -> bool {
    let until = std::time::Instant::now() + wait;
    loop {
        if single_instance() {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Запрос по каналу второго запуска и консоли: показать окно, снять защиту, включить (ярлык программы), команды
/// `shuntway-cli`; в тестовом режиме — события, снимок и журнал окна.
fn on_request(req: serde_json::Value) -> serde_json::Value {
    // Команда консоли (`shuntway-cli`): ждёт итога (у каждого подключения свой поток) и отвечает им.
    if req["cmd"] == "cli" {
        let args: Vec<String> = req["args"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        return shuntway::control::handle(&args);
    }
    // `--unblock` при работающем приложении: снять ещё раз под блокировкой App — если в этот момент шёл запуск
    // Xray и он успел вернуть фильтры, они снимутся после него.
    if req["cmd"] == "unblock" {
        std::thread::spawn(|| {
            let r = app().set_firewall(false);
            let _ = slint::invoke_from_event_loop(move || {
                match r {
                    Ok(m) => show_message(m, false),
                    Err(e) => show_message(tf!("Failed to disable permanent protection: {e}", "Снять постоянную защиту не вышло: {e}"), true),
                }
                refresh();
            });
        });
    }
    if req["cmd"] == "show" {
        let _ = slint::invoke_from_event_loop(show_window);
    }
    // Ярлык программы (`--run`) при выключенной Shuntway: пользователь согласился включить.
    if req["cmd"] == "enable" {
        std::thread::spawn(|| {
            let r = app().set_enabled(true);
            let _ = slint::invoke_from_event_loop(move || {
                match r {
                    Ok(m) => show_message(m, false),
                    Err(e) => show_message(e, true),
                }
                refresh();
            });
        });
    }
    // Только в тестовом режиме: события мыши и клавиатуры прямо в окно.
    if req["cmd"] == "ev" && offscreen() {
        let r = req.clone();
        let _ = slint::invoke_from_event_loop(move || with_win(|w| test_event(w, &r)));
    }
    // Только в тестовом режиме: снимок окна в файл.
    if req["cmd"] == "shot" && offscreen() {
        if let Some(path) = req["path"].as_str().map(String::from) {
            let _ = slint::invoke_from_event_loop(move || with_win(|w| save_snapshot(w, &path)));
        }
    }
    // Только в тестовом режиме: пункт меню трея по id (у тестового окна трея нет).
    if req["cmd"] == "menu" && offscreen() {
        if let Some(id) = req["id"].as_str().map(String::from) {
            let _ = slint::invoke_from_event_loop(move || on_menu_event(&id));
        }
    }
    // Тестовый режим: журнал (Shuntway и Xray) — в файл, для разбора проверок.
    if req["cmd"] == "log" && offscreen() {
        if let Some(path) = req["path"].as_str() {
            let _ = std::fs::write(path, app().log.tail(500).join("\n"));
        }
    }
    serde_json::json!({ "ok": true })
}

/// Сообщения движка (из любого потока) — в поток окна.
fn on_note(n: Note) {
    let _ = slint::invoke_from_event_loop(move || match n {
        Note::Changed => refresh(),
        Note::Progress => refresh_soon(),
        Note::Message(m, bad) => show_message(m, bad),
        Note::UpdatesFound => {
            show_message(t!("Updates available — Settings → General → \"Check for updates\"", "Есть обновления — Настройки → Общие → «Проверить обновления»").into(), false)
        }
    });
}

#[cfg(target_os = "linux")]
fn main() {
    linux_main();
}

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Версия — для копии, решающей, обновлять ли установленную (`winsys::exe_version`).
    if args.iter().any(|a| a == "--version") {
        use std::io::Write;
        let _ = writeln!(std::io::stdout(), "{}", selfupdate::VERSION);
        return;
    }
    // Ярлык программы: без прав администратора (программа не должна получить права), окно Shuntway не нужно.
    if let Some(i) = args.iter().position(|a| a == "--run") {
        shuntway::i18n::set(App::saved_language());
        shuntway::launch::run(args.get(i + 1).map(String::as_str).unwrap_or(""));
        return;
    }
    // Копия не из Program Files (скачанный файл): установленная той же версии или новее — запустить её; иначе — с
    // правами администратора поставить себя туда (ярлыки на рабочем столе и в «Пуск») и запустить установленную.
    // Так программу с правами администратора и её Xray не подменить программой без прав (файлы — в Program Files).
    // Служебные и тестовые запуски (`--portable`, `--unblock`, `--offscreen`, `--shot=`, `--installed-from=`) не устанавливают.
    let skip_install = args.iter().any(|a| {
        matches!(a.as_str(), "--portable" | "--unblock" | "--offscreen")
            || a.starts_with("--shot=")
            || a.starts_with("--installed-from=")
    });
    if let Some(dir) = winsys::install_dir().filter(|_| !winsys::running_installed() && !skip_install) {
        let target = dir.join("shuntway.exe");
        let pass: Vec<&String> = args.iter().filter(|a| a.as_str() != "--elevated").collect();
        let installed = target.is_file().then(|| winsys::exe_version(&target)).flatten();
        if installed.as_deref().is_some_and(|v| !shuntway::updater::newer(selfupdate::VERSION, v)) {
            let _ = std::process::Command::new(&target).args(&pass).spawn();
            return;
        }
        if winsys::is_elevated() {
            match winsys::install_self(&dir) {
                Ok(t) => {
                    let me = std::env::current_exe().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                    let mut a: Vec<String> = pass.iter().map(|s| s.to_string()).collect();
                    a.push("--elevated".into());
                    a.push(format!("--installed-from={me}"));
                    if std::process::Command::new(&t).args(&a).spawn().is_ok() {
                        return;
                    }
                }
                // Не вышло (нет места, антивирус) — работаем отсюда, как раньше; причина — в журнале.
                Err(e) => INSTALL_ERROR.with(|x| *x.borrow_mut() = Some(e)),
            }
        }
    }
    if !winsys::is_elevated() && !args.iter().any(|a| a == "--elevated") {
        // Уже запущена — окно показать (или снять защиту) без запроса прав.
        let cmd = if args.iter().any(|a| a == "--unblock") { "unblock" } else { "show" };
        if let Ok(mut p) = std::fs::OpenOptions::new().read(true).write(true).open(winsys::PIPE) {
            use std::io::Write;
            let _ = writeln!(p, "{}", serde_json::json!({ "cmd": cmd }));
            return;
        }
        // Права нужны для перехвата и защиты: попросить у Windows и перезапуститься (отказ — просто выход).
        let mut again = args.clone();
        again.push("--elevated".into());
        let _ = winsys::relaunch_elevated(&again);
        return;
    }
    if args.iter().any(|a| a == "--unblock") {
        unblock();
        return;
    }
    let tray_only = std::env::args().any(|a| a == "--tray");
    OFFSCREEN.set(std::env::args().any(|a| a == "--offscreen")).ok();
    let updated = std::env::args().any(|a| a == "--updated");
    if !single_instance_wait(if updated { Duration::from_secs(30) } else { Duration::ZERO }) {
        // Уже запущено — показать окно первого экземпляра.
        if let Ok(mut p) = std::fs::OpenOptions::new().read(true).write(true).open(winsys::PIPE) {
            use std::io::Write;
            let _ = writeln!(p, "{}", serde_json::json!({ "cmd": "show" }));
        }
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        selfupdate::cleanup(&exe);
        EXE.set(exe).ok();
    }
    engine::init(App::load(), on_note);

    // Канал второго запуска и консоли: показать окно, команды `shuntway-cli`.
    let pipe = winsys::serve_pipe(on_request);
    if let Err(e) = pipe {
        app().log.push(tf!("failed to open second-instance pipe: {e}", "канал второго запуска не открылся: {e}"));
    }

    engine::startup();

    // Трей: события будят приложение сами — без опроса.
    tray_icon::TrayIconEvent::set_event_handler(Some(|ev| {
        let _ = slint::invoke_from_event_loop(move || on_tray_event(ev));
    }));
    tray_icon::menu::MenuEvent::set_event_handler(Some(|ev: tray_icon::menu::MenuEvent| {
        let _ = slint::invoke_from_event_loop(move || on_menu_event(ev.id.0.as_str()));
    }));
    let tray = tray_icon::TrayIconBuilder::new().with_icon(tray_icon_image("off")).with_tooltip("Shuntway").with_menu_on_left_click(false).build();
    match tray {
        Ok(t) => TRAY.with(|x| *x.borrow_mut() = Some(t)),
        Err(e) => app().log.push(tf!("failed to create tray icon: {e}", "значок в трее не создан: {e}")),
    }
    refresh();

    if !tray_only {
        show_window();
    }
    if let Some(e) = INSTALL_ERROR.with(|x| x.borrow_mut().take()) {
        app().log.push(tf!("not installed to Program Files: {e}", "не установилась в Program Files: {e}"));
    }
    // Только что установлена из скачанного файла: автозапуск и «Ярлыки с прокси» — на установленную копию;
    // затем предложить удалить исходный файл (при старте в трее — при первом открытии окна).
    if let Some(src) = std::env::args().find_map(|a| a.strip_prefix("--installed-from=").map(std::path::PathBuf::from)) {
        if app().s.start.autostart {
            act(|a| a.set_autostart(true).map(|_| String::new()));
        }
        app().retarget_shortcuts(&src);
        let dir = winsys::install_dir().map(|d| d.display().to_string()).unwrap_or_default();
        app().log.push(tf!("installed to {dir}", "установлена в {dir}"));
        if WIN.with(|w| w.borrow().is_some()) {
            open_delete_source(src);
        } else {
            PENDING_DELETE_SOURCE.with(|p| *p.borrow_mut() = Some(src));
        }
    }
    // Служебное: `--shot=путь.bmp [--page=N] [--settings-page=N] [--dialog=N]` — снимок окна для проверки вида.
    if let Some(path) = std::env::args().find_map(|a| a.strip_prefix("--shot=").map(String::from)) {
        let num = |k: &str| std::env::args().find_map(|a| a.strip_prefix(k).and_then(|n| n.parse::<i32>().ok()));
        with_win(|w| {
            if let Some(n) = num("--page=") {
                w.set_page(n);
            }
            if let Some(n) = num("--settings-page=") {
                w.set_settings_page(n);
            }
            if let Some(n) = num("--dialog=") {
                w.set_dialog(n);
            }
        });
        refresh();
        slint::Timer::single_shot(Duration::from_millis(1500), move || with_win(|w| save_snapshot(w, &path)));
    }
    if let Err(e) = slint::run_event_loop_until_quit() {
        app().log.push(tf!("event loop: {e}", "цикл событий: {e}"));
    }
    WIN.with(|w| w.borrow_mut().take());
    TRAY.with(|t| t.borrow_mut().take());
    app().core.stop();
}

/// `shuntway.exe --unblock`: запасной выход — снять защиту от утечек, даже если окно не открывается.
#[cfg(windows)]
fn unblock() {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK};
    shuntway::i18n::set(App::saved_language());
    let r = shuntway::firewall::disable();
    if r.is_ok() {
        // Работает ли приложение: да — пусть сверится само; нет — поправить файл настроек.
        match std::fs::OpenOptions::new().read(true).write(true).open(winsys::PIPE) {
            Ok(mut p) => {
                use std::io::Write;
                let _ = writeln!(p, "{}", serde_json::json!({ "cmd": "unblock" }));
            }
            Err(_) => App::load().sync_firewall(),
        }
    }
    let (text, icon) = match &r {
        Ok(()) => (t!("Permanent leak protection disabled: internet is now direct.", "Постоянная защита от утечек снята: интернет работает напрямую.").to_string(), MB_ICONINFORMATION),
        Err(e) => (tf!("Failed to disable permanent protection: {e}", "Не удалось снять постоянную защиту: {e}"), MB_ICONERROR),
    };
    let t: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let c: Vec<u16> = "Shuntway".encode_utf16().chain([0]).collect();
    unsafe { MessageBoxW(None, PCWSTR(t.as_ptr()), PCWSTR(c.as_ptr()), MB_OK | icon) };
}

/// Снимок окна в BMP (32 бит) — только для проверки вида (`--shot=`).
fn save_snapshot(w: &AppWindow, path: &str) {
    let Ok(buf) = w.window().take_snapshot() else { return };
    let (wd, ht) = (buf.width(), buf.height());
    let mut out = Vec::with_capacity(54 + (wd * ht * 4) as usize);
    let size = 54 + wd * ht * 4;
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(wd as i32).to_le_bytes());
    out.extend_from_slice(&(-(ht as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&[0u8; 24]);
    for p in buf.as_slice() {
        out.extend_from_slice(&[p.b, p.g, p.r, 255]);
    }
    let _ = std::fs::write(path, out);
}

/// Тестовый режим: событие в окно (координаты — физические пиксели снимка).
fn test_event(w: &AppWindow, r: &serde_json::Value) {
    use slint::platform::{Key, PointerEventButton, WindowEvent};
    let sf = w.window().scale_factor();
    let pos = slint::LogicalPosition::new(r["x"].as_f64().unwrap_or(0.0) as f32 / sf, r["y"].as_f64().unwrap_or(0.0) as f32 / sf);
    let button = if r["button"] == "right" { PointerEventButton::Right } else { PointerEventButton::Left };
    let win = w.window();
    match r["kind"].as_str().unwrap_or("") {
        "move" => win.dispatch_event(WindowEvent::PointerMoved { position: pos }),
        "down" => win.dispatch_event(WindowEvent::PointerPressed { position: pos, button }),
        "up" => win.dispatch_event(WindowEvent::PointerReleased { position: pos, button }),
        "wheel" => win.dispatch_event(WindowEvent::PointerScrolled { position: pos, delta_x: 0.0, delta_y: r["dy"].as_f64().unwrap_or(0.0) as f32 }),
        "text" => {
            for ch in r["text"].as_str().unwrap_or("").chars() {
                let t: SharedString = ch.to_string().into();
                win.dispatch_event(WindowEvent::KeyPressed { text: t.clone() });
                win.dispatch_event(WindowEvent::KeyReleased { text: t });
            }
        }
        "key" => {
            let k: SharedString = match r["key"].as_str().unwrap_or("") {
                "esc" => Key::Escape.into(),
                "enter" => Key::Return.into(),
                "tab" => Key::Tab.into(),
                "del" => Key::Delete.into(),
                "back" => Key::Backspace.into(),
                "down" => Key::DownArrow.into(),
                "up" => Key::UpArrow.into(),
                _ => return,
            };
            win.dispatch_event(WindowEvent::KeyPressed { text: k.clone() });
            win.dispatch_event(WindowEvent::KeyReleased { text: k });
        }
        // Нажать / отпустить одну клавишу (для сочетаний: «ctrl» — Control, иначе — текст клавиши, например «м»).
        "press" | "release" => {
            let k: SharedString = match r["key"].as_str().unwrap_or("") {
                "ctrl" => Key::Control.into(),
                "esc" => Key::Escape.into(),
                t => t.into(),
            };
            if r["kind"] == "press" {
                win.dispatch_event(WindowEvent::KeyPressed { text: k });
            } else {
                win.dispatch_event(WindowEvent::KeyReleased { text: k });
            }
        }
        "paste-tab" => {
            if w.get_dialog() != 1 {
                w.invoke_open_paste();
            }
            w.set_paste_tab(r["tab"].as_i64().unwrap_or(2) as i32);
        }
        "sub-settings" => {
            let gid = r["group"].as_str().map(String::from).or_else(current_group_id);
            if let Some(id) = gid {
                open_sub_settings_by_group(&id);
            }
        }
        "group-settings" => {
            let gid = r["group"]
                .as_str()
                .map(String::from)
                .or_else(|| r["index"].as_i64().and_then(|i| app().s.groups.get(i as usize).map(|g| g.id.clone())))
                .or_else(current_group_id);
            if let Some(id) = gid {
                open_group_settings(&id);
            }
        }
        "select-group" => {
            let i = r["index"].as_i64().unwrap_or(0) as usize;
            if let Some(id) = app().s.groups.get(i).map(|g| g.id.clone()) {
                w.set_current_sub_id(ss(""));
                w.set_current_group_id(ss(&id));
                w.invoke_select_group_id(ss(&id));
            }
        }
        "set-mode" => w.invoke_set_mode(r["index"].as_i64().unwrap_or(0) as i32),
        "ma-type" => w.set_ma_type(r["index"].as_i64().unwrap_or(0) as i32),
        "select-proxy" => {
            let id: SharedString = r["id"].as_str().unwrap_or("").into();
            w.set_selected_proxy(id.clone());
            w.invoke_select_proxy(id);
        }
        "select-sub" => {
            if let Some(id) = r["id"].as_str() {
                w.set_current_sub_id(ss(id));
                w.set_current_group_id(ss(""));
                w.invoke_select_sub(ss(id));
            }
        }
        // «Пересоздать ярлык» у программы — для живой проверки ярлыка.
        "program-shortcut" => w.invoke_program_shortcut(r["index"].as_i64().unwrap_or(0) as i32),
        // Страница окна (0 Выходы, 1 Программы, 2 Сайты, 3 Настройки) и раздел настроек — для снимков.
        "page" => {
            w.set_page(r["index"].as_i64().unwrap_or(0) as i32);
            w.set_settings_page(r["sub"].as_i64().unwrap_or(0) as i32);
        }
        _ => {}
    }
}
