//! Окно в Linux: то, что в Windows делают функции `main.rs` под `#[cfg(windows)]`, — здесь, с теми же именами.
//! Трей — StatusNotifierItem по D-Bus (`ksni`: KDE, Cinnamon, XFCE, MATE, GNOME с расширением AppIndicator — в Ubuntu
//! оно из коробки), выбор файла — портал рабочего стола (`rfd`), буфер обмена — Wayland и X11 (`arboard`), один
//! экземпляр и канал команд — `linuxsys` (flock, сокет).

use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

// ── Ссылки и папки

/// Открыть ссылку или папку программой рабочего стола по умолчанию.
/// Запускается в своей группе процессов (не в группе Shuntway): иначе защита от утечек пропускала бы, например,
/// браузер мимо VPN.
fn spawn_external(target: &str) -> std::io::Result<()> {
    let mut cmd = match sys::find_tool("systemd-run").filter(|_| sys::own_cgroup().is_some()) {
        Some(run) => {
            let mut c = std::process::Command::new(run);
            c.args(["--user", "--scope", "--quiet", "--collect", "xdg-open", target]);
            c
        }
        None => {
            let mut c = std::process::Command::new("xdg-open");
            c.arg(target);
            c
        }
    };
    let mut c = cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn()?;
    // Дождаться в фоне: иначе останется процесс-зомби.
    std::thread::spawn(move || {
        let _ = c.wait();
    });
    Ok(())
}

/// Ссылка — в браузере по умолчанию.
pub fn open_in_browser(url: &str) {
    if let Err(e) = spawn_external(url) {
        show_message(tf!("Failed to open the browser: {e}", "Не открылся браузер: {e}"), true);
    }
}

/// Папка — в файловом менеджере.
pub fn open_external(target: &str) {
    if let Err(e) = spawn_external(target) {
        show_message(tf!("Failed to open: {e}", "Не открылось: {e}"), true);
    }
}

/// Смещение местного времени от UTC, секунд.
pub fn local_offset_secs() -> i64 {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return 0;
        }
        tm.tm_gmtoff
    }
}

// ── Трей

enum Item {
    Normal(String, String),
    Check(String, String, bool),
    Separator,
}

struct Sni {
    state: &'static str,
    tip: String,
    items: Vec<Item>,
    /// Есть ли у рабочего стола трей (StatusNotifierWatcher). В чистом GNOME — нет, пока не поставят расширение
    /// AppIndicator; появится — значок покажется сам.
    online: Arc<AtomicBool>,
}

fn rgba(state: &str) -> &'static [u8] {
    match state {
        "ok" => include_bytes!("../res/tray-ok.rgba"),
        "bad" => include_bytes!("../res/tray-bad.rgba"),
        _ => include_bytes!("../res/tray-off.rgba"),
    }
}

fn menu_event(id: &str) {
    let id = id.to_string();
    let _ = slint::invoke_from_event_loop(move || on_menu_event(&id));
}

impl ksni::Tray for Sni {
    fn id(&self) -> String {
        "shuntway".into()
    }

    fn title(&self) -> String {
        "Shuntway".into()
    }

    /// Клик по значку — окно.
    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = slint::invoke_from_event_loop(show_window);
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // RGBA → ARGB (порядок байтов сети), как требует StatusNotifierItem.
        let data = rgba(self.state).as_chunks::<4>().0.iter().flat_map(|&[r, g, b, a]| [a, r, g, b]).collect();
        vec![ksni::Icon { width: 32, height: 32, data }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip { title: "Shuntway".into(), description: self.tip.clone(), ..Default::default() }
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{CheckmarkItem, StandardItem};
        self.items
            .iter()
            .map(|it| match it {
                Item::Normal(id, label) => {
                    let id = id.clone();
                    StandardItem { label: label.clone(), activate: Box::new(move |_: &mut Sni| menu_event(&id)), ..Default::default() }.into()
                }
                Item::Check(id, label, checked) => {
                    let id = id.clone();
                    CheckmarkItem { label: label.clone(), checked: *checked, activate: Box::new(move |_: &mut Sni| menu_event(&id)), ..Default::default() }.into()
                }
                Item::Separator => ksni::MenuItem::Separator,
            })
            .collect()
    }

    fn watcher_online(&self) {
        self.online.store(true, Ordering::Relaxed);
    }

    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.online.store(false, Ordering::Relaxed);
        // Работать дальше: трей может появиться позже (перезапуск панели, включили расширение).
        true
    }
}

thread_local! {
    static TRAY: RefCell<Option<ksni::blocking::Handle<Sni>>> = const { RefCell::new(None) };
}
static TRAY_ONLINE: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

/// Значок в трее. Трея у рабочего стола сейчас нет — ksni подождёт, пока он появится.
fn create_tray() -> Result<(), String> {
    use ksni::blocking::TrayMethods;
    let online = Arc::new(AtomicBool::new(true));
    TRAY_ONLINE.set(online.clone()).ok();
    let sni = Sni { state: "off", tip: "Shuntway".into(), items: Vec::new(), online };
    let handle = sni.assume_sni_available(true).spawn().map_err(|e| e.to_string())?;
    TRAY.with(|t| *t.borrow_mut() = Some(handle));
    Ok(())
}

/// Есть ли трей у рабочего стола. Нет — закрытое окно некуда спрятать: оно сворачивается.
pub fn tray_available() -> bool {
    TRAY.with(|t| t.borrow().is_some()) && TRAY_ONLINE.get().is_some_and(|o| o.load(Ordering::Relaxed))
}

/// Значок, подсказка и меню трея — как в Windows (`update_tray` в `main.rs`).
pub fn update_tray(a: &App) {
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
    let status = match (&a.failure, a.s.enabled) {
        (_, false) => t!("Off", "Выключено").to_string(),
        (Some(e), true) => tf!("error: {e}", "ошибка: {e}"),
        (None, true) => a.s.mode.title().to_string(),
    };
    let status = if a.s.firewall { tf!("permanent protection · {status}", "постоянная защита · {status}") } else { status };
    let status = if upd { tf!("{status} · update available", "{status} · есть обновление") } else { status };
    let mut items = vec![Item::Normal("open".into(), t!("Open", "Открыть").into()), Item::Separator];
    if a.s.enabled && a.failure.is_some() {
        items.push(Item::Normal("retry".into(), t!("Start again (Xray error)", "Запустить снова (ошибка Xray)").into()));
    }
    items.push(Item::Check("toggle".into(), t!("On", "Включено").into(), a.s.enabled));
    items.push(Item::Separator);
    for (i, mode) in Mode::ALL.iter().enumerate() {
        items.push(Item::Check(format!("mode:{i}"), mode.title().into(), a.s.mode == *mode));
    }
    let autos = tray_autos(a);
    if !autos.is_empty() {
        items.push(Item::Separator);
        items.extend(autos.into_iter().map(|(id, label)| Item::Normal(id, label)));
    }
    items.push(Item::Separator);
    items.push(Item::Normal("quit".into(), t!("Quit", "Выход").into()));
    TRAY.with(|t| {
        if let Some(h) = t.borrow().as_ref() {
            h.update(move |s| {
                s.state = state;
                s.tip = status;
                s.items = items;
            });
        }
    });
}

// ── Файлы и буфер обмена

/// Диалог «Открыть» / «Сохранить» рабочего стола (портал: GNOME, KDE, Cinnamon…). `filter` — как в Windows:
/// пары «название\0*.расширение\0», в конце `\0`.
pub fn file_dialog(save: bool, filter: &str, title: &str, default_name: &str) -> Option<String> {
    let mut d = rfd::FileDialog::new().set_title(title);
    // Начинать с домашней папки, а не с папки, откуда запущена программа (у AppImage — случайная).
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        d = d.set_directory(home);
    }
    let parts: Vec<&str> = filter.split('\0').filter(|s| !s.is_empty()).collect();
    for pair in parts.chunks(2) {
        if let [name, pattern] = pair {
            let exts: Vec<&str> = pattern.split(';').filter_map(|p| p.trim().strip_prefix("*.")).collect();
            if !exts.is_empty() {
                d = d.add_filter(*name, &exts);
            }
        }
    }
    if !default_name.is_empty() {
        d = d.set_file_name(default_name);
    }
    let picked = if save { d.save_file() } else { d.pick_file() };
    picked.map(|p| p.to_string_lossy().to_string())
}

/// Выбор программы: в Linux у программ нет расширения — любой файл.
pub fn browse_exe() -> Option<String> {
    file_dialog(false, "", t!("Select app", "Выберите программу"), "")
}

/// Текст в буфер обмена. В X11 текст отдаёт тот, кто его скопировал, — объект буфера живёт до конца приложения.
pub fn set_clipboard(text: &str) -> Result<(), String> {
    static CLIP: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);
    let mut c = CLIP.lock().unwrap_or_else(|e| e.into_inner());
    if c.is_none() {
        *c = Some(arboard::Clipboard::new().map_err(|e| tf!("clipboard: {e}", "буфер обмена: {e}"))?);
    }
    c.as_mut().map(|c| c.set_text(text)).unwrap_or(Ok(())).map_err(|e| tf!("clipboard: {e}", "буфер обмена: {e}"))
}

// ── Окно

/// Корень программы из сегментов пути (выбор программы): `/opt/app`.
pub fn root_from(p: &Picker) -> String {
    if p.root_len == 0 {
        return String::new();
    }
    format!("/{}", p.path_segments[..p.root_len].join("/"))
}

/// Латинская буква клавиши, которая в русской (украинской, белорусской) раскладке печатает `text`: Slint узнаёт
/// Ctrl+V и прочие сочетания только по латинской букве. Раскладку ЙЦУКЕН знаем таблицей: спросить её у
/// рабочего стола Linux (X11, Wayland) единым способом нельзя. Латиница и не буквы — None: их Slint понимает сам.
pub fn latin_key(text: &str) -> Option<char> {
    let mut chars = text.chars();
    let c = chars.next()?.to_lowercase().next()?;
    if chars.next().is_some() {
        return None;
    }
    const ROWS: [(&str, &str); 3] = [("йцукенгшщзхъ", "qwertyuiop[]"), ("фывапролджэ", "asdfghjkl;'"), ("ячсмитьбю", "zxcvbnm,.")]; // i18n: keep
    for (ru, lat) in ROWS {
        if let Some(i) = ru.chars().position(|x| x == c) {
            return lat.chars().nth(i).filter(|l| l.is_ascii_alphabetic());
        }
    }
    // Украинская «і» и белорусская «ў» — на местах русских «ы» и «щ».
    match c {
        'і' => Some('s'),
        'ў' => Some('o'),
        _ => None,
    }
}

/// Окно — вперёд: развернуть, если свёрнуто. Поднять поверх других в Wayland может только сам рабочий стол.
pub fn bring_to_front() {
    with_win(|w| w.window().set_minimized(false));
}

/// Заголовок окна в Linux рисует рабочий стол по своей теме — менять нечего.
pub fn dark_title_bar() {}

/// Первый экземпляр (блокировка файла, снимается сама при завершении).
pub fn single_instance() -> bool {
    sys::single_instance()
}

/// Отправить запрос запущенной Shuntway (показать окно, снять защиту). Нет её — false.
fn send(req: serde_json::Value) -> bool {
    use std::io::Write;
    match sys::connect() {
        Ok(mut s) => writeln!(s, "{req}").is_ok(),
        Err(_) => false,
    }
}

/// `shuntway --unblock`: снять постоянную защиту, даже если окно не открывается.
fn unblock() {
    shuntway::i18n::set(App::saved_language());
    if send(serde_json::json!({ "cmd": "unblock" })) {
        println!("{}", t!("Shuntway is running: it removes permanent protection itself.", "Shuntway запущена: постоянную защиту она снимет сама."));
        return;
    }
    match shuntway::firewall::disable() {
        Ok(()) => {
            App::load().sync_firewall();
            println!("{}", t!("Permanent leak protection removed: internet is now direct.", "Постоянная защита от утечек снята: интернет работает напрямую."));
        }
        Err(e) => eprintln!("{}", tf!("Failed to remove permanent protection: {e}", "Не удалось снять постоянную защиту: {e}")),
    }
}

pub fn linux_main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Своя группа процессов — для защиты от утечек (`sys::run_in_own_scope`).
    sys::run_in_own_scope(&args);
    if args.iter().any(|a| a == "--unblock") {
        unblock();
        return;
    }
    // Убрать системный помощник (с ним перехват не спрашивает пароль).
    if args.iter().any(|a| a == "--remove-helper") {
        shuntway::i18n::set(App::saved_language());
        match shuntway::helper::remove() {
            Ok(m) => println!("{m}"),
            Err(e) => eprintln!("{e}"),
        }
        return;
    }
    let tray_only = args.iter().any(|a| a == "--tray");
    OFFSCREEN.set(args.iter().any(|a| a == "--offscreen")).ok();
    let updated = args.iter().any(|a| a == "--updated");
    if !single_instance_wait(if updated { Duration::from_secs(30) } else { Duration::ZERO }) {
        // Уже запущена — показать окно первого экземпляра.
        send(serde_json::json!({ "cmd": "show" }));
        return;
    }
    // Свой файл: у AppImage — сам AppImage (`$APPIMAGE`), а не временная папка внутри него: его обновляют и
    // перезапускают.
    if let Some(exe) = std::env::var_os("APPIMAGE").filter(|p| !p.is_empty()).map(std::path::PathBuf::from).or_else(|| std::env::current_exe().ok()) {
        // Остаток прошлого обновления (`.old` / `.new` рядом) — убрать.
        shuntway::selfupdate::cleanup(&exe);
        EXE.set(exe).ok();
    }
    engine::init(App::load(), on_note);
    // AppImage перенесли в другое место — автозапуск указывает на прежнее: поправить.
    match sys::autostart_fix() {
        Ok(true) => app().log.push(t!("autostart: path updated to where Shuntway is now", "автозапуск: путь поправлен на нынешнее место Shuntway")),
        Ok(false) => {}
        Err(e) => app().log.push(tf!("autostart: {e}", "автозапуск: {e}")),
    }
    // Значок окна и ярлык в меню приложений (для AppImage).
    if let Err(e) = sys::desktop_entry_sync(include_bytes!("../res/linux/shuntway.png")) {
        app().log.push(tf!("app menu shortcut: {e}", "ярлык в меню приложений: {e}"));
    }
    if let Err(e) = sys::serve(on_request) {
        app().log.push(tf!("failed to open the command socket: {e}", "сокет команд не открылся: {e}"));
    }
    engine::startup();
    if let Err(e) = create_tray() {
        app().log.push(tf!("failed to create tray icon: {e}", "значок в трее не создан: {e}"));
    }
    refresh();
    // В трей — только если он есть; нет — окно свёрнутым (иначе его не открыть).
    if !tray_only || !tray_available() {
        show_window();
        if tray_only {
            with_win(|w| w.window().set_minimized(true));
        }
    }
    // Служебное: `--shot=путь.bmp [--page=N] [--settings-page=N] [--dialog=N]` — снимок окна для проверки вида.
    if let Some(path) = args.iter().find_map(|a| a.strip_prefix("--shot=").map(String::from)) {
        let num = |k: &str| args.iter().find_map(|a| a.strip_prefix(k).and_then(|n| n.parse::<i32>().ok()));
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
