//! `shuntway-cli daemon` (Linux): Shuntway без окна — сервер. Тот же движок, что у окна (`engine`): запуск Xray,
//! подписки, «Авто», проверка обновлений; команды — через сокет (`control`). Обычно запускается службой systemd от
//! root (`res/linux/shuntway.service`): настройки — `/etc/shuntway`, Xray — `/var/lib/shuntway`, сокет —
//! `/run/shuntway/shuntway.sock` (только root). Сообщения — в вывод ошибок (их собирает журнал systemd).
//! SIGTERM / SIGINT — остановить Xray и выйти.

use shuntway::app::App;
use shuntway::engine::{self, app, Note};
use shuntway::{sys, t, tf};
use std::process::ExitCode;

fn on_note(n: Note) {
    match n {
        Note::Message(m, bad) => eprintln!("{}{}", if bad { "! " } else { "" }, shuntway::control::cli_hints(&m)),
        Note::UpdatesFound => eprintln!("{}", t!("Xray update available: shuntway-cli update", "есть обновление Xray: shuntway-cli update")),
        Note::Changed | Note::Progress => {}
    }
}

pub fn run() -> ExitCode {
    shuntway::i18n::set(App::saved_language());
    if !sys::single_instance() {
        eprintln!("{}", t!("Shuntway is already running", "Shuntway уже запущена"));
        return ExitCode::FAILURE;
    }
    // Сигналы остановки ждёт только главный поток (`sigwait`): заблокировать их до запуска остальных потоков —
    // те унаследуют маску.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    // Новый сервер: «при запуске — сразу включаться» (нажать «Включить» на сервере некому; поменять —
    // `shuntway-cli startup wait`).
    let first = !shuntway::paths::settings_file().exists();
    let mut a = App::load();
    if first {
        a.s.start.on_start = shuntway::model::OnStart::Enable;
        a.s.enabled = true;
        if let Err(e) = a.save() {
            eprintln!("{e}");
        }
    }
    engine::init(a, on_note);
    let served = sys::serve(|req| {
        if req["cmd"] == "cli" {
            let args: Vec<String> = req["args"].as_array().map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
            return shuntway::control::handle(&args);
        }
        serde_json::json!({ "ok": false, "text": t!("unknown request", "неизвестный запрос") })
    });
    if let Err(e) = served {
        eprintln!("{}", tf!("command socket did not open: {e}", "сокет команд не открылся: {e}"));
        return ExitCode::FAILURE;
    }
    eprintln!(
        "{}",
        tf!(
            "Shuntway {} started (settings: {})",
            "Shuntway {} запущена (настройки: {})",
            shuntway::selfupdate::VERSION,
            shuntway::paths::settings_file().display()
        )
    );
    engine::startup();
    let mut sig: libc::c_int = 0;
    unsafe { libc::sigwait(&set, &mut sig) };
    app().core.stop();
    eprintln!("{}", t!("Shuntway stopped", "Shuntway остановлена"));
    ExitCode::SUCCESS
}
