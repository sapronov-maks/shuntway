//! Запущенные программы Linux (`/proc`), корень программы и группировка дерева процессов — для окна выбора программ.
//! То же, что `procs.rs` у Windows, на путях Linux: программа со своей папкой (`/opt/google/chrome`,
//! `/usr/lib/firefox`, snap) ловится по папке, файл в общей папке (`/usr/bin/telegram-desktop`) — по файлу, AppImage и
//! flatpak (путь каждый раз другой или у всех одинаковый) — по имени файла.

use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
}

#[derive(Clone, Debug)]
pub struct Group {
    pub name: String,
    /// Папка программы; пусто — программа без своей папки (ловится по файлу).
    pub root: String,
    pub main_exe: String,
    pub files: Vec<GroupFile>,
    pub count: usize,
}

#[derive(Clone, Debug)]
pub struct GroupFile {
    pub exe: String,
    pub outside_root: bool,
    pub shared: bool,
}

/// Процессы, чей файл виден (свои; чужие — только у root).
pub fn snapshot() -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir("/proc") else { return Vec::new() };
    dir.flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            let exe = std::fs::read_link(e.path().join("exe")).ok()?.to_string_lossy().trim_end_matches(" (deleted)").to_string();
            let stat = std::fs::read_to_string(e.path().join("stat")).ok()?;
            Some(Proc { pid, ppid: stat_ppid(&stat)?, exe })
        })
        .collect()
}

/// Родитель из `/proc/<pid>/stat`: поле после `(имя)`, а имя может содержать скобки и пробелы.
fn stat_ppid(stat: &str) -> Option<u32> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// Путь, по которому программу не узнать: AppImage (`/tmp/.mount_<случайное>/…` — меняется при каждом запуске),
/// flatpak (`/app/…` — у всех программ flatpak одинаковый). Такие ловятся по имени файла.
pub fn unstable_path(exe: &str) -> bool {
    let e = exe.trim();
    e.starts_with("/tmp/.mount_") || e.starts_with("/app/")
}

/// Корень программы: от папки файла вверх мимо служебных папок (`bin`, версии), но не до общих (`/usr/bin`,
/// `/opt`, `~/.local/share`). Пусто — своей папки нет.
pub fn program_root(exe: &str) -> String {
    let e = exe.trim();
    let Some((dir, _file)) = e.rsplit_once('/') else { return String::new() };
    if unstable_path(e) {
        return String::new();
    }
    let comps: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    // snap: /snap/<имя>/<ревизия>/… — ревизия меняется при обновлении, корень — сама программа.
    if comps.first() == Some(&"snap") && comps.len() >= 2 {
        return format!("/snap/{}", comps[1]);
    }
    if is_container(&comps) {
        return String::new();
    }
    let mut len = comps.len();
    while len > 0 {
        if !is_service_dir(comps[len - 1]) || is_container(&comps[..len - 1]) {
            break;
        }
        len -= 1;
    }
    format!("/{}", comps[..len].join("/"))
}

/// Общие папки: в них лежат многие программы — выше них не поднимаемся, а файл прямо в них — программа без своей
/// папки.
fn is_container(comps: &[&str]) -> bool {
    match comps {
        [] => true,
        ["usr" | "bin" | "sbin" | "lib" | "lib32" | "lib64" | "opt" | "snap" | "home" | "root" | "tmp" | "var" | "srv" | "mnt" | "media"] => true,
        ["usr", "bin" | "sbin" | "lib" | "lib32" | "lib64" | "libexec" | "share" | "local" | "games"] => true,
        ["usr", "local", "bin" | "sbin" | "lib" | "lib64" | "libexec" | "share" | "games"] => true,
        ["var", "lib"] | ["var", "lib", "flatpak"] | ["home", _] => true,
        ["home", _, x] if matches!(*x, ".local" | ".config" | ".cache" | ".var" | "bin" | "Apps" | "apps" | "Applications" | "AppImages" | "tools" | "Downloads" | "Desktop" | "Documents" | "projects" | "dev" | "go" | ".cargo") => true,
        ["home", _, ".local", "bin" | "share" | "lib"] | ["home", _, ".cargo", "bin"] => true,
        _ => false,
    }
}

/// Общая папка (`/usr/bin`, `/opt`, `~/.local/bin`…): корнем программы её брать нельзя — поймались бы все программы в
/// ней.
pub fn shared_folder(path: &str) -> bool {
    let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    is_container(&comps)
}

fn is_service_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(lower.as_str(), "bin" | "resources" | "app" | "x64" | "x86" | "x86_64" | "current" | "lib" | "lib64" | "release") || is_version_dir(&lower)
}

fn is_version_dir(lower: &str) -> bool {
    let digits = |s: &str, need_dot: bool| !s.is_empty() && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) && (!need_dot || s.contains('.'));
    match lower.strip_prefix('v') {
        Some(rest) => digits(rest, false),
        None => digits(lower, true),
    }
}

/// Общий файл: оболочка, интерпретатор, обёртка запуска — через них идут многие программы.
pub fn is_shared_exe(exe: &str) -> bool {
    let name = exe.trim().rsplit('/').next().unwrap_or("");
    matches!(
        name,
        "sh" | "bash" | "dash" | "zsh" | "fish" | "node" | "java" | "perl" | "ruby" | "env" | "sudo" | "pkexec" | "flatpak" | "bwrap" | "xdg-open"
            | "wine" | "wine64" | "wineserver" | "wine-preloader" | "wine64-preloader" | "proton" | "git" | "ssh" | "curl" | "wget"
            // Команды оболочки: сами в сеть не ходят, программами в списке быть не должны.
            | "cat" | "sleep" | "tail" | "head" | "less" | "more" | "grep" | "sed" | "awk" | "gawk" | "find" | "xargs" | "timeout"
            | "tee" | "sort" | "cut" | "tr" | "wc" | "ls" | "ps" | "top" | "htop" | "watch" | "stdbuf" | "nohup" | "setsid"
            | "cp" | "mv" | "rm" | "ln" | "mkdir" | "chmod" | "chown" | "tar" | "gzip" | "xz" | "zstd" | "date" | "echo" | "true"
            | "false" | "test" | "readlink" | "dirname" | "basename" | "stat" | "du" | "df" | "uniq" | "diff" | "patch"
    ) || name.starts_with("python")
        || name.starts_with("electron")
}

/// Файл в системной папке (пакеты дистрибутива): библиотеки и их помощники (`/usr/lib/webkitgtk-6.0/…`,
/// `/usr/libexec/…`), общие команды (`/usr/bin/…`). Для программы, которая сама там лежит, это её файл; для запущенного
/// ею — общий: тот же файл запускают и другие программы.
fn in_system_dir(exe: &str) -> bool {
    let e = exe.trim();
    ["/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libexec/", "/usr/bin/", "/usr/sbin/", "/usr/share/", "/lib/", "/lib32/", "/lib64/", "/bin/", "/sbin/"]
        .iter()
        .any(|p| e.starts_with(p))
}

/// Системные процессы (службы, сам рабочий стол, Shuntway и Xray) — в выборе программ не нужны.
fn is_system(exe: &str) -> bool {
    let e = exe.trim();
    if ["/usr/lib/systemd/", "/lib/systemd/", "/usr/libexec/", "/usr/lib/polkit", "/usr/lib/xdg-", "/usr/lib/at-spi", "/usr/lib/gvfs", "/usr/lib/kf5/", "/usr/lib/kf6/", "/usr/lib/x86_64-linux-gnu/libexec/"]
        .iter()
        .any(|p| e.starts_with(p))
    {
        return true;
    }
    let name = e.rsplit('/').next().unwrap_or("");
    matches!(
        name,
        "systemd" | "dbus-daemon" | "dbus-broker" | "dbus-broker-launch" | "pipewire" | "pipewire-pulse" | "wireplumber" | "pulseaudio"
            | "Xwayland" | "Xorg" | "kwin_wayland" | "kwin_wayland_wrapper" | "kwin_x11" | "plasmashell" | "ksmserver" | "kded5" | "kded6"
            | "kwalletd5" | "kwalletd6" | "kglobalaccel5" | "kglobalacceld" | "kactivitymanagerd" | "gnome-shell" | "gnome-session-binary"
            | "cinnamon" | "cinnamon-session" | "muffin" | "nemo-desktop" | "xfwm4" | "xfce4-panel" | "xfce4-session" | "xfdesktop" | "mate-panel"
            | "marco" | "nm-applet" | "gnome-keyring-daemon" | "ssh-agent" | "gpg-agent" | "agetty" | "login" | "sddm" | "gdm" | "lightdm"
            | "shuntway" | "shuntway-cli" | "xray"
    ) || ["gsd-", "csd-", "ibus", "fcitx", "baloo", "tracker", "evolution-", "xdg-", "gvfs", "at-spi", "polkit", "org_kde_powerdevil", "kdeconnect", "plasma-"]
        .iter()
        .any(|p| name.starts_with(p))
}

fn is_inside_root(exe: &str, root: &str) -> bool {
    !root.is_empty() && exe.trim().starts_with(&format!("{}/", root.trim_end_matches('/')))
}

fn file_name(exe: &str) -> String {
    exe.trim().rsplit('/').next().unwrap_or(exe).to_string()
}

/// Группы программ из снимка (чистая функция). Как у Windows: процесс — в программе родителя, если его файл
/// внутри её папки; иначе — своя программа (лаунчер и терминал не поглощают запущенное ими). Программа без своей
/// папки — группа по файлу. Системные и общие файлы своих групп не образуют; запущенное программой вне её папки
/// показывается и у неё (`outside_root`).
pub fn group(procs: &[Proc]) -> Vec<Group> {
    let mut by_pid: HashMap<u32, usize> = HashMap::with_capacity(procs.len());
    for (idx, p) in procs.iter().enumerate() {
        by_pid.entry(p.pid).or_insert(idx);
    }
    let parent_of = |i: usize| by_pid.get(&procs[i].ppid).copied().filter(|&j| j != i);
    // Ключ группы процесса: папка программы или (без папки) сам файл. None — своей группы нет.
    #[derive(Clone)]
    struct Key {
        root: String,
        exe: String,
    }
    let mut keys: Vec<Option<Key>> = vec![None; procs.len()];
    let mut done = vec![false; procs.len()];
    for start in 0..procs.len() {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur = Some(start);
        while let Some(i) = cur {
            if done[i] || !seen.insert(i) {
                break;
            }
            chain.push(i);
            cur = parent_of(i);
        }
        for &i in chain.iter().rev() {
            let p = &procs[i];
            keys[i] = if is_system(&p.exe) || is_shared_exe(&p.exe) {
                None
            } else {
                match parent_of(i).and_then(|j| if done[j] { keys[j].clone() } else { None }) {
                    Some(k) if is_inside_root(&p.exe, &k.root) || (k.root.is_empty() && k.exe == p.exe) => Some(k),
                    _ => Some(Key { root: program_root(&p.exe), exe: p.exe.clone() }),
                }
            };
            done[i] = true;
        }
    }
    let id = |k: &Key| if k.root.is_empty() { k.exe.clone() } else { k.root.clone() };

    struct Acc {
        group: Group,
        seen: HashSet<String>,
    }
    fn add(acc: &mut Acc, exe: &str) {
        acc.group.count += 1;
        if acc.seen.insert(exe.to_string()) {
            let outside = if acc.group.root.is_empty() { exe != acc.group.main_exe } else { !is_inside_root(exe, &acc.group.root) };
            // Запущенное программой из системной папки (`/usr/lib/webkitgtk-6.0/WebKitNetworkProcess`) — общее: тот же
            // файл запускают и другие программы.
            let shared = is_shared_exe(exe) || (outside && in_system_dir(exe));
            acc.group.files.push(GroupFile { exe: exe.to_string(), outside_root: outside, shared });
        }
    }
    let mut groups: HashMap<String, Acc> = HashMap::new();
    for (idx, p) in procs.iter().enumerate() {
        let Some(k) = &keys[idx] else { continue };
        let acc = groups.entry(id(k)).or_insert_with(|| Acc {
            group: Group {
                name: if k.root.is_empty() { file_name(&k.exe) } else { file_name(&k.root) },
                root: k.root.clone(),
                main_exe: p.exe.clone(),
                files: Vec::new(),
                count: 0,
            },
            seen: HashSet::new(),
        });
        add(acc, &p.exe);
    }
    for (idx, p) in procs.iter().enumerate() {
        let Some(pk) = parent_of(idx).and_then(|j| keys[j].clone()) else { continue };
        let same = keys[idx].as_ref().is_some_and(|k| id(k) == id(&pk));
        if !same && (keys[idx].is_some() || is_shared_exe(&p.exe)) {
            if let Some(acc) = groups.get_mut(&id(&pk)) {
                add(acc, &p.exe);
            }
        }
    }
    let mut out: Vec<Group> = groups.into_values().map(|a| a.group).collect();
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.root.cmp(&b.root)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots() {
        assert_eq!(program_root("/usr/lib/firefox/firefox"), "/usr/lib/firefox");
        assert_eq!(program_root("/opt/google/chrome/chrome"), "/opt/google/chrome");
        assert_eq!(program_root("/usr/share/code/code"), "/usr/share/code");
        assert_eq!(program_root("/usr/bin/telegram-desktop"), "", "файл в /usr/bin — без своей папки");
        assert_eq!(program_root("/snap/firefox/5361/usr/lib/firefox/firefox"), "/snap/firefox");
        assert_eq!(program_root("/tmp/.mount_TelegrXyZ/usr/bin/telegram"), "", "AppImage — путь каждый раз другой");
        assert_eq!(program_root("/home/u/Apps/Obsidian/bin/obsidian"), "/home/u/Apps/Obsidian", "служебная bin — вверх");
        assert_eq!(program_root("/home/u/Apps/tool"), "");
        assert_eq!(program_root("/opt/app/1.2.3/app"), "/opt/app");
        assert!(is_shared_exe("/usr/bin/python3.12") && is_shared_exe("/usr/bin/bash") && !is_shared_exe("/usr/bin/telegram-desktop"));
        assert!(is_system("/usr/lib/systemd/systemd-journald") && is_system("/usr/bin/kwin_wayland") && !is_system("/usr/bin/telegram-desktop"));
    }

    #[test]
    fn groups() {
        let p = |pid, ppid, exe: &str| Proc { pid, ppid, exe: exe.into() };
        let g = group(&[
            p(1, 0, "/usr/lib/systemd/systemd"),
            p(10, 1, "/usr/bin/telegram-desktop"),
            p(11, 10, "/usr/bin/telegram-desktop"),
            p(20, 1, "/usr/lib/firefox/firefox"),
            p(21, 20, "/usr/lib/firefox/firefox"),
            p(22, 20, "/usr/lib/firefox/crashhelper"),
            p(23, 20, "/usr/bin/bash"),
            p(30, 1, "/usr/bin/bash"),
        ]);
        let names: Vec<&str> = g.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["firefox", "telegram-desktop"], "systemd и bash — без своих групп");
        let tg = &g[1];
        assert_eq!((tg.root.as_str(), tg.main_exe.as_str(), tg.count, tg.files.len()), ("", "/usr/bin/telegram-desktop", 2, 1));
        assert!(!tg.files[0].outside_root, "сам файл программы — не «другой»");
        let ff = &g[0];
        assert_eq!((ff.root.as_str(), ff.count, ff.files.len()), ("/usr/lib/firefox", 4, 3));
        assert!(ff.files.iter().any(|f| f.exe == "/usr/bin/bash" && f.shared && f.outside_root), "bash, запущенный firefox, — у него");
    }

    #[test]
    fn stat_and_snapshot() {
        assert_eq!(stat_ppid("1234 (my (odd) app) S 77 1234 1234 0 -1"), Some(77));
        let me = std::process::id();
        assert!(snapshot().iter().any(|p| p.pid == me && !p.exe.is_empty()), "свой процесс виден");
    }

    #[test]
    fn system_helpers_are_shared() {
        // Telegram из /usr/bin запускает встроенный браузер WebKit из /usr/lib — его файл общий для всех программ на
        // WebKitGTK: «поймает и другие программы», а не «запущен программой».
        let p = |pid, ppid, exe: &str| Proc { pid, ppid, exe: exe.into() };
        let procs = vec![
            p(10, 1, "/usr/bin/Telegram"),
            p(11, 10, "/usr/bin/Telegram"),
            p(12, 11, "/usr/lib/webkitgtk-6.0/WebKitNetworkProcess"),
            p(13, 11, "/usr/bin/bwrap"),
            p(30, 1, "/usr/bin/cat"),
        ];
        let g = group(&procs);
        let tg = g.iter().find(|x| x.name == "Telegram").expect("Telegram");
        assert_eq!((tg.root.as_str(), tg.main_exe.as_str()), ("", "/usr/bin/Telegram"));
        let wk = tg.files.iter().find(|f| f.exe.ends_with("WebKitNetworkProcess")).expect("webkit");
        assert!(wk.outside_root && wk.shared, "WebKit из /usr/lib — общий");
        assert!(!g.iter().any(|x| x.name == "cat"), "cat — не программа");
        assert!(shared_folder("/usr/bin") && shared_folder("/opt") && !shared_folder("/opt/google/chrome"));
    }

}
