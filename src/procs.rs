//! Список запущенных процессов Windows, вычисление корня программы и группировка дерева процессов.

use std::collections::{HashMap, HashSet};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, POINT};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetAncestor, GetCursorPos, GetWindowThreadProcessId, WindowFromPoint, GA_ROOT,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub exe: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub root: String,
    pub main_exe: String,
    pub files: Vec<GroupFile>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupFile {
    pub exe: String,
    pub outside_root: bool,
    pub shared: bool,
}

/// Снимок запущенных процессов Windows (`pid`, `ppid`, полный путь `exe`).
/// Недоступные процессы (системные/защищённые) пропускаются.
pub fn snapshot() -> Vec<Proc> {
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return Vec::new();
        };
        let mut procs = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            let mut buf = vec![0u16; 4096];
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 {
                    if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            handle,
                            PROCESS_NAME_WIN32,
                            PWSTR(buf.as_mut_ptr()),
                            &mut len,
                        )
                        .is_ok()
                            && len > 0
                        {
                            let exe = String::from_utf16_lossy(&buf[..len as usize]);
                            if !exe.is_empty() {
                                procs.push(Proc {
                                    pid,
                                    ppid: entry.th32ParentProcessID,
                                    exe,
                                });
                            }
                        }
                        let _ = CloseHandle(handle);
                    }
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        procs
    }
}

/// PID процесса окна, находящегося сейчас под курсором мыши.
pub fn process_at_cursor() -> Option<u32> {
    unsafe {
        let mut pt = POINT::default();
        if GetCursorPos(&mut pt).is_err() {
            return None;
        }
        let hwnd = WindowFromPoint(pt);
        if hwnd.0.is_null() {
            return None;
        }
        let root = GetAncestor(hwnd, GA_ROOT);
        let target = if root.0.is_null() { hwnd } else { root };
        let mut pid = 0u32;
        let _ = GetWindowThreadProcessId(target, Some(&mut pid));
        if pid == 0 {
            None
        } else {
            Some(pid)
        }
    }
}

/// Корень программы по пути exe: поднимается от папки exe вверх мимо служебных папок,
/// но никогда не поднимается до системных/пользовательских контейнеров.
pub fn program_root(exe: &str) -> String {
    let norm = exe.trim().replace('/', "\\");
    let Some((dir_part, _file)) = norm.rsplit_once('\\') else {
        return String::new();
    };
    let (prefix, comps) = split_win_dir(dir_part);
    let mut len = comps.len();
    while len > 0 {
        let current = comps[len - 1];
        if !is_service_dir(current) {
            break;
        }
        let parent = &comps[..len - 1];
        if is_container(&prefix, parent) {
            break;
        }
        len -= 1;
    }
    join_win_dir(&prefix, &comps[..len])
}

/// Общий исполняемый файл (интерпретатор, оболочка, системный хост или файл внутри `C:\Windows\`).
pub fn is_shared_exe(exe: &str) -> bool {
    if is_in_windows(exe) {
        return true;
    }
    let name = exe
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "node.exe"
            | "python.exe"
            | "pythonw.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "conhost.exe"
            | "java.exe"
            | "javaw.exe"
            | "rundll32.exe"
            | "msedgewebview2.exe"
            | "dllhost.exe"
            | "svchost.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "git.exe"
            | "bash.exe"
            | "wsl.exe"
    )
}

/// Группирует снимок процессов по программам (чистая функция).
/// Процесс принадлежит программе родителя, если его exe внутри корня родителя (language_server внутри
/// Antigravity); иначе — своей (лаунчер и терминал не поглощают запущенные ими программы).
/// Процессы из `C:\Windows\` и общие файлы (`node.exe`…) своих групп не образуют.
/// Запущенное программой вне её корня (agy.exe, node.exe, игра из Steam) показывается и у родителя:
/// в `files` с `outside_root = true`.
pub fn group(procs: &[Proc]) -> Vec<Group> {
    let mut by_pid: HashMap<u32, usize> = HashMap::with_capacity(procs.len());
    for (idx, p) in procs.iter().enumerate() {
        by_pid.entry(p.pid).or_insert(idx);
    }
    let parent_of = |i: usize| by_pid.get(&procs[i].ppid).copied().filter(|&j| j != i);

    // Корень группы каждого процесса: идём от корней дерева вниз (без рекурсии — нет риска на циклах ppid).
    let mut roots: Vec<Option<String>> = vec![None; procs.len()];
    let mut done = vec![false; procs.len()];
    for start in 0..procs.len() {
        // Цепочка вверх до уже посчитанного или до вершины.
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
            roots[i] = if is_in_windows(&p.exe) || is_shared_exe(&p.exe) {
                None
            } else {
                match parent_of(i).and_then(|j| if done[j] { roots[j].clone() } else { None }) {
                    Some(pr) if is_inside_root(&p.exe, &pr) => Some(pr),
                    _ => Some(program_root(&p.exe)).filter(|r| !r.is_empty()),
                }
            };
            done[i] = true;
        }
    }

    struct Acc {
        name: String,
        root: String,
        main_exe: String,
        files: Vec<GroupFile>,
        seen_files: HashSet<String>,
        count: usize,
    }
    fn add(acc: &mut Acc, exe: &str) {
        acc.count += 1;
        if acc.seen_files.insert(exe.replace('/', "\\").to_ascii_lowercase()) {
            acc.files.push(GroupFile { exe: exe.to_string(), outside_root: !is_inside_root(exe, &acc.root), shared: is_shared_exe(exe) });
        }
    }

    let mut groups: HashMap<String, Acc> = HashMap::new();
    for (idx, p) in procs.iter().enumerate() {
        if let Some(root) = &roots[idx] {
            let acc = groups.entry(root.to_ascii_lowercase()).or_insert_with(|| Acc {
                name: folder_name(root),
                root: root.clone(),
                main_exe: p.exe.clone(),
                files: Vec::new(),
                seen_files: HashSet::new(),
                count: 0,
            });
            add(acc, &p.exe);
        }
    }
    for (idx, p) in procs.iter().enumerate() {
        let Some(pr) = parent_of(idx).and_then(|j| roots[j].clone()) else { continue };
        let same = roots[idx].as_deref().map(|r| r.eq_ignore_ascii_case(&pr)).unwrap_or(false);
        let attach = !same && (roots[idx].is_some() || is_shared_exe(&p.exe));
        if attach {
            if let Some(acc) = groups.get_mut(&pr.to_ascii_lowercase()) {
                add(acc, &p.exe);
            }
        }
    }

    let mut out: Vec<Group> = groups
        .into_values()
        .map(|a| Group { name: a.name, root: a.root, main_exe: a.main_exe, files: a.files, count: a.count })
        .collect();
    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.root.cmp(&b.root)));
    out
}
fn is_in_windows(exe: &str) -> bool {
    let norm = exe.trim().replace('/', "\\").to_ascii_lowercase();
    let bytes = norm.as_bytes();
    bytes.len() >= 11 && bytes[0].is_ascii_alphabetic() && norm[1..].starts_with(":\\windows\\")
}

fn is_inside_root(exe: &str, root: &str) -> bool {
    let exe_norm = exe.trim().replace('/', "\\").to_ascii_lowercase();
    let root_norm = root.trim().replace('/', "\\").to_ascii_lowercase();
    if root_norm.ends_with('\\') {
        exe_norm.starts_with(&root_norm)
    } else {
        exe_norm.starts_with(&format!("{root_norm}\\"))
    }
}

fn folder_name(root: &str) -> String {
    let trimmed = root.trim_end_matches(['\\', '/']);
    let name = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    if name.is_empty() || (name.len() == 2 && name.ends_with(':')) {
        root.to_string()
    } else {
        name.to_string()
    }
}

fn split_win_dir(dir: &str) -> (String, Vec<&str>) {
    if let Some(rest) = dir.strip_prefix("\\\\") {
        let mut parts = rest.split('\\').filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            return (format!("\\\\{server}\\{share}"), parts.collect());
        }
        return ("\\\\".into(), rest.split('\\').filter(|s| !s.is_empty()).collect());
    }
    let bytes = dir.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let prefix = dir[..2].to_string();
        let comps = dir[2..].split('\\').filter(|s| !s.is_empty()).collect();
        return (prefix, comps);
    }
    (String::new(), dir.split('\\').filter(|s| !s.is_empty()).collect())
}

fn join_win_dir(prefix: &str, comps: &[&str]) -> String {
    if prefix.is_empty() {
        return comps.join("\\");
    }
    if comps.is_empty() {
        if prefix.len() == 2 && prefix.ends_with(':') {
            format!("{prefix}\\")
        } else {
            prefix.to_string()
        }
    } else {
        format!("{prefix}\\{}", comps.join("\\"))
    }
}

fn is_service_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "bin"
            | "resources"
            | "app"
            | "application"
            | "x64"
            | "x86"
            | "win64"
            | "win32"
            | "current"
            | "lib"
            | "binaries"
            | "release"
    ) {
        return true;
    }
    is_version_dir(&lower)
}

fn is_version_dir(lower: &str) -> bool {
    if let Some(rest) = lower.strip_prefix("app-") {
        return is_dotted_digits(rest, false);
    }
    if let Some(rest) = lower.strip_prefix('v') {
        return is_dotted_digits(rest, false);
    }
    is_dotted_digits(lower, true)
}

fn is_dotted_digits(s: &str, require_dot: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    if require_dot && !s.contains('.') {
        return false;
    }
    s.split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn is_container(prefix: &str, comps: &[&str]) -> bool {
    if comps.is_empty() {
        // Корень диска (`C:\`) или корень UNC-шары.
        return !prefix.is_empty();
    }
    let lower: Vec<String> = comps.iter().map(|s| s.to_ascii_lowercase()).collect();
    let refs: Vec<&str> = lower.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["program files"]
        | ["program files (x86)"]
        | ["programdata"]
        | ["windows"]
        | ["users"]
        | ["users", _] => true,
        // Общие папки пользователя и диска: в них лежат многие программы — выше них не поднимаемся.
        ["users", _, x] if matches!(*x, ".local" | ".config" | ".cache" | "apps" | "tools" | "documents" | "downloads" | "desktop" | "onedrive" | "source" | "repos" | "projects" | "dev" | "bin" | "scoop" | "go") => true,
        [x] if matches!(*x, "apps" | "tools" | "games" | "portable" | "bin" | "dev") => true,
        _ => {
            refs.ends_with(&["appdata", "local"])
                || refs.ends_with(&["appdata", "roaming"])
                || refs.ends_with(&["appdata", "local", "programs"])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_root_examples_and_containers() {
        assert_eq!(
            program_root(r"C:\Users\u\AppData\Local\Discord\app-1.0.9\Discord.exe"),
            r"C:\Users\u\AppData\Local\Discord"
        );
        assert_eq!(
            program_root(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            r"C:\Program Files\Google\Chrome"
        );
        assert_eq!(
            program_root(r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe"),
            r"C:\Users\u\AppData\Local\Programs\Antigravity"
        );
        assert_eq!(
            program_root(r"C:\Games\Battle.net\Battle.net.exe"),
            r"C:\Games\Battle.net"
        );
        assert_eq!(
            program_root(r"C:\Program Files (x86)\Steam\steam.exe"),
            r"C:\Program Files (x86)\Steam"
        );
        assert_eq!(program_root(r"C:\tool.exe"), r"C:\");
        // Не поднимается до контейнеров `C:\`, `Program Files`, `AppData\Local\Programs`.
        assert_eq!(program_root(r"C:\bin\tool.exe"), r"C:\bin");
        assert_eq!(
            program_root(r"C:\Program Files\bin\tool.exe"),
            r"C:\Program Files\bin"
        );
        assert_eq!(
            program_root(r"C:\Users\u\AppData\Local\Programs\app\app.exe"),
            r"C:\Users\u\AppData\Local\Programs\app"
        );
        assert_eq!(
            program_root(r"D:\Apps\MyTool\26.10.31\Binaries\Win64\Release\MyTool.exe"),
            r"D:\Apps\MyTool"
        );
        assert_eq!(
            program_root(r"C:\Apps\Helper\v2\lib\helper.exe"),
            r"C:\Apps\Helper"
        );
    }

    #[test]
    fn shared_exe_detection() {
        assert!(is_shared_exe(r"C:\Program Files\nodejs\node.exe"));
        assert!(is_shared_exe(r"C:\Users\u\AppData\Local\Programs\Python\Python312\PYTHON.EXE"));
        assert!(is_shared_exe(r"C:\Windows\System32\cmd.exe"));
        assert!(is_shared_exe(r"C:\Windows\System32\notepad.exe"));
        assert!(is_shared_exe(r"C:\Windows\explorer.exe"));
        assert!(is_shared_exe(r"C:\Program Files\Git\bin\bash.exe"));
        assert!(is_shared_exe(r"C:\Program Files\PowerShell\7\pwsh.exe"));
        assert!(!is_shared_exe(r"C:\Users\u\.antigravity\bin\agy.exe"));
        assert!(!is_shared_exe(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
    }

    #[test]
    fn group_antigravity_tree() {
        let procs = vec![
            // Windows-процессы не образуют групп сами по себе.
            Proc { pid: 100, ppid: 4, exe: r"C:\Windows\explorer.exe".into() },
            Proc { pid: 101, ppid: 100, exe: r"C:\Windows\System32\svchost.exe".into() },
            // Antigravity: 3 процесса + language_server внутри корня + agy.exe + node.exe.
            Proc {
                pid: 200,
                ppid: 100,
                exe: r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
            },
            Proc {
                pid: 201,
                ppid: 200,
                exe: r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
            },
            Proc {
                pid: 202,
                ppid: 200,
                exe: r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe".into(),
            },
            Proc {
                pid: 203,
                ppid: 201,
                exe: r"C:\Users\u\AppData\Local\Programs\Antigravity\resources\app\extensions\ag\bin\language_server_windows_x64.exe".into(),
            },
            Proc {
                pid: 204,
                ppid: 200,
                exe: r"C:\Users\u\.antigravity\bin\agy.exe".into(),
            },
            Proc {
                pid: 205,
                ppid: 204,
                exe: r"C:\Program Files\nodejs\node.exe".into(),
            },
        ];

        let groups = group(&procs);
        // agy.exe — ещё и своя группа (.antigravity): его можно выбрать и отдельно.
        assert_eq!(groups.len(), 2, "{groups:?}");
        let g = groups.iter().find(|g| g.name == "Antigravity").unwrap();
        assert_eq!(g.name, "Antigravity");
        assert_eq!(g.root, r"C:\Users\u\AppData\Local\Programs\Antigravity");
        assert_eq!(g.main_exe, r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe");
        // 3 × Antigravity.exe + language_server + agy.exe (запущен ею вне корня); node.exe — у agy.
        assert_eq!(g.count, 5);
        assert_eq!(g.files.len(), 3);

        let ls = g.files.iter().find(|f| f.exe.contains("language_server")).unwrap();
        assert!(!ls.outside_root);
        assert!(!ls.shared);

        let agy = g.files.iter().find(|f| f.exe.ends_with("agy.exe")).unwrap();
        assert!(agy.outside_root);
        assert!(!agy.shared);

        let agy_group = groups.iter().find(|g| g.name == ".antigravity").unwrap();
        let node = agy_group.files.iter().find(|f| f.exe.ends_with("node.exe")).unwrap();
        assert!(node.outside_root);
        assert!(node.shared);
    }

    #[test]
    fn group_sorting_and_cycle_safety() {
        let procs = vec![
            Proc { pid: 10, ppid: 1, exe: r"C:\Program Files (x86)\Steam\steam.exe".into() },
            Proc { pid: 20, ppid: 20, exe: r"C:\Users\u\AppData\Local\Discord\app-1.0.9\Discord.exe".into() },
        ];
        let groups = group(&procs);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].name, "Discord");
        assert_eq!(groups[1].name, "Steam");
    }

    #[test]
    fn root_stops_below_shared_folders() {
        assert_eq!(program_root(r"C:\Users\u\.local\bin\claude.exe"), r"C:\Users\u\.local\bin");
        assert_eq!(program_root(r"C:\Users\u\Apps\bin\tool.exe"), r"C:\Users\u\Apps\bin");
        assert_eq!(program_root(r"C:\Users\u\Apps\xray\xray.exe"), r"C:\Users\u\Apps\xray");
        assert_eq!(program_root(r"C:\Tools\bin\x.exe"), r"C:\Tools\bin");
    }

    #[test]
    fn launchers_do_not_swallow_programs() {
        let procs = vec![
            Proc { pid: 1, ppid: 0, exe: r"C:\Windows\explorer.exe".into() },
            Proc { pid: 2, ppid: 1, exe: r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0_x64\WindowsTerminal.exe".into() },
            Proc { pid: 3, ppid: 2, exe: r"C:\Program Files\PowerShell\7\pwsh.exe".into() },
            Proc { pid: 4, ppid: 3, exe: r"C:\Users\u\AppData\Local\Programs\Antigravity\Antigravity.exe".into() },
            Proc { pid: 5, ppid: 1, exe: r"C:\Program Files (x86)\Steam\steam.exe".into() },
            Proc { pid: 6, ppid: 5, exe: r"D:\Games\SomeGame\Game.exe".into() },
        ];
        let groups = group(&procs);
        let names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
        assert!(names.contains(&"Antigravity") && names.contains(&"SomeGame") && names.contains(&"Steam"), "{names:?}");
        let steam = groups.iter().find(|g| g.name == "Steam").unwrap();
        assert!(steam.files.iter().any(|f| f.exe.ends_with("Game.exe") && f.outside_root));
        assert!(!names.iter().any(|n| n.eq_ignore_ascii_case("powershell") || *n == "7"), "{names:?}");
    }

    #[test]
    fn snapshot_contains_self_and_cursor_no_panic() {
        let list = snapshot();
        let me = std::process::id();
        let found = list.iter().find(|p| p.pid == me);
        assert!(found.is_some(), "snapshot() должен содержать текущий процесс pid={me}");
        assert!(found.unwrap().exe.to_ascii_lowercase().ends_with(".exe"));
        let _ = process_at_cursor();
    }
}
