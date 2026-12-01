//! Защита от утечек в Linux — nftables. Правила — те же, что у Windows (`plan`, `plan_dns` в `firewall.rs`), в
//! переводе на nft:
//!
//! - **Временная** — таблица «с владельцем» (`flags owner`): её держит открытым процесс `nft -i`, запущенный и
//!   привязанный (`sys::spawn_tied`) тем, кто работает от root: сервером или системным помощником окна
//!   (`helper.rs`, живёт, пока живо окно). Shuntway завершилась как угодно (выход, падение, `kill -9`),
//!   выключили питание — таблица исчезает сама, в системе ничего не остаётся (как динамический сеанс WFP в
//!   Windows). Смена правил — новой таблицей рядом, потом старая убирается: без промежутка без защиты. Там же —
//!   перенаправление DNS программ в DNS Shuntway (в Windows это делает адрес DNS у адаптера перехвата).
//! - **Постоянная** — обычная таблица `shuntway_leak` и служба systemd, которая ставит её при загрузке (до сети).
//!   Снимается целиком (`disable`, `shuntway-cli unblock`).
//!
//! «Программы» из правил Windows (Xray и сама Shuntway) здесь — метка соединений Xray (`sys::XRAY_MARK`) и своя
//! группа процессов (cgroup v2: Shuntway и её Xray; при загрузке её ещё нет — в файл постоянной защиты не идёт).
//! Здесь всё — от root. Окно (не root) зовёт системного помощника (`firewall.rs` → `helper.rs`), а он — эти функции.

use super::{Cond, Rule};
use crate::sys;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;

/// Кто держит таблицу временной защиты.
enum Holder {
    /// Свой `nft -i`.
    Own(Child, ChildStdin),
    /// Ядро без таблиц «с владельцем» (до 5.12): обычная таблица, снимается при смене и выходе, после падения — при
    /// следующем запуске (`CLEANED`).
    None,
}

const TEMP: [&str; 2] = ["shuntway_temp_a", "shuntway_temp_b"];
const LEAK: &str = "shuntway_leak";
const UNIT_NAME: &str = "shuntway-leak-protection.service";
const UNIT_FILE: &str = "/etc/systemd/system/shuntway-leak-protection.service";

/// Временная защита, которая стоит сейчас.
struct Temp {
    holder: Holder,
    table: &'static str,
    rules: Vec<Rule>,
}

static TEMP_NOW: Mutex<Option<Temp>> = Mutex::new(None);
/// Порт DNS Shuntway: куда перенаправлять DNS программ, пока стоит временная защита (0 — не перенаправлять).
static DNS_PORT: Mutex<u16> = Mutex::new(0);
/// Прошлые таблицы без владельца (после падения на старом ядре) убраны.
static CLEANED: std::sync::Once = std::sync::Once::new();

/// Файл постоянной защиты — в папке настроек root (`/etc/shuntway`, и у окна: помощник работает от root): его читает
/// служба загрузки, а домашней папки при загрузке может ещё не быть.
fn leak_file() -> PathBuf {
    sys::config_dir().join("leak-protection.nft")
}

fn nft() -> Result<String, String> {
    sys::find_tool("nft").map(|p| p.to_string_lossy().to_string()).ok_or_else(|| t!("nft not found: install nftables", "нет nft: установите nftables").into())
}

/// Текст в скрипт `sh` как есть (here-doc с кавычками — без подстановок).
fn heredoc(text: &str) -> String {
    format!("<<'SHUNTWAY_EOF'\n{}\nSHUNTWAY_EOF\n", text.trim_end())
}

/// Скрипт nft от root (`nft -f -`).
fn run_nft(script: &str) -> Result<(), String> {
    sys::root_sh(&format!("{} -f - {}", sys::sh_quote(&nft()?), heredoc(script))).map(|_| ()).map_err(|e| format!("nft: {e}"))
}

/// Сколько правил в таблице (None — таблицы нет). Нужен root.
fn rule_count(table: &str) -> Option<usize> {
    let out = sys::root_sh(&format!("{} -a list table inet {table} 2>/dev/null", sys::sh_quote(&nft().ok()?))).ok()?;
    Some(out.lines().map(str::trim_start).filter(|l| l.contains("# handle") && !l.starts_with("chain") && !l.starts_with("table")).count())
}

/// Есть ли таблица. Нужен root.
fn table_exists(table: &str) -> bool {
    rule_count(table).is_some()
}

fn family(v6: bool) -> &'static str {
    if v6 { "meta nfproto ipv6" } else { "meta nfproto ipv4" }
}

fn addr(v6: bool) -> &'static str {
    if v6 { "ip6" } else { "ip" }
}

/// Своё: метка Xray и (во временной защите) своя группа процессов.
fn own(v6: bool, cgroup: bool) -> Vec<String> {
    let mut v = vec![format!("{} meta mark {:#x}", family(v6), sys::XRAY_MARK)];
    if cgroup {
        if let Some((path, level)) = sys::own_cgroup() {
            v.push(format!("{} socket cgroupv2 level {level} \"{path}\"", family(v6)));
        }
    }
    v
}

/// Правила WFP → правила nft (по весу: больше — раньше; при равном весе разрешения выше).
fn statements(rules: &[Rule], cgroup: bool) -> Vec<String> {
    let mut sorted: Vec<&Rule> = rules.iter().collect();
    sorted.sort_by_key(|r| (std::cmp::Reverse(r.weight), !r.permit));
    let mut out: Vec<String> = Vec::new();
    for r in sorted {
        let verdict = if r.permit { "accept" } else { "reject" };
        let (f, a) = (family(r.v6), addr(r.v6));
        let matches: Vec<String> = match &r.cond {
            Cond::Loopback => vec![format!("{f} oifname \"lo\"")],
            Cond::App(_) => own(r.v6, cgroup),
            Cond::Remote(ip, n) => vec![format!("{a} daddr {ip}/{n}")],
            Cond::RemoteDns(ip, n) => vec![format!("{a} daddr {ip}/{n} meta l4proto {{ tcp, udp }} th dport 53")],
            // Адрес адаптера перехвата: всё, что уходит в него.
            Cond::Local(..) => vec![format!("{f} oifname \"{}\"", crate::xrayconf::TUN_NAME)],
            Cond::Port(p) => vec![format!("{f} meta l4proto {{ tcp, udp }} th dport {p}")],
            Cond::RemotePort(ip, n, p) => vec![format!("{a} daddr {ip}/{n} meta l4proto {{ tcp, udp }} th dport {p}")],
            Cond::All => vec![f.to_string()],
        };
        for m in matches {
            let s = format!("{m} {verdict}");
            // Несколько «программ» (Xray, Shuntway) дают одно и то же правило — одно.
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Команды временной таблицы: фильтр по правилам и (если есть порт) перенаправление DNS программ в DNS Shuntway.
fn temp_commands(table: &str, rules: &[Rule], dns_port: u16, owner: bool) -> Vec<String> {
    let mut v = vec![
        format!("add table inet {table} {{ {}}}", if owner { "flags owner; " } else { "" }),
        format!("add chain inet {table} out {{ type filter hook output priority 0; policy accept; }}"),
    ];
    let redirect = dns_port != 0 && !rules.is_empty();
    if redirect {
        // DNS Shuntway слушает только IPv4: DNS по IPv6 мимо себя — отказ сразу (программа спросит по IPv4).
        let mut skip = own(true, true);
        skip.push("meta nfproto ipv6 oifname \"lo\"".into());
        skip.push(format!("meta nfproto ipv6 oifname \"{}\"", crate::xrayconf::TUN_NAME));
        for s in skip {
            v.push(format!("add rule inet {table} out {s} accept"));
        }
        v.push(format!("add rule inet {table} out meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 reject"));
    }
    for s in statements(rules, true) {
        v.push(format!("add rule inet {table} out {s}"));
    }
    if redirect {
        v.push(format!("add chain inet {table} dns {{ type nat hook output priority -100; policy accept; }}"));
        let mut skip = vec![format!("meta mark {:#x}", sys::XRAY_MARK)];
        if let Some((path, level)) = sys::own_cgroup() {
            skip.push(format!("socket cgroupv2 level {level} \"{path}\""));
        }
        // К себе (127.0.0.53 systemd-resolved и т. п.) — как есть: он сам спросит дальше, и это перенаправится.
        skip.push("fib daddr type local".into());
        for s in skip {
            v.push(format!("add rule inet {table} dns {s} return"));
        }
        for proto in ["udp", "tcp"] {
            v.push(format!("add rule inet {table} dns meta nfproto ipv4 {proto} dport 53 redirect to :{dns_port}"));
        }
    }
    v
}

/// Поставить временную защиту (пустой список — снять). Новая таблица ставится рядом со старой, потом старая
/// убирается.
pub fn set_temp(rules: &[Rule]) -> Result<(), String> {
    let port = *DNS_PORT.lock().unwrap_or_else(|e| e.into_inner());
    apply_temp(rules, port)
}

/// Порт DNS Shuntway для перенаправления. Защита уже стоит, а порт сменился — переставить.
pub fn set_dns_port(port: u16) -> Result<(), String> {
    let old = std::mem::replace(&mut *DNS_PORT.lock().unwrap_or_else(|e| e.into_inner()), port);
    if old == port {
        return Ok(());
    }
    let rules = TEMP_NOW.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|t| t.rules.clone());
    match rules {
        Some(r) => apply_temp(&r, port),
        None => Ok(()),
    }
}

fn apply_temp(rules: &[Rule], dns_port: u16) -> Result<(), String> {
    let mut now = TEMP_NOW.lock().unwrap_or_else(|e| e.into_inner());
    // Таблицы без владельца от прошлого запуска (упал на старом ядре) — убрать один раз.
    CLEANED.call_once(|| {
        for t in TEMP {
            if now.as_ref().map(|x| x.table) != Some(t) && table_exists(t) {
                let _ = run_nft(&format!("delete table inet {t}"));
            }
        }
    });
    if rules.is_empty() {
        if let Some(old) = now.take() {
            drop_temp(old);
        }
        return Ok(());
    }
    let table = match now.as_ref().map(|t| t.table) {
        Some(t) if t == TEMP[0] => TEMP[1],
        _ => TEMP[0],
    };
    let want = temp_commands(table, rules, dns_port, true).iter().filter(|c| c.starts_with("add rule")).count();
    let holder = match hold(table, &temp_commands(table, rules, dns_port, true), want) {
        Ok(h) => h,
        // Ядро без таблиц «с владельцем» — обычная таблица.
        Err(_) if !table_exists(table) => {
            run_nft(&temp_commands(table, rules, dns_port, false).join("\n"))?;
            Holder::None
        }
        Err(e) => return Err(e),
    };
    if let Some(old) = now.replace(Temp { holder, table, rules: rules.to_vec() }) {
        drop_temp(old);
    }
    Ok(())
}

/// `nft -i` с таблицей «с владельцем»: команды по строке, ждём, пока встанут все правила (до 3 с).
fn hold(table: &str, commands: &[String], want: usize) -> Result<Holder, String> {
    let mut holder = hold_own(commands)?;
    let t0 = std::time::Instant::now();
    while t0.elapsed() < std::time::Duration::from_secs(3) {
        if rule_count(table) == Some(want) {
            return Ok(holder);
        }
        // Свой nft завершился (не принял команды) — ждать нечего.
        if let Holder::Own(child, _) = &mut holder {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    drop_holder(holder, table);
    Err(tf!("nft did not accept the rules ({table})", "nft не принял правила ({table})"))
}

/// Свой `nft -i`, привязанный к этому процессу.
fn hold_own(commands: &[String]) -> Result<Holder, String> {
    let mut cmd = Command::new(nft()?);
    cmd.arg("-i").stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = sys::spawn_tied(&mut cmd).map_err(|e| format!("nft: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("nft: no stdin")?;
    for c in commands {
        if let Err(e) = writeln!(stdin, "{c}") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("nft: {e}"));
        }
    }
    let _ = stdin.flush();
    Ok(Holder::Own(child, stdin))
}

fn drop_holder(h: Holder, table: &str) {
    match h {
        Holder::Own(mut child, stdin) => {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
        }
        Holder::None => {
            let _ = run_nft(&format!("delete table inet {table}"));
        }
    }
}

/// Убрать таблицу: завершить её держателя (таблица исчезнет сама) или удалить.
fn drop_temp(t: Temp) {
    drop_holder(t.holder, t.table);
}

/// Скрипт постоянной защиты (для `nft -f`): заменяет таблицу целиком.
fn leak_script(rules: &[Rule]) -> String {
    let mut s = format!(
        "# Shuntway: permanent leak protection — internet only via Xray, its adapter, loopback and the local network.\n\
         # Remove: shuntway-cli leak off (or shuntway-cli unblock).\n\
         table inet {LEAK} {{}}\ndelete table inet {LEAK}\ntable inet {LEAK} {{\n  chain out {{\n    type filter hook output priority 10; policy accept;\n"
    );
    for st in statements(rules, false) {
        s += &format!("    {st}\n");
    }
    s += "  }\n}\n";
    s
}

/// Включить постоянную защиту (или пересобрать): правила сейчас, файл правил, служба загрузки — одним скриптом от
/// root. Пока Shuntway работает — ещё и её группа процессов (проверки, подписки, обновления); в файл она не идёт.
pub fn enable(apps: &[String]) -> Result<(), String> {
    let rules = super::plan(apps);
    let nft = nft()?;
    let systemctl = sys::find_tool("systemctl").ok_or(t!(
        "permanent protection needs systemd (to set it at boot)",
        "постоянной защите нужен systemd (ставить её при загрузке)"
    ))?;
    let file = leak_file();
    let rules_text = leak_script(&rules);
    let unit = format!(
        "[Unit]\nDescription=Shuntway permanent leak protection\nDefaultDependencies=no\nBefore=network-pre.target\nWants=network-pre.target\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={nft} -f {}\n\n[Install]\nWantedBy=sysinit.target\n",
        file.display()
    );
    let (q, sc) = (sys::sh_quote, sys::sh_quote(&systemctl.to_string_lossy()));
    let mut script = format!(
        "set -e\nmkdir -p {dir}\ncat > {f} {rules}{nft} -f {f}\n",
        dir = q(&file.parent().map(|d| d.to_string_lossy().to_string()).unwrap_or_default()),
        f = q(&file.to_string_lossy()),
        rules = heredoc(&rules_text),
        nft = q(&nft),
    );
    if let Some((path, level)) = sys::own_cgroup() {
        for v6 in [false, true] {
            script += &format!("{} insert rule inet {LEAK} out {} socket cgroupv2 level {level} {} accept\n", q(&nft), family(v6), q(&format!("\"{path}\"")));
        }
    }
    script += &format!("cat > {UNIT_FILE} {}{sc} daemon-reload\n{sc} enable {UNIT_NAME}\n", heredoc(&unit));
    sys::root_sh(&script).map(|_| ())
}

/// Снять постоянную защиту целиком: правила, служба загрузки, файлы. Нет её — не ошибка.
pub fn disable() -> Result<(), String> {
    if !is_on()? {
        return Ok(());
    }
    let q = sys::sh_quote;
    let mut script = format!("{} delete table inet {LEAK} 2>/dev/null || true\n", q(&nft()?));
    if let Some(systemctl) = sys::find_tool("systemctl") {
        let sc = q(&systemctl.to_string_lossy());
        script += &format!("{sc} disable {UNIT_NAME} 2>/dev/null || true\nrm -f {UNIT_FILE} {}\n{sc} daemon-reload\n", q(&leak_file().to_string_lossy()));
    } else {
        script += &format!("rm -f {UNIT_FILE} {}\n", q(&leak_file().to_string_lossy()));
    }
    sys::root_sh(&script).map(|_| ())
}

/// Стоит ли постоянная защита: служба загрузки или (у root) сами правила. Окно (не root) смотрит только службу —
/// помощника ради этого не зовёт.
pub fn is_on() -> Result<bool, String> {
    Ok(std::path::Path::new(UNIT_FILE).exists() || (sys::is_root() && table_exists(LEAK)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{plan, plan_dns};

    #[test]
    fn rules_translate() {
        let s = statements(&plan(&["/x/xray".into(), "/x/shuntway".into()]), false);
        // Своё (метка Xray) — одно правило на семейство, хоть «программ» две; общий запрет — последним.
        assert_eq!(s.iter().filter(|x| x.contains("meta mark")).count(), 2, "{s:#?}");
        assert_eq!(s.last().unwrap(), "meta nfproto ipv6 reject");
        assert!(s.iter().any(|x| x == "meta nfproto ipv4 oifname \"lo\" accept"));
        assert!(s.iter().any(|x| x == "ip daddr 192.168.0.0/16 accept"));
        assert!(s.iter().any(|x| x == "ip daddr 192.168.0.0/16 meta l4proto { tcp, udp } th dport 53 reject"));
        assert!(s.iter().any(|x| x == "ip6 daddr ff00::/8 accept"));
        // Запрет DNS в локальную сеть — выше разрешения локальной сети.
        let dns = s.iter().position(|x| x.starts_with("ip daddr 192.168.0.0/16 meta")).unwrap();
        let lan = s.iter().position(|x| x == "ip daddr 192.168.0.0/16 accept").unwrap();
        assert!(dns < lan);
        let d = statements(&plan_dns(&["/x/xray".into()], true), false);
        assert!(d.iter().any(|x| x == "meta nfproto ipv4 meta l4proto { tcp, udp } th dport 853 reject"));
        assert!(d.iter().any(|x| x == "ip daddr 1.1.1.1/32 meta l4proto { tcp, udp } th dport 443 reject"));
    }

    #[test]
    fn temp_table_shape() {
        let c = temp_commands("t", &plan_dns(&[], false), 5353, true);
        assert_eq!(c[0], "add table inet t { flags owner; }");
        assert!(c.iter().any(|x| x.ends_with("meta nfproto ipv4 udp dport 53 redirect to :5353")));
        assert!(c.iter().any(|x| x.contains("dns fib daddr type local return")));
        // Без порта — без перенаправления.
        assert!(!temp_commands("t", &plan_dns(&[], false), 0, true).iter().any(|x| x.contains("redirect")));
        let script = leak_script(&plan(&[]));
        assert!(script.contains("delete table inet shuntway_leak"));
        assert!(!script.contains("cgroupv2"), "в файле загрузки группы процессов нет");
    }
}
