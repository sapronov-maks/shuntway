//! Защита от утечек — только по кнопке пользователя (Настройки → Общие), отдельно от режимов. Ниже — Windows (WFP);
//! Linux (nftables / iptables, метка соединений Xray) — модуль `nix`.
//! Включена: в интернет можно только Xray и самому Shuntway (проверки, обновление), остальным — только через
//! перехват Xray (адрес адаптера перехвата), к локальной сети и к себе (loopback). Xray упал или выключен —
//! интернета нет, пока защиту не снимут. Выключена — фильтров нет совсем.
//!
//! Сделано фильтрами WFP (на них построен брандмауэр Windows): правилами брандмауэра «всё, кроме Xray» не
//! выразить — запрет там сильнее разрешения. Фильтры постоянные (переживают перезагрузку и закрытие приложения),
//! в своём подуровне под своим поставщиком «Shuntway» — снимаются целиком (`disable`, `shuntway.exe --unblock`).
//! Правила и настройки самого брандмауэра Windows не трогаются. Слои — только исходящие соединения (ALE connect).

use std::net::IpAddr;

/// Поставщик и подуровень фильтров — постоянные ключи: по ним всё находится и снимается.
#[cfg(windows)]
const PROVIDER: windows::core::GUID = windows::core::GUID::from_u128(0x6b1f6c1e_5a0d_4d3e_9c1b_78a2d4e0c901);
#[cfg(windows)]
const SUBLAYER: windows::core::GUID = windows::core::GUID::from_u128(0x6b1f6c1e_5a0d_4d3e_9c1b_78a2d4e0c902);

/// Адреса адаптера перехвата Xray (`xrayconf`: gateway 172.19.0.1/30 и fc00::19:1/126).
const TUN_V4: &str = "172.19.0.0/30";
const TUN_V6: &str = "fc00::19:0/126";
/// Многоадресная рассылка IPv6 (обнаружение соседей и т. п.) — как локальная сеть.
const V6_MULTICAST: &str = "ff00::/8";
/// Не локальная сеть для защиты: CGNAT провайдера (100.64.0.0/10) — это уже его сеть, мимо Xray нельзя.
const NOT_LAN: [&str; 1] = ["100.64.0.0/10"];

#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    /// Соединение к самому компьютеру.
    Loopback,
    /// Программа (полный путь).
    App(String),
    /// Куда: подсеть.
    Remote(IpAddr, u8),
    /// DNS (порт 53) в подсеть: запрос к DNS роутера выдал бы имена сайтов провайдеру мимо Xray.
    RemoteDns(IpAddr, u8),
    /// Откуда: подсеть (адрес адаптера перехвата).
    Local(IpAddr, u8),
    /// Всё остальное.
    All,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub v6: bool,
    pub permit: bool,
    /// Больше — раньше. Разрешения выше запрета.
    pub weight: u8,
    pub cond: Cond,
}

fn net(s: &str) -> Option<(IpAddr, u8)> {
    let (a, n) = s.split_once('/')?;
    Some((a.parse().ok()?, n.parse().ok()?))
}

/// Что ставится (больше вес — раньше): loopback; программы (Xray, Shuntway); запрет DNS в локальную сеть;
/// локальная сеть; адаптер перехвата; запрет остального — для IPv4 и IPv6. Чистая функция — тесты без прав и WFP.
pub fn plan(apps: &[String]) -> Vec<Rule> {
    let mut v = Vec::new();
    for v6 in [false, true] {
        v.push(Rule { v6, permit: true, weight: 15, cond: Cond::Loopback });
        for a in apps {
            v.push(Rule { v6, permit: true, weight: 14, cond: Cond::App(a.clone()) });
        }
        let lan: Vec<(IpAddr, u8)> = crate::xrayconf::LAN
            .iter()
            .copied()
            .filter(|s| !NOT_LAN.contains(s))
            .chain(v6.then_some(V6_MULTICAST))
            .filter_map(net)
            .filter(|(ip, _)| ip.is_ipv6() == v6)
            .collect();
        for &(ip, n) in &lan {
            v.push(Rule { v6, permit: false, weight: 13, cond: Cond::RemoteDns(ip, n) });
        }
        for &(ip, n) in &lan {
            v.push(Rule { v6, permit: true, weight: 12, cond: Cond::Remote(ip, n) });
        }
        let (ip, n) = net(if v6 { TUN_V6 } else { TUN_V4 }).unwrap();
        v.push(Rule { v6, permit: true, weight: 11, cond: Cond::Local(ip, n) });
        v.push(Rule { v6, permit: false, weight: 0, cond: Cond::All });
    }
    v
}

#[cfg(windows)]
mod wfp {
    use super::*;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWP_E_NOT_FOUND: [u32; 3] = [0x8032_0003, 0x8032_0005, 0x8032_0007]; // фильтр, поставщик, подуровень
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn ok(code: u32, what: &str) -> Result<(), String> {
        if code == 0 { Ok(()) } else { Err(tf!("WFP: {what} — code 0x{code:08X}", "WFP: {what} — код 0x{code:08X}")) }
    }

    /// Сеанс движка WFP; закрывается сам. Транзакция: всё или ничего.
    struct Engine(HANDLE);

    impl Engine {
        fn open() -> Result<Engine, String> {
            let mut h = HANDLE::default();
            ok(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut h) }, t!("open engine", "открыть движок"))?;
            Ok(Engine(h))
        }

        fn transaction<T>(&self, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
            ok(unsafe { FwpmTransactionBegin0(self.0, 0) }, t!("begin transaction", "начать транзакцию"))?;
            match f() {
                Ok(v) => {
                    ok(unsafe { FwpmTransactionCommit0(self.0) }, t!("commit", "применить"))?;
                    Ok(v)
                }
                Err(e) => {
                    unsafe { FwpmTransactionAbort0(self.0) };
                    Err(e)
                }
            }
        }
    }

    impl Drop for Engine {
        fn drop(&mut self) {
            unsafe { FwpmEngineClose0(self.0) };
        }
    }

    const LAYERS: [GUID; 2] = [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6];

    /// Снять все наши фильтры (по поставщику), подуровень и поставщика. Чего нет — не ошибка.
    fn remove_all(e: &Engine) -> Result<(), String> {
        let mut provider = PROVIDER;
        for layer in LAYERS {
            let mut ids = Vec::new();
            unsafe {
                let tpl = FWPM_FILTER_ENUM_TEMPLATE0 {
                    providerKey: &mut provider,
                    layerKey: layer,
                    enumType: FWP_FILTER_ENUM_OVERLAPPING,
                    actionMask: 0xFFFF_FFFF,
                    ..Default::default()
                };
                let mut eh = HANDLE::default();
                ok(FwpmFilterCreateEnumHandle0(e.0, Some(&tpl), &mut eh), t!("enumerate filters", "список фильтров"))?;
                loop {
                    let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                    let mut n = 0u32;
                    let r = FwpmFilterEnum0(e.0, eh, 256, &mut entries, &mut n);
                    if r != 0 {
                        FwpmFilterDestroyEnumHandle0(e.0, eh);
                        return ok(r, t!("enumerate filters", "список фильтров"));
                    }
                    for i in 0..n as usize {
                        ids.push((**entries.add(i)).filterId);
                    }
                    if !entries.is_null() {
                        FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut core::ffi::c_void);
                    }
                    if n < 256 {
                        break;
                    }
                }
                FwpmFilterDestroyEnumHandle0(e.0, eh);
            }
            for id in ids {
                let r = unsafe { FwpmFilterDeleteById0(e.0, id) };
                if r != 0 && !FWP_E_NOT_FOUND.contains(&r) {
                    return ok(r, t!("delete filter", "снять фильтр"));
                }
            }
        }
        for (r, what) in [
            (unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER) }, t!("delete sublayer", "снять подуровень")),
            (unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER) }, t!("delete provider", "снять поставщика")),
        ] {
            if r != 0 && !FWP_E_NOT_FOUND.contains(&r) {
                return ok(r, what);
            }
        }
        Ok(())
    }

    fn add_rule(e: &Engine, r: &Rule, n: usize) -> Result<(), String> {
        let mut name = wide(&format!("Shuntway: protection {n}"));
        let mut desc = wide("Shuntway: internet via Xray only (disable: Shuntway → Settings → General)");
        let mut provider = PROVIDER;
        // Данные условий должны жить до FwpmFilterAdd0.
        let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let mut v4 = FWP_V4_ADDR_AND_MASK::default();
        let mut v6 = FWP_V6_ADDR_AND_MASK::default();
        let mut conds: Vec<FWPM_FILTER_CONDITION0> = Vec::new();
        let addr = |ip: &IpAddr, bits: u8, v4: &mut FWP_V4_ADDR_AND_MASK, v6: &mut FWP_V6_ADDR_AND_MASK| -> FWP_CONDITION_VALUE0 {
            match ip {
                IpAddr::V4(a) => {
                    // WFP: IPv4 — числом в порядке хоста.
                    v4.addr = u32::from(*a);
                    v4.mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
                    FWP_CONDITION_VALUE0 { r#type: FWP_V4_ADDR_MASK, Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: v4 } }
                }
                IpAddr::V6(a) => {
                    v6.addr = a.octets();
                    v6.prefixLength = bits;
                    FWP_CONDITION_VALUE0 { r#type: FWP_V6_ADDR_MASK, Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: v6 } }
                }
            }
        };
        match &r.cond {
            Cond::All => {}
            Cond::Loopback => conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT32, Anonymous: FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK } },
            }),
            Cond::App(path) => {
                let w = wide(path);
                ok(unsafe { FwpmGetAppIdFromFileName0(PCWSTR(w.as_ptr()), &mut app_blob) }, &tf!("app {path}", "программа {path}"))?;
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_BYTE_BLOB_TYPE, Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_blob } },
                });
            }
            Cond::Remote(ip, bits) => conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: addr(ip, *bits, &mut v4, &mut v6),
            }),
            // Разные поля условий складываются через «И»: адрес в подсети и порт 53 (TCP и UDP).
            Cond::RemoteDns(ip, bits) => {
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: addr(ip, *bits, &mut v4, &mut v6),
                });
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 } },
                });
            }
            Cond::Local(ip, bits) => conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: addr(ip, *bits, &mut v4, &mut v6),
            }),
        }
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) },
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            providerKey: &mut provider,
            layerKey: if r.v6 { FWPM_LAYER_ALE_AUTH_CONNECT_V6 } else { FWPM_LAYER_ALE_AUTH_CONNECT_V4 },
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: r.weight } },
            numFilterConditions: conds.len() as u32,
            filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
            action: FWPM_ACTION0 { r#type: if r.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
            ..Default::default()
        };
        let res = unsafe { FwpmFilterAdd0(e.0, &filter, PSECURITY_DESCRIPTOR::default(), None) };
        if !app_blob.is_null() {
            unsafe { FwpmFreeMemory0(&mut app_blob as *mut _ as *mut *mut core::ffi::c_void) };
        }
        ok(res, t!("add filter", "добавить фильтр"))
    }

    pub fn enable(apps: &[String]) -> Result<(), String> {
        let e = Engine::open()?;
        e.transaction(|| {
            // Пересобираем целиком в одной транзакции: старое и новое не смешиваются, окна без защиты нет.
            remove_all(&e)?;
            let mut pname = wide("Shuntway");
            let mut pdesc = wide("Shuntway: leak protection (internet via Xray only)");
            let provider = FWPM_PROVIDER0 {
                providerKey: PROVIDER,
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(pname.as_mut_ptr()), description: PWSTR(pdesc.as_mut_ptr()) },
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                ..Default::default()
            };
            let r = unsafe { FwpmProviderAdd0(e.0, &provider, PSECURITY_DESCRIPTOR::default()) };
            if r != FWP_E_ALREADY_EXISTS {
                ok(r, t!("add provider", "добавить поставщика"))?;
            }
            let mut sname = wide("Shuntway");
            let mut sdesc = wide("Shuntway: leak protection");
            let mut pkey = PROVIDER;
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER,
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(sname.as_mut_ptr()), description: PWSTR(sdesc.as_mut_ptr()) },
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerKey: &mut pkey,
                // Наивысший вес: подуровни обходятся сверху вниз, «жёсткое» разрешение выше нас перебило бы запрет.
                weight: 0xFFFF,
                ..Default::default()
            };
            let r = unsafe { FwpmSubLayerAdd0(e.0, &sub, PSECURITY_DESCRIPTOR::default()) };
            if r != FWP_E_ALREADY_EXISTS {
                ok(r, t!("add sublayer", "добавить подуровень"))?;
            }
            for (i, rule) in plan(apps).iter().enumerate() {
                add_rule(&e, rule, i + 1)?;
            }
            Ok(())
        })
    }

    pub fn disable() -> Result<(), String> {
        let e = Engine::open()?;
        e.transaction(|| remove_all(&e))
    }

    /// Проверка без последствий: всё ставится в транзакции, которая затем ОТМЕНЯЕТСЯ — в Windows ничего не
    /// меняется, но каждый вызов WFP проверен по-настоящему. Возвращает, сколько фильтров приняла бы система.
    #[cfg(test)]
    pub fn dry_run(apps: &[String]) -> Result<usize, String> {
        let e = Engine::open()?;
        ok(unsafe { FwpmTransactionBegin0(e.0, 0) }, t!("begin transaction", "начать транзакцию"))?;
        let r = (|| {
            let mut pname = wide("Shuntway-dry");
            // Persistent, like the real path: persistent filters under a dynamic provider/sublayer are rejected
            // (FWP_E_LIFETIME_MISMATCH). The transaction is aborted, so nothing stays in Windows.
            let provider = FWPM_PROVIDER0 { providerKey: PROVIDER, displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(pname.as_mut_ptr()), ..Default::default() }, flags: FWPM_PROVIDER_FLAG_PERSISTENT, ..Default::default() };
            let r = unsafe { FwpmProviderAdd0(e.0, &provider, PSECURITY_DESCRIPTOR::default()) };
            if r != FWP_E_ALREADY_EXISTS {
                ok(r, t!("provider", "поставщик"))?;
            }
            let mut sname = wide("Shuntway-dry");
            let mut pkey = PROVIDER;
            let sub = FWPM_SUBLAYER0 { subLayerKey: SUBLAYER, displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(sname.as_mut_ptr()), ..Default::default() }, providerKey: &mut pkey, weight: 0xFFFF, flags: FWPM_SUBLAYER_FLAG_PERSISTENT, ..Default::default() };
            let r = unsafe { FwpmSubLayerAdd0(e.0, &sub, PSECURITY_DESCRIPTOR::default()) };
            if r != FWP_E_ALREADY_EXISTS {
                ok(r, t!("sublayer", "подуровень"))?;
            }
            let p = plan(apps);
            for (i, rule) in p.iter().enumerate() {
                add_rule(&e, rule, i + 1)?;
            }
            Ok(p.len())
        })();
        unsafe { FwpmTransactionAbort0(e.0) };
        r
    }

    /// Стоит ли защита (есть наш подуровень). Только чтение, без процессов.
    pub fn is_on() -> Result<bool, String> {
        let e = Engine::open()?;
        let mut sub: *mut FWPM_SUBLAYER0 = std::ptr::null_mut();
        let r = unsafe { FwpmSubLayerGetByKey0(e.0, &SUBLAYER, &mut sub) };
        if !sub.is_null() {
            unsafe { FwpmFreeMemory0(&mut sub as *mut _ as *mut *mut core::ffi::c_void) };
        }
        match r {
            0 => Ok(true),
            r if FWP_E_NOT_FOUND.contains(&r) => Ok(false),
            r => ok(r, t!("protection status", "состояние защиты")).map(|_| false),
        }
    }
}

/// Защита от утечек в Linux: правила nftables (нет `nft` — iptables / ip6tables) в своей таблице `shuntway_leak`.
/// В интернет — только соединения Xray (метка `sys::XRAY_MARK`, Xray ставит её на все выходы), адаптер перехвата,
/// loopback и локальная сеть (с DNS роутера — в Linux системный DNS не перенаправляется в перехват). Постоянные:
/// служба systemd ставит их при загрузке. Ставит и снимает — `pkexec` (пароль администратора); файлы — в /etc/shuntway.
#[cfg(not(windows))]
mod nix {
    use std::path::Path;
    use std::process::Command;

    pub const DIR: &str = "/etc/shuntway";
    pub const SCRIPT: &str = "/etc/shuntway/leak-protection.sh";
    pub const UNIT: &str = "shuntway-leak-protection.service";

    /// Локальные сети (как в Windows-версии): IPv4 и IPv6 (с многоадресной рассылкой IPv6). Loopback — отдельно.
    pub fn lan(v6: bool) -> Vec<&'static str> {
        crate::xrayconf::LAN
            .iter()
            .copied()
            .filter(|s| !super::NOT_LAN.contains(s))
            .chain(v6.then_some(super::V6_MULTICAST))
            .filter(|s| s.contains(':') == v6)
            .filter(|s| !matches!(*s, "127.0.0.0/8" | "::1/128"))
            .collect()
    }

    /// Скрипт защиты: `start` — поставить правила (сначала снять прежние), `stop` — снять. Ставит его служба systemd.
    pub fn script() -> String {
        let (tun, mark) = (crate::sys::TUN_NAME, crate::sys::XRAY_MARK);
        let (v4, v6) = (lan(false), lan(true));
        let iptables = |cmd: &str, nets: &[&str]| -> String {
            let mut r = format!(
                "  {cmd} -N SHUNTWAY_LEAK\n  {cmd} -A SHUNTWAY_LEAK -o lo -j RETURN\n  {cmd} -A SHUNTWAY_LEAK -m mark --mark {mark:#x} -j RETURN\n  {cmd} -A SHUNTWAY_LEAK -o {tun} -j RETURN\n"
            );
            for n in nets {
                r += &format!("  {cmd} -A SHUNTWAY_LEAK -d {n} -j RETURN\n");
            }
            r += &format!("  {cmd} -A SHUNTWAY_LEAK -j REJECT\n  {cmd} -I OUTPUT 1 -j SHUNTWAY_LEAK\n");
            r
        };
        format!(
            r#"#!/bin/sh
# Shuntway: leak protection. Internet only via Xray (packets marked {mark:#x}), its adapter {tun},
# loopback and the local network. Installed by Shuntway; to remove: Shuntway → Settings → General, or `shuntway --unblock`.
set -u

stop() {{
  nft delete table inet shuntway_leak 2>/dev/null
  for t in iptables ip6tables; do
    command -v $t >/dev/null 2>&1 || continue
    while $t -D OUTPUT -j SHUNTWAY_LEAK 2>/dev/null; do :; done
    $t -F SHUNTWAY_LEAK 2>/dev/null
    $t -X SHUNTWAY_LEAK 2>/dev/null
  done
  return 0
}}

start() {{
  stop
  if command -v nft >/dev/null 2>&1; then
    nft -f - <<'RULES'
table inet shuntway_leak {{
  chain output {{
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    meta mark {mark:#x} accept
    oifname "{tun}" accept
    ip daddr {{ {v4} }} accept
    ip6 daddr {{ {v6} }} accept
    reject
  }}
}}
RULES
  else
    set -e
{ipt4}{ipt6}  fi
}}

case "${{1:-}}" in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 start|stop" >&2; exit 2 ;;
esac
"#,
            v4 = v4.join(", "),
            v6 = v6.join(", "),
            ipt4 = iptables("iptables", &v4),
            ipt6 = iptables("ip6tables", &v6),
        )
    }

    fn unit() -> String {
        format!(
            "[Unit]\nDescription=Shuntway leak protection (internet only via Xray)\nDefaultDependencies=no\nBefore=network-pre.target\nWants=network-pre.target\n\n\
             [Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/sh {SCRIPT} start\nExecStop=/bin/sh {SCRIPT} stop\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        )
    }

    /// Команды root для включения: файлы в /etc/shuntway, служба (есть systemd) или сразу правила, права Xray.
    /// Аргументы скрипта: $1 — путь Xray, которому выдать права (пусто — не нужно).
    pub fn install_commands() -> String {
        format!(
            r#"set -e
mkdir -p {DIR}
cat > {SCRIPT} <<'SHUNTWAY_SCRIPT'
{script}SHUNTWAY_SCRIPT
chmod 755 {SCRIPT}
if [ -n "${{1:-}}" ]; then setcap cap_net_admin,cap_net_raw+ep "$1"; fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/{UNIT} <<'SHUNTWAY_UNIT'
{unit}SHUNTWAY_UNIT
  systemctl daemon-reload
  systemctl enable {UNIT} >/dev/null 2>&1
  systemctl restart {UNIT}
else
  /bin/sh {SCRIPT} start
fi
"#,
            script = script(),
            unit = unit(),
        )
    }

    /// Команды root для снятия: служба, правила, файлы.
    pub fn remove_commands() -> String {
        format!(
            r#"if [ -f /etc/systemd/system/{UNIT} ]; then
  systemctl disable --now {UNIT} >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/{UNIT}
  systemctl daemon-reload || true
fi
if [ -f {SCRIPT} ]; then /bin/sh {SCRIPT} stop; fi
rm -rf {DIR}
"#
        )
    }

    fn run_as_root(commands: &str, arg: &str) -> Result<(), String> {
        crate::sys::pkexec(Command::new("/bin/sh").arg("-c").arg(commands).arg("shuntway").arg(arg))
    }

    /// Включить: ставится один раз; уже стоит — только права новой версии Xray (если их нет).
    pub fn enable(apps: &[String]) -> Result<(), String> {
        let xray = apps.first().map(Path::new);
        let need_caps = xray.is_some_and(|x| !crate::sys::net_rights(x));
        if is_on()? {
            return match xray {
                Some(x) if need_caps => crate::sys::grant_tun_rights(x).map(|_| ()),
                _ => Ok(()),
            };
        }
        let arg = if need_caps { xray.map(|x| x.to_string_lossy().to_string()).unwrap_or_default() } else { String::new() };
        run_as_root(&install_commands(), &arg)?;
        if is_on()? {
            Ok(())
        } else {
            Err(t!("rules were not installed", "правила не поставились").into())
        }
    }

    pub fn disable() -> Result<(), String> {
        if !is_on()? {
            return Ok(());
        }
        run_as_root(&remove_commands(), "")
    }

    /// Стоит ли защита: по файлу в /etc/shuntway (читать правила nftables без прав root нельзя).
    pub fn is_on() -> Result<bool, String> {
        Ok(Path::new(SCRIPT).exists())
    }
}

#[cfg(not(windows))]
use nix as wfp;

/// Включить (или пересобрать под новые пути программ): разрешены `apps` (Xray, сам Shuntway).
pub fn enable(apps: &[String]) -> Result<(), String> {
    if cfg!(test) {
        return Err(t!("WFP is not modified in tests", "в тестах WFP не трогаем").into());
    }
    wfp::enable(apps)
}

/// Снять защиту целиком. Нет её — не ошибка.
pub fn disable() -> Result<(), String> {
    if cfg!(test) {
        return Err(t!("WFP is not modified in tests", "в тестах WFP не трогаем").into());
    }
    wfp::disable()
}

pub fn is_on() -> Result<bool, String> {
    if cfg!(test) {
        return Ok(false);
    }
    wfp::is_on()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_shape() {
        let p = plan(&[r"C:\x\xray.exe".into(), r"C:\y\shuntway.exe".into()]);
        for v6 in [false, true] {
            let side: Vec<&Rule> = p.iter().filter(|r| r.v6 == v6).collect();
            // Общий запрет — один и ниже всех разрешений; остальные запреты — только DNS в локальную сеть.
            let all: Vec<&&Rule> = side.iter().filter(|r| r.cond == Cond::All).collect();
            assert_eq!(all.len(), 1);
            assert!(!all[0].permit);
            assert!(side.iter().filter(|r| r.permit).all(|r| r.weight > all[0].weight));
            assert!(side.iter().filter(|r| !r.permit && r.cond != Cond::All).all(|r| matches!(r.cond, Cond::RemoteDns(..))));
            assert_eq!(side.iter().filter(|r| matches!(r.cond, Cond::App(_))).count(), 2);
            assert!(side.iter().any(|r| r.cond == Cond::Loopback));
            // Подсети только своего семейства.
            assert!(side.iter().all(|r| match &r.cond {
                Cond::Remote(ip, _) | Cond::Local(ip, _) => ip.is_ipv6() == v6,
                _ => true,
            }));
        }
        assert!(p.contains(&Rule { v6: false, permit: true, weight: 12, cond: Cond::Remote("192.168.0.0".parse().unwrap(), 16) }));
        assert!(p.contains(&Rule { v6: false, permit: true, weight: 11, cond: Cond::Local("172.19.0.0".parse().unwrap(), 30) }));
        assert!(p.contains(&Rule { v6: true, permit: true, weight: 12, cond: Cond::Remote("ff00::".parse().unwrap(), 8) }));
        // Интернет-адрес и CGNAT провайдера не разрешены ни одним правилом по адресу.
        for a in ["1.1.1.1", "100.64.1.1"] {
            let inet: IpAddr = a.parse().unwrap();
            assert!(!p.iter().any(|r| r.permit && matches!(&r.cond, Cond::Remote(ip, n) if in_net(&inet, ip, *n))), "{a}");
        }
        // DNS в локальную сеть закрыт раньше, чем открыта сама локальная сеть.
        let dns = p.iter().find(|r| matches!(r.cond, Cond::RemoteDns(..)) && !r.v6).unwrap();
        let lan = p.iter().find(|r| matches!(r.cond, Cond::Remote(..)) && !r.v6).unwrap();
        assert!(!dns.permit && dns.weight > lan.weight);
        let app = p.iter().find(|r| matches!(r.cond, Cond::App(_))).unwrap();
        assert!(app.weight > dns.weight, "сам Xray может спрашивать DNS роутера");
    }

    /// Вызовы WFP по-настоящему, но транзакция отменяется — в Windows ничего не остаётся. Нужны права
    /// администратора: `cargo test --lib wfp_dry_run -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn wfp_dry_run() {
        let me = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let before = wfp::is_on().unwrap();
        let n = wfp::dry_run(&[me.clone(), me]).expect("WFP принял фильтры");
        assert_eq!(n, plan(&["a".into(), "b".into()]).len());
        assert_eq!(wfp::is_on().unwrap(), before, "отмена ничего не меняет");
    }

    fn in_net(a: &IpAddr, net: &IpAddr, bits: u8) -> bool {
        match (a, net) {
            (IpAddr::V4(a), IpAddr::V4(n)) => {
                let m = if bits == 0 { 0 } else { u32::MAX << (32 - bits as u32) };
                u32::from(*a) & m == u32::from(*n) & m
            }
            _ => false,
        }
    }
}
