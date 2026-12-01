//! Защита от утечек фильтрами WFP (на них построен брандмауэр Windows): правилами брандмауэра «всё, кроме Xray» не
//! выразить — запрет там сильнее разрешения. Правила и настройки самого брандмауэра Windows не трогаются. Слои —
//! только исходящие соединения (ALE connect). Две части (решение пользователя 01.12.2026):
//!
//! - **Временная** — всегда, сама, пока работает режим с перехватом (`guard_for`): в «Всё…» — интернет только через
//!   перехват (`plan`), в «Порты и программы» с сайтами — только DNS через Shuntway (`plan_dns`: Windows спрашивает
//!   DNS у всех адаптеров сразу, и запрос к роутеру выдал бы имена сайтов провайдеру и обгонял бы правило сайта).
//!   Живёт в динамическом сеансе WFP этого процесса: Shuntway завершилась как угодно (выход, падение, убита), сбой
//!   питания, перезагрузка — Windows снимает её сама, в системе ничего не остаётся.
//! - **Постоянная** — только по кнопке пользователя (Настройки → Общие), в любом режиме: в интернет можно только
//!   Xray и самому Shuntway (проверки, обновление), остальным — только через перехват Xray (адрес адаптера
//!   перехвата), к локальной сети и к себе (loopback). Xray упал, выключен, Shuntway не запущена, после
//!   перезагрузки — интернета нет, пока защиту не снимут. Фильтры постоянные, в своём подуровне под своим
//!   поставщиком «Shuntway» — снимаются целиком (`disable`, `shuntway.exe --unblock`).

use std::net::IpAddr;

/// Поставщик и подуровень фильтров — постоянные ключи: по ним всё находится и снимается.
#[cfg(windows)]
const PROVIDER: windows::core::GUID = windows::core::GUID::from_u128(0x6b1f6c1e_5a0d_4d3e_9c1b_78a2d4e0c901);
#[cfg(windows)]
const SUBLAYER: windows::core::GUID = windows::core::GUID::from_u128(0x6b1f6c1e_5a0d_4d3e_9c1b_78a2d4e0c902);
/// Подуровень временной защиты (в динамическом сеансе: исчезает вместе с процессом).
#[cfg(windows)]
const SUBLAYER_TEMP: windows::core::GUID = windows::core::GUID::from_u128(0x6b1f6c1e_5a0d_4d3e_9c1b_78a2d4e0c903);

/// Адреса адаптера перехвата Xray (`xrayconf::TUN_NET`: 198.18.0.1/30, и fc00::19:1/126). Сменился адрес там —
/// менять и здесь: иначе с включённой защитой в режимах с перехватом не будет интернета.
const TUN_V4: &str = "198.18.0.0/30";
const TUN_V6: &str = "fc00::19:0/126";
/// Многоадресная рассылка IPv6 (обнаружение соседей и т. п.) — как локальная сеть.
const V6_MULTICAST: &str = "ff00::/8";

#[cfg(test)]
pub(crate) fn tun_v4() -> &'static str {
    TUN_V4
}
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
    /// Куда: любой адрес, этот порт (TCP и UDP).
    Port(u16),
    /// Куда: подсеть и порт.
    RemotePort(IpAddr, u8, u16),
    /// Всё остальное.
    All,
}

/// Какая временная защита нужна сейчас.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Guard {
    #[default]
    Off,
    /// Только DNS через Shuntway («Порты и программы» с сайтами): остальное — как без Shuntway.
    Dns,
    /// Интернет только через перехват («Всё через VPN», «Всё, кроме…»).
    Full,
}

/// Временная защита по режиму. «Всё…» — полная, пока включено (и когда Xray упал: защита для этого и есть; Shuntway
/// поднимет его сама или покажет «Ошибка»). «Порты и программы» с сайтами — блок DNS, только пока Xray работает:
/// упал — не назначенное должно работать как без Shuntway, а DNS без перехвата иначе пропал бы совсем.
pub fn guard_for(s: &crate::model::Settings, xray_running: bool) -> Guard {
    if !s.enabled || !s.needs_tun() {
        Guard::Off
    } else if s.mode.uses_vpn() {
        Guard::Full
    } else if s.needs_dns() && xray_running {
        Guard::Dns
    } else {
        Guard::Off
    }
}

/// Блок DNS мимо Shuntway: к себе, Xray и Shuntway, и всё из адаптера перехвата — можно; DNS (53) по другим путям
/// (так ходит DNS-клиент Windows через настоящий адаптер) — нет. `block_doh` («Не давать программам обходить DNS
/// Shuntway») — ещё и DNS по TLS (853) и шифрованный DNS известных серверов (443). Остальное правила не трогают.
pub fn plan_dns(apps: &[String], block_doh: bool) -> Vec<Rule> {
    let mut v = Vec::new();
    for v6 in [false, true] {
        v.push(Rule { v6, permit: true, weight: 15, cond: Cond::Loopback });
        for a in apps {
            v.push(Rule { v6, permit: true, weight: 14, cond: Cond::App(a.clone()) });
        }
        let (ip, n) = net(if v6 { TUN_V6 } else { TUN_V4 }).unwrap();
        v.push(Rule { v6, permit: true, weight: 13, cond: Cond::Local(ip, n) });
        v.push(Rule { v6, permit: false, weight: 12, cond: Cond::Port(53) });
        if !block_doh {
            continue;
        }
        v.push(Rule { v6, permit: false, weight: 12, cond: Cond::Port(853) });
        for ip in crate::xrayconf::DOH_SERVERS.iter().filter_map(|a| a.parse::<IpAddr>().ok()).filter(|ip| ip.is_ipv6() == v6) {
            v.push(Rule { v6, permit: false, weight: 12, cond: Cond::RemotePort(ip, if v6 { 128 } else { 32 }, 443) });
        }
    }
    v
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

    // Дескриптор сеанса WFP можно использовать и закрывать из любого потока (временная защита — под мьютексом `TEMP`).
    unsafe impl Send for Engine {}

    impl Engine {
        fn open() -> Result<Engine, String> {
            let mut h = HANDLE::default();
            ok(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut h) }, t!("open engine", "открыть движок"))?;
            Ok(Engine(h))
        }

        /// Динамический сеанс: всё, что в нём добавлено, Windows удаляет сама, когда сеанс закрыт — в том числе
        /// когда процесс завершился любым образом. На диск ничего не пишется.
        fn open_dynamic() -> Result<Engine, String> {
            let mut h = HANDLE::default();
            let session = FWPM_SESSION0 { flags: FWPM_SESSION_FLAG_DYNAMIC, ..Default::default() };
            ok(unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut h) }, t!("open engine", "открыть движок"))?;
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

    /// Добавить фильтр, вернуть его номер. `temp` — временная защита: без поставщика, в своём подуровне, не постоянный.
    fn add_rule(e: &Engine, r: &Rule, n: usize, temp: bool) -> Result<u64, String> {
        let mut name = wide(&if temp { format!("Shuntway: temporary protection {n}") } else { format!("Shuntway: protection {n}") });
        let mut desc = wide(if temp {
            "Shuntway: while it runs (Windows removes it when Shuntway exits)"
        } else {
            "Shuntway: internet via Xray only (disable: Shuntway → Settings → General)"
        });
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
            Cond::Port(port) => conds.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port } },
            }),
            Cond::RemotePort(ip, bits, port) => {
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: addr(ip, *bits, &mut v4, &mut v6),
                });
                conds.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port } },
                });
            }
        }
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(name.as_mut_ptr()), description: PWSTR(desc.as_mut_ptr()) },
            flags: if temp { FWPM_FILTER_FLAGS(0) } else { FWPM_FILTER_FLAG_PERSISTENT },
            providerKey: if temp { std::ptr::null_mut() } else { &mut provider },
            layerKey: if r.v6 { FWPM_LAYER_ALE_AUTH_CONNECT_V6 } else { FWPM_LAYER_ALE_AUTH_CONNECT_V4 },
            subLayerKey: if temp { SUBLAYER_TEMP } else { SUBLAYER },
            weight: FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: r.weight } },
            numFilterConditions: conds.len() as u32,
            filterCondition: if conds.is_empty() { std::ptr::null_mut() } else { conds.as_mut_ptr() },
            action: FWPM_ACTION0 { r#type: if r.permit { FWP_ACTION_PERMIT } else { FWP_ACTION_BLOCK }, ..Default::default() },
            ..Default::default()
        };
        let mut id = 0u64;
        let res = unsafe { FwpmFilterAdd0(e.0, &filter, PSECURITY_DESCRIPTOR::default(), Some(&mut id)) };
        if !app_blob.is_null() {
            unsafe { FwpmFreeMemory0(&mut app_blob as *mut _ as *mut *mut core::ffi::c_void) };
        }
        ok(res, t!("add filter", "добавить фильтр")).map(|_| id)
    }

    /// Временная защита: свой динамический сеанс на всё время работы процесса и номера его фильтров.
    struct Temp {
        e: Engine,
        ids: Vec<u64>,
    }

    static TEMP: std::sync::Mutex<Option<Temp>> = std::sync::Mutex::new(None);

    /// Поставить временные правила вместо прежних (одной транзакцией — окна без защиты нет). Пусто — снять.
    pub fn set_temp(rules: &[Rule]) -> Result<(), String> {
        let mut g = TEMP.lock().map_err(|_| t!("protection lock", "блокировка защиты").to_string())?;
        if rules.is_empty() {
            // Закрыть сеанс — Windows снимает всё, что в нём было.
            *g = None;
            return Ok(());
        }
        if g.is_none() {
            let e = Engine::open_dynamic()?;
            let mut sname = wide("Shuntway (temporary)");
            let mut sdesc = wide("Shuntway: protection while it runs");
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: SUBLAYER_TEMP,
                displayData: FWPM_DISPLAY_DATA0 { name: PWSTR(sname.as_mut_ptr()), description: PWSTR(sdesc.as_mut_ptr()) },
                weight: 0xFFFE,
                ..Default::default()
            };
            ok(unsafe { FwpmSubLayerAdd0(e.0, &sub, PSECURITY_DESCRIPTOR::default()) }, t!("add sublayer", "добавить подуровень"))?;
            *g = Some(Temp { e, ids: Vec::new() });
        }
        let t = g.as_mut().unwrap();
        let ids = t.e.transaction(|| {
            for id in &t.ids {
                let r = unsafe { FwpmFilterDeleteById0(t.e.0, *id) };
                if r != 0 && !FWP_E_NOT_FOUND.contains(&r) {
                    return Err(tf!("WFP: delete filter — code 0x{r:08X}", "WFP: снять фильтр — код 0x{r:08X}"));
                }
            }
            rules.iter().enumerate().map(|(i, rule)| add_rule(&t.e, rule, i + 1, true)).collect::<Result<Vec<u64>, String>>()
        })?;
        t.ids = ids;
        Ok(())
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
                add_rule(&e, rule, i + 1, false)?;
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
                add_rule(&e, rule, i + 1, false)?;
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

/// Linux: nftables (`firewall_linux.rs`) — те же функции.
#[cfg(target_os = "linux")]
#[path = "firewall_linux.rs"]
mod wfp;

/// Linux: порт DNS Shuntway — туда временная защита перенаправляет DNS программ (в Windows это делает адрес DNS у
/// адаптера перехвата).
#[cfg(target_os = "linux")]
pub fn set_dns_port(port: u16) -> Result<(), String> {
    if cfg!(test) {
        return Ok(());
    }
    // Окно — через системного помощника (он проверит, что порт — Shuntway).
    if !crate::sys::is_root() {
        return crate::helper::dns_port(port);
    }
    wfp::set_dns_port(port)
}

/// Включить (или пересобрать под новые пути программ): разрешены `apps` (Xray, сам Shuntway).
pub fn enable(apps: &[String]) -> Result<(), String> {
    if cfg!(test) {
        return Err(t!("WFP is not modified in tests", "в тестах WFP не трогаем").into());
    }
    #[cfg(target_os = "linux")]
    if !crate::sys::is_root() {
        return crate::helper::leak(true);
    }
    wfp::enable(apps)
}

/// Снять защиту целиком. Нет её — не ошибка.
pub fn disable() -> Result<(), String> {
    if cfg!(test) {
        return Err(t!("WFP is not modified in tests", "в тестах WFP не трогаем").into());
    }
    // Нет защиты — помощник не нужен.
    #[cfg(target_os = "linux")]
    if !crate::sys::is_root() {
        return if wfp::is_on()? { crate::helper::leak(false) } else { Ok(()) };
    }
    wfp::disable()
}

pub fn is_on() -> Result<bool, String> {
    if cfg!(test) {
        return Ok(false);
    }
    wfp::is_on()
}

/// Временная защита: поставить нужную (или снять — `Guard::Off`). Живёт до конца процесса или до следующего вызова.
/// `block_doh` — для блока DNS (`plan_dns`).
pub fn set_temp(guard: Guard, apps: &[String], block_doh: bool) -> Result<(), String> {
    if cfg!(test) {
        return Err(t!("WFP is not modified in tests", "в тестах WFP не трогаем").into());
    }
    // Окно (Linux, не root) — через системного помощника; снять нечего, если он не запущен.
    #[cfg(target_os = "linux")]
    if !crate::sys::is_root() {
        return crate::helper::temp(guard, block_doh);
    }
    match guard {
        Guard::Off => wfp::set_temp(&[]),
        Guard::Dns => wfp::set_temp(&plan_dns(apps, block_doh)),
        Guard::Full => wfp::set_temp(&plan(apps)),
    }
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
        assert!(p.contains(&Rule { v6: false, permit: true, weight: 11, cond: Cond::Local("198.18.0.0".parse().unwrap(), 30) }));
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

    #[test]
    fn guard_by_mode() {
        use crate::model::Mode;
        let mut s = crate::xrayconf::tests::sample();
        s.enabled = true;
        assert!(!s.sites.is_empty() && !s.programs.is_empty(), "в образце есть сайты и программы");
        for (mode, running, want) in [
            (Mode::PortsOnly, true, Guard::Off),
            (Mode::AllVpn, true, Guard::Full),
            // Xray упал — полная защита остаётся, для этого она и есть.
            (Mode::AllVpn, false, Guard::Full),
            (Mode::AllExcept, false, Guard::Full),
            (Mode::PortsPrograms, true, Guard::Dns),
            // Xray упал — без перехвата блок DNS оставил бы без DNS всё.
            (Mode::PortsPrograms, false, Guard::Off),
        ] {
            s.mode = mode;
            assert_eq!(guard_for(&s, running), want, "{mode:?} running={running}");
        }
        // Без сайтов DNS Shuntway не работает — блокировать DNS нельзя.
        s.mode = Mode::PortsPrograms;
        s.sites.clear();
        assert_eq!(guard_for(&s, true), Guard::Off);
        s.mode = Mode::AllVpn;
        s.enabled = false;
        assert_eq!(guard_for(&s, false), Guard::Off, "«Выключено» — как без Shuntway");
    }

    #[test]
    fn plan_dns_shape() {
        let p = plan_dns(&[r"C:\x\xray.exe".into()], true);
        // Выключено «Не давать обходить» — только обычный DNS (53).
        let off = plan_dns(&[], false);
        assert!(off.iter().filter(|r| !r.permit).all(|r| r.cond == Cond::Port(53)));
        // Общего запрета нет: блок DNS не трогает остальной трафик.
        assert!(!p.iter().any(|r| r.cond == Cond::All));
        for v6 in [false, true] {
            let side: Vec<&Rule> = p.iter().filter(|r| r.v6 == v6).collect();
            let top_block = side.iter().filter(|r| !r.permit).map(|r| r.weight).max().unwrap();
            // Себе, Xray/Shuntway и адаптеру перехвата — выше любого запрета.
            for c in [Cond::Loopback, Cond::App(r"C:\x\xray.exe".into())] {
                assert!(side.iter().any(|r| r.permit && r.cond == c && r.weight > top_block), "{c:?}");
            }
            assert!(side.iter().any(|r| r.permit && matches!(r.cond, Cond::Local(..)) && r.weight > top_block));
            for port in [53, 853] {
                assert!(side.iter().any(|r| !r.permit && r.cond == Cond::Port(port)), "{port}");
            }
            assert!(side.iter().all(|r| match &r.cond {
                Cond::RemotePort(ip, _, port) => ip.is_ipv6() == v6 && *port == 443 && !r.permit,
                _ => true,
            }));
        }
        assert!(p.contains(&Rule { v6: false, permit: false, weight: 12, cond: Cond::RemotePort("8.8.8.8".parse().unwrap(), 32, 443) }));
        assert!(p.contains(&Rule { v6: true, permit: false, weight: 12, cond: Cond::RemotePort("2606:4700:4700::1111".parse().unwrap(), 128, 443) }));
    }

    /// Вызовы WFP по-настоящему, но транзакция отменяется — в Windows ничего не остаётся. Нужны права
    /// администратора: `cargo test --lib wfp_dry_run -- --ignored`.
    #[test]
    #[ignore]
    #[cfg(windows)]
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
