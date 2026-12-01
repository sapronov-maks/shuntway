//! Значок в трее с меню. Windows — `tray-icon`; Linux — StatusNotifierItem по D-Bus (`ksni`): KDE, Cinnamon, XFCE,
//! MATE, GNOME с расширением AppIndicator (в Ubuntu — из коробки). Для `main.rs` интерфейс один: создать, обновить
//! (значок, подсказка, меню), события — клик по значку и пункт меню.

/// Пункт меню.
pub enum Item {
    Normal { id: String, label: String },
    Check { id: String, label: String, checked: bool },
    Separator,
}

/// Событие значка. Вызывается из любого потока — обработчик сам передаёт его в цикл окна.
pub enum Event {
    /// Клик по значку.
    Open,
    /// Пункт меню (id).
    Menu(String),
}

/// Картинка значка 32×32 RGBA: «ok» (работает), «bad» (ошибка), иначе — выключено.
fn rgba(state: &str) -> &'static [u8] {
    match state {
        "ok" => include_bytes!("../res/tray-ok.rgba"),
        "bad" => include_bytes!("../res/tray-bad.rgba"),
        _ => include_bytes!("../res/tray-off.rgba"),
    }
}

pub use imp::Tray;

#[cfg(windows)]
mod imp {
    use super::*;
    use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    pub struct Tray(TrayIcon);

    fn icon(state: &str) -> tray_icon::Icon {
        tray_icon::Icon::from_rgba(rgba(state).to_vec(), 32, 32).expect("tray icon")
    }

    impl Tray {
        pub fn create(on_event: fn(Event)) -> Result<Tray, String> {
            TrayIconEvent::set_event_handler(Some(move |ev| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                    on_event(Event::Open);
                }
            }));
            MenuEvent::set_event_handler(Some(move |ev: MenuEvent| on_event(Event::Menu(ev.id.0))));
            TrayIconBuilder::new()
                .with_icon(icon("off"))
                .with_tooltip("Shuntway")
                .with_menu_on_left_click(false)
                .build()
                .map(Tray)
                .map_err(|e| e.to_string())
        }

        /// Трей в Windows есть всегда.
        pub fn available(&self) -> bool {
            true
        }

        pub fn set(&self, state: &str, tip: &str, items: Vec<Item>) {
            let _ = self.0.set_icon(Some(icon(state)));
            // Подсказка значка в Windows — до 127 знаков.
            let _ = self.0.set_tooltip(Some(tip.chars().take(120).collect::<String>()));
            let m = Menu::new();
            for it in items {
                let _ = match it {
                    Item::Normal { id, label } => m.append(&MenuItem::with_id(id, label, true, None)),
                    Item::Check { id, label, checked } => m.append(&CheckMenuItem::with_id(id, label, true, checked, None)),
                    Item::Separator => m.append(&PredefinedMenuItem::separator()),
                };
            }
            self.0.set_menu(Some(Box::new(m)));
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use ksni::blocking::TrayMethods;
    use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct Sni {
        state: String,
        tip: String,
        items: Vec<Item>,
        on_event: fn(Event),
        /// Есть ли сейчас трей у рабочего стола (StatusNotifierWatcher). В чистом GNOME — нет, пока не поставят
        /// расширение AppIndicator; появится — значок покажется сам.
        online: Arc<AtomicBool>,
    }

    impl ksni::Tray for Sni {
        fn id(&self) -> String {
            "shuntway".into()
        }

        fn title(&self) -> String {
            "Shuntway".into()
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            (self.on_event)(Event::Open);
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            // RGBA → ARGB (порядок байтов сети), как требует StatusNotifierItem.
            let data = rgba(&self.state).as_chunks::<4>().0.iter().flat_map(|&[r, g, b, a]| [a, r, g, b]).collect();
            vec![ksni::Icon { width: 32, height: 32, data }]
        }

        fn tool_tip(&self) -> ksni::ToolTip {
            ksni::ToolTip { title: "Shuntway".into(), description: self.tip.clone(), ..Default::default() }
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            self.items
                .iter()
                .map(|it| match it {
                    Item::Normal { id, label } => {
                        let id = id.clone();
                        StandardItem { label: label.clone(), activate: Box::new(move |t: &mut Sni| (t.on_event)(Event::Menu(id.clone()))), ..Default::default() }.into()
                    }
                    Item::Check { id, label, checked } => {
                        let id = id.clone();
                        CheckmarkItem {
                            label: label.clone(),
                            checked: *checked,
                            activate: Box::new(move |t: &mut Sni| (t.on_event)(Event::Menu(id.clone()))),
                            ..Default::default()
                        }
                        .into()
                    }
                    Item::Separator => MenuItem::Separator,
                })
                .collect()
        }

        fn watcher_online(&self) {
            self.online.store(true, Ordering::Relaxed);
        }

        fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
            self.online.store(false, Ordering::Relaxed);
            // Продолжать работу: трей может появиться позже (перезапуск панели, включили расширение).
            true
        }
    }

    pub struct Tray {
        handle: ksni::blocking::Handle<Sni>,
        online: Arc<AtomicBool>,
    }

    impl Tray {
        pub fn create(on_event: fn(Event)) -> Result<Tray, String> {
            // Зарегистрировался — трей есть; нет трея при запуске — ksni сообщит `watcher_offline` (до возврата
            // из spawn) и подождёт, пока он появится.
            let online = Arc::new(AtomicBool::new(true));
            let sni = Sni { state: "off".into(), tip: "Shuntway".into(), items: Vec::new(), on_event, online: online.clone() };
            let handle = sni.assume_sni_available(true).spawn().map_err(|e| e.to_string())?;
            Ok(Tray { handle, online })
        }

        /// Есть ли трей у рабочего стола сейчас. Нет — закрытое окно некуда спрятать: оно сворачивается.
        pub fn available(&self) -> bool {
            self.online.load(Ordering::Relaxed)
        }

        pub fn set(&self, state: &str, tip: &str, items: Vec<Item>) {
            let (state, tip) = (state.to_string(), tip.to_string());
            self.handle.update(move |t| {
                t.state = state;
                t.tip = tip;
                t.items = items;
            });
        }
    }
}
