# Shuntway: notes for coding agents

The maintainer's own rules (if this checkout has them) are in `docs/AGENTS.md`; read that file first.
@docs/AGENTS.md

- Windows and Linux app: Rust + Slint (`ui/app.slint`) on top of Xray-core. Library code is in `src/lib.rs` (tests run
  without administrator rights); the window is in `src/main.rs`, the tray in `src/tray.rs`.
- System-specific code lives only in `src/sys/win.rs` and `src/sys/linux.rs` (same functions in both) and behind
  `#[cfg]` in `src/tray.rs` / `src/main.rs`. Linux has no interception yet: `sys::CAN_INTERCEPT` is false, the only
  mode is "Ports only". Check both targets: `cargo check` and `cargo check --target x86_64-pc-windows-msvc`.
- Interface strings are in English and Russian. Rust: `t!("English", "Русский")` / `tf!(...)` (`src/i18n.rs`).
  Slint: `@tr("English")`, with the Russian text in `translations/ru/LC_MESSAGES/shuntway.po`. Add every new
  string in both languages. Names stored in Windows (WFP filters, scheduled task) stay in fixed English.
- This repository is public: no server addresses, keys or personal paths in code, tests or commit messages.
  Test addresses: `203.0.113.x`, `198.51.100.x`, `example.org`.
