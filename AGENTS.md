# Shuntway: notes for coding agents

The maintainer's own rules (if this checkout has them) are in `docs/AGENTS.md`; read that file first.
@docs/AGENTS.md

- Windows app: Rust + Slint (`ui/app.slint`) on top of Xray-core. Library code is in `src/lib.rs` (tests run without
  administrator rights); the window and tray are in `src/main.rs`.
- Interface strings are in English and Russian. Rust: `t!("English", "Русский")` / `tf!(...)` (`src/i18n.rs`).
  Slint: `@tr("English")`, with the Russian text in `translations/ru/LC_MESSAGES/shuntway.po`. Add every new
  string in both languages. Names stored in Windows (WFP filters, scheduled task) stay in fixed English.
- This repository is public: no server addresses, keys or personal paths in code, tests or commit messages.
  Test addresses: `203.0.113.x`, `198.51.100.x`, `example.org`.
