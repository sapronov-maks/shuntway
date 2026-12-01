# Shuntway: notes for coding agents

The maintainer's own rules (if this checkout has them) are in `docs/AGENTS.md`; read that file first.
@docs/AGENTS.md

- Windows app: Rust + Slint (`ui/app.slint`) on top of Xray-core. Library code is in `src/lib.rs` (tests run without
  administrator rights); the window and tray are in `src/main.rs`. Everything that runs on its own (Xray start,
  subscriptions, Auto checks, update check, Xray exit) is in `src/engine.rs`, not in window timers. Console
  commands: `src/control.rs` (shared), client `src/cli.rs` (`shuntway-cli`, talks over the pipe).
- Linux: system calls are in `src/linuxsys.rs`, the same functions as `src/winsys.rs` (code calls them as `sys::`);
  processes — `src/procs_linux.rs`; leak protection and DNS redirect — `src/firewall_linux.rs` (nftables, same rules
  as WFP). Server without a window: `shuntway-cli daemon` (`src/daemon.rs`, root). Window: `src/gui_linux.rs`
  (Linux twins of the Windows-only functions in `main.rs`); root work goes through the system helper
  (`src/helper.rs`, `shuntway-cli helper` via pkexec, narrow commands). The Linux window is built from a copy of
  `ui/app.slint` with replacements (`build.rs`: `LINUX_TEXT`, `LINUX_UI`); the Windows window from the file as is.
- Windows-only code stays behind `#[cfg(windows)]` with a Linux variant next to it: the Windows exe must contain no
  Linux code. The window is the `gui` feature (default); the Linux server builds with `--no-default-features`.
  Check all three: `cargo clippy --all-targets` and `cargo clippy --no-default-features --lib --bins --tests` on
  Linux, and the Windows target.
- Interface strings are in English and Russian. Rust: `t!("English", "Русский")` / `tf!(...)` (`src/i18n.rs`).
  Slint: `@tr("English")`, with the Russian text in `translations/ru/LC_MESSAGES/shuntway.po`. Add every new
  string in both languages. Names stored in Windows (WFP filters, scheduled task) stay in fixed English.
- This repository is public: no server addresses, keys or personal paths in code, tests or commit messages.
  Test addresses: `203.0.113.x`, `198.51.100.x`, `example.org`.
