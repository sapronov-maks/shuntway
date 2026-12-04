# third_party

Local copies of dependencies with small fixes, wired in through `[patch.crates-io]` in `Cargo.toml`.

- `blocking` 1.7.0 (MIT / Apache-2.0, https://github.com/smol-rs/blocking): an idle pool thread exits after 500 ms
  without tasks, as in versions before 1.6. Upstream 1.7.0 keeps it forever and wakes it every 500 ms; on Linux the
  pool is started by `zbus` (tray and window), so the idle window woke up twice a second. The change is in
  `src/lib.rs`, `Executor::main_loop`, marked "Shuntway patch".
