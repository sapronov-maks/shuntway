# Shuntway

**English** · [Русский](README.ru.md)

A lightweight app for Windows and Linux on top of [Xray-core](https://github.com/XTLS/Xray-core): every consumer
(a local port, an app, a website or the whole computer) gets its own exit. An exit is a proxy (HTTP, HTTPS, SOCKS5,
VLESS), a server from your provider's subscription or a direct connection. Only what you choose goes through a proxy;
everything else goes direct.

The interface is in English and Russian. By default it follows the system language, and you can switch it in
Settings → General. On Linux Shuntway runs with a window or, on a server, without one.

![Exits: proxies with exit IP, country and latency](screenshots/exits-en.png)

## Features

- **Ports**: local proxy ports (HTTP and SOCKS5), each one sending traffic to its own exit. Point a browser or any
  app with proxy settings at a port.
- **Apps**: route a program through an exit without touching its settings. You can pick it from running
  programs, click its window (Windows only) or browse to its file. The whole program folder is caught, so its helper
  processes go the same way. The cost: the system routes traffic by address, not by program, so while the list has
  any apps, all of the computer's traffic goes through Xray (extra load; VPNs of other programs do not work). If a
  program supports a proxy, point it at a Shuntway port instead; interception is for games, launchers and
  programs without proxy settings.
  **Proxy shortcut** (Windows only; the second way, "How to run" when adding an app): the "<app> Shuntway" shortcut
  on the desktop starts the app with the proxy of its own port at once — no interception, no load, in any mode. The app
  gets `HTTP(S)_PROXY`, `ALL_PROXY` and similar variables (its helper processes inherit them), and Electron or
  Chromium apps also get proxy flags. It starts without admin rights; if Shuntway is off, it offers to turn it on
  first. Fits console tools and Electron/Chromium apps (VS Code, Discord and the like); games, Steam, Battle.net,
  voice and Microsoft Store apps need interception.
- **Sites**: route a domain (with subdomains) or an IP address through an exit. A site is recognised by the DNS
  answer: Shuntway remembers its addresses and sends only them through the exit. With no apps in the list, only
  the listed sites go through Shuntway, and everything else works as without it.
- **Modes** (top right of the window, also in the tray menu):

  | Mode | What goes through a proxy |
  |---|---|
  | Ports only | only apps that use the app's ports; nothing is intercepted |
  | Ports and apps | ports, apps and sites by their rules; the rest is direct |
  | All except exclusions | the whole computer through the VPN exit; ports, apps and sites by their rules |
  | All via VPN | the whole computer and all ports through the VPN exit, no rules |

- **Exits**: groups of proxies. **+ Add proxy**: paste links, one or many (`http://…`, `https://…`, `socks5://…`,
  `vless://…`, `ip:port:login:password`), or fill in the fields on the **Manually** tab (for VLESS — every
  parameter). Check them with a button: latency, exit IP and country. VLESS supports Reality or TLS, TCP with
  Vision or Mux, XHTTP (including `extra`), WebSocket and gRPC. A SOCKS5 proxy can have **Block UDP** for servers
  without UDP: as with HTTP proxies, UDP is blocked at once and never goes direct.
- **Subscriptions**: **+ Add proxy** → the **Subscription** tab, paste your provider's link. The servers appear in
  groups, as the provider arranged them. Shuntway reads lists of links and full Xray configs (JSON); servers from
  such configs are used as they are, so VMess, Trojan and Shadowsocks work too. Subscriptions update as often as the
  provider asks (once a day if it does not say), at your own interval or only by hand. Many providers limit the
  number of devices, so Shuntway sends them a device ID: a hash of the system's ID, which you can replace with your own.
- **Auto**: an exit that keeps the best server of a group. While Auto is selected somewhere, Shuntway checks the group
  every 15 minutes (you can change the interval or turn the checks off) and switches when the current server stops
  responding, or also to a noticeably faster one if you allow it. When the network changes and after sleep it checks
  only the current server. **Change Auto server** in the tray menu switches by hand.
- **Leak protection** comes in two parts, both made of Windows Filtering Platform filters (the Windows firewall
  rules are never changed; on Linux these are nftables rules, see below):
  - **temporary**: always on by itself while an interception mode runs. In "All…" modes only Xray reaches the
    internet; in "Ports and apps" with sites, DNS goes only through Shuntway. It lives only while Shuntway runs:
    on exit, crash, restart or power failure Windows removes it by itself;
  - **permanent** (optional, off by default): only Xray can reach the internet in any mode, also while the app is
    off or closed, and after a restart until Shuntway starts. The local network keeps working.
- **Updates**: on first start Shuntway downloads the latest Xray by itself. Once a day it checks GitHub for new
  versions of Xray and of Shuntway itself and only tells you: a dot on Settings and a note in the tray tooltip.
  Nothing is installed until you click **Check for updates**, which installs everything new at once: Xray is
  checked against your settings first, and Shuntway replaces its exe (on Linux — its AppImage) and restarts. Every
  download is verified by its SHA-256 checksum. The previous Xray version is kept for rollback, and only two versions are kept.
- **Quiet**: in the background Shuntway does only what is described above: the daily version check, subscription
  updates and Auto checks. No subscriptions and no Auto selected means only the version check, and it can be turned
  off too. **Economy mode** (Settings → General) turns all of this off with one switch, for a laptop on battery: where
  Auto was selected, its current server stays. Turn it off, and everything is back as before.
- Windows settings are left as they are: proxy, WinHTTP, adapter DNS, firewall rules. Temporary protection and
  site routes into the interception adapter exist only while Shuntway runs.

| Ports | Settings |
|---|---|
| ![Local proxy ports, each with its own exit](screenshots/ports-en.png) | ![Updates, leak protection, settings backup](screenshots/general-en.png) |

Screenshots use example addresses (203.0.113.x, 198.51.100.x).

## Install

### Windows

1. Download `shuntway.exe` from the [latest release](https://github.com/sapronov-maks/shuntway/releases/latest).
2. Run it and allow administrator rights (modes that intercept apps need them). The file is not code-signed, so
   SmartScreen may warn you: click "More info" → "Run anyway".
3. On first start Shuntway installs itself to `C:\Program Files\Shuntway` (only administrators can change files
   there, so a program without rights cannot replace Shuntway or its Xray), puts **Shuntway** shortcuts on the
   desktop and in the Start menu, and offers to delete the downloaded file. Running the downloaded file again
   just opens the installed copy. `shuntway.exe --portable` runs it from where it is, without installing.
4. Shuntway downloads Xray from its GitHub releases. If that fails (no internet), use
   **Settings → General → Check for updates** later.
5. **Exits** → a group → **+ Add proxy**: proxy links, one per line (`#Name` at the end of a link sets its
   name), or the **Manually** tab.
6. **Settings → Ports → + Port**: a port number and a proxy for it.
7. Optional: in **Settings → General**, turn on "Start at Windows sign-in" and set "On startup" to "Turn on immediately".
8. Turn it on with the **On / Off** switch at the top right.

Settings are stored in `%APPDATA%\Shuntway\settings.json`. Proxy passwords are kept there in plain text.
Xray is stored next to Shuntway (`C:\Program Files\Shuntway\core`), working files in `%LOCALAPPDATA%\Shuntway\`. A settings backup (**Save to file…**) also has
passwords in plain text, so keep it private.

If permanent protection has cut off your internet, open the window (the tray icon, or run `shuntway.exe` again) and
turn off **Settings → General → Leak protection → Permanent protection**. If the window won't open at all, run
`shuntway.exe --unblock`: it removes the filters the same way.

### Linux (with a window)

1. Download `shuntway-x86_64.AppImage` from the release, make it executable (`chmod +x`) and run it. It works on
   Ubuntu 22.04+, Debian 12+, Mint 21+, Fedora, Manjaro and others; GNOME, KDE, Cinnamon, XFCE, MATE.
2. Ports and everything else work without administrator rights. The first time you turn on a mode with interception
   or leak protection, Shuntway explains why it needs administrator rights and, if you agree, the system asks for the
   administrator password once: Shuntway installs its small system helper (`/usr/local/libexec/shuntway-helper` and
   a polkit rule that lets only your user run only it without a password). After that it never asks again — also
   after a reboot and after Shuntway updates (only if the helper itself changes). If you cancel, nothing is asked
   again until you press **On** yourself. The helper only does Shuntway's own things: its leak protection, its DNS
   redirection, routes into its adapter, and installing the official Xray release (checked by checksum) into a
   system folder that only you can run it from. `shuntway-x86_64.AppImage --remove-helper` removes it.
3. Tray: KDE, Cinnamon, XFCE, MATE have it; in GNOME it needs the AppIndicator extension (Ubuntu has it). Without
   a tray, closing the window asks whether to quit (minimize the window to keep Shuntway running).
4. On start the AppImage adds itself to the app menu (`~/.local/share/applications/shuntway.desktop` and its icon) —
   that is how the desktop shows the Shuntway icon on the window. Moved the AppImage — the next start fixes the path
   there and in autostart.

Not available on Linux: proxy shortcuts and picking an app by clicking its window.

Settings are in `~/.config/shuntway`, Xray in `~/.local/share/shuntway`. Interception, protection and DNS work as on
the Linux server (below). `--unblock` removes permanent protection if the window does not open.

## Command line

`shuntway-cli` (a separate download in the release, optional: `shuntway-cli.exe` for Windows,
`shuntway-cli-linux-x86_64` for Linux) controls a running Shuntway from a console or over SSH:
`shuntway-cli status`, `on` / `off`, `mode`, `vpn`, `proxies`, `add`, `ports`, `port add|set|rm`, `check`, `subs`,
`sub add|update`, `update` (Xray), `leak on|off`, `startup`, `log`, `export` / `import`. `shuntway-cli help` lists them;
`--json` gives machine-readable output. It needs no administrator rights: Shuntway does the work, and it accepts
commands only from your own account on this computer. Subscription links and keys are never printed.

### Linux with a window: control from a console or another computer

The AppImage does not give you the `shuntway-cli` command, so install it separately, from the same release:

```
sudo install -m 755 shuntway-cli-linux-x86_64 /usr/local/bin/shuntway-cli
shuntway-cli status
```

Run it as the user whose Shuntway is running, without `sudo`. To control it from another computer, connect to this one
over SSH as the same user (the SSH server must be on) and use the same commands. Turn on interception for the first
time in the window: that is where Shuntway asks for the administrator password.

### Linux server (no window)

`shuntway-cli-linux-x86_64` from the release is Shuntway for a Linux server: the same engine (subscriptions, Auto,
Xray updates, all modes, leak protection) without a window, run by systemd as root. Interception needs `nft`
(nftables) and `ip` (iproute2); permanent protection needs systemd.

```
sudo install -m 755 shuntway-cli-linux-x86_64 /usr/local/bin/shuntway-cli
sudo cp shuntway.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now shuntway
sudo shuntway-cli add 'vless://…#Server' --group VPN
sudo shuntway-cli port add 8119 VPN/Server --listen 127.0.0.1
sudo shuntway-cli status
```

Settings are in `/etc/shuntway`, Xray in `/var/lib/shuntway`, messages in `journalctl -u shuntway`. Commands are
accepted from root only. A new server turns on at start (`shuntway-cli startup wait` to change that).

How it works on Linux: interception is Xray's TUN adapter (`Shuntway`) with routes `0.0.0.0/1` + `128.0.0.0/1`, so it
wins over any default route. Apps are matched by their executable path or name. Where Shuntway has to see DNS
(site rules, "All via VPN"), an nftables rule sends the system's DNS queries to Shuntway; nothing in
`/etc/resolv.conf` changes. Temporary protection and that rule live in an nftables table owned by Shuntway: when
Shuntway exits or crashes, the table disappears by itself. Permanent protection is the `shuntway_leak` table plus the
`shuntway-leak-protection` service that sets it at boot; `shuntway-cli leak off` removes both, and
`shuntway-cli unblock` does it even if Shuntway is not running.

## Build

You need a recent stable [Rust](https://rustup.rs/): on Windows 10/11 with the MSVC toolchain, on Linux also
`libfontconfig1-dev` (the Debian and Ubuntu package name).

```
cargo build --release
```

This builds the window and `shuntway-cli` into `target/release`. On Linux, `res/linux/build-appimage.sh <appimagetool>`
then makes the AppImage, and the server alone builds without the window:
`cargo build --release --no-default-features --bin shuntway-cli`. Run the tests with `cargo test`.

Interface strings are written in English in `ui/app.slint` (`@tr(...)`) and in the Rust code (`t!` / `tf!`
macros, `src/i18n.rs`). The Russian translation of the window is in `translations/ru/LC_MESSAGES/shuntway.po`
and is built into the program.

## Support the project

Shuntway is free, with no ads and no telemetry. If it is useful to you, you can
[support the project](https://sapronov-maks.github.io/shuntway/support.html): by card (CloudTips, Boosty) or
with cryptocurrency.

## License

[GPL-3.0](LICENSE). Shuntway is built with [Slint](https://slint.dev) (GPL-3.0) and runs
[Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0), which it downloads from Xray's own releases.
Xray-core is not part of this repository.
