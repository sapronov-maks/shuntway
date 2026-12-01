# Shuntway

**English** · [Русский](README.ru.md)

A lightweight Windows app on top of [Xray-core](https://github.com/XTLS/Xray-core): every consumer (a local port,
an app, a website or the whole computer) gets its own exit. An exit is a proxy (HTTP, HTTPS, SOCKS5, VLESS) or
a direct connection. Only what you choose goes through a proxy; everything else goes direct.

The interface is in English and Russian. By default it follows the Windows language, and you can switch it in
Settings → General.

![Exits: proxies with exit IP, country and latency](screenshots/exits-en.png)

## Features

- **Ports**: local proxy ports (HTTP and SOCKS5), each one sending traffic to its own exit. Point a browser or any
  app with proxy settings at a port.
- **Apps**: route a program through an exit without touching its settings. You can pick it from running
  programs, click its window or browse to its `.exe`. The whole program folder is caught, so its helper
  processes go the same way. The cost: Windows routes traffic by address, not by program, so while the list has
  any apps, all of the computer's traffic goes through Xray (extra load; VPNs of other programs do not work). If a
  program supports a proxy, point it at a Shuntway port instead; interception is for games, launchers and
  programs without proxy settings.
  **Proxy shortcut** (the second way, "How to run" when adding an app): the "<app> Shuntway" shortcut on the
  desktop starts the app with the proxy of its own port at once — no interception, no load, in any mode. The app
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
- **Leak protection** comes in two parts, both made of Windows Filtering Platform filters (the Windows firewall
  rules are never changed):
  - **temporary**: always on by itself while an interception mode runs. In "All…" modes only Xray reaches the
    internet; in "Ports and apps" with sites, DNS goes only through Shuntway. It lives only while Shuntway runs:
    on exit, crash, restart or power failure Windows removes it by itself;
  - **permanent** (optional, off by default): only Xray can reach the internet in any mode, also while the app is
    off or closed, and after a restart until Shuntway starts. The local network keeps working.
- **Updates**: on first start Shuntway downloads the latest Xray by itself. Once a day it checks GitHub for new
  versions of Xray and of Shuntway itself and only tells you: a dot on Settings and a note in the tray tooltip.
  Nothing is installed until you click **Check for updates**, which installs everything new at once: Xray is
  checked against your settings first, and Shuntway replaces its exe and restarts. Every download is verified by
  its SHA-256 checksum. The previous Xray version is kept for rollback, and only two versions are kept.
- **Quiet**: apart from that daily check, nothing runs in the background.
- Windows settings are left as they are: proxy, WinHTTP, adapter DNS, firewall rules. Temporary protection and
  site routes into the interception adapter exist only while Shuntway runs.

| Ports | Settings |
|---|---|
| ![Local proxy ports, each with its own exit](screenshots/ports-en.png) | ![Updates, leak protection, settings backup](screenshots/general-en.png) |

Screenshots use example addresses (203.0.113.x, 198.51.100.x).

## Install

1. Download `shuntway.exe` from the [latest release](https://github.com/sapronov-maks/shuntway/releases/latest).
2. Put it in a folder of your own, for example `C:\Users\<you>\Apps\Shuntway`. Don't move it later: autostart
   remembers the path.
3. Run it and allow administrator rights (modes that intercept apps need them). The file is not code-signed, so
   SmartScreen may warn you: click "More info" → "Run anyway".
4. On first start Shuntway downloads Xray from its GitHub releases. If that fails (no internet), use
   **Settings → General → Check for updates** later.
5. **Exits** → a group → **+ Add proxy**: proxy links, one per line (`#Name` at the end of a link sets its
   name), or the **Manually** tab.
6. **Settings → Ports → + Port**: a port number and a proxy for it.
7. Optional: in **Settings → General**, turn on "Start at Windows sign-in" and set "On startup" to "Turn on immediately".
8. Turn it on with the **On / Off** switch at the top right.

Settings are stored in `%APPDATA%\Shuntway\settings.json`. Proxy passwords are kept there in plain text.
Xray and working files are stored in `%LOCALAPPDATA%\Shuntway\`. A settings backup (**Save to file…**) also has
passwords in plain text, so keep it private.

If permanent protection has cut off your internet, open the window (the tray icon, or run `shuntway.exe` again) and
turn off **Settings → General → Leak protection → Permanent protection**. If the window won't open at all, run
`shuntway.exe --unblock`: it removes the filters the same way.

## Build

You need Windows 10/11 and a recent stable [Rust](https://rustup.rs/) (MSVC toolchain).

```
cargo build --release
```

The result is `target\release\shuntway.exe`. Run the tests with `cargo test`.

Interface strings are written in English in `ui/app.slint` (`@tr(...)`) and in the Rust code (`t!` / `tf!`
macros, `src/i18n.rs`). The Russian translation of the window is in `translations/ru/LC_MESSAGES/shuntway.po`
and is built into the exe.

## Support the project

Shuntway is free, with no ads and no telemetry. If it is useful to you, you can
[support the project](https://sapronov-maks.github.io/shuntway/support.html): by card (CloudTips, Boosty) or
with cryptocurrency.

## License

[GPL-3.0](LICENSE). Shuntway is built with [Slint](https://slint.dev) (GPL-3.0) and runs
[Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0), which it downloads from Xray's own releases.
Xray-core is not part of this repository.
