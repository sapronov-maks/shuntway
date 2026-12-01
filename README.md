# Shuntway

**English** · [Русский](README.ru.md)

A lightweight Windows and Linux app on top of [Xray-core](https://github.com/XTLS/Xray-core): every consumer (a local port,
an app, a website or the whole computer) gets its own exit. An exit is a proxy (HTTP, HTTPS, SOCKS5, VLESS) or
a direct connection. Only what you choose goes through a proxy; everything else goes direct.

The interface is in English and Russian. By default it follows the system language, and you can switch it in
Settings → General.

On Linux only the ports work for now (see [Linux](#linux)); everything else below is for Windows.

![Exits: proxies with exit IP, country and latency](screenshots/exits-en.png)

## Features

- **Ports**: local proxy ports (HTTP and SOCKS5), each one sending traffic to its own exit. Point a browser or any
  app with proxy settings at a port.
- **Apps**: route a program through an exit without touching its settings. You can pick it from running
  programs, click its window or browse to its `.exe`. The whole program folder is caught, so its helper
  processes go the same way.
- **Sites**: route a domain (with subdomains) or an IP address through an exit.
- **Modes** (top right of the window, also in the tray menu):

  | Mode | What goes through a proxy |
  |---|---|
  | Ports only | only apps that use the app's ports; nothing is intercepted |
  | Ports and apps | ports, apps and sites by their rules; the rest is direct |
  | All except exclusions | the whole computer through the VPN exit; ports, apps and sites by their rules |
  | All via VPN | the whole computer and all ports through the VPN exit, no rules |

- **Exits**: groups of proxies, pasted as a list (`http://…`, `https://…`, `socks5://…`, `vless://…`,
  `ip:port:login:password`). Check them with a button: latency, exit IP and country. VLESS supports Reality,
  TCP with Vision or Mux, and XHTTP (including the `extra` parameter from the link).
- **Leak protection** (optional, off by default). While it is on, only Xray can reach the internet. If Xray stops,
  the app is turned off or closed, there is no internet. The local network keeps working. It uses Windows
  Filtering Platform filters and never changes the Windows firewall rules.
- **Updates**: on first start Shuntway downloads the latest Xray by itself. Once a day it checks GitHub for new
  versions of Xray and of Shuntway itself and only tells you: a dot on Settings and a note in the tray tooltip.
  Nothing is installed until you click **Check for updates**, which installs everything new at once: Xray is
  checked against your settings first, and Shuntway replaces its exe and restarts. Every download is verified by
  its SHA-256 checksum. The previous Xray version is kept for rollback, and only two versions are kept.
- **Quiet**: apart from that daily check, nothing runs in the background.
- Windows proxy settings, WinHTTP, DNS and the firewall are left as they are.

| Ports | Settings |
|---|---|
| ![Local proxy ports, each with its own exit](screenshots/ports-en.png) | ![Language, startup, updates and leak protection](screenshots/general-en.png) |

Screenshots use example addresses (203.0.113.x, 198.51.100.x).

## Install

1. Download `shuntway.exe` from the [latest release](https://github.com/sapronov-maks/shuntway/releases/latest).
2. Put it in a folder of your own, for example `C:\Users\<you>\Apps\Shuntway`. Don't move it later: autostart
   remembers the path.
3. Run it and allow administrator rights (modes that intercept apps need them). The file is not code-signed, so
   SmartScreen may warn you: click "More info" → "Run anyway".
4. On first start Shuntway downloads Xray from its GitHub releases. If that fails (no internet), use
   **Settings → General → Check for updates** later.
5. **Exits** → a group → **Paste list**: proxy links, one per line. `#Name` at the end of a link sets its name.
6. **Settings → Ports → + Port**: a port number and a proxy for it.
7. Optional: in **Settings → General**, turn on "Start at Windows sign-in" and set "On startup" to "Turn on immediately".
8. Turn it on with the **On / Off** switch at the top right.

Settings are stored in `%APPDATA%\Shuntway\settings.json`. Proxy passwords are kept there in plain text.
Xray and working files are stored in `%LOCALAPPDATA%\Shuntway\`. A settings backup (**Save to file…**) also has
passwords in plain text, so keep it private.

If leak protection has cut off your internet, open the window (the tray icon, or run `shuntway.exe` again) and
turn off **Settings → General → Leak protection → Internet via Xray only**. If the window won't open at all, run
`shuntway.exe --unblock`: it removes the filters the same way.

## Linux

Works on any distribution with a desktop: Ubuntu 22.04+, Debian 12+, Linux Mint 21+, Fedora, Manjaro and others,
on Wayland and X11, in GNOME, KDE Plasma, Cinnamon, XFCE.

What works now: exits (groups, paste, checks), **ports**, autostart, updates, the tray icon. Apps, sites, the
"All…" modes and leak protection are Windows-only for now, so on Linux the app is always in "Ports only" mode and
those parts of the window are hidden. Root rights are not needed.

1. Download `shuntway-x86_64.AppImage` from the [latest release](https://github.com/sapronov-maks/shuntway/releases/latest).
2. Put it in a folder of your own, for example `~/Apps`, and make it executable: `chmod +x shuntway-x86_64.AppImage`
   (or file properties → "Allow executing"). Don't move it later: autostart remembers the path.
3. Run it. Then the same steps as on Windows: Xray is downloaded on first start, add exits and ports.

The tray icon uses the StatusNotifierItem standard. KDE, Cinnamon, XFCE and Ubuntu show it out of the box; plain
GNOME (for example Debian) needs the "AppIndicator and KStatusNotifierItem Support" extension. Without a tray the
window minimizes instead of hiding when you close it.

Settings are stored in `~/.config/shuntway/settings.json` (readable only by you), Xray and working files in
`~/.local/share/shuntway/`, autostart in `~/.config/autostart/shuntway.desktop`.

## Build

You need a recent stable [Rust](https://rustup.rs/): on Windows 10/11 the MSVC toolchain; on Linux also the
fontconfig headers (`libfontconfig1-dev` on Debian/Ubuntu, `fontconfig` on Arch/Manjaro, `fontconfig-devel` on
Fedora).

```
cargo build --release
```

The result is `target\release\shuntway.exe` (Windows) or `target/release/shuntway` (Linux). Run the tests with
`cargo test`. The Linux AppImage is packed by `res/linux/build-appimage.sh`; release files are built by GitHub
Actions on Ubuntu 22.04, so they run on older distributions too.

System-specific code is in `src/sys/` (`win.rs`, `linux.rs`) and `src/tray.rs`; everything else is shared.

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
