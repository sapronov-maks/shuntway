"""Пробный запуск выпускных exe на чистом Windows Server (GitHub Actions, windows.yml).

Папка с exe, затем папки Xray вида <папка>/<версия>/xray.exe. Для каждой версии Xray: порт напрямую, порт через прокси,
«Порты и программы» с одним сайтом (сайт — через прокси, остальное — напрямую), выключение. Прокси — свой, здесь же:
на HTTP (порт 80) отвечает меткой, остальное (шифрованный DNS) пропускает. Настройки машины пишутся начисто —
запускать только на одноразовой.
"""
import json, os, re, shutil, socket, socketserver, subprocess, sys, threading, time
from pathlib import Path

BIN = Path(sys.argv[1]).resolve()
XRAYS = [Path(p).resolve() for p in sys.argv[2:]]
OUT = Path(os.environ.get("SMOKE_OUT", ".")).resolve()
MARK = b"via-test-proxy"
SITE, OTHER = "http://example.com/", "http://example.org/"
APPDATA, LOCAL = Path(os.environ["APPDATA"]) / "Shuntway", Path(os.environ["LOCALAPPDATA"]) / "Shuntway"
seen, failed = [], []
# Прокси — на той же машине, а Shuntway не пускает её программы к известным серверам DNS: 1.1.1.1 — с другого адреса
# Cloudflare (сертификат тот же). У настоящего прокси, на другой машине, этого нет.
DOH = {"1.1.1.1": "162.159.36.1"}


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        s, head = self.request, b""
        while b"\r\n\r\n" not in head:
            d = s.recv(4096)
            if not d:
                return
            head += d
        head, rest = head.split(b"\r\n\r\n", 1)
        target = head.split()[1].decode()
        seen.append(target)
        host, port = target.rsplit(":", 1)
        s.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        if port == "80":
            rest or s.recv(4096)
            s.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(MARK), MARK))
            return
        try:
            up = socket.create_connection((DOH.get(host, host.strip("[]")), int(port)), 10)
            up.settimeout(None)
            up.sendall(rest)
        except OSError:
            return

        def pump(a, b):
            try:
                while d := a.recv(65536):
                    b.sendall(d)
            except OSError:
                pass
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        t = threading.Thread(target=pump, args=(up, s), daemon=True)
        t.start()
        pump(s, up)
        t.join(5)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


def ok(name, cond, info=""):
    print(("ok    " if cond else "FAIL  ") + name + (f" — {info}" if info and not cond else ""), flush=True)
    if not cond:
        failed.append(name)


def cli(*a):
    r = subprocess.run([BIN / "shuntway-cli.exe", *a, "--json"], capture_output=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def curl(url, *a):
    r = subprocess.run(["curl.exe", "-sS", "-m", "15", "--noproxy", "", *a, url], capture_output=True, timeout=30)
    return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace").strip()


def wait(f, sec=20):
    end = time.time() + sec
    while time.time() < end:
        if f():
            return True
        time.sleep(0.5)
    return False


def stop(p):
    p.kill()
    p.wait()
    wait(lambda: b"xray.exe" not in subprocess.run(["tasklist"], capture_output=True).stdout, 10)


def start(*a):
    return subprocess.Popen([BIN / "shuntway.exe", "--portable", *a])


def imports():
    """Лишних библиотек нет: на чистом Windows их может не быть."""
    for exe in ("shuntway.exe", "shuntway-cli.exe"):
        found = sorted(set(re.findall(rb"(?i)(?:vcruntime|msvcp|ucrtbase|api-ms-win-crt)[\w.-]*\.dll", (BIN / exe).read_bytes())))
        ok(f"{exe}: C++ runtime inside", not found, str(found))


def fresh(xray):
    for d in (APPDATA, LOCAL):
        shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(xray, LOCAL / "core" / xray.name)


def scenario(xray):
    v = xray.name
    fresh(xray)
    app = start("--tray")
    try:
        up = wait(lambda: cli("status")[0] == 0)
        ok(f"{v}: starts and answers", up, f"exit code {app.poll()}, {cli('status')[1][:300]}")
        if not up:
            return
        settings = {
            "groups": [{"id": "g1", "name": "Test", "proxies": [
                {"id": "p1", "name": "test", "kind": {
                    "type": "http", "address": "127.0.0.1", "port": 18140, "user": "", "pass": "",
                    "tls": False, "sni": "", "block_udp": False}}]}],
            "ports": [
                {"listen": "127.0.0.1", "port": 18130, "name": "direct", "target": {"via": "direct"}},
                {"listen": "127.0.0.1", "port": 18131, "name": "proxy", "target": {"via": "proxy", "id": "p1"}}],
            "sites": [{"domain": "example.com", "extra": [], "target": {"via": "proxy", "id": "p1"}}],
            "mode": "ports_only", "block_dns_bypass": True, "update_check": False,
        }
        f = OUT / "settings-test.json"
        f.write_text(json.dumps(settings), encoding="utf-8")
        for step in (("import", str(f)), ("on",)):
            code, text = cli(*step)
            ok(f"{v}: {step[0]}", code == 0, text[:500])
        st = json.loads(cli("status")[1])
        ok(f"{v}: runs this Xray", v in json.dumps(st), json.dumps(st)[:400])

        wait(lambda: curl(SITE, "-x", "http://127.0.0.1:18130")[0] == 0, 15)
        c, body, e = curl(SITE, "-x", "http://127.0.0.1:18130")
        ok(f"{v}: direct port", c == 0 and MARK not in body and body, e)
        c, body, e = curl(SITE, "-x", "http://127.0.0.1:18131")
        ok(f"{v}: proxy port", c == 0 and body == MARK, e or repr(body[:80]))

        code, text = cli("mode", "apps")
        ok(f"{v}: mode apps", code == 0, text[:500])
        got = wait(lambda: curl(SITE)[1] == MARK, 30)
        ok(f"{v}: listed site goes through the proxy", got, str(curl(SITE)))
        c, body, e = curl(OTHER)
        ok(f"{v}: other sites stay direct", c == 0 and body and MARK not in body, e or repr(body[:80]))
        ok(f"{v}: other sites unseen by the proxy", not any("example.org" in t for t in seen))

        ok(f"{v}: programs cannot bypass Shuntway DNS", curl("https://1.1.1.1/cdn-cgi/trace", "-k", "-m", "5")[0] != 0)

        code, text = cli("off")
        ok(f"{v}: off", code == 0, text[:500])
        back = wait(lambda: (lambda r: r[0] == 0 and r[1] and MARK not in r[1])(curl(SITE)), 30)
        ok(f"{v}: site is direct again", back, str(curl(SITE)))
        ok(f"{v}: DNS servers are open again", curl("https://1.1.1.1/cdn-cgi/trace", "-k", "-m", "10")[0] == 0)
        log = cli("log", "200")[1]
        (OUT / f"log-{v}.txt").write_text(log, encoding="utf-8")
        ok(f"{v}: no deprecated settings", v == "26.11.9" or "deprecated" not in log, "see log")
        ok(f"{v}: still running", app.poll() is None, f"exit code {app.poll()}")
    finally:
        try:
            (OUT / f"log-{v}.txt").write_text(cli("log", "200")[1], encoding="utf-8")
        except Exception as e:
            print("log:", e)
        stop(app)


def shots():
    """Снимки окна — посмотреть глазами."""
    for page in range(4):
        f = OUT / f"page-{page}.bmp"
        app = start("--offscreen", f"--shot={f}", f"--page={page}")
        ok(f"window page {page}", wait(lambda: f.is_file() and f.stat().st_size > 10000, 20), f"exit code {app.poll()}")
        time.sleep(0.5)
        stop(app)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    srv = Server(("127.0.0.1", 18140), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    imports()
    for x in XRAYS:
        scenario(x)
    shots()
    print("proxy saw:", sorted(set(seen)))
    print(f"\n{len(failed)} failed" + "".join(f"\n  {f}" for f in failed))
    sys.exit(bool(failed))
