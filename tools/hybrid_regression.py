#!/usr/bin/env python3
"""bbhx hybrid regression test harness (stdlib-only, lintas OS).

Ngikutin cakupan yang dulu dites manual pakai PowerShell (run_proxy_test.ps1):
  - selftest teks + JSON (70 cek)
  - doctor (Python + engine PHP)
  - CLI pass-through Python -> PHP (JSON sama dengan php bbhx.php)
  - JSON exit awal (cmd tanpa --cmd, tanpa URL, lane error, proxy invalid)
  - dummy site + logging proxy (built-in Python, tanpa PHP server):
      A. --proxy
      B. --stealth --proxy
      C. --rotate-ua --delay 100 langsung
      D. proxy mati -> JSON ok=false + exit 1
  - menu interaktif Python via pipe (banner sekali, opsi lanjutan proxy/stealth/timeout/ua)

Pakai:
    python tools/hybrid_regression.py
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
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
        body = (b"<!doctype html><html><head><title>Dummy Site</title></head>"
                b"<body>hello from dummy site</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "DummySite/1.0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        srv = self.server
        with srv.log_lock:  # type: ignore[attr-defined]
            srv.log.append({"method": self.command, "path": self.path,  # type: ignore[attr-defined]
                            "ua": self.headers.get("User-Agent", ""), "t": time.time()})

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
    site_url = f"http://127.0.0.1:{site_port}"
    proxy_host = f"127.0.0.1:{proxy_port}"
    proxy_url = f"http://{proxy_host}"
    print(f"site={site_url} proxy={proxy_url}")
    print("=" * 72)
    try:
        # ---- 1. selftest teks
        rc, out, err, ms = run_cli(["selftest", "--no-color"], timeout=180)
        plus, minus = out.count("[+]"), out.count("[-]")
        check("selftest teks 70 hijau", rc == 0 and plus == 70 and minus == 0,
              f"exit={rc} plus={plus} minus={minus} {int(ms)}ms")

        # ---- 2. selftest JSON
        rc, out, err, ms = run_cli(["selftest", "--json"], timeout=180)
        j = parse_json(out)
        st = (j or {}).get("selftest") or {}
        check("selftest --json ok=true total=70 failed=0",
              rc == 0 and j is not None and j.get("ok") is True
              and st.get("total") == 70 and st.get("failed") == 0,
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
    finally:
        for srv in (site, proxy):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("=" * 72)
    print(f"HASIL: {passed}/{len(RESULTS)} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
