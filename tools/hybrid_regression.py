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
    site_url = f"http://127.0.0.1:{site_port}"
    php_url = f"http://127.0.0.1:{php_port}"
    proxy_host = f"127.0.0.1:{proxy_port}"
    proxy_url = f"http://{proxy_host}"
    proxy2_host = f"127.0.0.1:{proxy2_port}"
    proxy2_url = f"http://{proxy2_host}"
    print(f"site={site_url} php={php_url} proxy={proxy_url} proxy2={proxy2_url}")
    print("=" * 72)
    swarm_tmp = tempfile.mkdtemp(prefix="bbhx_swarm_")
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
    finally:
        for srv in (site, proxy, proxy2, php_srv):
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        shutil.rmtree(swarm_tmp, ignore_errors=True)

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    failed = len(RESULTS) - passed
    print("=" * 72)
    print(f"HASIL: {passed}/{len(RESULTS)} PASS, {failed} FAIL")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
