"""bbhx report — laporan HTML mandiri (stdlib-only) dari hasil JSONL swarm / JSON engine.

Pemakaian:
    python bbhx.py report hasil.jsonl -o report.html
    python bbhx.py report swarm1.jsonl swarm2.jsonl -o report.html --title "Engagement X"
    python bbhx.py report hasil.jsonl -o report.html --json        # ringkasan JSON di stdout
    python bbhx.py report hasil.jsonl -o report.html --no-raw      # tanpa lampiran JSON mentah
    python bbhx.py report hasil.jsonl -o report.html --no-redact   # lampiran tanpa masking rahasia

Input: file JSONL (satu baris = satu hasil: baris swarm `{target, lane, action, ok, engine, ...}`
atau dokumen JSON engine `{tool, ok, action, lane, target, ...}`), satu file JSON tunggal,
atau campuran (beberapa file).

Isi laporan: ringkasan (target/ok/gagal/shell/admin/vuln), tabel temuan (shell, akun admin,
vuln), tabel hasil per target (status, tahap auto, elapsed, proxy, error), rekap pemakaian
proxy, dan lampiran JSON mentah per target (nilai rahasia dimask default).
Semua nilai di-escape (aman dari HTML/JS injection dari data target).
"""

from __future__ import annotations

import html
import json
import os
import sys
import time
from typing import Any

from .swarm import extract_findings, extract_vuln_targets, proxy_usage_stats

REPORT_USAGE = """bbhx report - bikin laporan HTML mandiri dari hasil JSONL/JSON (hybrid Python)

Pemakaian:
  python bbhx.py report HASIL.jsonl [-o report.html] [opsi]
  python bbhx.py report file1.jsonl file2.json [-o report.html] [opsi]

Opsi:
  -o, --out FILE     file HTML output (default: report.html)
  --title TEKS       judul laporan (default: "Laporan bbhx")
  --json             cetak ringkasan JSON ke stdout (file HTML tetap ditulis)
  --no-raw           jangan sertakan lampiran JSON mentah per target
  --no-redact        jangan masking nilai rahasia (password/key/token) di lampiran
  --no-color         tanpa warna di output teks
  -h, --help         bantuan ini

Input: JSONL hasil `bbhx swarm --jsonl`, dokumen JSON engine bbhx, atau campuran.
Laporan: ringkasan, tabel shell/admin/vuln, hasil per target (lane/action/stages/elapsed/
proxy/error), rekap proxy, lampiran JSON mentah (rahasia dimask default), CSS inline,
tanpa aset eksternal. Semua nilai di-escape.

Contoh:
  python bbhx.py swarm -f targets.txt -a auto --jsonl hasil.jsonl
  python bbhx.py report hasil.jsonl -o laporan.html --title "Uji Kemanan Q1"
"""

SECRET_KEYS = {
    "key", "pass", "pwd", "password", "secret", "token", "nonce", "cookie", "cookies",
    "authorization", "hash", "sess", "session", "auth",
}
SECRET_SUFFIX = ("_pass", "_pwd", "_password", "_secret", "_token", "_key", "_hash", "_cookie", "_auth")


class ReportArgError(ValueError):
    pass


def parse_report_args(argv: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {
        "inputs": [], "out": None, "title": None, "json": False,
        "raw": True, "redact": True, "help": False, "color": True,
    }
    args = list(argv)
    # buang token 'report' pertama (kalau ada)
    for i, a in enumerate(args):
        if a == "report":
            del args[i]
            break
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-h", "--help"):
            opts["help"] = True
        elif a in ("-o", "--out"):
            i += 1
            if i >= len(args):
                raise ReportArgError(f"{a} butuh path file")
            opts["out"] = args[i]
        elif a == "--title":
            i += 1
            if i >= len(args):
                raise ReportArgError("--title butuh teks")
            opts["title"] = args[i]
        elif a == "--json":
            opts["json"] = True
        elif a == "--no-raw":
            opts["raw"] = False
        elif a == "--no-redact":
            opts["redact"] = False
        elif a == "--no-color":
            opts["color"] = False
        elif a.startswith("-"):
            raise ReportArgError(f"opsi tidak dikenal: {a}")
        else:
            opts["inputs"].append(a)
        i += 1
    if opts["out"] is None:
        opts["out"] = "report.html"
    if opts["title"] is None:
        opts["title"] = "Laporan bbhx"
    return opts


def _is_secret_key(k: Any) -> bool:
    kl = str(k).lower()
    if kl in SECRET_KEYS:
        return True
    return any(kl.endswith(s) for s in SECRET_SUFFIX)


def redact_secrets(o: Any, depth: int = 0) -> Any:
    """Return salinan struktur dengan nilai rahasia dimask '***' (kalau key sensitif)."""
    if depth > 30:
        return o
    if isinstance(o, dict):
        out: dict[str, Any] = {}
        for k, v in o.items():
            if _is_secret_key(k) and not isinstance(v, (dict, list)) and v not in (None, ""):
                out[k] = "***"
            else:
                out[k] = redact_secrets(v, depth + 1)
        return out
    if isinstance(o, list):
        return [redact_secrets(x, depth + 1) for x in o]
    return o


def _wrap_row(row: dict[str, Any]) -> dict[str, Any] | None:
    """Normalisasi baris: baris swarm (punya 'engine' dict) atau dokumen engine mentah."""
    eng = row.get("engine")
    if isinstance(eng, dict):
        d = dict(row)
        if not d.get("target"):
            d["target"] = eng.get("target")
        return d
    # dokumen engine mentah (punya tool/action/lane/ok)
    if any(k in row for k in ("tool", "action", "lane", "selftest", "home_code", "shell", "auto")):
        target = row.get("target")
        return {
            "target": target, "lane": row.get("lane"), "action": row.get("action"),
            "ok": bool(row.get("ok")), "exit": 0, "proxy": (row.get("http") or {}).get("proxy")
            if isinstance(row.get("http"), dict) else None,
            "error": row.get("error"), "elapsed_ms": int(row.get("elapsed_ms") or 0),
            "engine": row,
        }
    return None


def load_results(paths: list[str]) -> tuple[list[dict[str, Any]], list[str], int]:
    """Baca file input -> (rows, input_files, skipped_lines)."""
    rows: list[dict[str, Any]] = []
    skipped = 0
    used: list[str] = []
    for path in paths:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read()
        used.append(path)
        stripped = text.strip()
        if not stripped:
            continue
        # coba seluruh file sebagai satu dokumen JSON dulu
        whole: Any = None
        try:
            whole = json.loads(stripped)
        except Exception:
            whole = None
        if whole is not None:
            if isinstance(whole, dict):
                w = _wrap_row(whole)
                if w is not None:
                    rows.append(w)
                else:
                    skipped += 1
            elif isinstance(whole, list):
                for item in whole:
                    if isinstance(item, dict):
                        w = _wrap_row(item)
                        if w is not None:
                            rows.append(w)
                        else:
                            skipped += 1
                    else:
                        skipped += 1
            else:
                skipped += 1
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                skipped += 1
                continue
            if isinstance(obj, dict):
                w = _wrap_row(obj)
                if w is not None:
                    rows.append(w)
                else:
                    skipped += 1
            else:
                skipped += 1
    return rows, used, skipped


def _walk_shells(o: Any, out: list[str], depth: int = 0) -> None:
    if depth > 6:
        return
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "shell":
                u = None
                if isinstance(v, dict) and isinstance(v.get("url"), str):
                    u = v["url"]
                elif isinstance(v, str) and v.startswith("http"):
                    u = v
                if u and u not in out:
                    out.append(u)
            elif isinstance(v, (dict, list)):
                _walk_shells(v, out, depth + 1)
    elif isinstance(o, list):
        for x in o:
            _walk_shells(x, out, depth + 1)


def _row_shells(row: dict[str, Any]) -> list[str]:
    out: list[str] = []
    eng = row.get("engine")
    if isinstance(eng, dict):
        _walk_shells(eng, out)
    return out


def _row_admins(row: dict[str, Any]) -> list[str]:
    out: list[str] = []
    eng = row.get("engine")
    if isinstance(eng, dict):
        wa = eng.get("wpadmin")
        if isinstance(wa, dict) and wa.get("user_login"):
            out.append(str(wa["user_login"]))
        w2 = eng.get("wp2shell")
        if isinstance(w2, dict) and w2.get("user"):
            u = str(w2["user"])
            if u not in out:
                out.append(u)
    return out


def _row_stages(row: dict[str, Any]) -> str:
    eng = row.get("engine")
    if not isinstance(eng, dict):
        return ""
    auto = eng.get("auto")
    if not isinstance(auto, dict):
        return ""
    stages = auto.get("stages")
    if isinstance(stages, list):
        parts: list[str] = []
        for s in stages:
            if isinstance(s, dict) and s.get("stage"):
                st = s.get("status") or ("ok" if s.get("ok") else "?")
                parts.append(f"{s.get('stage')}:{st}")
        return " · ".join(parts)
    if isinstance(stages, dict):
        return " · ".join(f"{k}:{v}" for k, v in stages.items())
    return ""


def _row_vuln(row: dict[str, Any]) -> tuple[int, str]:
    eng = row.get("engine")
    if not isinstance(eng, dict):
        return 0, ""
    hits = eng.get("vuln_hits")
    if not isinstance(hits, list) or not hits:
        hits = eng.get("stack_hits")
    if not isinstance(hits, list) or not hits:
        return 0, ""
    samples: list[str] = []
    for h in hits:
        if not isinstance(h, dict):
            continue
        s = str(h.get("id") or h.get("target") or h.get("slug") or "").strip()
        cve = str(h.get("cve") or "").split(",")[0].strip()
        lab = (s + (" " + cve if cve and cve not in s else "")).strip()
        if lab and lab not in samples:
            samples.append(lab)
        if len(samples) >= 3:
            break
    return len(hits), ", ".join(samples)


def _esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _fmt_ms(v: Any) -> str:
    try:
        ms = int(v or 0)
    except Exception:
        return _esc(v)
    if ms >= 60000:
        return f"{ms / 60000:.1f} mnt"
    if ms >= 1000:
        return f"{ms / 1000:.1f} dtk"
    return f"{ms} ms"


_CSS = """
:root{--bg:#0f1419;--card:#171e26;--line:#26313d;--fg:#e6edf3;--mut:#9aa7b4;--ok:#2ea043;--bad:#d73a49;--warn:#d29922;--acc:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:24px 18px 48px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.meta{color:var(--mut);font-size:12px;margin-bottom:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0 6px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px}
.card .n{font-size:22px;font-weight:700}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card.ok .n{color:var(--ok)}.card.bad .n{color:var(--bad)}.card.warn .n{color:var(--warn)}.card.acc .n{color:var(--acc)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:13px}
th{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.04em;background:#121920}
tr:last-child td{border-bottom:0}td.brk{word-break:break-all}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;border:1px solid}
.badge.ok{color:#7ee787;border-color:var(--ok);background:rgba(46,160,67,.12)}
.badge.bad{color:#ff9aa5;border-color:var(--bad);background:rgba(215,58,73,.12)}
.mut{color:var(--mut)}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:8px 0;padding:8px 12px}
summary{cursor:pointer;font-weight:600}pre{overflow:auto;background:#0b1015;border:1px solid var(--line);border-radius:6px;padding:10px;font-size:12px;max-height:420px}
.empty{color:var(--mut);font-style:italic;margin:6px 0 0}
footer{margin-top:30px;color:var(--mut);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media print{body{background:#fff;color:#000}.card,table,details,pre{background:#fff;color:#000;border-color:#bbb}}
"""


def build_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    shells, admins = extract_findings(rows)
    vulns = extract_vuln_targets(rows)
    proxies = proxy_usage_stats(rows)
    targets = []
    seen: set[str] = set()
    for r in rows:
        t = str(r.get("target") or "")
        if t and t not in seen:
            seen.add(t)
            targets.append(t)
    ok_rows = sum(1 for r in rows if r.get("ok") is True)
    fail_rows = len(rows) - ok_rows
    total_ms = 0
    for r in rows:
        try:
            total_ms += int(r.get("elapsed_ms") or 0)
        except Exception:
            pass
    return {
        "rows": len(rows), "targets": len(targets), "ok": ok_rows, "fail": fail_rows,
        "shells": [[t, u] for t, u in shells],
        "admins": [[t, u] for t, u in admins],
        "vulns": [[t, c, s] for t, c, s in vulns],
        "proxies": proxies,
        "elapsed_ms_total": total_ms,
    }


def render_html(rows: list[dict[str, Any]], summary: dict[str, Any], title: str,
                redact: bool = True, raw: bool = True) -> str:
    generated = time.strftime("%Y-%m-%d %H:%M:%S")
    now_tz = time.strftime("%Z") or "local"
    out: list[str] = []
    out.append("<!doctype html>")
    out.append('<html lang="id"><head><meta charset="utf-8">')
    out.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    out.append('<meta name="generator" content="bbhx report">')
    out.append(f"<title>{_esc(title)}</title>")
    out.append(f"<style>{_CSS}</style></head><body><div class=\"wrap\">")
    out.append(f"<h1>{_esc(title)}</h1>")
    out.append(f'<div class="meta">Dibuat {_esc(generated)} {_esc(now_tz)} · bbhx report · '
               f'{summary["rows"]} baris hasil · {summary["targets"]} target unik</div>')

    # cards
    out.append('<div class="cards">')
    cards = [
        ("acc", summary["targets"], "target unik"),
        ("ok", summary["ok"], "ok"),
        ("bad", summary["fail"], "gagal"),
        ("acc", len(summary["shells"]), "shell"),
        ("warn", len(summary["admins"]), "akun admin"),
        ("warn", len(summary["vulns"]), "target vuln"),
        ("", _fmt_ms(summary["elapsed_ms_total"]), "total elapsed"),
    ]
    for cls, n, label in cards:
        c = f"card {cls}".strip()
        out.append(f'<div class="{c}"><div class="n">{_esc(n)}</div><div class="l">{_esc(label)}</div></div>')
    out.append("</div>")

    # findings: shells
    out.append(f"<h2>Shell ditemukan ({len(summary['shells'])})</h2>")
    if summary["shells"]:
        out.append('<table><thead><tr><th>#</th><th>Target</th><th>Shell URL</th></tr></thead><tbody>')
        for i, (t, u) in enumerate(summary["shells"], 1):
            out.append(f'<tr><td>{i}</td><td class="brk">{_esc(t)}</td><td class="brk mono">{_esc(u)}</td></tr>')
        out.append("</tbody></table>")
    else:
        out.append('<p class="empty">Tidak ada shell.</p>')

    # admins
    out.append(f"<h2>Akun admin dibuat/ditemukan ({len(summary['admins'])})</h2>")
    if summary["admins"]:
        out.append('<table><thead><tr><th>#</th><th>Target</th><th>User</th></tr></thead><tbody>')
        for i, (t, u) in enumerate(summary["admins"], 1):
            out.append(f'<tr><td>{i}</td><td class="brk">{_esc(t)}</td><td class="mono">{_esc(u)}</td></tr>')
        out.append("</tbody></table>")
    else:
        out.append('<p class="empty">Tidak ada akun admin baru.</p>')

    # vulns
    out.append(f"<h2>Vuln terdeteksi ({len(summary['vulns'])})</h2>")
    if summary["vulns"]:
        out.append('<table><thead><tr><th>#</th><th>Target</th><th>Jumlah</th><th>Ringkasan</th></tr></thead><tbody>')
        for i, (t, c, s) in enumerate(summary["vulns"], 1):
            out.append(f'<tr><td>{i}</td><td class="brk">{_esc(t)}</td><td>{_esc(c)}</td>'
                       f'<td class="brk">{_esc(s)}</td></tr>')
        out.append("</tbody></table>")
    else:
        out.append('<p class="empty">Tidak ada hit vuln di hasil.</p>')

    # results per row
    out.append(f"<h2>Hasil per target ({len(rows)})</h2>")
    if rows:
        out.append('<table><thead><tr><th>#</th><th>Target</th><th>Lane/Action</th><th>Status</th>'
                   '<th>Shell / Admin</th><th>Vuln</th><th>Tahap auto</th><th>Elapsed</th>'
                   '<th>Proxy</th><th>Error</th></tr></thead><tbody>')
        for i, r in enumerate(rows, 1):
            ok = r.get("ok") is True
            badge = '<span class="badge ok">OK</span>' if ok else '<span class="badge bad">GAGAL</span>'
            shells = _row_shells(r)
            admins = _row_admins(r)
            extras: list[str] = []
            for u in shells:
                extras.append(f'<div class="mono brk">{_esc(u)}</div>')
            for a in admins:
                extras.append(f'<div class="mut">admin: <span class="mono">{_esc(a)}</span></div>')
            vc, vs = _row_vuln(r)
            vtxt = f"{vc} · {vs}" if vc else ""
            stages = _row_stages(r)
            out.append(
                f"<tr><td>{i}</td><td class=\"brk\">{_esc(r.get('target'))}</td>"
                f"<td>{_esc(r.get('lane'))} / {_esc(r.get('action'))}</td>"
                f"<td>{badge}</td>"
                f"<td class=\"brk\">{''.join(extras)}</td>"
                f"<td class=\"brk\">{_esc(vtxt)}</td>"
                f"<td class=\"mono brk\">{_esc(stages)}</td>"
                f"<td class=\"mut\">{_esc(_fmt_ms(r.get('elapsed_ms')))}</td>"
                f"<td class=\"mono brk\">{_esc(r.get('proxy') or '')}</td>"
                f"<td class=\"brk\">{_esc(r.get('error') or '')}</td></tr>"
            )
        out.append("</tbody></table>")
    else:
        out.append('<p class="empty">Tidak ada baris hasil.</p>')

    # proxies
    if summary["proxies"]:
        out.append(f"<h2>Rekap proxy ({len(summary['proxies'])})</h2>")
        out.append('<table><thead><tr><th>Proxy</th><th>Attempt</th><th>OK</th><th>Gagal</th><th>Target</th></tr></thead><tbody>')
        for p in summary["proxies"]:
            out.append(f'<tr><td class="mono brk">{_esc(p.get("proxy"))}</td><td>{_esc(p.get("attempts"))}</td>'
                       f'<td>{_esc(p.get("ok"))}</td><td>{_esc(p.get("fail"))}</td><td>{_esc(p.get("targets"))}</td></tr>')
        out.append("</tbody></table>")

    # raw appendix
    if raw and rows:
        out.append(f"<h2>Lampiran: JSON mentah per target ({len(rows)})"
                   + ("" if redact else " — TANPA REDAKSI") + "</h2>")
        for i, r in enumerate(rows, 1):
            eng = r.get("engine")
            payload = redact_secrets(eng) if redact else eng
            pretty = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
            out.append(f"<details><summary>#{i} {_esc(r.get('target'))} — {_esc(r.get('lane'))}/{_esc(r.get('action'))}"
                       f" — {'OK' if r.get('ok') is True else 'GAGAL'}</summary>"
                       f"<pre class=\"mono\">{_esc(pretty)}</pre></details>")

    out.append('<footer>Laporan dihasilkan oleh bbhx report (hybrid Python, stdlib-only). '
               'Gunakan hanya untuk sistem yang lo punya sendiri atau yang lo punya izin tertulis untuk diuji.</footer>')
    out.append("</div></body></html>")
    return "\n".join(out) + "\n"


def _cprint(msg: str, color: bool) -> None:
    try:
        sys.stdout.write(msg + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def run_report(argv: list[str], root: str) -> int:
    try:
        opts = parse_report_args(argv)
    except ReportArgError as e:
        sys.stderr.write("report: " + str(e) + "\n\n" + REPORT_USAGE)
        return 1
    if opts["help"]:
        _cprint(REPORT_USAGE, opts["color"])
        return 0
    if not opts["inputs"]:
        sys.stderr.write("report: butuh minimal satu file input JSONL/JSON\n\n" + REPORT_USAGE)
        return 1
    for p in opts["inputs"]:
        if not os.path.isfile(p):
            sys.stderr.write(f"report: file tidak ditemukan: {p}\n")
            return 1
    try:
        rows, used, skipped = load_results(opts["inputs"])
    except Exception as e:
        sys.stderr.write(f"report: gagal baca input: {e}\n")
        return 1
    if not rows:
        sys.stderr.write(f"report: tidak ada baris hasil yang valid di {', '.join(used)}"
                         + (f" ({skipped} baris dilewati)" if skipped else "") + "\n")
        return 1
    summary = build_summary(rows)
    doc = render_html(rows, summary, opts["title"], redact=opts["redact"], raw=opts["raw"])
    out_path = opts["out"]
    try:
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(doc)
    except Exception as e:
        sys.stderr.write(f"report: gagal tulis {out_path}: {e}\n")
        return 1
    if opts["json"]:
        j = {
            "ok": True, "report": os.path.abspath(out_path), "inputs": used,
            "rows": summary["rows"], "targets": summary["targets"],
            "ok_count": summary["ok"], "fail_count": summary["fail"],
            "shells": summary["shells"], "admins": summary["admins"],
            "vulns": summary["vulns"], "proxies": summary["proxies"],
            "skipped_lines": skipped, "redact": bool(opts["redact"]), "raw": bool(opts["raw"]),
            "bytes": len(doc.encode("utf-8")),
        }
        sys.stdout.write(json.dumps(j, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    else:
        _cprint(f"[+] report ditulis: {os.path.abspath(out_path)} "
                f"({summary['targets']} target, {summary['ok']} ok / {summary['fail']} gagal, "
                f"{len(summary['shells'])} shell, {len(summary['admins'])} admin, "
                f"{len(summary['vulns'])} vuln" + (f", {skipped} baris dilewati" if skipped else "") + ")",
                opts["color"])
    return 0
