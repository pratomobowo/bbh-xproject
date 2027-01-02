# bbhx — Ide Pengembangan ("biar galak")

Dokumen ini nyatet ide-ide pengembangan bbhx (branch `hybrid`, engine PHP + opener Python).
Urutan prioritas = urutan pembahasan; status ditandai biar kelihatan mana yang udah jalan.

Status: `[ ]` belum, `[~]` jalan sebagian, `[x]` selesai.

---

## 1. Swarm / multi-target di Python

`[x]` selesai di branch `hybrid` (`bbhxlib/swarm.py`, tes 8a–8h di `tools/hybrid_regression.py`)

- `python bbhx.py swarm -f targets.txt -a auto --workers 8 --jsonl hasil.jsonl`
- Tiap worker spawn engine PHP (`--json`), ada **resume** (skip target yang sudah `ok=true`), timeout, retry, dan **proxy pool** (`--proxies proxies.txt`, rotasi per target/attempt).
- Auto-pilih lane per target: `stack` dulu → kalau PHP 8.4.26/Apache kena `php2shell`, jalan `php2shell`; kalau WordPress pakai lane `wp` + action `auto`; fallback cross-lane kalau lane `wp` gagal di target yang cocok php2shell.
- Ringkasan akhir: target mana yang dapat shell/admin/vuln, berapa lama, plus rekap pemakaian proxy (`ok`/`gagal`/`attempt` per proxy; belum ada klaim "mati" otomatis).
- Engine PHP gak diubah → risiko regresi kecil.

## 2. Auto full-chain (PHP)

`[ ]`

- `auto` sekarang: scan → plan → `acquire_shell` (berhenti di sukses pertama) → info → 1 command.
- **Fallback cross-lane**: lane `wp` gagal total → cek stack PHP → otomatis coba `php2shell`.
- **Lanjut setelah shell**: `upgrade` ke shell v4 → `persist` (mu-plugin) → `wpadmin` admin cadangan → `harvest` wp-config/DB → `cmd`/`dump`.
- Coba semua vektor yang relevan (kumpulin semua shell/akun yang berhasil, pilih yang terbaik) alih-alih berhenti di satu.
- Tambah opsi `--auto-full` / `--auto-cleanup` biar bisa sekalian bersih-bersih jejak.

## 3. Post-exploit lebih galak (aksi baru shell v4 + CLI)

`[ ]` (target implementasi kedua)

- `harvest`: auto-kumpulin `wp-config.php` creds, `wp_users` hash, token/API key di `wp_options`/plugin, `.env`, `.git/config`, private key, file backup — output JSON rapi.
- `privesc`: checklist otomatis `sudo -n -l`, SUID/SGID, cron writable, docker socket, `wp-config.php` writable, capabilities → peluang naik root.
- `pivot`: portscan / curl internal dari server target (127.0.0.1, RFC1918), baca env/metadata cloud.
- `persist` diperkuat (mu-plugin + drop-in + cron) dan `cleanup`/`wipe`: hapus shell, persist, user `bbhx_*`, komentar, cache, backup wp-config.
- **Terminal interaktif Python** lewat HTTP shell: persistent cwd, history, upload/download, auto-reconnect (`python bbhx.py tty -u URL --shell URL`).

## 4. Vektor baru

`[ ]`

- **Gravity Forms**: tambah CVE-2026-121566 (`copy_post_image`) dan CVE-2026-118130 (`upload_tmp_file`) di luar 19513 yang sudah ada → nambah jalur file write/polyglot.
- **Generic config/backup scanner**: `.env`, `wp-config.php.bak/.old/~`, `.git/`, `debug.log`, `*.sql`, xmlrpc pingback SSRF, REST user enum → hasilnya bisa jadi kredensial/vektor di `auto_plan()`.
- Update `vuln_db()` + `auto_plan()` tiap modul baru.

## 5. Proxy pool + WAF adaptive

`[ ]`

- `--proxy @proxies.txt` di PHP `Http` (rotasi per request, cooldown kalau 403/429), deteksi Cloudflare/Wordfence lalu backoff/ganti proxy.
- Opsional `curl_cffi` buat impersonate TLS/JA3 kalau target pakai WAF ketat (belum terinstall, jadi optional).

## 6. Report / evidence

`[ ]`

- `python bbhx.py report hasil.jsonl -o report.html` — ringkasan per target: vuln, shell URL, proof, admin dibuat, timeline, rekomendasi. Cocok dipasangkan sama swarm.

---

## Catatan eksekusi

- Prioritas yang dipilih: **1 (swarm + proxy pool)** dulu, lalu **3 (post-exploit: harvest/privesc/pivot/persist/cleanup + tty Python)**.
- Semua fitur buat pengujian ke sistem yang lo punya sendiri atau yang lo punya izin tertulis buat dites.
