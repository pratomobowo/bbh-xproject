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

`[x]` selesai di branch `hybrid` (`lib/auto.php`, `lib/acquire.php`, `lib/commands.php`, `lib/core.php`, `bbhx.php`; selftest 79 cek, regression 47 cek)

- `auto` default tetap **aman/non-destruktif**: scan → plan → inject (berhenti di shell pertama) → info → cmd.
- **Fallback cross-lane**:
  - `wp` gagal total → cek `stack` PHP + Apache vs profil php2shell. Chain p2s cuma dijalankan kalau ada bukti eksplisit (`--probe`, atau `--cmd` + `--fetch`); tanpa itu dicatat `fallback skipped` (profil cocok, alasan butuh flag). Hasil masuk record `auto.fallback` + stage `fallback_php2shell`.
  - `php2shell` gagal di gate/profile/chain + target WordPress → jalanin `auto` lane wp (record `auto` + `fallback` from php2shell). `--no-fallback` matiin dua arah.
- **Mode galak (opt-in `--auto-full`)**: `acquire_shell()` mode koleksi ngumpulin semua kandidat shell terverifikasi (maks 6, vektor payload-server berat di-skip kalau sudah ada kandidat) → `auto_pick_shell()` pilih terbaik (versi shell tertinggi, exec_engine sebagai nilai tambah) → upgrade ke v4 bila perlu → `harvest` → `wpadmin` (admin cadangan) → `persist` (default `mu`; `--op` buat mode lain) → `dump` (cuma kalau `--out`/`--tables`) → `cmd`. Semua tahap ada di `auto.stages` + record masing-masing; stage yang gagal di tengah nggak membatalkan tahap lain (soft mode `_soft`).
- **Bersih-bersih (opt-in)**: `--auto-cleanup` = `cleanup --force` (persist/user/komentar bbhx*/`--paths`) di akhir; `--auto-wipe` = `wipe --force` + best-effort wipe kandidat shell lain (self-delete masing-masing).
- `--shell-url URL` yang terverifikasi dipakai langsung sebagai kandidat tunggal (tanpa acquire) — berguna buat reuse shell / tes deterministik.
- JSON: `ok` buat `auto`/`exploit` = `dry_run` || `shell` non-kosong || `ics_inject.ok` || `fallback.ok`; buat `php2shell` = `php2shell.ok` || `auto.ok` (fallback).
- **Belum dites live**: upgrade v2/v3 → v4 di dalam `--auto-full` (selftest baru unit/integration v4), dan wipe kandidat shell lain (>1 kandidat) di lab (baru lewat kode + unit).

## 3. Post-exploit lebih galak (aksi baru shell v4 + CLI)

`[x]` selesai di branch `hybrid` (`lib/shell.php`, `lib/commands.php`, `bbhx.php`, `lib/core.php`, `bbhxlib/tty.py`; selftest 76 cek, regression 38 cek)

- **Payload shell v4** (`lib/shell.php`): helper + aksi baru `harvest`, `privesc`, `pivot`, `persist` (diperkuat), `cleanup`, `wipe` (butuh `confirm=1`; cleanup/wipe gak pernah jalan tanpa konfirmasi).
- **CLI** (`bbhx.php`): action `harvest`, `privesc`, `pivot [--hosts h1,h2] [--ports p1,p2] [--no-meta]`, `persist [--op mu,dropin,ini,cron] [--dir PATH]`, `cleanup|wipe --force [--paths f1,f2]`; semua masuk JSON seragam.
- `harvest`: wp-config (define + secrets), `wp_users` hash + tipe, `wp_options` sensitif (pass/secret/token/api key/license/smtp/webhook/aws/private), `.env`, `.git/config` (kredensial di-mask), private key, backup/log, env var sensitif; scan file dibatasi docroot/cwd/folder shell (skip `wp-admin`/`wp-includes`/`.git`/`node_modules`, maks 3000 file, depth 4).
- `privesc`: user/uid/gid, `whoami /groups` (Windows) atau `id` (POSIX), `sudo -n -l`, SUID/SGID, `getcap`, cron writable, `wp-config.php` writable, docker/podman socket, `/etc/shadow` readable, env secrets → daftar `potentials`.
- `pivot`: portscan TCP loopback + `SERVER_ADDR` + hostname + gateway (`/proc/net/route`) + `--hosts`, banner grab (HEAD utk port HTTP), metadata cloud (AWS IMDSv1+IMDSv2, GCP, Azure, DO, Alibaba, OpenStack; timeout 0.8s), `/proc/1/cgroup` + `/.dockerenv`, env secrets.
- `persist` diperkuat: mu-plugin (default `wp-content/mu-plugins/bbhx-persist.php` atau `--dir`), drop-in `wp-content/advanced-cache.php`, `.user.ini` (`auto_prepend_file`), cron `BBHX_CRON` tiap menit (POSIX); file asing **tidak ditimpa** (dilaporkan `skipped`).
- `cleanup`: hapus drop-in/`.user.ini`/mu-plugin bertanda bbhx, entry cron bbhx, restore `wp-config.php` dari `.bbhx-bak`, hapus user `bbhx_*`/`bbhx-ap*`/`wp_svc_*` + usermeta, komentar `bbhx*` + commentmeta, file ekstra `--paths`; `wipe` = cleanup + `unlink` file shell sendiri.
- **Terminal interaktif Python**: `python bbhx.py tty -u URL [--shell URL] [--key K] [--cmd CMD]` — cwd persisten (`cd`, `pwd`), history (`~/.bbhx_tty_history`), builtin download/upload (multipart), auto-reconnect/retry, raw line editor (msvcrt/termios, fallback `input()`), shell URL dari `--shell` atau state file engine (`bbhx_state_<md5(base)>.json` → `shell.url`).
- **Belum**: pivot ke seluruh RFC1918 (sekarang loopback/local + `--hosts`), cache/user session cleanup selain yang disebut di atas.

## 4. Vektor baru

`[ ]`

- **Gravity Forms**: tambah CVE-2026-121566 (`copy_post_image`) dan CVE-2026-118130 (`upload_tmp_file`) di luar 19513 yang sudah ada → nambah jalur file write/polyglot.
- **Generic config/backup scanner**: `.env`, `wp-config.php.bak/.old/~`, `.git/`, `debug.log`, `*.sql`, xmlrpc pingback SSRF, REST user enum → hasilnya bisa jadi kredensial/vektor di `auto_plan()`.
- Update `vuln_db()` + `auto_plan()` tiap modul baru.

## 5. Proxy pool + WAF adaptive

`[x]` selesai di branch `hybrid` (`lib/core.php`, `bbhx.php`, `bbhx.py`, `lib/commands.php`; selftest 79 cek, regression 47 cek)

- **Proxy pool di engine PHP** (`Http`): `--proxies FILE` (file proxy satu per baris, `#` komentar, duplikat dibuang, baris invalid dihitung) atau `--proxy @FILE`; `--proxy URL` tetap jalan (pool 1). Rotasi round-robin per request, proxy yang kena WAF / konek gagal di-cooldown (`--proxy-cooldown SEC`, default 60, berlipat per streak) lalu pindah ke proxy berikutnya; kalau konek gagal, retry ke proxy lain (maks `waf_retries + 1`).
- **Deteksi WAF** (`bbhx_waf_detect`): Cloudflare (`cf-mitigated`, body challenge `Just a moment`/`Enable JavaScript and cookies`, 429/503/52x + `cf-ray`), Imunify360 (`imunify` di body/server), Wordfence, 429 umum (baca `Retry-After`).
- **Retry adaptif** (`--waf-retries N`, default 2; `--waf-backoff MS`, default 500): backoff eksponensial + jitter (+ `Retry-After`, maks 5 dtk), rotasi proxy + UA (bila `--rotate-ua`/`--stealth`), lalu lanjut. Statistik masuk `http.waf` di JSON: `events`, `kinds`, `retries`, `requests`, `proxies` (per proxy: `ok`/`waf`/`conn_fail`).
- **Catatan jujur**: deteksi & retry cuma jalan di request yang lewat `Http` (lane `wp`/`stack`; chain `php2shell` tetap socket mentah). Challenge JS Cloudflare yang butuh eksekusi JS gak bisa ditembus cuma dengan backoff/rotasi proxy — itu batasnya. `curl_cffi` (impersonate TLS/JA3) belum diintegrasikan; kandidat opsional berikutnya.

## 6. Report / evidence

`[x]` selesai di branch `hybrid` (`bbhxlib/report.py`, `bbhx.py`; regression 49 cek)

- `python bbhx.py report hasil.jsonl -o report.html` — laporan HTML **mandiri** (CSS inline, tanpa aset eksternal) dari JSONL swarm dan/atau dokumen JSON engine mentah (campuran boleh, baris invalid dihitung/dilewati).
- Isi: kartu ringkasan (target unik, ok/gagal, shell, admin, vuln, total elapsed), tabel shell ditemukan, akun admin dibuat/ditemukan, vuln terdeteksi, hasil per target (target, lane/action, badge OK/GAGAL, shell/admin, vuln, tahap `auto` `stage:status`, elapsed, proxy, error), rekap pemakaian proxy, dan lampiran JSON mentah per target (`<details>`).
- Keamanan: semua nilai di-escape (target/error berisi `<script>`/`<img onerror>` gak tereksekusi; dites di regression). Lampiran JSON mentah default **redaksi** nilai rahasia (`wp_pass`, `key`, `token`, `secret`, `password`, `nonce`, `cookie`, `*_key` dll. → `"***"`); opsi `--no-redact` matiin redaksi, `--no-raw` matiin lampiran. `--json` cetak ringkasan JSON ke stdout, `--title` atur judul.
- **Belum**: timeline berbasis timestamp (baris swarm belum menyimpan waktu mulai/selesai per target, cuma `elapsed_ms`), import temuan dari file eksternal (Nuclei/Nmap), atau rekomendasi otomatis per CVE.

---

## Catatan eksekusi

- Prioritas yang dipilih: **1 (swarm + proxy pool)** dulu, lalu **3 (post-exploit: harvest/privesc/pivot/persist/cleanup + tty Python)**, lalu **2 (auto full-chain: aman default, `--auto-full`, `--auto-cleanup`, `--auto-wipe`, fallback cross-lane)** - tiga-tiganya sudah selesai di branch `hybrid`.
- Poin 5 (**proxy pool + WAF adaptive**: deteksi Cloudflare/Imunify/Wordfence/429, backoff, rotasi proxy/UA, statistik `http.waf`) juga sudah selesai.
- Poin 6 (**report HTML mandiri** dari JSONL swarm/JSON engine, escape XSS, redaksi rahasia) juga sudah selesai.
- Berikutnya: **poin 4 (vektor baru: Gravity Forms CVE-2026-121566 copy_post_image / CVE-2026-118130 upload_tmp_file, generic config/backup scanner)**, plus opsional `curl_cffi` buat impersonate TLS/JA3.
- Semua fitur buat pengujian ke sistem yang lo punya sendiri atau yang lo punya izin tertulis buat dites.
