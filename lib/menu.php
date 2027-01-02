<?php
/**
 * bbhx — menu lane & UI interaktif
 *
 * bbhx punya dua lane:
 *   wp         WordPress Exploit Toolkit (recon -> vuln -> shell -> admin -> cmd)
 *   php2shell  PHP core unauth RCE CVE-2026-109618 / CVE-2026-109619
 *
 * File ini isinya:
 *   - bbhx_lane_info() / bbhx_wp_actions() : metadata lane + daftar action WP
 *   - bbhx_lane_resolve()                  : normalisasi + validasi lane/action (CLI maupun menu)
 *   - bbhx_menu_proof_cmd() / _fetch()     : helper prompt php2shell (cmd + path proof -> --fetch)
 *   - bbhx_interactive()                   : menu interaktif (dipanggil kalau bbhx tanpa argumen
 *                                            atau cuma dikasih token lane: `php bbhx.php wp|php2shell`)
 *
 * CLI langsung tetap jalan:
 *   php bbhx.php wp -u URL scan
 *   php bbhx.php php2shell -u URL --probe
 *   php bbhx.php -u URL php2shell ...        (kompatibel lama)
 */

// ------------------------------------------------------------------ metadata lane

function bbhx_lane_info() {
    return [
        'wp' => [
            'label' => 'WP',
            'name' => 'WordPress Exploit Toolkit',
            'desc' => 'recon -> vuln -> shell -> admin -> cmd (WordPress + plugin/tema/core)',
        ],
        'php2shell' => [
            'label' => 'PHP2SHELL',
            'name' => 'php2shell (CVE-2026-109618 / CVE-2026-109619)',
            'desc' => 'PHP core unauth RCE: gate stack + chain A1/B1/A2/B2 (mod_php exact-build)',
        ],
    ];
}

/** action yang sah di lane wp (php2shell & selftest bukan action lane wp). */
function bbhx_wp_actions() {
    return [
        'scan' => 'recon lengkap + ringkasan vuln (default)',
        'vuln' => 'scan kerentanan (DB CVE + generic)',
        'enum' => 'enumerasi plugin/theme/user/uploads',
        'stack' => 'fingerprint WP/PHP/server + DB CVE',
        'brute' => 'brute force login (xmlrpc / wp-login)',
        'shell' => 'cari & pasang webshell',
        'cmd' => 'jalankan command lewat webshell',
        'panel' => 'URL panel web shell v4',
        'info' => 'info server + wp-config via shell',
        'ls' => 'listing folder remote',
        'pull' => 'download file remote',
        'push' => 'upload file lokal ke remote',
        'sql' => 'query database via wp-config',
        'dump' => 'dump database ke file SQL',
        'wpadmin' => 'bikin user WP (default administrator)',
        'wpusers' => 'daftar user WP',
        'wpuserdel' => 'hapus user WP',
        'wpplugins' => 'daftar plugin WP + status',
        'wpplugin' => 'aktif/nonaktif/hapus/upload plugin',
        'wpthemes' => 'daftar theme WP + theme aktif',
        'wpposts' => 'daftar post/page/media WP',
        'wppost' => 'bikin/ubah/hapus post WP',
        'wpconfig' => 'lihat/ubah define wp-config.php',
        'wpcli' => 'jalankan WP-CLI di target',
        'harvest' => 'kumpulin kredensial: wp-config/DB/.env/.git/key/backup/log',
        'privesc' => 'checklist naik hak: sudo/SUID/caps/cron/docker/shadow',
        'pivot' => 'portscan loopback/gateway + banner + metadata cloud',
        'persist' => 'tanam persistensi: mu-plugin/drop-in/.user.ini/cron',
        'cleanup' => 'bersihin jejak: persist, wp-config, user/komentar bbhx*',
        'wipe' => 'cleanup + hapus file shell sendiri',
        'upgrade' => 'upgrade shell lama ke shell v4',
        'ics' => 'ICS Calendar <= 12.3.2 unauth AJAX injection',
        'hfe' => 'probe read-only Header Footer Elementor <= 2.9.9',
        'auto' => 'FULL AUTO: scan -> plan -> inject -> cmd',
        'exploit' => 'alias auto',
    ];
}

/**
 * Normalisasi + validasi lane/action tanpa exit (biar gampang dites).
 * Return ['ok' => bool, 'lane' => 'wp'|'php2shell', 'action' => string, 'error' => string]
 */
function bbhx_lane_resolve(array $opts) {
    $lane = $opts['lane'] ?? null;
    $action = $opts['action'] ?? null;
    if (!empty($opts['lane_conflict'])) {
        return ['ok' => false, 'error' => "lane 'wp' dan 'php2shell' gak bisa digabung dalam satu perintah. Contoh: php bbhx.php wp -u URL scan | php bbhx.php php2shell -u URL --probe"];
    }
    if ($action === 'php2shell') {
        if ($lane === 'wp') {
            return ['ok' => false, 'error' => "action php2shell ada di lane php2shell, bukan lane wp. Contoh: php bbhx.php php2shell -u URL --probe"];
        }
        $lane = 'php2shell';
    }
    if ($lane === null) $lane = ($action === 'php2shell') ? 'php2shell' : 'wp';
    if ($action === null) $action = ($lane === 'php2shell') ? 'php2shell' : 'scan';
    if ($lane === 'php2shell' && $action !== 'php2shell' && $action !== 'selftest') {
        return ['ok' => false, 'error' => "action '$action' ada di lane wp, bukan php2shell. Contoh: php bbhx.php wp -u URL $action"];
    }
    if ($lane !== 'wp' && $lane !== 'php2shell') {
        return ['ok' => false, 'error' => "lane gak dikenal: $lane (pilih wp atau php2shell)"];
    }
    return ['ok' => true, 'lane' => $lane, 'action' => $action, 'error' => ''];
}

// ------------------------------------------------------------------ helper prompt (testable)

/** gabungin cmd + path file proof; kalau cmd udah punya redirect '>' biarin apa adanya. */
function bbhx_menu_proof_cmd($cmd, $path) {
    $cmd = trim((string) $cmd);
    if ($cmd === '') $cmd = 'id';
    $path = trim((string) $path);
    if ($path === '' || $path === '-') return $cmd;
    if (strpos($cmd, '>') !== false) return $cmd;
    return $cmd . '>' . $path;
}

/** URL fetch default dari path proof absolut (mis. /var/www/html/p1 -> /p1); '-' / kosong = null. */
function bbhx_menu_proof_fetch($path) {
    $path = trim((string) $path);
    if ($path === '' || $path === '-') return null;
    if (substr($path, -1) === '/') $path .= 'p1';
    return '/' . basename(str_replace('\\', '/', $path));
}

// ------------------------------------------------------------------ interaktif

/** baca satu baris dari STDIN; null kalau EOF. */
function bbhx_menu_prompt($label) {
    fwrite(STDOUT, col($label, 'bone'));
    $line = fgets(STDIN);
    if ($line === false) return null;
    return rtrim($line, "\r\n");
}

function bbhx_menu_eof() {
    fwrite(STDOUT, PHP_EOL . col('  [!] stdin habis — menu dibatalkan (pakai CLI: php bbhx.php --help)', 'y') . PHP_EOL);
    exit(1);
}

/** tanya integer >= 1 (Enter = $default; $default null = kosongin / warisan profil). */
function bbhx_menu_ask_int($label, $default = null) {
    while (true) {
        $in = bbhx_menu_prompt($label);
        if ($in === null) bbhx_menu_eof();
        $in = trim($in);
        if ($in === '') return $default;
        if (preg_match('/^[0-9]+$/', $in) && (int) $in >= 1) return (int) $in;
        warn('angka gak valid: ' . $in);
    }
}

/** pilih action lane WP -> return opts siap jalan, atau null = balik ke pilih lane. */
function bbhx_menu_choose_wp(array $opts, $url) {
    $actions = bbhx_wp_actions();
    fwrite(STDOUT, bbhx_box_text('ACTION WP', [
        '[1] scan      recon + ringkasan vuln (default)',
        '[2] vuln      scan kerentanan (DB CVE + generic)',
        '[3] enum      enumerasi plugin/theme/user/uploads',
        '[4] stack     fingerprint WP/PHP/server + DB CVE',
        '[5] brute     brute force login (xmlrpc / wp-login)',
        '[6] shell     cari & pasang webshell',
        '[7] auto      FULL AUTO: scan -> plan -> inject -> cmd',
        '[8] aksi lain  ketik nama action (cmd, panel, ls, sql, ...)',
        '[0] balik',
    ], 'g'));
    $map = ['1' => 'scan', '2' => 'vuln', '3' => 'enum', '4' => 'stack', '5' => 'brute', '6' => 'shell', '7' => 'auto'];
    $action = null;
    while ($action === null) {
        $in = bbhx_menu_prompt('  pilih action [1-8, default 1=scan, 0=balik]: ');
        if ($in === null) bbhx_menu_eof();
        $k = strtolower(trim($in));
        if ($k === '0' || $k === 'q') return null;
        if ($k === '') { $action = 'scan'; break; }
        if (isset($map[$k])) { $action = $map[$k]; break; }
        if ($k === '8') {
            $free = bbhx_menu_prompt('  nama action WP (mis. cmd, panel, info, ls, sql, wpadmin): ');
            if ($free === null) bbhx_menu_eof();
            $free = strtolower(trim($free));
            if ($free === '') continue;
            if (isset($actions[$free])) $action = $free;
            else warn("action WP gak dikenal: $free (lihat daftar di --help)");
            continue;
        }
        if (isset($actions[$k])) { $action = $k; break; }
        warn("pilihan gak dikenal: $k (ketik angka 1-8 atau nama action WP)");
    }

    $opts['url'] = $url;
    $opts['lane'] = 'wp';
    $opts['action'] = $action;
    switch ($action) {
        case 'cmd':
            $c = bbhx_menu_prompt('  Command [whoami]: ');
            if ($c === null) bbhx_menu_eof();
            $opts['cmd'] = trim($c) === '' ? 'whoami' : trim($c);
            $cw = bbhx_menu_prompt('  Working dir (opsional, Enter = default): ');
            if ($cw === null) bbhx_menu_eof();
            if (trim($cw) !== '') $opts['cwd'] = trim($cw);
            break;
        case 'brute':
        case 'shell':
            $u = bbhx_menu_prompt('  Username (opsional, mis. admin; Enter = skip): ');
            if ($u === null) bbhx_menu_eof();
            if (trim($u) !== '') $opts['users'] = arr(trim($u));
            $p = bbhx_menu_prompt('  Password (opsional; @file.txt buat wordlist; Enter = skip): ');
            if ($p === null) bbhx_menu_eof();
            if (trim($p) !== '') $opts['pass'] = arr(trim($p));
            break;
        case 'auto':
        case 'exploit':
            $c = bbhx_menu_prompt('  Command setelah shell dapat [whoami]: ');
            if ($c === null) bbhx_menu_eof();
            $opts['auto_cmd'] = trim($c) === '' ? 'whoami' : trim($c);
            $o = bbhx_menu_prompt('  Hanya vektor --only (opsional, Enter = semua): ');
            if ($o === null) bbhx_menu_eof();
            if (trim($o) !== '') $opts['only'] = trim($o);
            $s = bbhx_menu_prompt('  Lewati vektor --skip (opsional, Enter = tidak ada): ');
            if ($s === null) bbhx_menu_eof();
            if (trim($s) !== '') $opts['skip'] = trim($s);
            break;
    }
    return $opts;
}

/** pilih mode lane PHP2SHELL -> return opts siap jalan, atau null = balik ke pilih lane. */
function bbhx_menu_choose_php2shell(array $opts, $url) {
    fwrite(STDOUT, bbhx_box_text('MODE PHP2SHELL', [
        '[1] probe     gate + OOM + OOB leak saja (tanpa RCE)',
        '[2] exploit   chain penuh + proof file (RCE terkonfirmasi)',
        '[3] blind     chain penuh tanpa proof (cmd dikirim, tidak dicek)',
        '[0] balik',
    ], 'g'));
    $mode = null;
    while ($mode === null) {
        $in = bbhx_menu_prompt('  pilih mode [1-3, default 2=exploit, 0=balik]: ');
        if ($in === null) bbhx_menu_eof();
        $k = strtolower(trim($in));
        if ($k === '0' || $k === 'q') return null;
        if ($k === '' || $k === '2' || $k === 'exploit') { $mode = 'exploit'; break; }
        if ($k === '1' || $k === 'probe') { $mode = 'probe'; break; }
        if ($k === '3' || $k === 'blind') { $mode = 'blind'; break; }
        warn("pilihan gak dikenal: $k (ketik 1, 2, 3, atau 0)");
    }

    $opts['url'] = $url;
    $opts['lane'] = 'php2shell';
    $opts['action'] = 'php2shell';
    $opts['probe'] = ($mode === 'probe');

    $pf = bbhx_menu_prompt('  Profil exact-build (kosong = auto dari versi PHP + Apache): ');
    if ($pf === null) bbhx_menu_eof();
    if (trim($pf) !== '') $opts['profile'] = trim($pf);

    $wk = bbhx_menu_ask_int('  MaxRequestWorkers prefork [150 = default profil; 1 = tanpa pin]: ', null);
    if ($wk !== null) $opts['workers'] = $wk;
    $rt = bbhx_menu_ask_int('  Retries [3]: ', 3);
    $opts['retries'] = $rt;

    if ($mode === 'probe') {
        $opts['cmd'] = null;
        $opts['fetch'] = null;
        return $opts;
    }

    $cmd = '';
    while (true) {
        $c = bbhx_menu_prompt('  Command remote [id]: ');
        if ($c === null) bbhx_menu_eof();
        $cmd = trim($c) === '' ? 'id' : trim($c);
        if (strlen($cmd) <= 200) break;
        warn('cmd ' . strlen($cmd) . ' byte > 200 byte (batas modul) — coba lagi');
    }
    if ($mode === 'blind') {
        $opts['cmd'] = $cmd;
        $opts['fetch'] = null;
        return $opts;
    }

    $path = bbhx_menu_prompt('  Path file proof di webroot [default /var/www/html/p1; "-" = tanpa proof]: ');
    if ($path === null) bbhx_menu_eof();
    $path = trim($path);
    if ($path === '') $path = '/var/www/html/p1';
    if ($path === '-') {
        $opts['cmd'] = $cmd;
        $opts['fetch'] = null;
        return $opts;
    }
    $cmdFull = bbhx_menu_proof_cmd($cmd, $path);
    if (strlen($cmdFull) > 200) {
        warn('cmd + path proof = ' . strlen($cmdFull) . ' byte > 200 byte (batas modul) — pakai path lebih pendek');
        $opts['cmd'] = $cmd;
        $opts['fetch'] = null;
        return $opts;
    }
    $defFetch = bbhx_menu_proof_fetch($path);
    $f = bbhx_menu_prompt('  URL fetch proof [default ' . $defFetch . ']: ');
    if ($f === null) bbhx_menu_eof();
    $opts['cmd'] = $cmdFull;
    $opts['fetch'] = trim($f) === '' ? $defFetch : trim($f);
    return $opts;
}

/**
 * Menu interaktif bbhx: pilih lane (wp / php2shell) -> URL -> action/opsi -> return opts.
 * $lane != null = langsung ke lane itu (mis. `php bbhx.php php2shell`).
 */
function bbhx_interactive(array $opts, $lane = null) {
    $fixed = $lane !== null;
    $chooser = $lane;
    $info = bbhx_lane_info();
    while (true) {
        if ($chooser === null) {
            fwrite(STDOUT, bbhx_box_text('PILIH LANE', [
                '[1] WP         - WordPress: recon -> vuln -> shell -> admin -> cmd',
                '[2] PHP2SHELL  - PHP core unauth RCE (CVE-2026-109618 / 109619)',
                '[0] Keluar',
            ], 'g'));
            $in = bbhx_menu_prompt('  pilih lane [1/2/0]: ');
            if ($in === null) bbhx_menu_eof();
            $k = strtolower(trim($in));
            if ($k === '0' || $k === 'q' || $k === 'quit' || $k === 'exit') exit(0);
            if ($k === '1' || $k === 'wp') { $chooser = 'wp'; }
            elseif ($k === '2' || $k === 'php2shell' || $k === 'p2s') { $chooser = 'php2shell'; }
            else { warn('pilihan gak dikenal: ' . trim($in) . ' (ketik 1, 2, atau 0)'); continue; }
        }
        $li = $info[$chooser];
        fwrite(STDOUT, PHP_EOL . col('  ▓▒░ ', 'R') . col('LANE ' . $li['label'], 'toxic') . col(' ░▒▓ ', 'R') . col($li['name'], 'ash') . PHP_EOL);
        fwrite(STDOUT, col('    ' . $li['desc'], 'br') . PHP_EOL);

        $url = bbhx_menu_prompt('  URL target (mis. http://site.com; 0 = ' . ($fixed ? 'batal' : 'balik') . '): ');
        if ($url === null) bbhx_menu_eof();
        $url = trim($url);
        if ($url === '0' || $url === 'q') {
            if ($fixed) exit(0);
            $chooser = null;
            continue;
        }
        if ($url === '') continue;

        $res = $chooser === 'wp' ? bbhx_menu_choose_wp($opts, $url) : bbhx_menu_choose_php2shell($opts, $url);
        if ($res === null) {
            if ($fixed) exit(0);
            $chooser = null;
            continue;
        }
        return $res;
    }
}
