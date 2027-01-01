<?php
/**
 * bbhx — mod-stack
 * Lane CVE WordPress core + PHP + web server (tanpa plugin): fingerprint + cocokkan DB stack.
 *
 * Fingerprint (read-only, tanpa shell):
 *   - WordPress core : versi dari detect_wordpress() (meta generator / rss feed / readme.html),
 *                      fallback dari asset core `?ver=` (block-library css, wp-emoji, load-styles/scripts).
 *   - PHP            : versi dari header X-Powered-By / Server (`PHP/8.3.6`, `Server: PHP 8.3.6 Development Server`),
 *                      fallback header wp-login.php, fallback probe GET /phpinfo.php + /info.php (kalau kebuka).
 *   - Web server     : Server header (Apache/nginx/OpenResty/LiteSpeed/IIS/Caddy/PHP built-in), CDN (cf-ray) + Via;
 *                      hint LiteSpeed dari header X-LiteSpeed-*.
 *
 * DB (`vuln_db()['stack']`): core / php / server, tiap entri punya aturan cabang:
 *   - branches[branch] = versi fixed pertama di cabang itu (v < fixed = rentan)
 *   - max_vuln         = batas atas utk cabang yang gak ada di map (mis. nginx mainline 1.31.x <= 1.31.8)
 *   - min              = batas bawah versi yang kena
 *   - eol_below        = cabang di bawah ini EOL -> dianggap rentan (tidak ada patch upstream)
 *   - unknown_at       = versi yang gak bisa diputuskan dari nomor doang (butuh BUILD / manual)
 *
 * Semua hit di sini INFORMASIONAL (modul exploit lane ini: php2shell di lib/mod-php2shell.php;
 * core 87902/119977, nginx HTTP/2, Apache mod_http2 belum ada modulnya).
 */

/** normalisasi string versi -> "x.y.z" (null kalau gak ada angka versi) */
function stack_norm_ver($v) {
    if ($v === null) return null;
    $v = trim((string) $v);
    if ($v === '') return null;
    if (preg_match('/([0-9]+(?:\.[0-9]+)*)/', $v, $m)) return $m[1];
    return null;
}

/** cabang "major.minor" dari versi (null kalau gak bisa) */
function stack_branch($v) {
    $v = stack_norm_ver($v);
    if ($v === null) return null;
    return preg_match('/^(\d+)\.(\d+)/', $v, $m) ? $m[1] . '.' . $m[2] : null;
}

/**
 * Parse Server header (+ header lain) -> product/server version + PHP version + CDN/proxy.
 * Return: product (apache|nginx|openresty|litespeed|iis|caddy|php-builtin|null), version, raw,
 *         php, php_src, cdn, via, powered_by, litespeed_hint
 */
function stack_parse_server($server, array $headers = []) {
    $res = [
        'product' => null, 'version' => null, 'raw' => trim((string) $server),
        'php' => null, 'php_src' => null, 'cdn' => null, 'via' => null,
        'powered_by' => null, 'litespeed_hint' => false,
    ];
    $h = [];
    foreach ($headers as $k => $v) $h[strtolower(trim((string) $k))] = trim((string) $v);
    $s = $res['raw'];
    if ($s === '' && !empty($h['server'])) { $s = $h['server']; $res['raw'] = $s; }
    if (isset($h['x-powered-by']) && $h['x-powered-by'] !== '') $res['powered_by'] = $h['x-powered-by'];
    if (isset($h['via']) && $h['via'] !== '') $res['via'] = $h['via'];
    if (isset($h['cf-ray']) || stripos((string) ($h['server'] ?? ''), 'cloudflare') !== false) $res['cdn'] = 'cloudflare';
    elseif (isset($h['x-sucuri-id'])) $res['cdn'] = 'sucuri';
    foreach ($h as $k => $v) {
        if (strpos($k, 'x-litespeed') === 0 || strpos($k, 'x-lsadc') === 0) { $res['litespeed_hint'] = true; break; }
    }

    // PHP version: X-Powered-By dulu, terus Server header
    if ($res['powered_by'] !== null && preg_match('/\bPHP[\/ ]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)/i', $res['powered_by'], $m)) {
        $res['php'] = stack_norm_ver($m[1]); $res['php_src'] = 'x-powered-by';
    }
    if ($res['php'] === null && $s !== '' && preg_match('/\bPHP[\/ ]([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)/i', $s, $m)) {
        $res['php'] = stack_norm_ver($m[1]); $res['php_src'] = 'server header';
    }
    if ($res['php'] === null && $res['powered_by'] !== null && preg_match('/\bPHP\b/i', $res['powered_by'])) {
        $res['php_src'] = 'x-powered-by (tanpa versi)';
    }

    // produk web server
    $cands = [
        ['php-builtin', '/\bPHP ([0-9]+\.[0-9]+\.[0-9]+) Development Server\b/i'],
        ['openresty',   '/\bopenresty(?:\/([0-9][0-9.]*))?/i'],
        ['apache',      '/\bApache(?:\/([0-9][0-9.]*))?/i'],
        ['nginx',       '/\bnginx(?:\/([0-9][0-9.]*))?/i'],
        ['litespeed',   '/\bLiteSpeed(?:\/([0-9][0-9.]*))?/i'],
        ['iis',         '/\bMicrosoft-IIS\/([0-9][0-9.]*)/i'],
        ['caddy',       '/\bCaddy(?:\/([0-9][0-9.]*))?/i'],
    ];
    foreach ($cands as $c) {
        if ($s !== '' && preg_match($c[1], $s, $m)) {
            $res['product'] = $c[0];
            $res['version'] = (isset($m[1]) && $m[1] !== '') ? $m[1] : null;
            break;
        }
    }
    if ($res['product'] === null && $res['litespeed_hint']) $res['product'] = 'litespeed';
    return $res;
}

/** fallback versi WP dari asset core `?ver=` (block-library css, wp-emoji, load-styles/scripts) -> versi paling sering */
function stack_wp_version_guess($html) {
    $html = (string) $html;
    if ($html === '') return null;
    $pat = '#/(?:wp-includes/css|wp-admin/css|wp-admin/load-(?:styles|scripts)\.php|wp-includes/js/wp-emoji-release\.min\.js)[^"\'\s<>]*[?&](?:amp;)?ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)#i';
    if (!preg_match_all($pat, $html, $m)) return null;
    $cnt = [];
    foreach ($m[1] as $v) $cnt[$v] = ($cnt[$v] ?? 0) + 1;
    $best = null; $bestN = -1;
    foreach ($cnt as $v => $n) {
        if ($n > $bestN || ($n === $bestN && version_compare((string) $v, (string) $best, '>'))) { $best = $v; $bestN = $n; }
    }
    return $best;
}

/** ambil versi PHP dari body halaman phpinfo() */
function stack_parse_phpinfo($html) {
    $html = (string) $html;
    $patterns = [
        '/<h1[^>]*>\s*PHP Version\s+([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)/i',
        '/PHP Version\s*<\/td>\s*<td[^>]*>\s*([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)/i',
        '/PHP Version[^0-9]{0,120}([0-9]+\.[0-9]+\.[0-9]+)/i',
    ];
    foreach ($patterns as $p) {
        if (preg_match($p, $html, $m)) return stack_norm_ver($m[1]);
    }
    return null;
}

/** probe ringan phpinfo (/phpinfo.php, /info.php) kalau versi PHP belum ketemu dari header */
function stack_php_probe(Http $h) {
    foreach (['/phpinfo.php', '/info.php'] as $p) {
        $r = $h->request($h->u($p));
        if ((int) ($r['code'] ?? 0) !== 200) continue;
        $b = (string) ($r['body'] ?? '');
        if (stripos($b, 'phpinfo') === false && stripos($b, 'PHP Version') === false) continue;
        $ver = stack_parse_phpinfo($b);
        if ($ver === null) {
            $sp = stack_parse_server($r['headers']['server'] ?? '', $r['headers'] ?? []);
            $ver = $sp['php'];
        }
        if ($ver !== null) return ['path' => $p, 'version' => $ver, 'code' => 200];
    }
    return null;
}

/** fingerprint lengkap: WP core + PHP + web server (pakai hasil detect_wordpress kalau ada) */
function stack_fp(Http $h, array $wp = [], $home = null) {
    if ($home === null) $home = (string) ($wp['home']['body'] ?? '');
    $hdrs = $wp['home']['headers'] ?? [];
    if (!$hdrs) {
        $r = $h->request($h->u('/'));
        $hdrs = $r['headers'] ?? [];
        if ($home === '') $home = (string) ($r['body'] ?? '');
    }
    $srv = stack_parse_server($hdrs['server'] ?? '', $hdrs);
    // fallback: header wp-login.php kalau PHP belum ketemu dari home (gak usah kalau PHP udah ketemu — hemat 1 request)
    if ($srv['php'] === null) {
        $lr = $h->request($h->u('/wp-login.php'));
        $lh = $lr['headers'] ?? [];
        $s2 = stack_parse_server($lh['server'] ?? '', $lh);
        if ($s2['php'] !== null) { $srv['php'] = $s2['php']; $srv['php_src'] = 'wp-login ' . $s2['php_src']; }
        if ($srv['product'] === null && $s2['product'] !== null) {
            $srv['product'] = $s2['product']; $srv['version'] = $s2['version']; $srv['raw'] = $s2['raw'];
        }
        if ($srv['cdn'] === null && $s2['cdn'] !== null) $srv['cdn'] = $s2['cdn'];
        if ($srv['powered_by'] === null && $s2['powered_by'] !== null) $srv['powered_by'] = $s2['powered_by'];
    }
    $wv = $wp['version'] ?? null; $wvSrc = $wp['version_src'] ?? null;
    if ($wv === null) {
        $g = stack_wp_version_guess($home);
        if ($g !== null) { $wv = $g; $wvSrc = 'asset ?ver='; }
    }
    $phpProbe = null;
    if ($srv['php'] === null) {
        $phpProbe = stack_php_probe($h);
        if ($phpProbe !== null) { $srv['php'] = $phpProbe['version']; $srv['php_src'] = 'probe ' . $phpProbe['path']; }
    }
    return [
        'is_wp' => !empty($wp['is_wp']) || $wv !== null,
        'wp_version' => $wv, 'wp_version_src' => $wvSrc,
        'php_version' => $srv['php'], 'php_src' => $srv['php_src'],
        'server' => $srv,
        'php_probe' => $phpProbe,
    ];
}

/**
 * Matcher generik aturan cabang. Return true = rentan, false = aman, null = gak bisa diputuskan (unknown_at / versi kosong).
 */
function stack_ver_vuln($version, array $e) {
    if ($version === null || $version === '') return null;
    $v = stack_norm_ver($version);
    if ($v === null) return null;
    if (!empty($e['unknown_at'])) {
        foreach ((array) $e['unknown_at'] as $u) {
            if (version_compare($v, $u, '==')) return null;
        }
    }
    if (isset($e['min']) && version_compare($v, $e['min'], '<')) return false;
    $branch = stack_branch($v);
    if ($branch !== null) {
        if (isset($e['branches'][$branch])) return version_compare($v, $e['branches'][$branch], '<');
        if (!empty($e['eol_below']) && version_compare($branch, $e['eol_below'], '<')) return true;
    }
    if (isset($e['max_vuln'])) return version_compare($v, $e['max_vuln'], '<=');
    return false;
}

/** cocokkan fingerprint stack ke DB core/PHP/server -> list hit (informasional) */
function stack_hits(array $fp) {
    $out = [];
    $db = vuln_db()['stack'] ?? [];

    // ---- WordPress core
    $wv = $fp['wp_version'] ?? null;
    if ($wv !== null && $wv !== '') {
        foreach ($db['core'] ?? [] as $e) {
            $r = stack_ver_vuln($wv, $e);
            if ($r === true) $out[] = $e + ['component' => 'core', 'target' => 'WordPress core ' . $wv, 'unknown_version' => false];
            elseif ($r === null) $out[] = $e + ['component' => 'core', 'target' => 'WordPress core ' . $wv, 'unknown_version' => true];
        }
    } elseif (!empty($fp['is_wp'])) {
        $out[] = [
            'id' => 'core-unknown', 'component' => 'core',
            'target' => 'WordPress core (versi tidak diketahui)',
            'title' => 'versi core tidak ketahuan (generator/feed/readme/asset ?ver= ketutup) — cek manual: CVE-2026-87902, CVE-2026-119977, baseline 7.1.5, wp2shell (CVE-2026-63030/60137)',
            'cve' => 'CVE-2026-87902, CVE-2026-119977 (+ core lain)', 'type' => 'unknown version', 'unknown_version' => true,
        ];
    }

    // ---- PHP
    $pv = $fp['php_version'] ?? null;
    if ($pv !== null && $pv !== '') {
        foreach ($db['php'] ?? [] as $e) {
            $r = stack_ver_vuln($pv, $e);
            if ($r !== true) continue;
            $h = $e + ['component' => 'php', 'target' => 'PHP ' . $pv, 'unknown_version' => false];
            if (!empty($e['eol_below'])) {
                $br = stack_branch($pv);
                if ($br !== null && version_compare($br, $e['eol_below'], '<')) $h['eol'] = true;
            }
            $out[] = $h;
        }
    } else {
        $out[] = [
            'id' => 'php-unknown', 'component' => 'php',
            'target' => 'PHP (versi tidak diketahui)',
            'title' => 'versi PHP gak ketahuan (X-Powered-By disembunyikan / phpinfo gak ada) — cek manual: php2shell (CVE-2026-109618/109619) + batch Des 2026 (CVE-2026-151113/150630/151070/128988/150691)',
            'cve' => 'CVE-2026-109618, CVE-2026-109619, CVE-2026-151113, CVE-2026-150630, CVE-2026-151070, CVE-2026-128988, CVE-2026-150691',
            'type' => 'unknown version', 'unknown_version' => true,
        ];
    }

    // ---- web server
    $srv = $fp['server'] ?? [];
    $prod = $srv['product'] ?? null;
    $sv = $srv['version'] ?? null;
    if ($prod !== null) {
        $entries = [];
        foreach ($db['server'] ?? [] as $e) if (($e['product'] ?? '') === $prod) $entries[] = $e;
        if ($sv === null) {
            if ($entries) {
                $cves = []; $titles = [];
                foreach ($entries as $e) { $cves[] = $e['cve']; $titles[] = $e['title']; }
                $out[] = [
                    'id' => $prod . '-unknown', 'component' => 'server', 'product' => $prod,
                    'target' => $prod . ' (versi disembunyikan)',
                    'title' => 'versi gak bocor di Server header — cek manual (' . count($entries) . ' advisory): ' . implode('; ', $titles),
                    'cve' => implode(', ', $cves), 'type' => 'unknown version', 'unknown_version' => true,
                ];
            }
        } else {
            foreach ($entries as $e) {
                $r = stack_ver_vuln($sv, $e);
                if ($r === true) $out[] = $e + ['component' => 'server', 'product' => $prod, 'target' => $prod . ' ' . $sv, 'unknown_version' => false];
                elseif ($r === null) $out[] = $e + ['component' => 'server', 'product' => $prod, 'target' => $prod . ' ' . $sv . ' (build? cek manual)', 'unknown_version' => true];
            }
        }
    } else {
        $out[] = [
            'id' => 'server-unknown', 'component' => 'server',
            'target' => 'web server (tidak terdeteksi)',
            'title' => 'Server header disembunyikan/tidak dikenali — cek manual: nginx (CVE-2026-123007/123633), Apache mod_http2 (CVE-2026-119618/137827), LiteSpeed (CVE-2026-93903, LSQUIC HTTP/3)',
            'cve' => 'CVE-2026-123007, CVE-2026-123633, CVE-2026-119618, CVE-2026-137827, CVE-2026-93903',
            'type' => 'unknown version', 'unknown_version' => true,
        ];
    }
    return $out;
}

/** tampilkan fingerprint stack + hit DB core/PHP/server */
function print_stack($fp, array $hits = null) {
    if ($hits === null) $hits = stack_hits($fp);
    head('STACK (WP core / PHP / web server)');
    if (!empty($fp['wp_version'])) {
        ok('WordPress core ' . $fp['wp_version'] . ' (deteksi: ' . (($fp['wp_version_src'] ?? '') ?: '?') . ')');
    } elseif (!empty($fp['is_wp'])) {
        warn('WordPress core: versi tidak diketahui (generator/feed/readme/asset ?ver= ketutup)');
    }
    if (!empty($fp['php_version'])) {
        ok('PHP ' . $fp['php_version'] . ' (deteksi: ' . (($fp['php_src'] ?? '') ?: '?') . ')');
    } else {
        warn('PHP: versi tidak ketahuan (X-Powered-By disembunyikan, probe phpinfo tidak ketemu)');
    }
    $s = $fp['server'] ?? [];
    if (!empty($s['product'])) {
        $vd = !empty($s['version']) ? ' ' . $s['version'] : ' (versi disembunyikan)';
        ok('web server: ' . $s['product'] . $vd . (!empty($s['raw']) ? ' — header: ' . $s['raw'] : ''));
    } elseif (!empty($s['raw'])) {
        dim('web server: ' . $s['raw'] . ' (tidak dikenali)');
    } else {
        warn('web server: Server header tidak ada');
    }
    if (!empty($s['cdn'])) dim('CDN/proxy di depan: ' . $s['cdn']);
    if (!empty($s['via'])) dim('Via: ' . $s['via']);
    if (($s['product'] ?? '') === 'openresty') dim('OpenResty = basis nginx; versi OpenResty beda penomoran dari nginx — cocokkan ke advisory OpenResty');
    if (($s['product'] ?? '') === 'php-builtin') dim('PHP built-in development server — bukan web server produksi');

    if (!$hits) {
        ok('stack: tidak ada kecocokan di DB core/PHP/server');
        return;
    }
    foreach ($hits as $h) {
        $cve = !empty($h['cve']) ? ' [' . $h['cve'] . ']' : '';
        $unk = !empty($h['unknown_version']);
        say(col($unk ? '[?]' : '[x]', $unk ? 'y' : 'm'), $h['target'] . $cve . ' — ' . $h['title'] . (!empty($h['type']) ? ' (' . $h['type'] . ')' : ''), 'y');
        if (!empty($h['need'])) dim('   syarat: ' . $h['need']);
        if (!empty($h['note'])) dim('   ' . $h['note']);
        if (!empty($h['eol'])) dim('   EOL: gak ada patch resmi upstream — cek backport distro/package (versi string bisa sama)');
    }
}
