<?php
/**
 * bbhx — recon
 * recon WP (plugin/theme/user/uploads) + vuln_db + vuln_hits
 *
 * Pecahan dari bbhx.php (monolith). Di-require oleh bbhx.php.
 */

// ------------------------------------------------------------------ recon
function detect_wordpress(Http $h) {
    $res = ['is_wp' => false, 'version' => null, 'version_src' => null, 'readme' => false, 'login' => false];
    $home = $h->request($h->u('/'));
    $b = $home['body'];
    record('home_code', $home['code']);
    record('server', $home['headers']['server'] ?? null);
    if (has($b, 'wp-content') || has($b, 'wp-includes') || has($b, '/wp-login.php') || has($b, 'wp-embed')) {
        $res['is_wp'] = true;
    }
    if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s*([0-9][0-9.]*)/i', $b, $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'meta generator';
    } elseif (preg_match('/<meta[^>]+content=["\']WordPress\s*([0-9][0-9.]*)["\'][^>]+name=["\']generator/i', $b, $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'meta generator';
    }
    if (!$res['version']) {
        $feed = $h->request($h->u('/feed/'));
        if ($feed['code'] === 200 && preg_match('/<generator>[^<]*\?v=([0-9][0-9.]*)/i', $feed['body'], $m)) {
            $res['version'] = $m[1]; $res['version_src'] = 'rss feed';
        }
    }
    $readme = $h->request($h->u('/readme.html'));
    $res['readme'] = ($readme['code'] === 200);
    if (!$res['version'] && $res['readme'] && preg_match('/Version\s*([0-9][0-9.]*)/i', $readme['body'], $m)) {
        $res['version'] = $m[1]; $res['version_src'] = 'readme.html';
    }
    $login = $h->request($h->u('/wp-login.php'));
    $res['login'] = ($login['code'] === 200);
    $res['home'] = $home;
    $rec = $res; unset($rec['home']);
    record('wp', $rec);
    return $res;
}

function probe_plugin_slugs() {
    return [
        'wp-file-manager', 'simple-file-list', 'theme-file-manager', 'file-manager',
        'revslider', 'woocommerce', 'elementor', 'elementor-pro', 'pro-elements',
        'forminator', 'ninja-forms', 'ninja-forms-uploads', 'acf', 'acf-extended',
        'the-events-calendar', 'activitypub', 'gravityforms', 'wp-rocket', 'locateandfilter', 'ics-calendar',
        'header-footer-elementor', 'hostinger-reach', 'modern-cart', 'woocommerce-payments', 'wp-live-chat-support',
        'contact-form-7', 'wordpress-seo',
        'wp-symposium', 'akismet', 'hello-dolly', 'classic-editor',
        'wp-fastest-cache', 'litespeed-cache', 'wordfence', 'updraftplus', 'jetpack',
    ];
}

/** file statis (non-.php) penanda plugin: kalau non-404 = plugin terpasang */
/** slug tema premium yang di-probe walau gak muncul di HTML (handler unauth di functions.php) */
function probe_theme_slugs() {
    return ['flozen-theme', 'zella-theme'];
}

function probe_plugin_statics($slug) {
    $map = [
        'wp-file-manager'  => ['readme.txt'],
        'simple-file-list' => ['readme.txt'],
        'revslider'        => ['release_log.txt', 'readme.txt'],   // premium: release_log.txt
        'wp-symposium'     => ['readme.txt'],
        'pro-elements'     => ['changelog.txt', 'license.txt', 'readme.txt'], // readme.txt 0 byte, changelog ada
        'elementor-pro'    => ['readme.txt', 'changelog.txt', 'license.txt'],
        'forminator'       => ['readme.txt'],
        'ninja-forms'      => ['readme.txt'],
        'ninja-forms-uploads' => ['readme.txt'],
        'acf-extended'     => ['readme.txt', 'changelog.txt'],
        'the-events-calendar' => ['readme.txt', 'changelog.txt'],
        'activitypub'      => ['readme.txt'],
        'gravityforms'     => ['change_log.txt'],   // premium: gak ada readme.txt; versi di change_log.txt
        'wp-rocket'        => ['readme.txt'],
        'locateandfilter'  => ['readme.txt', 'README.txt'],
        'ics-calendar'     => ['readme.txt'],
        'header-footer-elementor' => ['readme.txt'],
        'hostinger-reach'  => ['readme.txt'],
        'modern-cart'      => ['readme.txt'],
        'woocommerce-payments' => ['readme.txt'],
        'wp-live-chat-support' => ['readme.txt'],
    ];
    return $map[$slug] ?? [];
}

/** file utama plugin (.php) — non-404 = plugin terpasang (kalau server nge-serve/eksekusi file .php) */
function probe_plugin_files($slug) {
    $map = [
        'wp-file-manager'    => ['file_folder_manager.php', 'lib/php/connector.minimal.php'],
        'simple-file-list'   => ['ee-simple-file-list.php', 'ee-upload-engine.php'],
        'revslider'          => ['revslider.php'],
        'wp-symposium'       => ['wp-symposium.php', 'server/php/index.php'],
        'pro-elements'       => ['pro-elements.php'],   // PRO Elements: readme.txt kosong, versi dari header file utama
        'elementor-pro'      => ['elementor-pro.php'],  // Elementor Pro
        'forminator'         => ['forminator.php'],
        'ninja-forms-uploads' => ['file-uploads.php'],
        'acf-extended'       => ['acf-extended.php'],
        'the-events-calendar' => ['the-events-calendar.php'],
        'activitypub'        => ['activitypub.php'],
        'gravityforms'       => ['gravityforms.php'],
        'wp-rocket'          => ['wp-rocket.php'],
        'locateandfilter'    => ['locateandfilter.php'],
        'ics-calendar'       => ['ics-calendar.php'],
    ];
    return $map[$slug] ?? [];
}

function enum_plugins(Http $h, $homeBody) {
    $pageSlugs = [];
    preg_match_all('#wp-content/plugins/([A-Za-z0-9_.-]+)/#', (string) $homeBody, $m);
    foreach ($m[1] as $s) $pageSlugs[$s] = true;
    $login = $h->request($h->u('/wp-login.php'));
    preg_match_all('#wp-content/plugins/([A-Za-z0-9_.-]+)/#', $login['body'], $m2);
    foreach ($m2[1] as $s) $pageSlugs[$s] = true;

    $union = $pageSlugs;
    foreach (probe_plugin_slugs() as $s) $union[$s] = true;

    $plugins = [];
    foreach (array_keys($union) as $s) {
        $version = null; $readme = false; $fileFound = false;
        $r = $h->request($h->u("/wp-content/plugins/$s/readme.txt"));
        if ($r['code'] === 200 && !preg_match('/<html/i', substr($r['body'], 0, 300))) {
            $readme = true;
            if (preg_match('/^\s*Stable tag:\s*([0-9][^\r\n]*)/mi', $r['body'], $mm)) $version = trim($mm[1]);
        }
        if ($version === null && $s === 'revslider') {
            // revslider premium: gak ada readme.txt; versi ada di release_log.txt
            $rl = $h->request($h->u('/wp-content/plugins/revslider/release_log.txt'));
            if ($rl['code'] === 200 && preg_match('/^\s*version\s+([0-9][0-9.]*)/mi', $rl['body'], $mm)) $version = $mm[1];
        }
        if ($s === 'forminator' && $readme && preg_match('/==\s*Changelog\s*==(.*)$/is', $r['body'], $cm)
            && preg_match('/(?:^|\n)\s*=\s*([0-9][0-9.]*)\s*\(/', $cm[1], $vm)) {
            // Stable tag di readme Forminator bisa basi (1.56.0 padahal isi 1.56.1) -> changelog teratas lebih akurat
            $version = $vm[1];
        }
        if ($s === 'locateandfilter') {
            // readme.txt di zip aslinya huruf besar (README.txt) -> di Linux (case-sensitive) 404
            if (!$readme) {
                $lafr = $h->request($h->u('/wp-content/plugins/locateandfilter/README.txt'));
                if ($lafr['code'] === 200 && !preg_match('/<html/i', substr($lafr['body'], 0, 300))) {
                    $readme = true;
                    if (preg_match('/^\s*Stable tag:\s*([0-9][^\r\n]*)/mi', $lafr['body'], $lmm)) $version = trim($lmm[1]);
                }
            }
        }
        if ($s === 'gravityforms' && $version === null) {
            // Gravity Forms (premium): readme.txt gak ada; versi = heading pertama change_log.txt ("### 3.2.2 | 2026-11-05")
            $gcl = bbhx_fetch_page($h, $h->u('/wp-content/plugins/gravityforms/change_log.txt'));
            if ($gcl['code'] === 200 && preg_match('/^\s*#{1,6}\s*([0-9][0-9.]*)\s*\|/m', $gcl['body'], $gmm)) {
                $version = trim($gmm[1]);
            }
        }
        if ($s === 'wp-rocket' && $version === null) {
            // WP Rocket: readme.txt gak ada; versi dari meta generator halaman frontend
            // (<meta name="generator" content="WP Rocket 3.24.1" data-wpr-features="...">)
            $hb = (string) $homeBody;
            if (preg_match('/<meta[^>]+name=["\']generator["\'][^>]+content=["\']WP Rocket\s*([0-9][0-9.]*)/i', $hb, $wmm)) {
                $version = $wmm[1];
                $fileFound = true; // meta generator = plugin aktif render halaman -> bukti terpasang
            } elseif (preg_match('/<meta[^>]+content=["\']WP Rocket\s*([0-9][0-9.]*)[^>]+name=["\']generator/i', $hb, $wmm)) {
                $version = $wmm[1];
                $fileFound = true;
            }
        }
        // 1) file statis (readme/changelog/license/release_log) -> non-404 = plugin terpasang
        foreach (probe_plugin_statics($s) as $rel) {
            if ($rel === 'readme.txt' && $readme) continue; // udah dicek di atas
            $st = bbhx_fetch_page($h, $h->u("/wp-content/plugins/$s/$rel"));
            if ($st['code'] !== 404) { $fileFound = true; break; }
        }
        // 2) file utama .php: dihitung TERPASANG hanya kalau code 200 (server nge-serve / nge-eksekusi .php).
        //    403/401 (mis. nginx deny rule utk .php di wp-content) = tidak conclusif -> jangan dipakai sbg bukti.
        $markers = probe_plugin_files($s);
        if ($markers && $version === null) {
            foreach ($markers as $rel) {
                $f = $h->request($h->u("/wp-content/plugins/$s/$rel"));
                if ($f['code'] !== 200) continue;
                $fileFound = true;
                if ($version === null && preg_match('/^\s*\*?\s*Version:\s*([0-9][0-9.]*)/mi', $f['body'], $mm)) $version = $mm[1];
                break;
            }
        }
        if ($version === null) {
            // changelog.txt: versi = heading pertama ("= 4.4.4 - 2026-12-21 =" gaya Elementor,
            // "#### 4.1.0 - 2026-05-26" gaya PRO Elements). readme.txt pro-elements ukurannya 0 byte.
            $cl = $h->request($h->u("/wp-content/plugins/$s/changelog.txt"));
            if ($cl['code'] === 200 && preg_match('/(?:^|\n)\s*(?:=+|#{1,6})?\s*([0-9][0-9.]*)\s+-\s*\d{4}/', substr($cl['body'], 0, 6000), $mm)) $version = $mm[1];
        }
        if ($readme || $fileFound || isset($pageSlugs[$s])) {
            $plugins[$s] = [
                'version' => $version,
                'readme'  => $readme,
                'source'  => isset($pageSlugs[$s]) ? 'page' : ($fileFound ? 'file' : 'probe'),
            ];
        }
    }
    ksort($plugins);
    return $plugins;
}

/** cek khusus wp-file-manager: terpasang atau tidak + connector elFinder unauth kebuka atau tidak */
function wfm_check(Http $h, array $plugins = []) {
    $res = [
        'plugin'           => isset($plugins['wp-file-manager']),
        'version'          => $plugins['wp-file-manager']['version'] ?? null,
        'source'           => $plugins['wp-file-manager']['source'] ?? null,
        'main_code'        => null,
        'connector_code'   => null,
        'connector_unauth' => false,
    ];
    if (!$res['plugin']) {
        $r = $h->request($h->u('/wp-content/plugins/wp-file-manager/file_folder_manager.php'));
        $res['main_code'] = $r['code'];
        // sama kayak enum_plugins: 403 (mis. nginx deny .php) bukan bukti plugin ada; cuma 200 yang dihitung
        if ($r['code'] === 200) { $res['plugin'] = true; $res['source'] = 'file'; }
    }
    $c = $h->request($h->u('/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php'));
    $res['connector_code'] = $c['code'];
    if ($c['code'] === 200) {
        $res['connector_unauth'] = true;
        if (!$res['plugin']) { $res['plugin'] = true; $res['source'] = 'connector'; }
    }
    return $res;
}

function print_wfm($wfm) {
    head('WP-FILE-MANAGER');
    if (empty($wfm['plugin'])) {
        dim('plugin wp-file-manager: TIDAK terdeteksi (readme.txt & file utama gak ada / diblok: main=' . ($wfm['main_code'] ?? '?') . ')');
        return;
    }
    $ver = !empty($wfm['version']) ? ' versi ' . $wfm['version'] : ' (versi tidak diketahui)';
    ok('plugin wp-file-manager TERDETEKSI' . $ver . ' [' . ($wfm['source'] ?? '?') . ']');
    if (!empty($wfm['version']) && version_compare($wfm['version'], '6.8', '<=')) {
        say(col('[x]', 'm'), 'versi <= 6.8 -> rentan CVE-2020-25213 (elFinder unauth upload)', 'y');
    }
    if (!empty($wfm['connector_unauth'])) {
        say(col('[x]', 'm'), 'connector.minimal.php code 200 -> jalur elFinder unauth kemungkinan TERBUKA (coba: shell)', 'y');
    } else {
        dim('connector.minimal.php code ' . ($wfm['connector_code'] ?? '?') . ' -> jalur unauth elFinder tertutup/tidak ada (butuh kredensial)');
    }
}

function enum_themes(Http $h, $homeBody) {
    $themes = [];
    $inPage = [];
    preg_match_all('#wp-content/themes/([A-Za-z0-9_.-]+)/#', (string) $homeBody, $m);
    foreach (array_unique($m[1]) as $t) $inPage[$t] = true;
    $union = $inPage;
    foreach (probe_theme_slugs() as $t) $union[$t] = true;
    foreach (array_keys($union) as $t) {
        $v = null; $name = null;
        $r = $h->request($h->u("/wp-content/themes/$t/style.css"));
        $css = ($r['code'] === 200) ? (string) $r['body'] : '';
        if ($css !== '') {
            if (preg_match('/^\s*Version:\s*([^\r\n]+)/mi', $css, $mm)) $v = trim($mm[1]);
            if (preg_match('/^\s*Theme Name:\s*([^\r\n]+)/mi', $css, $nm)) $name = trim($nm[1]);
        }
        $isTheme = isset($inPage[$t]) || ($r['code'] === 200 && ($name !== null || $v !== null));
        if (!$isTheme) continue;
        $themes[$t] = [
            'version' => $v,
            'name'    => $name,
            'active'  => isset($inPage[$t]),
            'source'  => isset($inPage[$t]) ? 'page' : 'probe',
        ];
    }
    ksort($themes);
    return $themes;
}

function enum_users(Http $h) {
    $users = [];
    $r = $h->request($h->u('/wp-json/wp/v2/users?per_page=100'));
    if ($r['code'] === 200) {
        $j = json_decode($r['body'], true);
        if (is_array($j)) {
            foreach ($j as $u) {
                $slug = $u['slug'] ?? ($u['name'] ?? null);
                if ($slug) $users[$slug] = ['name' => $u['name'] ?? '', 'link' => $u['link'] ?? '', 'source' => 'wp-json'];
            }
        }
    }
    for ($i = 1; $i <= 5; $i++) {
        $r = $h->request($h->u('/?author=' . $i));
        if ($r['code'] === 404) break;
        $slug = null;
        if (preg_match('#/author/([A-Za-z0-9_.-]+)#', $r['url'], $m)) {
            $slug = $m[1];
        } elseif (preg_match('/<body[^>]*\bclass=["\']([^"\']+)["\']/i', $r['body'], $bm)) {
            // kelas body: "archive author author-<slug> author-<id> ..." (jangan ambil author-card dsb dari elemen lain)
            $tokens = preg_split('/\s+/', trim($bm[1]));
            $cand = [];
            foreach ($tokens as $i => $tok) {
                if (preg_match('/^author-([A-Za-z0-9_-]+)$/', $tok, $tm) && !ctype_digit($tm[1])) $cand[] = [$i, $tm[1]];
            }
            if ($cand) {
                $slug = $cand[0][1];
                // kalau ada pasangan author-<slug> lalu author-<id> (angka), itu yang paling akurat
                foreach ($cand as $c) {
                    $next = $tokens[$c[0] + 1] ?? '';
                    if (preg_match('/^author-\d+$/', $next)) { $slug = $c[1]; break; }
                }
            }
        }
        if ($slug && !isset($users[$slug])) {
            $users[$slug] = ['name' => '', 'link' => $r['url'], 'source' => 'author archive'];
        }
    }
    return $users;
}

function find_uploads(Http $h, $homeBody) {
    $res = ['url' => $h->u('/wp-content/uploads/'), 'code' => 0, 'listing' => false, 'paths' => []];
    preg_match_all('#wp-content/uploads/([0-9]{4}/[0-9]{2})#', (string) $homeBody, $m);
    $res['paths'] = array_values(array_unique($m[1]));
    $r = $h->request($res['url']);
    $res['code'] = $r['code'];
    if ($r['code'] === 200 && (has($r['body'], 'Index of') || preg_match('/<title>[^<]*uploads/i', $r['body']))) {
        $res['listing'] = true;
    }
    return $res;
}

function misc_checks(Http $h) {
    $c = ['xmlrpc' => false, 'wp_json' => false, 'rest_batch' => false, 'debug_log' => false, 'config_backups' => [],
          'env' => false, 'git' => false, 'sql' => [], 'pingback' => false];
    $x = $h->request($h->u('/xmlrpc.php'));
    $c['xmlrpc'] = ($x['code'] === 200 || $x['code'] === 405 || has($x['body'], 'XML-RPC'));
    $j = $h->request($h->u('/wp-json/'));
    $c['wp_json'] = ($j['code'] === 200);
    // REST batch endpoint (dipakai wp2shell: POST {"requests":[]} -> 207 {"responses":[]})
    foreach ([$h->u('/wp-json/batch/v1'), $h->u('/?rest_route=/batch/v1')] as $bu) {
        $b = $h->request($bu, '{"requests":[]}', null, ['Content-Type: application/json', 'Accept: application/json']);
        $bj = json_decode((string) $b['body'], true);
        if (is_array($bj) && isset($bj['responses']) && is_array($bj['responses'])) { $c['rest_batch'] = true; break; }
    }
    $d = $h->request($h->u('/wp-content/debug.log'));
    $c['debug_log'] = ($d['code'] === 200 && strlen(trim($d['body'])) > 0);
    foreach (['wp-config.php.bak', 'wp-config.bak', 'wp-config.txt', 'wp-config.php~', '.wp-config.php.swp', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.inc'] as $f) {
        $r = $h->request($h->u('/' . $f));
        if ($r['code'] === 200 && !has($r['headers']['content-type'] ?? '', 'text/html')) $c['config_backups'][] = $f;
    }
    // .env exposure (kalau server ke-serve; content-type html = 404 page -> skip)
    $e = $h->request($h->u('/.env'));
    $c['env'] = ($e['code'] === 200 && strlen(trim((string) $e['body'])) > 0 && !has($e['headers']['content-type'] ?? '', 'text/html'));
    // .git exposure (HEAD "ref:" atau config "[core]")
    $gh = $h->request($h->u('/.git/HEAD'));
    $gc = $h->request($h->u('/.git/config'));
    $c['git'] = (($gh['code'] === 200 && has($gh['body'], 'ref:')) || ($gc['code'] === 200 && has($gc['body'], '[core]')));
    // SQL dump (.sql) bocor
    foreach (['dump.sql', 'database.sql', 'wordpress.sql', 'wp.sql', 'db.sql', 'site.sql', 'backup.sql', 'data.sql'] as $f) {
        $r = $h->request($h->u('/' . $f));
        if ($r['code'] === 200 && preg_match('/(CREATE TABLE|INSERT INTO|-- MySQL|phpMyAdmin|DROP TABLE)/i', substr((string) $r['body'], 0, 3000))) $c['sql'][] = $f;
    }
    // xmlrpc pingback SSRF: pingback.ping -> server fetch source URL (bukti pingback aktif)
    if ($c['xmlrpc']) {
        $src = $h->base . '/?p=1&bbhx=pingback';
        $tgt = $h->base . '/?p=1';
        $xml = '<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName><params>'
            . '<param><value><string>' . $src . '</string></value></param>'
            . '<param><value><string>' . $tgt . '</string></value></param>'
            . '</params></methodCall>';
        $pb = $h->request($h->u('/xmlrpc.php'), $xml, null, ['Content-Type: text/xml']);
        $c['pingback'] = ($pb['code'] === 200 && has($pb['body'], 'methodResponse'));
    }
    return $c;
}

// ------------------------------------------------------- vuln db (built-in, curated)
function vuln_db() {
    return [
        'core' => [
            ['max' => '4.7.1', 'title' => 'REST API: unauthenticated post/page edit (content injection)', 'cve' => 'CVE-2017-5487', 'type' => 'RCE-ish'],
            ['min' => '6.8.0', 'max' => '6.8.5', 'title' => 'WP_Query author__not_in SQL injection (lewat parameter REST author_exclude)', 'cve' => 'CVE-2026-60137', 'type' => 'SQLi'],
            ['min' => '6.9.0', 'max' => '6.9.4', 'title' => 'WP2Shell: REST batch route confusion + SQLi author__not_in -> bikin administrator unauth', 'cve' => 'CVE-2026-63030 + CVE-2026-60137', 'type' => 'SQLi -> RCE'],
            ['min' => '7.0.0', 'max' => '7.0.1', 'title' => 'WP2Shell: REST batch route confusion + SQLi author__not_in -> bikin administrator unauth', 'cve' => 'CVE-2026-63030 + CVE-2026-60137', 'type' => 'SQLi -> RCE'],
        ],
        'plugins' => [
            ['slug' => 'wp-file-manager',  'max' => '6.8',    'title' => 'elFinder unauthenticated arbitrary file upload',        'cve' => 'CVE-2020-25213', 'type' => 'Upload -> RCE'],
            ['slug' => 'simple-file-list', 'max' => '4.2.2',  'title' => 'Upload .png lalu rename ke .php (unauth)',              'cve' => 'CVE-2020-36847', 'type' => 'Upload -> RCE'],
            ['slug' => 'revslider',        'max' => '3.0.95', 'title' => 'AJAX update_plugin zip upload (unauth)',                'cve' => 'CVE-2014-9735',  'type' => 'Upload -> RCE'],
            ['slug' => 'wp-symposium',     'max' => '14.11',  'title' => 'UploadHandler arbitrary file upload (unauth)',          'cve' => 'CVE-2014-10021', 'type' => 'Upload -> RCE'],
            ['slug' => 'pro-elements',     'max' => '4.2.1',  'title' => 'Elementor Form File Upload: file kosong di index 0 bikin validasi return -> upload .php unauth', 'cve' => 'CVE-2026-32475', 'type' => 'Upload -> RCE'],
            ['slug' => 'elementor-pro',    'max' => '4.2.1',  'title' => 'Elementor Pro Form File Upload: file kosong di index 0 bikin validasi return -> upload .php unauth', 'cve' => 'CVE-2026-32475', 'type' => 'Upload -> RCE'],
            ['slug' => 'forminator',       'max' => '1.56.1', 'title' => 'Forminator custom form: forged Select record -> upload .php unauth',                    'cve' => 'CVE-2026-15748', 'type' => 'Upload -> RCE'],
            ['slug' => 'ninja-forms-uploads', 'max' => '3.3.26', 'title' => 'Ninja Forms File Uploads: POST temp-name (image_jpg) dipakai mentah -> traversal/ekstensi bypass unauth', 'cve' => 'CVE-2026-0740', 'type' => 'Upload -> RCE'],
            ['slug' => 'acf-extended',     'max' => '0.9.1.1', 'title' => 'ACF Extended: form[render] callable -> call_user_func_array(wp_insert_user) = bikin admin unauth', 'cve' => 'CVE-2025-13486', 'type' => 'Auth Bypass -> RCE'],
            ['slug' => 'the-events-calendar', 'max' => '6.17.3', 'title' => 'The Events Calendar: komentar wp:legacy-widget -> gadget Lazy_Post_Collection (array_map callback) / callable "classes" -> wp_update_user reset admin unauth', 'cve' => 'CVE-2026-78006', 'type' => 'Comment -> Admin/RCE'],
            ['slug' => 'activitypub', 'max' => '9.4.3', 'title' => 'ActivityPub: komentar block activitypub/emoji -> remote media cache nyimpan file .php (Content-Disposition + nama 256 char bikin rename .webp gagal) unauth', 'cve' => 'CVE-2026-131965', 'type' => 'Comment -> Upload/RCE'],
            ['slug' => 'gravityforms', 'max' => '3.2.1', 'title' => 'Gravity Forms: submit form/multifile unauth nulis file (polyglot image+PHP) ke uploads/gravity_forms/<form>-<wp_hash>/tmp+<y>/<m> dgn nama asli; >= 3.2.2 gate wp_check_filetype (mimes WP) bikin .php cuma lolos kalau site nambah upload_mimes', 'cve' => 'CVE-2026-19513', 'type' => 'Upload -> File write/RCE-ish'],
            ['slug' => 'gravityforms', 'max' => '3.2.2', 'title' => 'Gravity Forms: copy_post_image (create_post -> media_handle_upload) nge-copy file URL field post_image ke wp_upload_dir() <Y>/<M> tanpa validasi ekstensi = .php mendarat+eksekusi (butuh form post + REST v1 default key via wp_hash oracle admin-ajax; fixed 3.2.3)', 'cve' => 'CVE-2026-121566', 'type' => 'Post image copy -> RCE'],
            ['slug' => 'gravityforms', 'max' => '3.2.1', 'title' => 'Gravity Forms: upload_tmp_file bypass ekstensi (allow-list punya segmen kosong mis. "jpg,"; deny-list dicek ke raw filename vs sanitize_file_name; allow-list matiin cek MIME; field File Upload hidden -> validate() di-skip) = unauth .php di uploads/gravity_forms/<form>-<hash>/tmp = RCE (fix sebenarnya 3.2.2: clean_extensions() buang segmen kosong + validasi di write boundary; advisory Wordfence nyebut 3.2.3)', 'cve' => 'CVE-2026-118130', 'type' => 'Upload -> RCE'],
            ['slug' => 'wp-rocket', 'max' => '3.24.1', 'title' => 'WP Rocket: beacon rocket_beacon (nopriv) simpan preload_fonts URL attacker -> Host Fonts Locally download CSS/font attacker -> nulis file ngikut path+ekstensi URL apa adanya (.php) = RCE unauth', 'cve' => 'CVE-2026-125812', 'type' => 'Beacon -> RCE'],
            ['slug' => 'locateandfilter', 'max' => '1.7.1', 'title' => 'LocateAndFilter: nonce check preview partial + getMarkers dikomentari -> marker PHP ketulis ke cache-preview.json lalu di-include get_local_file_contents() = RCE unauth (Linux)', 'cve' => 'CVE-2026-116625', 'type' => 'Cache include -> RCE'],
            ['slug' => 'ics-calendar', 'max' => '12.3.2', 'title' => 'ICS Calendar: AJAX r34ics_ajax (nopriv) key invalid js_args[args] gak di-unset + extract() di display_calendar -> args mentah (title/url/view) = feed ICS external/SSRF + konten attacker; print+ajax_key nimpa opsi r34ics_ajax_args_<hex> (bukan RCE)', 'cve' => 'belum ada (fixed 12.4.0)', 'type' => 'Args injection/SSRF'],
            ['slug' => 'elementor', 'max' => '4.4.4', 'title' => 'Elementor <= 4.4.4: Contributor+ stored XSS via link custom attributes + REST _elementor_data (fixed 4.4.5; 4.4.4 juga kena XSS SVG/Interactions/Template)', 'cve' => 'CVE-2026-162850, WPSEC-2026-6891, WPSEC-2026-6892', 'type' => 'Auth (Contributor+) Stored XSS'],
            ['slug' => 'header-footer-elementor', 'max' => '2.9.9', 'title' => 'HFE / Ultimate Addons: unauth arbitrary shortcode execution via search query (Search + Breadcrumbs widget, cache elemen; fixed 2.9.10) — probe read-only', 'cve' => 'WPSEC-2026-6703', 'type' => 'Unauth Shortcode Exec (probe)'],
            ['slug' => 'hostinger-reach', 'max' => '1.8.9', 'title' => 'Hostinger Reach <= 1.8.9: unauth contact list/tag manipulation via REST contact/optinmonster (fixed 1.8.8) + Author+ IDOR form sync (fixed 1.8.10)', 'cve' => 'WPSEC-2026-2568, WPSEC-2026-2569, WPSEC-2026-2857, WPSEC-2026-2858', 'type' => 'Unauth data manipulation / Auth IDOR'],
            ['slug' => 'litespeed-cache', 'max' => '7.9.5', 'title' => 'LiteSpeed Cache <= 7.9.5: unauth cache exposure (multisite activate page / WooCommerce guest details / comment blocks; fixed 7.9.6) + Admin+ multisite settings update (fixed 7.9.5)', 'cve' => 'WPSEC-2026-6800, WPSEC-2026-6799, WPSEC-2026-6798, WPSEC-2026-5150', 'type' => 'Cache Exposure / Auth Settings'],
            ['slug' => 'modern-cart', 'max' => '1.1.3', 'title' => 'Modern Cart <= 1.1.3: Authenticated (Shop Manager+) stored XSS via product name di title attribute cart recommendation (fixed 1.1.4)', 'cve' => 'WPSEC-2026-5074', 'type' => 'Auth (Shop Manager+) Stored XSS'],
            ['slug' => 'woocommerce', 'max' => '11.4.1', 'title' => 'WooCommerce <= 11.4.1: unauth cached store pages info exposure + Shop Manager+/Editor+ stored XSS, priv escalation & arbitrary function call (fixed 11.4.2)', 'cve' => 'WPSEC-2026-6893, WPSEC-2026-6894, WPSEC-2026-6895, WPSEC-2026-6896, WPSEC-2026-6897', 'type' => 'Auth XSS/PrivEsc + Cache Exposure'],
            ['slug' => 'woocommerce-payments', 'max' => '10.7.2', 'title' => 'WooPayments 10.7.x <= 10.7.2: stored XSS via POST intent_id di order note (fixed 10.7.3; branch lain 10.8.2/10.9.2/11.3.2 dst; 10.7.2 juga security update) — cek patch per-branch', 'cve' => 'belum ada (advisory WooCommerce 2026-12-31)', 'type' => 'Auth Stored XSS'],
            ['slug' => 'wp-live-chat-support', 'max' => '10.0.17', 'title' => '3CX Live Chat <= 10.0.17: stored XSS via REST autoconfigure callus_url (butuh nonce) + check_update tanpa nonce/cap (fixed 10.0.18 / 10.0.19)', 'cve' => 'belum ada (fixed 10.0.18/10.0.19)', 'type' => 'Auth Stored XSS / Missing Auth'],
        ],
        'themes' => [
            ['slug' => 'flozen-theme', 'max' => '1.5.0', 'title' => 'Flozen (NasaTheme): AJAX wp_handle_upload + zip_packet_font -> ZIP diekstrak ke uploads/nasa-custom-fonts tanpa filter ekstensi = upload PHP unauth', 'cve' => 'CVE-2025-49071', 'type' => 'Upload -> RCE'],
            ['slug' => 'zella-theme',  'max' => '2.6.2', 'title' => 'Zella (NasaTheme): font upload action tanpa capability/nonce -> ZIP diekstrak ke uploads/nasa-custom-fonts = RCE unauth', 'cve' => 'CVE-2026-75873', 'type' => 'Upload -> RCE'],
        ],
        // lane core/PHP/web server (tanpa plugin) — aturan cabang: branches[branch]=fixed pertama, max_vuln=batas cabang lain,
        // min=batas bawah, eol_below=cabang EOL (dianggap rentan), unknown_at=butuh build/cek manual.
        'stack' => [
            'core' => [
                [
                    'id' => 'CVE-2026-87902',
                    'title' => 'unauth path traversal di get_page_template() page-template resolution -> include file .php lokal di luar theme = conditional RCE',
                    'cve' => 'CVE-2026-87902', 'type' => 'Unauth Path Traversal -> conditional RCE (8.1)',
                    'min' => '4.7.0',
                    'branches' => ['4.7'=>'4.7.37','4.8'=>'4.8.32','4.9'=>'4.9.33','5.0'=>'5.0.29','5.1'=>'5.1.26','5.2'=>'5.2.28','5.3'=>'5.3.25','5.4'=>'5.4.23','5.5'=>'5.5.22','5.6'=>'5.6.21','5.7'=>'5.7.19','5.8'=>'5.8.17','5.9'=>'5.9.18','6.0'=>'6.0.16','6.1'=>'6.1.14','6.2'=>'6.2.13','6.3'=>'6.3.12','6.4'=>'6.4.12','6.5'=>'6.5.12','6.6'=>'6.6.9','6.7'=>'6.7.9','6.8'=>'6.8.10','6.9'=>'6.9.9','7.0'=>'7.0.6','7.1'=>'7.1.2'],
                    'need' => 'unauth; butuh file .php lokal yang bisa di-include + precondition theme/server (folder page-* / theme page template)',
                    'note' => 'dirilis 22 Sep 2026 (7.1.2); aktif dieksploitasi Okt 2026; 7.2 aman',
                ],
                [
                    'id' => 'CVE-2026-119977',
                    'title' => 'unauth upgrade-window RCE: staging path predictable + web-accessible saat full-package core upgrade (wp-content/upgrade/.../wp-admin/setup-config.php) = TOCTOU race',
                    'cve' => 'CVE-2026-119977', 'type' => 'Unauth RCE (upgrade window, 8.1; CISA KEV)',
                    'min' => '4.7.0',
                    'branches' => ['4.7'=>'4.7.39','4.8'=>'4.8.34','4.9'=>'4.9.35','5.0'=>'5.0.31','5.1'=>'5.1.28','5.2'=>'5.2.30','5.3'=>'5.3.27','5.4'=>'5.4.25','5.5'=>'5.5.24','5.6'=>'5.6.23','5.7'=>'5.7.21','5.8'=>'5.8.19','5.9'=>'5.9.20','6.0'=>'6.0.18','6.1'=>'6.1.16','6.2'=>'6.2.15','6.3'=>'6.3.14','6.4'=>'6.4.14','6.5'=>'6.5.14','6.6'=>'6.6.11','6.7'=>'6.7.11','6.8'=>'6.8.12','6.9'=>'6.9.11','7.0'=>'7.0.8','7.1'=>'7.1.4'],
                    'need' => 'cuma pas update core full-package (staging di wp-content/upgrade kebuka dari web)',
                    'note' => 'dirilis 28 Okt 2026 (7.1.4), CISA KEV 3 Nov 2026; 7.2 aman',
                ],
                [
                    'id' => 'wp-core-baseline-7.1.5',
                    'title' => 'rilis keamanan 7.1.5 (18 Nov 2026, 20 fix: 18 vuln + 2 hardening) + backport cabang (7.0.9, 6.9.12, 6.8.13, ...) — di bawah versi cabang ini belum dapat semua fix',
                    'cve' => 'tanpa CVE publik (18 fix keamanan)', 'type' => 'Security baseline per cabang',
                    'min' => '4.7.0',
                    'branches' => ['4.7'=>'4.7.40','4.8'=>'4.8.35','4.9'=>'4.9.36','5.0'=>'5.0.32','5.1'=>'5.1.29','5.2'=>'5.2.31','5.3'=>'5.3.28','5.4'=>'5.4.26','5.5'=>'5.5.25','5.6'=>'5.6.24','5.7'=>'5.7.22','5.8'=>'5.8.20','5.9'=>'5.9.21','6.0'=>'6.0.19','6.1'=>'6.1.17','6.2'=>'6.2.16','6.3'=>'6.3.15','6.4'=>'6.4.15','6.5'=>'6.5.15','6.6'=>'6.6.12','6.7'=>'6.7.12','6.8'=>'6.8.13','6.9'=>'6.9.12','7.0'=>'7.0.9','7.1'=>'7.1.5'],
                    'note' => '7.2 (8 Des 2026) = cabang aktif terbaru, sudah termasuk semua fix 7.1.5',
                ],
            ],
            'php' => [
                [
                    'id' => 'CVE-2026-109618',
                    'title' => 'php2shell: OOM handling corruption + stale request state -> unauth RCE di semua SAPI (mod_php, PHP-FPM, php-cgi, LiteSpeed, FrankenPHP)',
                    'cve' => 'CVE-2026-109618, CVE-2026-109619', 'type' => 'Unauth RCE (critical 9.2, CISA KEV)',
                    'min' => '5.4.0',
                    'branches' => ['8.2'=>'8.2.35','8.3'=>'8.3.36','8.4'=>'8.4.27','8.5'=>'8.5.12'],
                    'eol_below' => '8.2',
                    'need' => 'request HTTP ke script PHP apa aja (semua SAPI); fixed 8.2.35/8.3.36/8.4.27/8.5.12; 8.6+ aman',
                    'note' => 'EOL 8.1 ke bawah: gak ada rilis upstream, cuma backport sumber / paket distro (versi string bisa tetep sama)',
                ],
                [
                    'id' => 'CVE-2026-151113',
                    'title' => 'PHP batch Des 2026 (15 CVE, fixed 8.2.37/8.3.38/8.4.29/8.5.14/8.6.1): kritikal = mod_php UAF internal redirect/ErrorDocument 400 (151113), mod_php memory corruption aborted include (150630), SQLi gb18030 mysqlnd (151070), command injection legacy charset (128988), OPcache JIT (150691); + FPM status XSS, mysqlnd over-read, DateTimeZone DoS, dll',
                    'cve' => 'CVE-2026-151113, CVE-2026-150630, CVE-2026-151070, CVE-2026-128988, CVE-2026-150691 (+10 lain)',
                    'type' => 'Kritikal (mayoritas butuh konteks)',
                    'branches' => ['8.2'=>'8.2.37','8.3'=>'8.3.38','8.4'=>'8.4.29','8.5'=>'8.5.14','8.6'=>'8.6.1'],
                    'eol_below' => '8.2',
                    'need' => '151113/150630 = mod_php (Apache module) + ErrorDocument/virtual include; 151070 = koneksi MySQL charset gb18030; 128988 = locale/codepage lama + shell; 150691 = OPcache JIT ON',
                    'note' => 'dirilis 17 Des 2026; versi string distro bisa sama walau sudah dibackport — cek changelog paket',
                ],
            ],
            'server' => [
                ['id'=>'CVE-2026-123007','product'=>'nginx','title'=>'nginx HTTP/2 flow control memory corruption -> unauth RCE (HTTP/2 aktif; default di paket resmi)','cve'=>'CVE-2026-123007','type'=>'Unauth RCE (9.2)','min'=>'1.9.5','branches'=>['1.30'=>'1.30.7'],'max_vuln'=>'1.31.8','need'=>'HTTP/2 enabled','note'=>'fixed 1.30.7 (stable) / 1.31.9 (mainline); nginx Plus 37.0.8.1 / 37.3.0.1'],
                ['id'=>'CVE-2026-123633','product'=>'nginx','title'=>'nginx HTTP/2 use-after-free pas proxy ke upstream (butuh HTTP/2 + proxy_pass + worker low on worker_connections)','cve'=>'CVE-2026-123633','type'=>'Unauth RCE (9.2)','min'=>'1.19.7','branches'=>['1.30'=>'1.30.7'],'max_vuln'=>'1.31.8','need'=>'HTTP/2 + proxy ke backend','note'=>'fixed 1.30.7 / 1.31.9'],
                ['id'=>'CVE-2026-121810','product'=>'nginx','title'=>'nginx HTTP/3 use-after-free (butuh HTTP/3 + proxy)','cve'=>'CVE-2026-121810','type'=>'Unauth RCE (9.2)','min'=>'1.25.0','branches'=>['1.30'=>'1.30.7'],'max_vuln'=>'1.31.8','need'=>'HTTP/3 enabled','note'=>'fixed 1.30.7 / 1.31.9'],
                ['id'=>'CVE-2026-123634','product'=>'nginx','title'=>'nginx resolver use-after-free pas response processing (butuh resolver + attacker kontrol hostname upstream)','cve'=>'CVE-2026-123634','type'=>'RCE (9.2, kondisional)','min'=>'0.6.18','branches'=>['1.30'=>'1.30.7'],'max_vuln'=>'1.31.8','need'=>'resolver dikonfigurasi + upstream hostname attacker','note'=>'fixed 1.30.7 / 1.31.9'],
                ['id'=>'nginx-batch-2026-11','product'=>'nginx','title'=>'nginx batch Nov 2026 lain: DoS infinite loop TLS 1.3 (CVE-2026-118899), buffer overflow alias+try_files (CVE-2026-125283), stream ssl_preread (CVE-2026-123640), client cert SNI bypass (CVE-2026-120967), mail proxy UAF (CVE-2026-113425), PROXY v2 NULL deref (CVE-2026-120993)','cve'=>'CVE-2026-118899, CVE-2026-125283, CVE-2026-123640, CVE-2026-120967, CVE-2026-113425, CVE-2026-120993','type'=>'DoS / edge configs','min'=>'0.5.33','branches'=>['1.30'=>'1.30.7'],'max_vuln'=>'1.31.8','note'=>'fixed 1.30.7 / 1.31.9'],
                ['id'=>'CVE-2026-137827','product'=>'apache','title'=>'Apache mod_http2 RCE via host name lookups (heap corruption, concurrent HTTP/2 req ke resource yang minta reverse DNS client)','cve'=>'CVE-2026-137827','type'=>'RCE (9.8, kondisional)','min'=>'2.4.17','max_vuln'=>'2.4.71','need'=>'HTTP/2 + reverse DNS lookup (Require host / HostnameLookups On/Double) + attacker kontrol rDNS utk menang race','note'=>'fixed 2.4.72 (9 Des 2026); dampak yang didemonstrasikan = DoS crash worker'],
                ['id'=>'CVE-2026-119618','product'=>'apache','title'=>'Apache mod_http2 heap corruption/RCE di assign_headers() (concurrent HTTP/2 requests)','cve'=>'CVE-2026-119618','type'=>'RCE (critical, kondisional)','min'=>'2.4.55','max_vuln'=>'2.4.70','need'=>'HTTP/2 enabled','note'=>'fixed 2.4.71 (11 Nov 2026)'],
                ['id'=>'apache-batch-2026-12','product'=>'apache','title'=>'Apache HTTPD < 2.4.72: 14 CVE (1 critical + 4 important: mod_ssl UAF CVE-2026-121991, mod_ssl HTTP/2 UAF CVE-2026-130807, mod_http2 pseudo-header NULL deref CVE-2026-138782, dll)','cve'=>'CVE-2026-121991, CVE-2026-130807, CVE-2026-138782 (+10)','type'=>'UAF/DoS/moderate','min'=>'2.4.0','max_vuln'=>'2.4.71','note'=>'fixed 2.4.72'],
                ['id'=>'CVE-2026-93903','product'=>'litespeed','title'=>'LiteSpeed Web Server < 6.3.7 build 1: double-decoding internal redirect (%252e%252e) -> low-priv tenant execute code di akun lain','cve'=>'CVE-2026-93903','type'=>'Code exec (9.4, low-priv tenant)','unknown_at'=>['6.3.7'],'max_vuln'=>'6.3.6','need'=>'akses low-privileged tenant + internal redirect','note'=>'fixed 6.3.7 build 1; versi/build gak lewat HTTP — cek /usr/local/lsws/BUILD manual'],
                ['id'=>'lsquic-http3-2026-11','product'=>'litespeed','title'=>'LiteSpeed LSQUIC HTTP/3 use-after-free -> unauth RCE (HTTP/3 aktif; default di LSWS Enterprise)','cve'=>'tanpa CVE (per 30 Des 2026)','type'=>'Unauth RCE (9.2)','unknown_at'=>['6.3.7','6.4.0'],'max_vuln'=>'6.3.6','need'=>'HTTP/3/QUIC enabled di UDP 443','note'=>'fixed LSWS 6.3.7 build 8 / 6.4.0 RC2 build 6, OpenLiteSpeed 1.9.4, Web ADC 3.4.1; 6.3.7 aja gak cukup — cek BUILD >= 8'],
            ],
        ],
    ];
}

function vuln_hits(array $plugins, $wpVersion, array $themes = []) {
    $db = vuln_db();
    $hits = [];
    if ($wpVersion) {
        foreach ($db['core'] as $v) {
            if (isset($v['min']) && version_compare($wpVersion, $v['min'], '<')) continue;
            if (version_compare($wpVersion, $v['max'], '<=')) $hits[] = $v + ['target' => 'core ' . $wpVersion];
        }
    }
    foreach ($db['plugins'] as $v) {
        if (!isset($plugins[$v['slug']])) continue;
        $installed = $plugins[$v['slug']]['version'] ?? null;
        if ($installed === null) {
            $hits[] = $v + ['target' => $v['slug'] . ' (versi tidak diketahui)', 'unknown_version' => true];
        } elseif (version_compare($installed, $v['max'], '<=')) {
            $hits[] = $v + ['target' => $v['slug'] . ' ' . $installed];
        }
    }
    foreach ($db['themes'] ?? [] as $v) {
        if (!isset($themes[$v['slug']])) continue;
        $installed = $themes[$v['slug']]['version'] ?? null;
        if ($installed === null) {
            $hits[] = $v + ['target' => $v['slug'] . ' (versi tidak diketahui)', 'unknown_version' => true];
        } elseif (version_compare($installed, $v['max'], '<=')) {
            $hits[] = $v + ['target' => $v['slug'] . ' ' . $installed];
        }
    }
    return $hits;
}


