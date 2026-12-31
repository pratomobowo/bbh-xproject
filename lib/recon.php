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
    $c = ['xmlrpc' => false, 'wp_json' => false, 'rest_batch' => false, 'debug_log' => false, 'config_backups' => []];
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


