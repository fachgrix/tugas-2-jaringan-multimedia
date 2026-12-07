<?php
// Inisialisasi variabel hasil
$result = null;
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $targetUrl = trim($_POST['url'] ?? '');

    // Validasi URL sederhana
    if (!preg_match("~^(?:f|ht)tps?://~i", $targetUrl)) {
        $targetUrl = "https://" . $targetUrl;
    }

    $parsedUrl = parse_url($targetUrl);
    $domain = $parsedUrl['host'] ?? '';

    if ($domain && filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
        // --- 1. DETEKSI JARINGAN (IP & LATENSI) ---
        $ip = gethostbyname($domain);

        $startTime = microtime(true);
        $port = (($parsedUrl['scheme'] ?? 'https') === 'https') ? 443 : 80;
        $connection = @fsockopen($domain, $port, $errno, $errstr, 2);
        $latency = -1;

        if ($connection) {
            $latency = round((microtime(true) - $startTime) * 1000, 2);
            fclose($connection);
        }

        // --- 2. DETEKSI SERVER MELALUI HEADER ---
        $ch = curl_init($targetUrl);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HEADER, true);
        curl_setopt($ch, CURLOPT_NOBODY, true);
        curl_setopt($ch, CURLOPT_TIMEOUT, 5);
        curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
        curl_setopt($ch, CURLOPT_MAXREDIRS, 5);
        curl_setopt($ch, CURLOPT_USERAGENT, 'GRI Network Scanner/1.0');
        $headersResponse = curl_exec($ch);
        $curlInfo = curl_getinfo($ch);
        curl_close($ch);

        $serverHeader = $curlInfo['primary_ip'] ?? $ip;
        $httpCode = $curlInfo['http_code'] ?? 0;

        preg_match('/^server:\s*(.+)$/im', (string) $headersResponse, $matches);
        $serverSoftware = trim($matches[1] ?? 'Unknown / Hidden');

        // --- 3. ESTIMASI RULE-BASED ---
        $aiScore = 100;
        $predictedHardware = "Standard Cloud Instance (2 vCPU, 4GB RAM)";
        $networkQuality = "Excellent";

        if ($latency > 300 || $latency === -1) {
            $aiScore -= 40;
            $networkQuality = "Poor / High Congestion";
        } elseif ($latency > 150) {
            $aiScore -= 20;
            $networkQuality = "Moderate / Average";
        }

        if (stripos($serverSoftware, 'cloudflare') !== false) {
            $predictedHardware = "Edge CDN Network (Distributed Proxy)";
        } elseif (stripos($serverSoftware, 'nginx') !== false && $latency >= 0 && $latency < 50) {
            $predictedHardware = "High-Performance Dedicated Server (SSD, Optimized RAM)";
        } elseif ($httpCode >= 400 || $httpCode === 0) {
            $aiScore = 30;
            $predictedHardware = "Server Down / Restricted Access";
        }

        $result = [
            'domain' => $domain,
            'ip' => $ip,
            'latency' => $latency,
            'http_code' => $httpCode,
            'server_software' => $serverSoftware,
            'ai_score' => $aiScore,
            'network_quality' => $networkQuality,
            'predicted_hardware' => $predictedHardware
        ];
    } else {
        $error = "Domain tidak valid. Silakan masukkan URL yang benar.";
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <meta name="theme-color" content="#171018">
    <title>GRI SCANNER | AI Network & Server</title>
    <style>
        :root {
            --bg: #171018;
            --panel: rgba(43, 30, 49, .90);
            --panel2: #302237;
            --line: rgba(255, 232, 207, .18);
            --text: #fff5e7;
            --muted: #bcaab7;
            --cyan: #f5bc63;
            --purple: #b982d1;
            --green: #99d39a;
            --pink: #e88a92;
            --light: #f5e2bf;
            --dark: #856477;
        }

        * { box-sizing: border-box; }

        body {
            margin: 0;
            min-height: 100vh;
            padding: 28px 16px;
            color: var(--text);
            background:
                radial-gradient(ellipse at 8% 0%, rgba(168, 81, 110, .30), transparent 42%),
                radial-gradient(ellipse at 100% 75%, rgba(240, 171, 88, .18), transparent 38%),
                var(--bg);
            font-family: Aptos, "Segoe UI", system-ui, sans-serif;
        }

        button, input { font: inherit; }
        button { -webkit-tap-highlight-color: transparent; }

        .app { max-width: 1120px; margin: 0 auto; }

        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 15px;
            margin-bottom: 25px;
        }

        .brand { display: flex; align-items: center; gap: 13px; }

        .brand-icon {
            display: grid;
            place-items: center;
            flex: 0 0 53px;
            width: 53px;
            height: 53px;
            border: 1px solid rgba(245, 188, 99, .45);
            border-radius: 17px;
            background: linear-gradient(145deg, #7c4c68, #34213d);
            box-shadow: 0 0 25px rgba(245, 188, 99, .16);
            font-size: 27px;
        }

        .brand h1 {
            margin: 0;
            font-family: Georgia, "Times New Roman", serif;
            font-size: clamp(23px, 4vw, 32px);
            letter-spacing: 1px;
            font-weight: 700;
        }

        .brand h1 span { color: var(--cyan); }

        .brand p {
            margin: 5px 0 0;
            font-size: 11px;
            letter-spacing: 2px;
            color: var(--muted);
        }

        .live, .badge {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 8px 12px;
            border: 1px solid var(--line);
            border-radius: 999px;
            background: rgba(48, 34, 55, .72);
            color: var(--muted);
            font-size: 10px;
            font-weight: 800;
            letter-spacing: 1.2px;
            white-space: nowrap;
        }

        .dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: var(--green);
            box-shadow: 0 0 10px rgba(153, 211, 154, .7);
        }

        .layout {
            display: grid;
            grid-template-columns: minmax(0, 1fr) minmax(280px, .75fr);
            gap: 18px;
            align-items: start;
        }

        .panel {
            min-width: 0;
            padding: 22px;
            border: 1px solid var(--line);
            border-radius: 20px;
            background: var(--panel);
            box-shadow: 0 18px 50px rgba(0, 0, 0, .18), inset 0 1px rgba(255,255,255,.025);
            backdrop-filter: blur(12px);
        }

        .section-head {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 12px;
            margin-bottom: 18px;
        }

        .section-title {
            margin: 0;
            font-family: Georgia, "Times New Roman", serif;
            font-size: 18px;
            letter-spacing: .5px;
        }

        .eyebrow {
            margin: 6px 0 0;
            color: var(--muted);
            font-size: 12px;
            line-height: 1.6;
        }

        .scan-form { display: flex; gap: 10px; }

        .scan-input {
            width: 100%;
            min-width: 0;
            padding: 14px 15px;
            color: var(--text);
            background: #211827;
            border: 1px solid rgba(255, 232, 207, .18);
            border-radius: 12px;
            outline: none;
            transition: border-color .2s, box-shadow .2s;
        }

        .scan-input::placeholder { color: #8f7d8e; }

        .scan-input:focus {
            border-color: var(--cyan);
            box-shadow: 0 0 0 3px rgba(245, 188, 99, .10);
        }

        .scan-button {
            flex: 0 0 auto;
            padding: 0 20px;
            color: #241724;
            border: 1px solid rgba(255, 224, 170, .55);
            border-radius: 12px;
            background: linear-gradient(135deg, #f5bc63, #e89a75);
            box-shadow: 0 5px 18px rgba(245, 188, 99, .13);
            font-weight: 800;
            cursor: pointer;
            transition: transform .15s, filter .15s;
        }

        .scan-button:hover { filter: brightness(1.08); transform: translateY(-1px); }
        .scan-button:active { transform: translateY(0); }

        .hint {
            margin: 12px 2px 0;
            color: var(--muted);
            font-size: 11px;
            line-height: 1.6;
        }

        .error {
            margin-bottom: 18px;
            padding: 13px 15px;
            border: 1px solid rgba(232, 138, 146, .35);
            border-radius: 12px;
            background: rgba(232, 138, 146, .10);
            color: #ffc4c8;
            font-size: 13px;
        }

        .results { display: flex; flex-direction: column; gap: 15px; }

        .result-top {
            padding-bottom: 17px;
            border-bottom: 1px solid var(--line);
        }

        .result-top h2 {
            margin: 0 0 8px;
            font-family: Georgia, "Times New Roman", serif;
            font-size: 19px;
            overflow-wrap: anywhere;
        }

        .result-top h2 span { color: var(--cyan); }

        .meta {
            color: var(--muted);
            font-size: 11px;
            line-height: 1.8;
            overflow-wrap: anywhere;
        }

        .stats {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 10px;
        }

        .stat {
            min-width: 0;
            padding: 15px 13px;
            border: 1px solid var(--line);
            border-radius: 14px;
            background: rgba(29, 21, 34, .72);
        }

        .stat-label {
            display: block;
            color: var(--muted);
            font-size: 10px;
            line-height: 1.5;
            letter-spacing: .6px;
            text-transform: uppercase;
        }

        .stat-value {
            margin: 9px 0 0;
            color: var(--cyan);
            font-size: clamp(16px, 2vw, 23px);
            font-weight: 800;
            line-height: 1.25;
            overflow-wrap: anywhere;
        }

        .stat:nth-child(2) .stat-value { color: var(--purple); font-size: 14px; }
        .stat:nth-child(3) .stat-value { color: var(--green); }

        .detail {
            padding: 17px;
            border: 1px solid var(--line);
            border-radius: 14px;
            background: rgba(29, 21, 34, .72);
        }

        .detail h3 {
            margin: 0 0 13px;
            color: var(--cyan);
            font-size: 13px;
        }

        .detail-row {
            display: flex;
            flex-wrap: wrap;
            gap: 5px;
            margin-top: 9px;
            color: var(--muted);
            font-size: 12px;
            line-height: 1.6;
        }

        .detail-row strong { color: var(--text); }
        .empty-state { color: var(--muted); font-size: 12px; line-height: 1.7; }

        .side-stack { display: flex; flex-direction: column; gap: 18px; }

        .feature {
            display: flex;
            gap: 12px;
            align-items: flex-start;
            padding: 13px 0;
            border-bottom: 1px solid var(--line);
        }

        .feature:last-child { border-bottom: 0; padding-bottom: 0; }

        .feature-icon {
            display: grid;
            place-items: center;
            flex: 0 0 34px;
            height: 34px;
            border: 1px solid rgba(245, 188, 99, .2);
            border-radius: 10px;
            background: rgba(245, 188, 99, .08);
            color: var(--cyan);
        }

        .feature strong { display: block; font-size: 12px; }
        .feature p { margin: 5px 0 0; color: var(--muted); font-size: 11px; line-height: 1.6; }

        .footer {
            margin-top: 20px;
            color: var(--muted);
            font-size: 10px;
            text-align: center;
            letter-spacing: 1px;
        }

        @media (max-width: 780px) {
            body { padding: 22px 13px; }
            .layout { grid-template-columns: 1fr; }
            .side-stack { grid-row: auto; }
        }

        @media (max-width: 520px) {
            .header { align-items: flex-start; }
            .brand { gap: 10px; }
            .brand-icon { width: 45px; height: 45px; flex-basis: 45px; border-radius: 14px; font-size: 23px; }
            .brand p { font-size: 9px; letter-spacing: 1.2px; }
            .live { padding: 7px 9px; font-size: 9px; }
            .panel { padding: 16px; border-radius: 16px; }
            .scan-form { flex-direction: column; }
            .scan-button { min-height: 46px; }
            .stats { grid-template-columns: 1fr; }
            .stat { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
            .stat-value { margin: 0; text-align: right; }
            .stat:nth-child(2) .stat-value { font-size: 13px; }
            .section-title { font-size: 16px; }
            .badge { font-size: 9px; padding: 7px 9px; }
        }

        @media (prefers-reduced-motion: reduce) {
            *, *::before, *::after { transition: none !important; }
        }
    </style>
</head>
<body>
<div class="app">
    <header class="header">
        <div class="brand">
            <div class="brand-icon">⌁</div>
            <div>
                <h1>GRI <span>SCANNER</span></h1>
                <p>NETWORK · SERVER · ANALYSIS</p>
            </div>
        </div>
        <div class="live"><span class="dot"></span> SCANNER READY</div>
    </header>

    <main class="layout">
        <section class="panel">
            <div class="section-head">
                <div>
                    <h2 class="section-title">TARGET SCANNER</h2>
                    <p class="eyebrow">Masukkan domain untuk memulai pemeriksaan jaringan dan server.</p>
                </div>
                <span class="badge">AI ESTIMATE</span>
            </div>

            <form method="POST" class="scan-form">
                <input
                    type="text"
                    name="url"
                    placeholder="Contoh: github.com atau google.com"
                    value="<?= htmlspecialchars($_POST['url'] ?? '', ENT_QUOTES, 'UTF-8') ?>"
                    required
                    class="scan-input"
                    aria-label="URL target"
                >
                <button type="submit" class="scan-button">Scan Target ↗</button>
            </form>
            <p class="hint">✦ Pemindaian dilakukan melalui koneksi dari server aplikasi. Hasil estimasi bukan identifikasi hardware fisik yang pasti.</p>

            <?php if ($error): ?>
                <div class="error" style="margin-top:18px"><?= htmlspecialchars($error, ENT_QUOTES, 'UTF-8') ?></div>
            <?php endif; ?>

            <?php if ($result): ?>
                <div class="results" style="margin-top:22px">
                    <div class="result-top">
                        <h2>HASIL ANALISIS <span><?= htmlspecialchars($result['domain'], ENT_QUOTES, 'UTF-8') ?></span></h2>
                        <div class="meta">
                            IP Server: <?= htmlspecialchars($result['ip'], ENT_QUOTES, 'UTF-8') ?>
                            &nbsp;·&nbsp; HTTP Status: <?= (int) $result['http_code'] ?>
                        </div>
                    </div>

                    <div class="stats">
                        <div class="stat">
                            <span class="stat-label">Latensi Jaringan</span>
                            <p class="stat-value"><?= $result['latency'] === -1 ? 'Timeout' : htmlspecialchars((string) $result['latency'], ENT_QUOTES, 'UTF-8') . ' ms' ?></p>
                        </div>
                        <div class="stat">
                            <span class="stat-label">Kualitas Jaringan</span>
                            <p class="stat-value"><?= htmlspecialchars($result['network_quality'], ENT_QUOTES, 'UTF-8') ?></p>
                        </div>
                        <div class="stat">
                            <span class="stat-label">Skor Kesehatan</span>
                            <p class="stat-value"><?= (int) $result['ai_score'] ?> / 100</p>
                        </div>
                    </div>

                    <div class="detail">
                        <h3>✦ ESTIMASI SERVER & HARDWARE</h3>
                        <div class="detail-row">
                            <strong>Web Server Signature:</strong>
                            <?= htmlspecialchars($result['server_software'], ENT_QUOTES, 'UTF-8') ?>
                        </div>
                        <div class="detail-row">
                            <strong>Prediksi Kapasitas:</strong>
                            <?= htmlspecialchars($result['predicted_hardware'], ENT_QUOTES, 'UTF-8') ?>
                        </div>
                    </div>
                </div>
            <?php else: ?>
                <div class="detail" style="margin-top:22px">
                    <h3>✦ SCAN OVERVIEW</h3>
                    <p class="empty-state">Hasil scan akan tampil di area ini setelah target diperiksa. Scanner membaca IP, latensi koneksi, status HTTP, dan signature server yang terlihat.</p>
                </div>
            <?php endif; ?>
        </section>

        <aside class="side-stack">
            <section class="panel">
                <div class="section-head">
                    <div>
                        <h2 class="section-title">ANALYSIS MODULES</h2>
                        <p class="eyebrow">Data yang diamati scanner.</p>
                    </div>
                </div>

                <div class="feature">
                    <div class="feature-icon">⌖</div>
                    <div>
                        <strong>Network Detection</strong>
                        <p>Resolusi domain menjadi IP dan estimasi waktu koneksi TCP dalam milidetik.</p>
                    </div>
                </div>
                <div class="feature">
                    <div class="feature-icon">▤</div>
                    <div>
                        <strong>Server Fingerprinting</strong>
                        <p>Membaca status HTTP serta header server yang dipublikasikan oleh target.</p>
                    </div>
                </div>
                <div class="feature">
                    <div class="feature-icon">✧</div>
                    <div>
                        <strong>Rule-Based Estimator</strong>
                        <p>Memberi skor dan perkiraan berdasarkan aturan sederhana, bukan AI model yang mengakses hardware.</p>
                    </div>
                </div>
            </section>

            <section class="panel">
                <div class="section-head">
                    <div>
                        <h2 class="section-title">SCANNER NOTES</h2>
                        <p class="eyebrow">Catatan hasil pemeriksaan.</p>
                    </div>
                </div>
                <p class="empty-state">Header server bisa disembunyikan atau dimodifikasi oleh proxy/CDN. Latensi juga bergantung pada lokasi server aplikasi, rute jaringan, dan kondisi koneksi.</p>
            </section>
        </aside>
    </main>

    <div class="footer">✦ GRI NETWORK SCANNER · PRAKTIKUM JARINGAN CERDAS MULTIMEDIA</div>
</div>
</body>
</html>
