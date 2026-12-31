<?php

$checks = [];

$addCheck = static function(string $label, bool $ok, string $details = '') use (&$checks): void {
    $checks[] = [
        'label' => $label,
        'ok' => $ok,
        'details' => $details
    ];
};

$requiredPhp = '8.0.0';
$currentPhp = PHP_VERSION;
$phpOk = version_compare($currentPhp, $requiredPhp, '>=');
$addCheck('Versione PHP >= ' . $requiredPhp, $phpOk, 'Rilevata: ' . $currentPhp);

$requiredExtensions = [
    'pdo_sqlite',
    'imap',
    'sodium',
    'mbstring'
];

foreach ($requiredExtensions as $ext) {
    $addCheck(
        'Estensione ' . $ext,
        extension_loaded($ext),
        extension_loaded($ext) ? 'Caricata' : 'Non caricata'
    );
}

$addCheck('Funzione random_bytes', function_exists('random_bytes'), function_exists('random_bytes') ? 'Disponibile' : 'Non disponibile');
$addCheck('Funzione password_hash', function_exists('password_hash'), function_exists('password_hash') ? 'Disponibile' : 'Non disponibile');
$addCheck('Funzione sodium_crypto_secretbox', function_exists('sodium_crypto_secretbox'), function_exists('sodium_crypto_secretbox') ? 'Disponibile' : 'Non disponibile');
$addCheck('Funzione imap_open', function_exists('imap_open'), function_exists('imap_open') ? 'Disponibile' : 'Non disponibile');

$dataDir = __DIR__ . DIRECTORY_SEPARATOR . 'data';
$attachmentsDir = $dataDir . DIRECTORY_SEPARATOR . 'attachments';
$dbPath = $dataDir . DIRECTORY_SEPARATOR . 'mailarchive.db';

$addCheck('Directory data presente', is_dir($dataDir), $dataDir);
$addCheck('Directory data scrivibile', is_dir($dataDir) && is_writable($dataDir), $dataDir);
$addCheck('Directory attachments presente', is_dir($attachmentsDir), $attachmentsDir);
$addCheck('Directory attachments scrivibile', is_dir($attachmentsDir) && is_writable($attachmentsDir), $attachmentsDir);
$addCheck('Database SQLite presente', is_file($dbPath), $dbPath);
$addCheck('Database SQLite leggibile', is_file($dbPath) && is_readable($dbPath), $dbPath);

$memoryLimit = ini_get('memory_limit') ?: 'n/d';
$maxExecutionTime = ini_get('max_execution_time') ?: 'n/d';
$uploadMaxFilesize = ini_get('upload_max_filesize') ?: 'n/d';
$postMaxSize = ini_get('post_max_size') ?: 'n/d';

$allOk = true;
foreach ($checks as $check) {
    if (!$check['ok']) {
        $allOk = false;
        break;
    }
}
?>
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Test Compatibilità Hosting</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background: #f5f7fb;
            margin: 0;
            padding: 24px;
            color: #111827;
        }
        .wrap {
            max-width: 900px;
            margin: 0 auto;
            background: #ffffff;
            border: 1px solid #dbe3ef;
            border-radius: 12px;
            padding: 20px;
            box-shadow: 0 8px 24px rgba(17, 24, 39, 0.08);
        }
        h1 {
            margin-top: 0;
            margin-bottom: 10px;
            font-size: 24px;
        }
        .summary {
            padding: 12px;
            border-radius: 10px;
            margin-bottom: 16px;
            font-weight: 600;
            border: 1px solid transparent;
        }
        .summary.ok {
            background: #ecfdf3;
            color: #166534;
            border-color: #bbf7d0;
        }
        .summary.ko {
            background: #fef2f2;
            color: #991b1b;
            border-color: #fecaca;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 12px;
        }
        th, td {
            border-bottom: 1px solid #e5e7eb;
            text-align: left;
            padding: 10px;
            vertical-align: top;
        }
        th {
            background: #f8fafc;
            font-weight: 700;
        }
        .badge {
            display: inline-block;
            min-width: 48px;
            text-align: center;
            padding: 4px 8px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 700;
        }
        .badge.ok {
            background: #dcfce7;
            color: #166534;
        }
        .badge.ko {
            background: #fee2e2;
            color: #991b1b;
        }
        .meta {
            margin-top: 16px;
            padding: 12px;
            border-radius: 10px;
            background: #f8fafc;
            border: 1px solid #e5e7eb;
            font-size: 14px;
        }
        .meta strong {
            display: inline-block;
            width: 180px;
        }
    </style>
</head>
<body>
    <div class="wrap">
        <h1>Test Compatibilità Hosting</h1>
        <div class="summary <?= $allOk ? 'ok' : 'ko' ?>">
            <?= $allOk ? 'Esito generale: OK ✅' : 'Esito generale: KO ❌ (verifica le righe in errore)' ?>
        </div>

        <table>
            <thead>
                <tr>
                    <th>Controllo</th>
                    <th>Esito</th>
                    <th>Dettagli</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($checks as $check): ?>
                    <tr>
                        <td><?= htmlspecialchars($check['label']) ?></td>
                        <td><span class="badge <?= $check['ok'] ? 'ok' : 'ko' ?>"><?= $check['ok'] ? 'OK' : 'KO' ?></span></td>
                        <td><?= htmlspecialchars($check['details']) ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>

        <div class="meta">
            <div><strong>memory_limit</strong> <?= htmlspecialchars((string)$memoryLimit) ?></div>
            <div><strong>max_execution_time</strong> <?= htmlspecialchars((string)$maxExecutionTime) ?></div>
            <div><strong>upload_max_filesize</strong> <?= htmlspecialchars((string)$uploadMaxFilesize) ?></div>
            <div><strong>post_max_size</strong> <?= htmlspecialchars((string)$postMaxSize) ?></div>
            <div style="margin-top: 8px;">Host: <?= htmlspecialchars((string)($_SERVER['HTTP_HOST'] ?? 'n/d')) ?></div>
        </div>
    </div>
</body>
</html>
