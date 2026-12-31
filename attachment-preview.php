<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'SyncManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();

$db = new Database(Config::DB_PATH);
$auth = new AuthManager($db);
$auth->requireAuth();
$auth->setupCrypto();

$userId = (int)$_SESSION['user_id'];
$attachmentId = (int)($_GET['attachment_id'] ?? 0);
$entry = trim((string)($_GET['entry'] ?? ''));

if ($attachmentId <= 0) {
    http_response_code(400);
    exit('ID allegato non valido');
}

function isZipMimeOrName(string $mimeType, string $fileName): bool {
    $mime = strtolower($mimeType);
    $name = strtolower($fileName);
    return str_contains($mime, 'zip') || str_ends_with($name, '.zip');
}

function canInlinePreview(string $mimeType, string $fileName): bool {
    $mime = strtolower($mimeType);
    $name = strtolower($fileName);
    if (str_contains($mime, 'pdf') || str_ends_with($name, '.pdf')) {
        return true;
    }
    if (str_starts_with($mime, 'image/')) {
        return true;
    }
    if (str_starts_with($mime, 'text/')) {
        return true;
    }
    return in_array($mime, [
        'application/json',
        'application/xml',
        'text/xml'
    ], true);
}

function detectMimeType(string $fileName, string $content): string {
    $mimeType = '';
    if (function_exists('finfo_open')) {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if ($finfo !== false) {
            $detected = finfo_buffer($finfo, $content);
            finfo_close($finfo);
            if (is_string($detected) && $detected !== '') {
                $mimeType = $detected;
            }
        }
    }
    if ($mimeType !== '' && $mimeType !== 'application/octet-stream') {
        return $mimeType;
    }
    $ext = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
    return match ($ext) {
        'pdf' => 'application/pdf',
        'png' => 'image/png',
        'jpg', 'jpeg' => 'image/jpeg',
        'gif' => 'image/gif',
        'webp' => 'image/webp',
        'txt', 'log' => 'text/plain; charset=UTF-8',
        'csv' => 'text/csv; charset=UTF-8',
        'json' => 'application/json',
        'xml' => 'application/xml',
        'html', 'htm' => 'text/plain; charset=UTF-8',
        default => 'application/octet-stream'
    };
}

function formatSizePreview(int $bytes): string {
    $units = ['B', 'KB', 'MB', 'GB'];
    $bytes = max($bytes, 0);
    $pow = (int)floor(($bytes ? log($bytes) : 0) / log(1024));
    $pow = min($pow, count($units) - 1);
    $bytes /= pow(1024, $pow);
    return round($bytes, 2) . ' ' . $units[$pow];
}

try {
    $attachment = $db->getAttachmentForUser($attachmentId, $userId);
    if (!$attachment) {
        http_response_code(404);
        exit('Allegato non trovato');
    }

    $syncManager = new SyncManager($db, $_SESSION['crypto_manager']);
    $content = $syncManager->getAttachmentContent($attachmentId);
    $fileName = (string)$attachment['filename'];
    $mimeType = (string)($attachment['mime_type'] ?? 'application/octet-stream');
    $isZip = isZipMimeOrName($mimeType, $fileName);

    if ($entry !== '') {
        if (!$isZip) {
            http_response_code(422);
            exit('Questo allegato non è uno ZIP');
        }
        if (!class_exists('ZipArchive')) {
            http_response_code(500);
            exit('Estensione ZIP non disponibile sul server');
        }

        $tmpPath = tempnam(sys_get_temp_dir(), 'paprica_zip_');
        if ($tmpPath === false) {
            throw new RuntimeException('Impossibile creare file temporaneo');
        }
        file_put_contents($tmpPath, $content);

        $zip = new ZipArchive();
        $openResult = $zip->open($tmpPath);
        if ($openResult !== true) {
            @unlink($tmpPath);
            http_response_code(500);
            exit('ZIP non leggibile');
        }

        $entryContent = $zip->getFromName($entry);
        if (!is_string($entryContent)) {
            $zip->close();
            @unlink($tmpPath);
            http_response_code(404);
            exit('File interno ZIP non trovato');
        }
        $zip->close();
        @unlink($tmpPath);

        $entryName = basename($entry);
        $entryMimeType = detectMimeType($entryName, $entryContent);
        $inline = canInlinePreview($entryMimeType, $entryName);
        $disposition = $inline ? 'inline' : 'attachment';

        header('Content-Type: ' . $entryMimeType);
        header('Content-Disposition: ' . $disposition . '; filename="' . str_replace('"', '', $entryName) . '"');
        header('Content-Length: ' . strlen($entryContent));
        header('Cache-Control: private, no-cache, must-revalidate');
        header('Pragma: no-cache');
        header('Expires: 0');
        echo $entryContent;
        exit;
    }

    if ($isZip) {
        if (!class_exists('ZipArchive')) {
            http_response_code(500);
            exit('Estensione ZIP non disponibile sul server');
        }

        $tmpPath = tempnam(sys_get_temp_dir(), 'paprica_zip_');
        if ($tmpPath === false) {
            throw new RuntimeException('Impossibile creare file temporaneo');
        }
        file_put_contents($tmpPath, $content);

        $zip = new ZipArchive();
        $openResult = $zip->open($tmpPath);
        if ($openResult !== true) {
            @unlink($tmpPath);
            http_response_code(500);
            exit('ZIP non leggibile');
        }

        $entries = [];
        for ($i = 0; $i < $zip->numFiles; $i++) {
            $stat = $zip->statIndex($i);
            if (!is_array($stat)) {
                continue;
            }
            $name = (string)($stat['name'] ?? '');
            if ($name === '' || str_ends_with($name, '/')) {
                continue;
            }
            $entries[] = [
                'name' => $name,
                'size' => (int)($stat['size'] ?? 0)
            ];
        }
        $zip->close();
        @unlink($tmpPath);

        usort($entries, static fn(array $a, array $b): int => strcasecmp((string)$a['name'], (string)$b['name']));
        ?>
        <!DOCTYPE html>
        <html lang="it">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Contenuto ZIP - <?= htmlspecialchars($fileName) ?></title>
            <style>
                body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; padding: 16px; background: #fff; color: #111827; }
                h1 { font-size: 20px; margin-bottom: 12px; }
                table { width: 100%; border-collapse: collapse; }
                th, td { border-bottom: 1px solid #e5e7eb; padding: 10px; text-align: left; }
                th { background: #f8fafc; }
                .btn { display: inline-block; padding: 6px 10px; background: #2563eb; color: #fff; border-radius: 6px; text-decoration: none; }
            </style>
        </head>
        <body>
            <h1>Contenuto ZIP: <?= htmlspecialchars($fileName) ?></h1>
            <?php if (empty($entries)): ?>
                <p>Nessun file interno disponibile.</p>
            <?php else: ?>
                <table>
                    <thead>
                        <tr>
                            <th>File</th>
                            <th>Dimensione</th>
                            <th>Apri</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($entries as $zipEntry): ?>
                            <tr>
                                <td><?= htmlspecialchars((string)$zipEntry['name']) ?></td>
                                <td><?= htmlspecialchars(formatSizePreview((int)$zipEntry['size'])) ?></td>
                                <td>
                                    <a class="btn" target="_blank" href="attachment-preview.php?attachment_id=<?= (int)$attachmentId ?>&entry=<?= urlencode((string)$zipEntry['name']) ?>">Apri</a>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </body>
        </html>
        <?php
        exit;
    }

    $inline = canInlinePreview($mimeType, $fileName);
    $disposition = $inline ? 'inline' : 'attachment';
    header('Content-Type: ' . ($mimeType !== '' ? $mimeType : 'application/octet-stream'));
    header('Content-Disposition: ' . $disposition . '; filename="' . str_replace('"', '', $fileName) . '"');
    header('Content-Length: ' . strlen($content));
    header('Cache-Control: private, no-cache, must-revalidate');
    header('Pragma: no-cache');
    header('Expires: 0');
    echo $content;
    exit;
} catch (Throwable $e) {
    http_response_code(500);
    exit('Errore anteprima allegato: ' . $e->getMessage());
}
