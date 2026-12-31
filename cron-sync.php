<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'SyncManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    echo json_encode([
        'ok' => false,
        'error' => 'Endpoint disponibile solo da CLI'
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit(1);
}

Config::init();

if (Config::BLIND_STORAGE_ENABLED) {
    $payload = [
        'ok' => false,
        'error' => 'Modalità blind storage attiva: sync server-side disabilitato'
    ];
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(4);
}

function parsePositiveInt(mixed $value, int $default): int {
    if ($value === null) {
        return $default;
    }
    $normalized = trim((string)$value);
    if ($normalized === '' || !preg_match('/^\d+$/', $normalized)) {
        return $default;
    }
    $intValue = (int)$normalized;
    return $intValue > 0 ? $intValue : $default;
}

function readOption(array $options, string $name, ?string $envName = null): ?string {
    $value = $options[$name] ?? null;
    if (is_string($value) && trim($value) !== '') {
        return trim($value);
    }
    if ($envName !== null) {
        $envValue = getenv($envName);
        if ($envValue !== false && trim((string)$envValue) !== '') {
            return trim((string)$envValue);
        }
    }
    return null;
}

function readBoolOption(array $options, string $name, ?string $envName = null, bool $default = false): bool {
    $raw = readOption($options, $name, $envName);
    if ($raw === null) {
        return $default;
    }

    $normalized = strtolower(trim($raw));
    if (in_array($normalized, ['1', 'true', 'yes', 'y', 'on'], true)) {
        return true;
    }
    if (in_array($normalized, ['0', 'false', 'no', 'n', 'off'], true)) {
        return false;
    }

    return $default;
}

$options = getopt('', [
    'token::',
    'username:',
    'password:',
    'mailbox-id::',
    'max-messages-per-folder::',
    'cooldown-seconds::',
    'json::',
    'allow-password-auth::'
]);

$token = readOption($options, 'token', 'MAILARCHIVE_CRON_TOKEN');
$username = readOption($options, 'username', 'MAILARCHIVE_CRON_USERNAME');
$password = readOption($options, 'password', 'MAILARCHIVE_CRON_PASSWORD');
$allowPasswordAuth = readBoolOption($options, 'allow-password-auth', 'MAILARCHIVE_ALLOW_PASSWORD_AUTH', false);
$mailboxId = parsePositiveInt($options['mailbox-id'] ?? null, 0);
$maxMessagesPerFolder = parsePositiveInt($options['max-messages-per-folder'] ?? null, 250);
$cooldownSeconds = parsePositiveInt($options['cooldown-seconds'] ?? null, 60);
$jsonOnly = readOption($options, 'json', null) === '1';

if ($token === null && !$allowPasswordAuth) {
    $payload = [
        'ok' => false,
        'error' => 'Modalità rigorosa attiva: usa --token (o MAILARCHIVE_CRON_TOKEN). Per fallback username/password abilita MAILARCHIVE_ALLOW_PASSWORD_AUTH=1'
    ];
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(2);
}

if ($token === null && ($username === null || $password === null)) {
    $payload = [
        'ok' => false,
        'error' => 'Credenziali mancanti. Usa --token (o MAILARCHIVE_CRON_TOKEN) oppure --username/--password con MAILARCHIVE_ALLOW_PASSWORD_AUTH=1'
    ];
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(2);
}

try {
    $db = new Database(Config::DB_PATH);
    $user = null;

    if ($token !== null) {
        $user = $db->verifyCronSyncToken($token);
        if (!$user) {
            throw new RuntimeException('Token non valido o scaduto');
        }
    } else {
        $user = $db->verifyUser((string)$username, (string)$password);
        if (!$user) {
            throw new RuntimeException('Credenziali non valide');
        }
    }

    if (Config::USE_LAYERED_CRYPTOGRAPHY) {
        $crypto = new LayeredCryptoManager((string)$user['encryption_key']);
    } else {
        $crypto = new CryptoManager((string)$user['encryption_key']);
    }

    $db->setCrypto($crypto);
    $syncManager = new SyncManager($db, $crypto);
    $userId = (int)$user['id'];

    $mailboxes = [];
    if ($mailboxId > 0) {
        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            throw new RuntimeException('Casella non trovata per questo utente');
        }
        $mailboxes[] = $mailbox;
    } else {
        $mailboxes = $db->getMailboxes($userId);
    }

    $result = [
        'ok' => true,
        'user' => (string)$user['username'],
        'mailboxes_total' => count($mailboxes),
        'mailboxes_processed' => 0,
        'mailboxes_skipped_cooldown' => 0,
        'folders_synced' => 0,
        'messages_synced' => 0,
        'attachments_saved' => 0,
        'deleted_from_server' => 0,
        'errors' => []
    ];

    foreach ($mailboxes as $mailboxRow) {
        $currentMailboxId = (int)$mailboxRow['id'];
        $currentMailboxName = (string)($mailboxRow['name'] ?? ('Mailbox #' . $currentMailboxId));
        $lastSyncRaw = (string)($mailboxRow['last_sync'] ?? '');
        if ($lastSyncRaw !== '') {
            $lastSyncTs = strtotime($lastSyncRaw);
            if ($lastSyncTs !== false && (time() - $lastSyncTs) < $cooldownSeconds) {
                $result['mailboxes_skipped_cooldown']++;
                continue;
            }
        }

        try {
            $stats = $syncManager->syncMailbox($currentMailboxId, [
                'max_messages_per_folder' => $maxMessagesPerFolder
            ]);
            $result['mailboxes_processed']++;
            $result['folders_synced'] += (int)($stats['folders_synced'] ?? 0);
            $result['messages_synced'] += (int)($stats['messages_synced'] ?? 0);
            $result['attachments_saved'] += (int)($stats['attachments_saved'] ?? 0);
            $result['deleted_from_server'] += (int)($stats['deleted_from_server'] ?? 0);
        } catch (Throwable $mailboxError) {
            $result['errors'][] = [
                'mailbox_id' => $currentMailboxId,
                'mailbox_name' => $currentMailboxName,
                'error' => $mailboxError->getMessage()
            ];
        }
    }

    if (method_exists($crypto, 'destroyKey')) {
        $crypto->destroyKey();
    }

    $result['ok'] = count($result['errors']) === 0;
    echo json_encode($result, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    if (!$jsonOnly) {
        fwrite(STDOUT, 'Sync completata. Mailbox elaborate: ' . (int)$result['mailboxes_processed'] . ', nuove email: ' . (int)$result['messages_synced'] . PHP_EOL);
    }
    exit($result['ok'] ? 0 : 3);
} catch (Throwable $e) {
    $payload = [
        'ok' => false,
        'error' => $e->getMessage()
    ];
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
    exit(1);
}
