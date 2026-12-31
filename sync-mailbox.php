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

header('Content-Type: application/json; charset=utf-8');

$syncCooldownSeconds = 60;

if (Config::BLIND_STORAGE_ENABLED) {
    http_response_code(403);
    echo json_encode([
        'ok' => false,
        'error' => 'Modalità blind storage attiva: sync server-side disabilitato'
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

try {
    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    $auth->requireAuth();
    $auth->setupCrypto();

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode([
            'ok' => false,
            'error' => 'Metodo non consentito'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    if (!Config::MAIL_SYNC_ENABLED) {
        echo json_encode([
            'ok' => true,
            'skipped' => true,
            'disabled' => true,
            'stats' => [
                'folders_synced' => 0,
                'messages_synced' => 0,
                'attachments_saved' => 0,
                'deleted_from_server' => 0
            ]
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $userId = (int)$_SESSION['user_id'];
    $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
    $syncManager = new SyncManager($db, $_SESSION['crypto_manager']);

    if ($mailboxId > 0) {
        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            http_response_code(404);
            echo json_encode([
                'ok' => false,
                'error' => 'Casella non trovata'
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }

        $lastSyncRaw = (string)($mailbox['last_sync'] ?? '');
        if ($lastSyncRaw !== '') {
            $lastSyncTs = strtotime($lastSyncRaw);
            if ($lastSyncTs !== false && (time() - $lastSyncTs) < $syncCooldownSeconds) {
                echo json_encode([
                    'ok' => true,
                    'mailbox_id' => $mailboxId,
                    'skipped' => true,
                    'stats' => [
                        'folders_synced' => 0,
                        'messages_synced' => 0,
                        'attachments_saved' => 0,
                        'deleted_from_server' => 0
                    ]
                ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                exit;
            }
        }

        $stats = $syncManager->syncMailbox($mailboxId, ['max_messages_per_folder' => 250]);
        echo json_encode([
            'ok' => true,
            'mailbox_id' => $mailboxId,
            'stats' => $stats
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $mailboxes = $db->getMailboxes($userId);
    $aggregate = [
        'folders_synced' => 0,
        'messages_synced' => 0,
        'attachments_saved' => 0,
        'deleted_from_server' => 0
    ];

    foreach ($mailboxes as $mailbox) {
        $lastSyncRaw = (string)($mailbox['last_sync'] ?? '');
        if ($lastSyncRaw !== '') {
            $lastSyncTs = strtotime($lastSyncRaw);
            if ($lastSyncTs !== false && (time() - $lastSyncTs) < $syncCooldownSeconds) {
                continue;
            }
        }
        $stats = $syncManager->syncMailbox((int)$mailbox['id'], ['max_messages_per_folder' => 250]);
        $aggregate['folders_synced'] += (int)($stats['folders_synced'] ?? 0);
        $aggregate['messages_synced'] += (int)($stats['messages_synced'] ?? 0);
        $aggregate['attachments_saved'] += (int)($stats['attachments_saved'] ?? 0);
        $aggregate['deleted_from_server'] += (int)($stats['deleted_from_server'] ?? 0);
    }

    echo json_encode([
        'ok' => true,
        'stats' => $aggregate
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'error' => $e->getMessage()
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
