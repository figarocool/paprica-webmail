<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();

header('Content-Type: application/json; charset=utf-8');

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

    $userId = (int)($_SESSION['user_id'] ?? 0);
    $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
    $folderIdsRaw = (string)($_POST['folder_ids'] ?? '');
    $folderIds = json_decode($folderIdsRaw, true);

    if ($mailboxId <= 0 || !is_array($folderIds) || empty($folderIds)) {
        http_response_code(422);
        echo json_encode([
            'ok' => false,
            'error' => 'Dati ordine cartelle non validi'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $updated = $db->reorderFoldersForUser($mailboxId, $userId, $folderIds);
    if (!$updated) {
        http_response_code(400);
        echo json_encode([
            'ok' => false,
            'error' => 'Ordine cartelle non applicabile'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    echo json_encode([
        'ok' => true
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'error' => $e->getMessage()
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
