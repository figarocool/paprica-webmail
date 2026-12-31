<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'EmailClient.php';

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

    $userId = (int)$_SESSION['user_id'];
    $messageId = (int)($_POST['message_id'] ?? 0);
    if ($messageId <= 0) {
        http_response_code(422);
        echo json_encode([
            'ok' => false,
            'error' => 'Messaggio non valido'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $context = $db->getMessageContextForUser($messageId, $userId);
    if (!$context) {
        http_response_code(404);
        echo json_encode([
            'ok' => false,
            'error' => 'Messaggio non trovato'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $attachmentPaths = $db->getAttachmentPathsByMessageForUser($messageId, $userId);
    $remoteDeleted = false;
    $remoteError = null;

    if ((int)($context['local_delete_only'] ?? 1) !== 1) {
        try {
            $password = $db->getMailboxPassword((int)$context['mailbox_id']);
            $client = new EmailClient(
                (string)$context['host'],
                (int)$context['port'],
                (string)$context['username'],
                $password,
                (string)$context['type'],
                (int)($context['use_ssl'] ?? 0) === 1
            );
            if ($client->connect()) {
                $remoteDeleted = $client->deleteMessage((string)$context['uid'], (string)$context['folder_path']);
                $client->disconnect();
            } else {
                $remoteError = 'Connessione server non riuscita';
            }
        } catch (Throwable $deleteError) {
            $remoteError = $deleteError->getMessage();
        }
    }

    $deleted = $db->deleteMessageForUser($messageId, $userId);
    if (!$deleted) {
        http_response_code(500);
        echo json_encode([
            'ok' => false,
            'error' => 'Eliminazione locale non riuscita'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    if ((int)($context['local_delete_only'] ?? 1) === 1) {
        $db->markMessageDeletedLocally(
            (int)$context['mailbox_id'],
            (string)$context['folder_path'],
            (string)$context['uid']
        );
    }

    foreach ($attachmentPaths as $path) {
        $fullPath = Config::ATTACHMENTS_DIR . '/' . $path;
        if (is_file($fullPath)) {
            @unlink($fullPath);
        }
    }

    echo json_encode([
        'ok' => true,
        'remote_deleted' => $remoteDeleted,
        'remote_error' => $remoteError
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'error' => $e->getMessage()
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
