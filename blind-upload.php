<?php

require_once 'config.php';
require_once 'Database.php';
require_once 'AuthManager.php';

session_start();
Config::init();

header('Content-Type: application/json; charset=utf-8');

function respond(array $payload, int $status = 200): void {
    http_response_code($status);
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        $json = '{"ok":false,"error":"Risposta JSON non valida"}';
    }
    echo $json;
    exit;
}

function readJsonBody(): array {
    $raw = file_get_contents('php://input');
    if (!is_string($raw) || trim($raw) === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function decodeBase64Strict(string $value): ?string {
    $decoded = base64_decode($value, true);
    return $decoded === false ? null : $decoded;
}

function getAuthorizationHeaderValue(): string {
    $candidates = [
        $_SERVER['HTTP_AUTHORIZATION'] ?? '',
        $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''
    ];
    foreach ($candidates as $candidate) {
        $candidate = trim((string)$candidate);
        if ($candidate !== '') {
            return $candidate;
        }
    }
    if (function_exists('getallheaders')) {
        $headers = getallheaders();
        if (is_array($headers)) {
            foreach ($headers as $name => $value) {
                if (strcasecmp((string)$name, 'Authorization') === 0) {
                    $candidate = trim((string)$value);
                    if ($candidate !== '') {
                        return $candidate;
                    }
                }
            }
        }
    }
    return '';
}

function resolveApiToken(array $payload): string {
    $auth = getAuthorizationHeaderValue();
    if (preg_match('/^Bearer\s+(.+)$/i', $auth, $m) === 1) {
        return trim((string)$m[1]);
    }
    $serverToken = trim((string)($_SERVER['HTTP_X_SYNC_TOKEN'] ?? ''));
    if ($serverToken !== '') {
        return $serverToken;
    }
    return trim((string)($payload['token'] ?? ''));
}

try {
    if (!Config::BLIND_STORAGE_ENABLED) {
        respond(['ok' => false, 'error' => 'Endpoint disponibile solo in modalità blind storage'], 409);
    }
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        respond(['ok' => false, 'error' => 'Metodo non consentito'], 405);
    }

    $payload = readJsonBody();
    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    $userId = 0;
    $authMode = 'session';

    if ($auth->isAuthenticated()) {
        $userId = (int)($_SESSION['user_id'] ?? 0);
    } else {
        $apiToken = resolveApiToken($payload);
        if ($apiToken !== '') {
            $tokenUser = $db->verifyCronSyncToken($apiToken);
            if ($tokenUser) {
                $userId = (int)($tokenUser['id'] ?? 0);
                $authMode = 'token';
            }
        }
    }
    if ($userId <= 0) {
        respond(['ok' => false, 'error' => 'Autenticazione richiesta: sessione o token API valido'], 401);
    }

    $mailboxId = (int)($payload['mailbox_id'] ?? 0);
    $folderPath = trim((string)($payload['folder_path'] ?? 'INBOX'));
    $uid = trim((string)($payload['uid'] ?? ''));
    $message = is_array($payload['message'] ?? null) ? $payload['message'] : [];
    $attachments = is_array($payload['attachments'] ?? null) ? $payload['attachments'] : [];

    if ($userId <= 0 || $mailboxId <= 0 || $folderPath === '' || $uid === '') {
        respond(['ok' => false, 'error' => 'Payload non valido'], 422);
    }

    $mailbox = $db->getMailboxForUser($mailboxId, $userId);
    if (!$mailbox) {
        respond(['ok' => false, 'error' => 'Casella non trovata'], 404);
    }

    $folder = $db->findFolderByPath($mailboxId, $folderPath);
    if ($folder) {
        $folderId = (int)$folder['id'];
    } else {
        $folderName = trim((string)($payload['folder_name'] ?? basename(str_replace('\\', '/', $folderPath))));
        if ($folderName === '') {
            $folderName = $folderPath;
        }
        $folderId = $db->addFolder($mailboxId, $folderName, $folderPath);
    }

    if ($db->messageExistsByFolderAndUid($folderId, $uid)) {
        respond([
            'ok' => true,
            'duplicate' => true,
            'message_id' => null
        ]);
    }

    $sentDate = trim((string)($message['sent_date'] ?? ''));
    if ($sentDate === '') {
        $sentDate = date('Y-m-d H:i:s');
    }

    $messageId = $db->addMessageCipher([
        'folder_id' => $folderId,
        'uid' => $uid,
        'subject' => (string)($message['subject'] ?? ''),
        'sender' => (string)($message['sender'] ?? ''),
        'sender_email' => (string)($message['sender_email'] ?? ''),
        'recipient' => (string)($message['recipient'] ?? ''),
        'cc' => (string)($message['cc'] ?? ''),
        'bcc' => (string)($message['bcc'] ?? ''),
        'body_plain' => (string)($message['body_plain'] ?? ''),
        'body_html' => (string)($message['body_html'] ?? ''),
        'sent_date' => $sentDate,
        'received_date' => (string)($message['received_date'] ?? date('Y-m-d H:i:s')),
        'size' => max(0, (int)($message['size'] ?? 0)),
        'has_attachments' => !empty($attachments) ? 1 : 0
    ]);

    $savedAttachments = 0;
    foreach ($attachments as $attachment) {
        if (!is_array($attachment)) {
            continue;
        }
        $filenameCipher = (string)($attachment['filename'] ?? '');
        if ($filenameCipher === '') {
            continue;
        }
        $fileCipherB64 = (string)($attachment['file_cipher_b64'] ?? '');
        if ($fileCipherB64 === '') {
            continue;
        }
        $decodedFile = decodeBase64Strict($fileCipherB64);
        if ($decodedFile === null || $decodedFile === '') {
            continue;
        }

        $safeName = bin2hex(random_bytes(16)) . '.enc';
        $targetPath = Config::ATTACHMENTS_DIR . '/' . $safeName;
        file_put_contents($targetPath, $decodedFile);

        $db->addAttachmentCipher($messageId, [
            'filename' => $filenameCipher,
            'mime_type' => (string)($attachment['mime_type'] ?? 'application/octet-stream'),
            'content_id' => isset($attachment['content_id']) ? (string)$attachment['content_id'] : null,
            'content_disposition' => isset($attachment['content_disposition']) ? (string)$attachment['content_disposition'] : null,
            'size' => max(0, (int)($attachment['size'] ?? 0)),
            'file_path' => $safeName
        ]);
        $savedAttachments++;
    }

    $db->updateFolderSyncData($folderId);
    $db->updateMailboxLastSync($mailboxId);

    respond([
        'ok' => true,
        'duplicate' => false,
        'message_id' => $messageId,
        'attachments_saved' => $savedAttachments,
        'auth_mode' => $authMode
    ]);
} catch (Throwable $e) {
    respond(['ok' => false, 'error' => $e->getMessage()], 500);
}
