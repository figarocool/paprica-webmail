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

function sanitizeAttachmentFilename(string $filename): string {
    $clean = preg_replace('/[^a-zA-Z0-9._-]/', '_', $filename);
    if ($clean === null || $clean === '') {
        return 'allegato.bin';
    }
    return substr($clean, 0, 255);
}

function saveInitialSyncAttachments(Database $db, $crypto, EmailClient $client, int $messageId, string $folderPath, string $uid, ?int $msgNoHint = null): int {
    $msgNo = $msgNoHint !== null && $msgNoHint > 0 ? $msgNoHint : $client->getMessageNumberFromUid($uid, $folderPath);
    if ($msgNo <= 0) {
        return 0;
    }

    $saved = 0;
    $attachments = $client->getAttachments($msgNo);
    foreach ($attachments as $attachment) {
        $rawName = (string)($attachment['filename'] ?? 'allegato.bin');
        // Nome file completamente casuale, nessun riferimento al nome originale
        $safeName = bin2hex(random_bytes(16)) . '.enc';
        $targetPath = Config::ATTACHMENTS_DIR . '/' . $safeName;
        $binary = (string)($attachment['data'] ?? '');

        $crypto->encryptFile('data://text/plain;base64,' . base64_encode($binary), $targetPath);
        $db->addAttachment($messageId, [
            'filename' => $rawName !== '' ? $rawName : 'allegato.bin',
            'mime_type' => (string)($attachment['mime_type'] ?? 'application/octet-stream'),
            'size' => (int)($attachment['size'] ?? strlen($binary)),
            'file_path' => $safeName
        ]);
        $saved++;
    }

    return $saved;
}

function respondJson(array $payload, int $status = 200): void {
    http_response_code($status);
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        $json = '{"ok":false,"error":"Risposta JSON non valida"}';
    }
    echo $json;
    exit;
}

function normalizeUtf8(string $value): string {
    if ($value === '') {
        return '';
    }
    if (mb_check_encoding($value, 'UTF-8')) {
        return $value;
    }
    $converted = mb_convert_encoding($value, 'UTF-8', 'UTF-8,ISO-8859-1,Windows-1252,Windows-1251,Windows-1250');
    return $converted === '' ? $value : $converted;
}

try {
    @set_time_limit(120);

    if (Config::BLIND_STORAGE_ENABLED) {
        respondJson(['ok' => false, 'error' => 'Modalità blind storage attiva: sync server-side disabilitato'], 403);
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        respondJson(['ok' => false, 'error' => 'Metodo non consentito'], 405);
    }

    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    if (!$auth->isAuthenticated()) {
        respondJson([
            'ok' => false,
            'error' => 'Sessione scaduta, effettua di nuovo il login',
            'session_expired' => true,
            'login_url' => 'login.php?session=expired'
        ], 401);
    }
    $auth->setupCrypto();

    $crypto = $_SESSION['crypto_manager'] ?? null;
    if (!is_object($crypto) || !method_exists($crypto, 'encryptFile')) {
        throw new RuntimeException('Contesto crittografico non disponibile');
    }

    $userId = (int)$_SESSION['user_id'];
    $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
    if ($mailboxId <= 0) {
        respondJson(['ok' => false, 'error' => 'Mailbox non valida'], 422);
    }

    $mailbox = $db->getMailboxForUser($mailboxId, $userId);
    if (!$mailbox) {
        respondJson(['ok' => false, 'error' => 'Casella non trovata'], 404);
    }

    if (!isset($_SESSION['initial_sync_jobs']) || !is_array($_SESSION['initial_sync_jobs'])) {
        $_SESSION['initial_sync_jobs'] = [];
    }

    $now = time();
    foreach ($_SESSION['initial_sync_jobs'] as $jobToken => $jobData) {
        $updatedAt = (int)($jobData['updated_at'] ?? 0);
        if ($updatedAt > 0 && ($now - $updatedAt) > 7200) {
            unset($_SESSION['initial_sync_jobs'][$jobToken]);
        }
    }

    $token = trim((string)($_POST['token'] ?? ''));
    if ($token !== '' && !isset($_SESSION['initial_sync_jobs'][$token])) {
        $token = '';
    }

    if ($token === '') {
        $password = $db->getMailboxPassword($mailboxId);
        $client = new EmailClient(
            (string)$mailbox['host'],
            (int)$mailbox['port'],
            (string)$mailbox['username'],
            $password,
            (string)$mailbox['type'],
            (bool)$mailbox['use_ssl']
        );

        if (!$client->connect()) {
            throw new RuntimeException('Connessione al server mail non riuscita');
        }

        try {
            $rawFolders = $client->getFolders();
            if (empty($rawFolders)) {
                throw new RuntimeException('Nessuna cartella trovata sulla casella');
            }

            $folders = [];
            $totalRemote = 0;
            foreach ($rawFolders as $rawFolder) {
                $folderPath = normalizeUtf8((string)($rawFolder['path'] ?? 'INBOX'));
                $folderName = normalizeUtf8((string)($rawFolder['name'] ?? $folderPath));
                $existing = $db->findFolderByPath($mailboxId, $folderPath);
                $folderId = $existing ? (int)$existing['id'] : (int)$db->addFolder($mailboxId, $folderName, $folderPath);
                $remoteCount = max(0, $client->getFolderMessageCount($folderPath));
                $totalRemote += $remoteCount;
                $folders[] = [
                    'id' => $folderId,
                    'name' => $folderName,
                    'path' => $folderPath,
                    'offset' => 0,
                    'remote_total' => $remoteCount,
                    'done' => false
                ];
            }

            $token = bin2hex(random_bytes(16));
            $_SESSION['initial_sync_jobs'][$token] = [
                'mailbox_id' => $mailboxId,
                'user_id' => $userId,
                'folders' => $folders,
                'current_index' => 0,
                'total_remote' => $totalRemote,
                'processed_remote' => 0,
                'stats' => [
                    'folders_synced' => 0,
                    'messages_synced' => 0,
                    'attachments_saved' => 0,
                    'deleted_from_server' => 0
                ],
                'done' => false,
                'updated_at' => $now
            ];
        } finally {
            $client->disconnect();
        }
    }

    $job = $_SESSION['initial_sync_jobs'][$token] ?? null;
    if (!is_array($job)) {
        respondJson(['ok' => false, 'error' => 'Sessione sincronizzazione non trovata'], 404);
    }
    if ((int)($job['mailbox_id'] ?? 0) !== $mailboxId || (int)($job['user_id'] ?? 0) !== $userId) {
        respondJson(['ok' => false, 'error' => 'Sessione sincronizzazione non valida'], 403);
    }

    if ((bool)($job['done'] ?? false)) {
        $progressTotal = (int)($job['total_remote'] ?? 0);
        $progressProcessed = (int)($job['processed_remote'] ?? 0);
        $percent = $progressTotal > 0 ? min(100, (int)round(($progressProcessed / $progressTotal) * 100)) : 100;
        respondJson([
            'ok' => true,
            'token' => $token,
            'done' => true,
            'redirect_url' => 'index.php?page=mailbox&id=' . $mailboxId,
            'progress' => [
                'percent' => $percent,
                'processed' => $progressProcessed,
                'total' => $progressTotal,
                'current_folder' => null
            ],
            'stats' => $job['stats']
        ]);
    }

    $password = $db->getMailboxPassword($mailboxId);
    $client = new EmailClient(
        (string)$mailbox['host'],
        (int)$mailbox['port'],
        (string)$mailbox['username'],
        $password,
        (string)$mailbox['type'],
        (bool)$mailbox['use_ssl']
    );

    if (!$client->connect()) {
        throw new RuntimeException('Connessione al server mail non riuscita');
    }

    try {
        $folders = $job['folders'] ?? [];
        if (!is_array($folders)) {
            $folders = [];
        }
        $currentIndex = max(0, (int)($job['current_index'] ?? 0));
        // Batch più piccolo per sync giornaliero (Python gestisce il bulk iniziale)
        $batchSize = 50;
        $remaining = $batchSize;
        $deleteFromServer = (int)($mailbox['delete_from_server'] ?? 0) === 1;
        $stepStartedAt = microtime(true);
        $stepTimeBudgetSeconds = 15.0; // Più breve per reattività
        $timeBudgetReached = false;

        // Pre-carica tutti gli UID esistenti per questa cartella per evitare query ripetute
        $existingUidsCache = [];
        if (isset($folders[$currentIndex]) && is_array($folders[$currentIndex])) {
            $currentFolderId = (int)($folders[$currentIndex]['id'] ?? 0);
            if ($currentFolderId > 0) {
                $existingUidsCache = $db->getExistingUidsForFolder($currentFolderId);
            }
        }

        while ($remaining > 0 && $currentIndex < count($folders)) {
            if ((microtime(true) - $stepStartedAt) >= $stepTimeBudgetSeconds) {
                $timeBudgetReached = true;
                break;
            }

            $folder = $folders[$currentIndex];
            if (!is_array($folder)) {
                $currentIndex++;
                continue;
            }

            if (!empty($folder['done'])) {
                $currentIndex++;
                continue;
            }

            $folderPath = (string)($folder['path'] ?? 'INBOX');
            $folderId = (int)($folder['id'] ?? 0);
            $offset = max(0, (int)($folder['offset'] ?? 0));
            $limit = min(25, $remaining); // 25 email per cartella, più reattivo

            // Se cambiamo cartella, ricarica la cache degli UID
            if ($folderId > 0 && !isset($existingUidsCache[$folderId])) {
                $existingUidsCache = $db->getExistingUidsForFolder($folderId);
            }

            // Scarica messaggi completi con body (non fast mode) - principio: tutto in locale e criptato
            $messages = $client->getMessages($folderPath, $limit, $offset, false);

            if (empty($messages)) {
                $folders[$currentIndex]['done'] = true;
                $folders[$currentIndex]['offset'] = $offset;
                if ($folderId > 0) {
                    $db->updateFolderSyncData($folderId);
                }
                $job['stats']['folders_synced'] = (int)$job['stats']['folders_synced'] + 1;
                $currentIndex++;
                continue;
            }

            $processedInBatch = 0;
            foreach ($messages as $messageData) {
                $uid = (string)($messageData['uid'] ?? '');
                $processedInBatch++;
                if ($uid === '') {
                    if ((microtime(true) - $stepStartedAt) >= $stepTimeBudgetSeconds) {
                        $timeBudgetReached = true;
                        break;
                    }
                    continue;
                }
                if ($db->isMessageMarkedDeletedLocally($mailboxId, $folderPath, $uid)) {
                    if ((microtime(true) - $stepStartedAt) >= $stepTimeBudgetSeconds) {
                        $timeBudgetReached = true;
                        break;
                    }
                    continue;
                }
                if ($folderId <= 0 || isset($existingUidsCache[$uid])) {
                    if ((microtime(true) - $stepStartedAt) >= $stepTimeBudgetSeconds) {
                        $timeBudgetReached = true;
                        break;
                    }
                    continue;
                }

                $messageData['folder_id'] = $folderId;
                $messageId = $db->addMessage($messageData);
                $job['stats']['messages_synced'] = (int)$job['stats']['messages_synced'] + 1;

                if (!empty($messageData['has_attachments'])) {
                    $savedAttachments = saveInitialSyncAttachments(
                        $db,
                        $crypto,
                        $client,
                        $messageId,
                        $folderPath,
                        $uid,
                        isset($messageData['msgno']) ? (int)$messageData['msgno'] : null
                    );
                    $job['stats']['attachments_saved'] = (int)$job['stats']['attachments_saved'] + $savedAttachments;
                }

                if ($deleteFromServer && $client->deleteMessage($uid, $folderPath)) {
                    $job['stats']['deleted_from_server'] = (int)$job['stats']['deleted_from_server'] + 1;
                }

                if ((microtime(true) - $stepStartedAt) >= $stepTimeBudgetSeconds) {
                    $timeBudgetReached = true;
                    break;
                }
            }

            $fetched = count($messages);
            $folders[$currentIndex]['offset'] = $offset + $processedInBatch;
            $job['processed_remote'] = (int)$job['processed_remote'] + $processedInBatch;
            $remaining -= $processedInBatch;

            if ($timeBudgetReached) {
                break;
            }

            if ($fetched < $limit) {
                $folders[$currentIndex]['done'] = true;
                if ($folderId > 0) {
                    $db->updateFolderSyncData($folderId);
                }
                $job['stats']['folders_synced'] = (int)$job['stats']['folders_synced'] + 1;
                $currentIndex++;
            }
        }

        $job['folders'] = $folders;
        $job['current_index'] = $currentIndex;
        $job['updated_at'] = time();

        $done = $currentIndex >= count($folders);
        if ($done) {
            $job['done'] = true;
            $db->updateMailboxLastSync($mailboxId);
        }

        $_SESSION['initial_sync_jobs'][$token] = $job;

        $total = max(0, (int)($job['total_remote'] ?? 0));
        $processed = max(0, (int)($job['processed_remote'] ?? 0));
        $percent = $total > 0 ? min(100, (int)round(($processed / $total) * 100)) : ($done ? 100 : 0);
        $currentFolder = null;
        if (!$done && isset($folders[$currentIndex]) && is_array($folders[$currentIndex])) {
            $currentFolder = normalizeUtf8((string)($folders[$currentIndex]['name'] ?? ''));
        }

        respondJson([
            'ok' => true,
            'token' => $token,
            'done' => $done,
            'redirect_url' => 'index.php?page=mailbox&id=' . $mailboxId,
            'progress' => [
                'percent' => $percent,
                'processed' => $processed,
                'total' => $total,
                'current_folder' => $currentFolder
            ],
            'stats' => $job['stats']
        ]);
    } finally {
        $client->disconnect();
    }
} catch (Throwable $e) {
    respondJson([
        'ok' => false,
        'error' => $e->getMessage()
    ], 500);
}
