<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'EmailClient.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

try {
    session_start();
    Config::init();

    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    $auth->requireAuth();
    $auth->setupCrypto();

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        header('Location: index.php?page=add-mailbox');
        exit;
    }

    $userId = (int)$_SESSION['user_id'];
    $action = strtolower((string)($_POST['action'] ?? 'create'));
    $settingsRedirect = 'index.php?page=settings#mail-settings';

    if ($action === 'delete') {
        $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
        if ($mailboxId <= 0) {
            header("Location: {$settingsRedirect}&mailbox_error=id_non_valido");
            exit;
        }

        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            header("Location: {$settingsRedirect}&mailbox_error=casella_non_trovata");
            exit;
        }

        $paths = $db->getAttachmentPathsByMailboxForUser($mailboxId, $userId);
        $db->deleteMailboxForUser($mailboxId, $userId);

        foreach ($paths as $filePath) {
            $fullPath = Config::ATTACHMENTS_DIR . '/' . $filePath;
            if (is_file($fullPath)) {
                @unlink($fullPath);
            }
        }

        header("Location: {$settingsRedirect}&mailbox_deleted=1");
        exit;
    }

    if ($action === 'backup') {
        $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
        if ($mailboxId <= 0) {
            header("Location: {$settingsRedirect}&mailbox_error=id_non_valido");
            exit;
        }
        if (!class_exists('ZipArchive')) {
            header("Location: {$settingsRedirect}&mailbox_error=zip_non_supportato");
            exit;
        }

        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            header("Location: {$settingsRedirect}&mailbox_error=casella_non_trovata");
            exit;
        }

        $payload = Config::BLIND_STORAGE_ENABLED
            ? $db->buildMailboxBackupPayloadCipherForUser($mailboxId, $userId)
            : $db->buildMailboxBackupPayloadForUser($mailboxId, $userId);
        $zipPath = tempnam(sys_get_temp_dir(), 'mbx_backup_');
        if ($zipPath === false) {
            throw new RuntimeException('Impossibile creare il file temporaneo di backup');
        }

        $zip = new ZipArchive();
        if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            @unlink($zipPath);
            throw new RuntimeException('Impossibile aprire archivio zip');
        }

        $zip->addFromString('manifest.json', json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        $attachmentPaths = $db->getAttachmentPathsByMailboxForUser($mailboxId, $userId);
        foreach ($attachmentPaths as $path) {
            $fullPath = Config::ATTACHMENTS_DIR . '/' . $path;
            if (is_file($fullPath)) {
                $zip->addFile($fullPath, 'attachments/' . $path);
            }
        }
        $zip->close();

        $safeName = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string)$mailbox['name']);
        if ($safeName === '') {
            $safeName = 'casella';
        }
        $downloadName = $safeName . '_' . date('Ymd_His') . '.zip';

        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="' . $downloadName . '"');
        header('Content-Length: ' . (string)filesize($zipPath));
        readfile($zipPath);
        @unlink($zipPath);
        exit;
    }

    if ($action === 'restore') {
        $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
        if ($mailboxId <= 0) {
            header("Location: {$settingsRedirect}&mailbox_error=id_non_valido");
            exit;
        }
        if (!class_exists('ZipArchive')) {
            header("Location: {$settingsRedirect}&mailbox_error=zip_non_supportato");
            exit;
        }

        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            header("Location: {$settingsRedirect}&mailbox_error=casella_non_trovata");
            exit;
        }

        if (!isset($_FILES['backup_zip']) || !is_array($_FILES['backup_zip']) || (int)($_FILES['backup_zip']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            header("Location: {$settingsRedirect}&mailbox_error=file_backup_non_valido");
            exit;
        }

        $tmpFile = (string)($_FILES['backup_zip']['tmp_name'] ?? '');
        if ($tmpFile === '' || !is_uploaded_file($tmpFile)) {
            header("Location: {$settingsRedirect}&mailbox_error=file_backup_non_valido");
            exit;
        }

        $zip = new ZipArchive();
        if ($zip->open($tmpFile) !== true) {
            header("Location: {$settingsRedirect}&mailbox_error=zip_non_legibile");
            exit;
        }

        $manifestContent = $zip->getFromName('manifest.json');
        if (!is_string($manifestContent) || $manifestContent === '') {
            $zip->close();
            header("Location: {$settingsRedirect}&mailbox_error=manifest_non_trovato");
            exit;
        }

        $payload = json_decode($manifestContent, true);
        if (!is_array($payload) || !isset($payload['folders']) || !is_array($payload['folders'])) {
            $zip->close();
            header("Location: {$settingsRedirect}&mailbox_error=manifest_non_valido");
            exit;
        }
        $isCipherManifest = (bool)($payload['meta']['ciphertext'] ?? false);
        if (Config::BLIND_STORAGE_ENABLED && !$isCipherManifest) {
            $zip->close();
            header("Location: {$settingsRedirect}&mailbox_error=backup_non_cifrato_in_blind");
            exit;
        }

        $oldPaths = $db->clearMailboxArchiveForUser($mailboxId, $userId);
        foreach ($oldPaths as $oldPath) {
            $fullPath = Config::ATTACHMENTS_DIR . '/' . $oldPath;
            if (is_file($fullPath)) {
                @unlink($fullPath);
            }
        }

        foreach ($payload['folders'] as $folderPayload) {
            if (!is_array($folderPayload)) {
                continue;
            }
            $folderName = trim((string)($folderPayload['name'] ?? 'Cartella'));
            $folderPath = trim((string)($folderPayload['path'] ?? $folderName));
            if ($folderName === '') {
                $folderName = 'Cartella';
            }
            if ($folderPath === '') {
                $folderPath = $folderName;
            }

            $newFolderId = $db->addFolder($mailboxId, $folderName, $folderPath);
            $messages = $folderPayload['messages'] ?? [];
            if (!is_array($messages)) {
                $messages = [];
            }

            foreach ($messages as $messagePayload) {
                if (!is_array($messagePayload)) {
                    continue;
                }
                $uid = trim((string)($messagePayload['uid'] ?? ''));
                if ($uid === '') {
                    $uid = uniqid('rest_', true);
                }

                $messageBaseData = [
                    'folder_id' => $newFolderId,
                    'uid' => $uid,
                    'subject' => (string)($messagePayload['subject'] ?? ''),
                    'sender' => (string)($messagePayload['sender'] ?? ''),
                    'sender_email' => (string)($messagePayload['sender_email'] ?? ''),
                    'recipient' => (string)($messagePayload['recipient'] ?? ''),
                    'cc' => (string)($messagePayload['cc'] ?? ''),
                    'bcc' => (string)($messagePayload['bcc'] ?? ''),
                    'body_plain' => (string)($messagePayload['body_plain'] ?? ''),
                    'body_html' => (string)($messagePayload['body_html'] ?? ''),
                    'sent_date' => (string)($messagePayload['sent_date'] ?? date('Y-m-d H:i:s')),
                    'received_date' => (string)($messagePayload['received_date'] ?? date('Y-m-d H:i:s')),
                    'size' => (int)($messagePayload['size'] ?? 0),
                    'has_attachments' => (int)($messagePayload['has_attachments'] ?? 0)
                ];
                $messageId = $isCipherManifest
                    ? $db->addMessageCipher($messageBaseData)
                    : $db->addMessage($messageBaseData);

                $attachments = $messagePayload['attachments'] ?? [];
                if (!is_array($attachments)) {
                    $attachments = [];
                }

                foreach ($attachments as $attachmentPayload) {
                    if (!is_array($attachmentPayload)) {
                        continue;
                    }
                    $sourcePath = trim((string)($attachmentPayload['file_path'] ?? ''));
                    if ($sourcePath === '') {
                        continue;
                    }
                    $entryPath = 'attachments/' . $sourcePath;
                    $attachmentBinary = $zip->getFromName($entryPath);
                    if (!is_string($attachmentBinary)) {
                        continue;
                    }

                    $safeStorageName = bin2hex(random_bytes(16)) . '.enc';
                    $targetPath = Config::ATTACHMENTS_DIR . '/' . $safeStorageName;
                    $bytesWritten = file_put_contents($targetPath, $attachmentBinary);
                    if (!is_int($bytesWritten) || $bytesWritten <= 0) {
                        continue;
                    }

                    $attachmentBaseData = [
                        'filename' => (string)($attachmentPayload['filename'] ?? 'allegato'),
                        'mime_type' => (string)($attachmentPayload['mime_type'] ?? 'application/octet-stream'),
                        'content_id' => (string)($attachmentPayload['content_id'] ?? ''),
                        'content_disposition' => (string)($attachmentPayload['content_disposition'] ?? ''),
                        'size' => (int)($attachmentPayload['size'] ?? strlen($attachmentBinary)),
                        'file_path' => $safeStorageName
                    ];
                    if ($isCipherManifest) {
                        $db->addAttachmentCipher($messageId, $attachmentBaseData);
                    } else {
                        $db->addAttachment($messageId, $attachmentBaseData);
                    }
                }
            }
            $db->updateFolderSyncData($newFolderId);
        }
        $db->updateMailboxLastSync($mailboxId);
        $zip->close();
        header("Location: {$settingsRedirect}&mailbox_restored=1");
        exit;
    }

    $type = strtolower((string)($_POST['type'] ?? ''));
    if (!in_array($type, ['imap', 'pop3'], true)) {
        header('Location: index.php?page=add-mailbox&error=protocollo_non_valido');
        exit;
    }

    $mailboxData = [
        'user_id' => $userId,
        'name' => trim((string)($_POST['name'] ?? '')),
        'type' => $type,
        'host' => trim((string)($_POST['host'] ?? '')),
        'port' => (int)($_POST['port'] ?? 0),
        'username' => trim((string)($_POST['username'] ?? '')),
        'password' => (string)($_POST['password'] ?? ''),
        'use_ssl' => isset($_POST['use_ssl']) ? 1 : 0,
        'delete_from_server' => isset($_POST['delete_from_server']) ? 1 : 0,
        'local_delete_only' => isset($_POST['local_delete_only']) ? 1 : 0,
        'language_filter_enabled' => isset($_POST['language_filter_enabled']) ? 1 : 0,
        'language_filter_locale' => trim((string)($_POST['language_filter_locale'] ?? 'it')),
        'language_filter_threshold' => (int)($_POST['language_filter_threshold'] ?? 80)
    ];

    if (!in_array($mailboxData['language_filter_locale'], ['it', 'en', 'es', 'fr', 'de'], true)) {
        $mailboxData['language_filter_locale'] = 'it';
    }
    $mailboxData['language_filter_threshold'] = max(40, min(100, $mailboxData['language_filter_threshold']));

    if (
        $mailboxData['name'] === '' ||
        $mailboxData['host'] === '' ||
        $mailboxData['username'] === '' ||
        $mailboxData['port'] <= 0
    ) {
        header('Location: index.php?page=add-mailbox&error=dati_non_validi');
        exit;
    }

    if ($action === 'update') {
        $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
        if ($mailboxId <= 0) {
            header('Location: index.php?mailbox_error=id_non_valido');
            exit;
        }

        $mailbox = $db->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            header('Location: index.php?mailbox_error=casella_non_trovata');
            exit;
        }

        $effectivePassword = $mailboxData['password'] !== '' ? $mailboxData['password'] : $db->getMailboxPassword($mailboxId);

        $testClient = new EmailClient(
            $mailboxData['host'],
            $mailboxData['port'],
            $mailboxData['username'],
            $effectivePassword,
            $mailboxData['type'],
            (bool)$mailboxData['use_ssl']
        );

        if (!$testClient->connect()) {
            throw new RuntimeException('Connessione alla casella fallita. Verifica host, porta, SSL e credenziali.');
        }
        $testClient->disconnect();

        $db->updateMailboxForUser(
            $mailboxId,
            $userId,
            $mailboxData,
            $mailboxData['password'] !== '' ? $mailboxData['password'] : null
        );

        header("Location: {$settingsRedirect}&mailbox_updated=1");
        exit;
    }

    if ($mailboxData['password'] === '') {
        header('Location: index.php?page=add-mailbox&error=password_obbligatoria');
        exit;
    }
    $syncLater = isset($_POST['sync_later']) && (string)$_POST['sync_later'] === '1';

    $testClient = new EmailClient(
        $mailboxData['host'],
        $mailboxData['port'],
        $mailboxData['username'],
        $mailboxData['password'],
        $mailboxData['type'],
        (bool)$mailboxData['use_ssl']
    );

    if (!$testClient->connect()) {
        throw new RuntimeException('Connessione alla casella fallita. Verifica host, porta, SSL e credenziali.');
    }
    $testClient->disconnect();

    $newMailboxId = $db->addMailbox($mailboxData);
    if ($syncLater) {
        header("Location: {$settingsRedirect}&mailbox_added=1&mailbox_sync=deferred");
        exit;
    }
    header('Location: initial-sync.php?mailbox_id=' . $newMailboxId);
    exit;
} catch (Throwable $e) {
    error_log('Add mailbox error: ' . $e->getMessage());
    if (!headers_sent()) {
        $message = urlencode($e->getMessage());
        $action = strtolower((string)($_POST['action'] ?? 'create'));
        $target = 'index.php?page=add-mailbox';
        if ($action === 'delete' || $action === 'backup' || $action === 'restore') {
            $target = 'index.php?page=settings#mail-settings';
        } elseif ($action === 'update') {
            $mailboxId = (int)($_POST['mailbox_id'] ?? 0);
            if ($mailboxId > 0) {
                $target = "index.php?page=add-mailbox&edit={$mailboxId}";
            }
        }
        $separator = str_contains($target, '?') ? '&' : '?';
        header("Location: {$target}{$separator}error={$message}");
    }
    exit;
}
