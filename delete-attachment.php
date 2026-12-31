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

$db = new Database(Config::DB_PATH);
$auth = new AuthManager($db);
$auth->requireAuth();
$auth->setupCrypto();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.php?page=attachments');
    exit;
}

$userId = (int)$_SESSION['user_id'];
$attachmentId = (int)($_POST['attachment_id'] ?? 0);
$redirect = (string)($_POST['redirect'] ?? 'index.php?page=attachments');
if ($redirect === '' || !str_starts_with($redirect, 'index.php')) {
    $redirect = 'index.php?page=attachments';
}
$separator = str_contains($redirect, '?') ? '&' : '?';

try {
    if ($attachmentId <= 0) {
        throw new RuntimeException('ID allegato non valido');
    }

    $result = $db->deleteAttachmentForUser($attachmentId, $userId);
    if (!$result) {
        throw new RuntimeException('Allegato non trovato');
    }

    $fullPath = Config::ATTACHMENTS_DIR . '/' . (string)$result['file_path'];
    if (is_file($fullPath)) {
        @unlink($fullPath);
    }

    header("Location: {$redirect}{$separator}att_deleted=1");
    exit;
} catch (Throwable $e) {
    $error = urlencode($e->getMessage());
    header("Location: {$redirect}{$separator}att_error={$error}");
    exit;
}
