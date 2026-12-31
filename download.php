<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'import.php';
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

$attachmentId = (int)($_GET['id'] ?? 0);

if ($attachmentId <= 0) {
    http_response_code(400);
    exit('ID allegato non valido');
}

try {
    $cipherMode = isset($_GET['cipher']) && (string)$_GET['cipher'] === '1';
    if ($cipherMode) {
        header('Content-Type: application/json; charset=utf-8');
        $attachment = $db->getAttachmentCipherForUser($attachmentId, $userId);
        if (!$attachment) {
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'Allegato non trovato'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }
        $filePath = Config::ATTACHMENTS_DIR . '/' . (string)$attachment['file_path'];
        if (!is_file($filePath)) {
            http_response_code(404);
            echo json_encode(['ok' => false, 'error' => 'File allegato non trovato'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }
        $contentEncrypted = file_get_contents($filePath);
        echo json_encode([
            'ok' => true,
            'mime_type' => (string)($attachment['mime_type'] ?: 'application/octet-stream'),
            'filename_encrypted' => (string)($attachment['filename'] ?? ''),
            'content_encrypted' => (string)$contentEncrypted
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $attachment = $db->getAttachmentForUser($attachmentId, $userId);
    
    if (!$attachment) {
        http_response_code(404);
        exit('Allegato non trovato');
    }
    
    $syncManager = new SyncManager($db, $_SESSION['crypto_manager']);
    $content = $syncManager->getAttachmentContent($attachmentId);
    $inline = isset($_GET['inline']) && (string)$_GET['inline'] === '1';
    $disposition = $inline ? 'inline' : 'attachment';
    
    header('Content-Type: ' . ($attachment['mime_type'] ?: 'application/octet-stream'));
    header('Content-Disposition: ' . $disposition . '; filename="' . $attachment['filename'] . '"');
    header('Content-Length: ' . strlen($content));
    header('Cache-Control: private, no-cache, must-revalidate');
    header('Pragma: no-cache');
    header('Expires: 0');
    
    echo $content;
    exit;
    
} catch (Exception $e) {
    http_response_code(500);
    exit('Errore durante il download dell\'allegato: ' . $e->getMessage());
}
