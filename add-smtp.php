<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'SmtpClient.php';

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
    header('Location: index.php?page=settings');
    exit;
}

$action = strtolower((string)($_POST['action'] ?? 'create'));
$userId = (int)$_SESSION['user_id'];

$smtpId = (int)($_POST['smtp_id'] ?? 0);
$baseRedirect = 'index.php?page=settings#smtp-settings';

if ($action === 'delete') {
    if ($smtpId <= 0) {
        header("Location: {$baseRedirect}&smtp_error=id_non_valido");
        exit;
    }

    $deleted = $db->deleteSmtpAccountForUser($smtpId, $userId);
    if (!$deleted) {
        header("Location: {$baseRedirect}&smtp_error=account_non_trovato");
        exit;
    }

    header("Location: {$baseRedirect}&smtp_deleted=1");
    exit;
}

$smtpData = [
    'user_id' => $userId,
    'name' => trim((string)($_POST['name'] ?? '')),
    'host' => trim((string)($_POST['host'] ?? '')),
    'port' => (int)($_POST['port'] ?? 587),
    'username' => trim((string)($_POST['username'] ?? '')),
    'password' => (string)($_POST['password'] ?? ''),
    'from_email' => trim((string)($_POST['from_email'] ?? '')),
    'from_name' => trim((string)($_POST['from_name'] ?? '')),
    'use_ssl' => isset($_POST['use_ssl']) ? 1 : 0,
    'use_tls' => isset($_POST['use_tls']) ? 1 : 0
];

if (
    $smtpData['name'] === '' ||
    $smtpData['host'] === '' ||
    $smtpData['username'] === '' ||
    $smtpData['port'] <= 0 ||
    !filter_var($smtpData['from_email'], FILTER_VALIDATE_EMAIL)
) {
    header("Location: {$baseRedirect}&smtp_error=dati_non_validi");
    exit;
}

try {
    if ($action === 'update') {
        if ($smtpId <= 0) {
            header("Location: {$baseRedirect}&smtp_error=id_non_valido");
            exit;
        }

        $existing = $db->getSmtpAccount($smtpId, $userId);
        if (!$existing) {
            header("Location: {$baseRedirect}&smtp_error=account_non_trovato");
            exit;
        }

        $effectivePassword = $smtpData['password'] !== '' ? $smtpData['password'] : (string)$existing['password'];
        $smtpClient = new SmtpClient(
            $smtpData['host'],
            (int)$smtpData['port'],
            $smtpData['username'],
            $effectivePassword,
            (bool)$smtpData['use_ssl'],
            (bool)$smtpData['use_tls']
        );
        $smtpClient->testConnection();

        $db->updateSmtpAccountForUser(
            $smtpId,
            $userId,
            $smtpData,
            $smtpData['password'] !== '' ? $smtpData['password'] : null
        );
        header("Location: {$baseRedirect}&smtp_updated=1");
        exit;
    }

    if ($smtpData['password'] === '') {
        header("Location: {$baseRedirect}&smtp_error=password_obbligatoria");
        exit;
    }

    $smtpClient = new SmtpClient(
        $smtpData['host'],
        (int)$smtpData['port'],
        $smtpData['username'],
        $smtpData['password'],
        (bool)$smtpData['use_ssl'],
        (bool)$smtpData['use_tls']
    );
    $smtpClient->testConnection();
    
    $db->addSmtpAccount($smtpData);
    header("Location: {$baseRedirect}&smtp_saved=1");
    exit;
} catch (Throwable $e) {
    $message = urlencode($e->getMessage());
    $redirect = $action === 'update' ? "{$baseRedirect}&edit_smtp={$smtpId}" : $baseRedirect;
    header("Location: {$redirect}&smtp_error={$message}");
    exit;
}
