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
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
header('Clear-Site-Data: "storage"');

$db = new Database(Config::DB_PATH);
$auth = new AuthManager($db);

if (isset($_SESSION['crypto_manager']) && method_exists($_SESSION['crypto_manager'], 'destroyKey')) {
    $_SESSION['crypto_manager']->destroyKey();
    unset($_SESSION['crypto_manager']);
}

$auth->logout();

header('Location: login.php');
exit;
