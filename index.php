<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
$page = $_GET['page'] ?? 'mailbox';
$page = $page === 'dashboard' ? 'mailbox' : $page;
$userId = (int)($_SESSION['user_id'] ?? 0);
$mailboxes = [];
$mailboxFoldersMap = [];
$smtpAccounts = [];
$bootError = null;
$editingMailbox = null;
$editingSmtp = null;
$clientCryptoKeyB64 = '';
$statsDataset = [
    'messages_total' => 0,
    'senders' => [],
    'hourly' => array_fill(0, 24, 0),
    'hourly_max' => 0,
    'attachment_senders' => [],
    'attachments_total' => 0,
    'attachments_size_total' => 0,
    'blacklist' => []
];

try {
    Config::init();
    
    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    
    if (!$auth->isAuthenticated()) {
        header('Location: login.php');
        exit;
    }
    
    $auth->setupCrypto();
    
    if (isset($_SESSION['crypto_manager']) && method_exists($_SESSION['crypto_manager'], 'isKeyActive')) {
        if (!$_SESSION['crypto_manager']->isKeyActive()) {
            session_destroy();
            header('Location: login.php?session=expired');
            exit;
        }
    }
    if (!Config::BLIND_STORAGE_ENABLED && isset($_SESSION['crypto_manager']) && method_exists($_SESSION['crypto_manager'], 'exportClientKeyB64')) {
        $clientCryptoKeyB64 = (string)$_SESSION['crypto_manager']->exportClientKeyB64();
    }
    
    if (Config::ANTI_DEBUG_ENABLED) {
        require_once 'AntiDebug.php';
        AntiDebug::checkDebugging();
    }
    
    $userId = (int)$_SESSION['user_id'];
    $mailboxes = $db->getMailboxes($userId);
    $smtpAccounts = $db->getSmtpAccounts($userId);
    foreach ($mailboxes as $mailboxRow) {
        $mailboxFoldersMap[(int)$mailboxRow['id']] = $db->getFolders((int)$mailboxRow['id']);
    }

    if ($page === 'stats' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['stats_action'])) {
        $statsAction = (string)$_POST['stats_action'];
        $senderEmail = normalizeSenderEmail((string)($_POST['sender_email'] ?? ''));
        $redirectParams = ['page' => 'stats'];

        try {
            if ($statsAction === 'move_to_spam') {
                if ($senderEmail === '') {
                    throw new InvalidArgumentException('Mittente non valido');
                }
                $moved = $db->moveMessagesBySenderToSpamForUser($userId, $senderEmail);
                $redirectParams['stats_success'] = 'moved';
                $redirectParams['moved'] = (string)$moved;
            } elseif ($statsAction === 'delete_sender') {
                if ($senderEmail === '') {
                    throw new InvalidArgumentException('Mittente non valido');
                }
                $result = $db->deleteMessagesBySenderForUser($userId, $senderEmail);
                foreach ($result['file_paths'] as $filePath) {
                    $fullPath = Config::ATTACHMENTS_DIR . '/' . (string)$filePath;
                    if (is_file($fullPath)) {
                        unlink($fullPath);
                    }
                }
                $redirectParams['stats_success'] = 'deleted';
                $redirectParams['deleted'] = (string)($result['deleted'] ?? 0);
            } elseif ($statsAction === 'blacklist_sender') {
                if ($senderEmail === '') {
                    throw new InvalidArgumentException('Mittente non valido');
                }
                $db->addSenderToBlacklist($userId, $senderEmail);
                $redirectParams['stats_success'] = 'blocked';
            } elseif ($statsAction === 'unblock_sender') {
                if ($senderEmail === '') {
                    throw new InvalidArgumentException('Mittente non valido');
                }
                $db->removeSenderFromBlacklist($userId, $senderEmail);
                $redirectParams['stats_success'] = 'unblocked';
            } else {
                throw new InvalidArgumentException('Azione non supportata');
            }
        } catch (Throwable $actionError) {
            $redirectParams['stats_error'] = $actionError->getMessage();
        }

        header('Location: index.php?' . http_build_query($redirectParams));
        exit;
    }

    if ($page === 'mailbox' && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['mailbox_action'])) {
        $mailboxAction = (string)$_POST['mailbox_action'];
        $redirectMailboxId = max(0, (int)($_POST['redirect_mailbox_id'] ?? ($_GET['id'] ?? 0)));
        $redirectFolderId = max(0, (int)($_POST['redirect_folder_id'] ?? ($_GET['folder'] ?? 0)));
        $redirectQuery = trim((string)($_POST['redirect_query'] ?? ''));
        $redirectFilter = trim((string)($_POST['redirect_filter'] ?? ($_GET['filter'] ?? 'all')));
        if (!in_array($redirectFilter, ['all', 'read', 'unread', 'attachments'], true)) {
            $redirectFilter = 'all';
        }
        $redirectPageNumber = max(1, (int)($_POST['redirect_mpage'] ?? 1));
        $redirectParams = ['page' => 'mailbox'];
        if ($redirectMailboxId > 0) {
            $redirectParams['id'] = (string)$redirectMailboxId;
        }
        if ($redirectFolderId > 0) {
            $redirectParams['folder'] = (string)$redirectFolderId;
        }
        if ($redirectQuery !== '') {
            $redirectParams['q'] = $redirectQuery;
        }
        if ($redirectFilter !== 'all') {
            $redirectParams['filter'] = $redirectFilter;
        }
        if ($redirectPageNumber > 1) {
            $redirectParams['mpage'] = (string)$redirectPageNumber;
        }

        try {
            if ($mailboxAction === 'move_to_spam') {
                $messageId = (int)($_POST['message_id'] ?? 0);
                if ($messageId <= 0) {
                    throw new InvalidArgumentException('Messaggio non valido');
                }
                $senderEmail = $db->getMessageSenderEmailForUser($messageId, $userId);
                if (!$db->moveMessageToSpamForUser($messageId, $userId)) {
                    throw new RuntimeException('Spostamento in Spam non riuscito');
                }
                if ($senderEmail !== '') {
                    $db->addSenderToBlacklist($userId, $senderEmail);
                }
                $redirectParams['mailbox_success'] = 'moved_spam';
            } elseif ($mailboxAction === 'move_to_trash') {
                $messageId = (int)($_POST['message_id'] ?? 0);
                if ($messageId <= 0) {
                    throw new InvalidArgumentException('Messaggio non valido');
                }
                if (!$db->moveMessageToTrashForUser($messageId, $userId)) {
                    throw new RuntimeException('Spostamento nel Cestino non riuscito');
                }
                $redirectParams['mailbox_success'] = 'moved_trash';
            } elseif ($mailboxAction === 'clear_special_folder') {
                $folderIdToClear = (int)($_POST['folder_id'] ?? 0);
                if ($folderIdToClear <= 0) {
                    throw new InvalidArgumentException('Cartella non valida');
                }
                $result = $db->clearSpamOrTrashFolderForUser($folderIdToClear, $userId);
                foreach ($result['file_paths'] as $filePath) {
                    $fullPath = Config::ATTACHMENTS_DIR . '/' . (string)$filePath;
                    if (is_file($fullPath)) {
                        @unlink($fullPath);
                    }
                }
                $redirectParams['mailbox_success'] = 'folder_cleared';
                $redirectParams['deleted'] = (string)($result['deleted'] ?? 0);
            } else {
                throw new InvalidArgumentException('Azione mailbox non supportata');
            }
        } catch (Throwable $mailboxActionError) {
            $redirectParams['mailbox_error'] = $mailboxActionError->getMessage();
        }

        header('Location: index.php?' . http_build_query($redirectParams));
        exit;
    }

    if ($page === 'stats' && isset($_GET['stats_ajax'])) {
        header('Content-Type: application/json; charset=utf-8');
        $statsAjax = (string)$_GET['stats_ajax'];
        try {
            if ($statsAjax === 'meta') {
                $attachmentTotals = $db->countAttachmentsForUser($userId);
                echo json_encode([
                    'ok' => true,
                    'messages_total' => $db->countMessagesForUser($userId),
                    'attachments_total' => (int)$attachmentTotals['attachments_total'],
                    'attachments_size_total' => (int)$attachmentTotals['attachments_size_total'],
                    'blacklist' => $db->getBlacklistedSenders($userId)
                ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                exit;
            }

            if ($statsAjax === 'messages') {
                $limit = max(100, min(4000, (int)($_GET['limit'] ?? 1500)));
                $offset = max(0, (int)($_GET['offset'] ?? 0));
                $rows = $db->getStatsMessagesBatchCipherForUser($userId, $limit, $offset);
                echo json_encode([
                    'ok' => true,
                    'offset' => $offset,
                    'limit' => $limit,
                    'has_more' => count($rows) === $limit,
                    'items' => $rows
                ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                exit;
            }

            if ($statsAjax === 'attachments') {
                $limit = max(100, min(4000, (int)($_GET['limit'] ?? 1500)));
                $offset = max(0, (int)($_GET['offset'] ?? 0));
                $rows = $db->getStatsAttachmentsBatchCipherForUser($userId, $limit, $offset);
                echo json_encode([
                    'ok' => true,
                    'offset' => $offset,
                    'limit' => $limit,
                    'has_more' => count($rows) === $limit,
                    'items' => $rows
                ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
                exit;
            }

            http_response_code(400);
            echo json_encode([
                'ok' => false,
                'error' => 'Endpoint statistiche non valido'
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        } catch (Throwable $ajaxError) {
            http_response_code(500);
            echo json_encode([
                'ok' => false,
                'error' => $ajaxError->getMessage()
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }
    }

    if ($page === 'add-mailbox' && isset($_GET['edit'])) {
        $editingMailbox = $db->getMailboxForUser((int)$_GET['edit'], $userId);
        if (!$editingMailbox) {
            $page = 'dashboard';
            $bootError = 'Casella da modificare non trovata';
        }
    }

    if ($page === 'settings' && isset($_GET['edit_smtp'])) {
        $editingSmtp = $db->getSmtpAccount((int)$_GET['edit_smtp'], $userId);
        if (!$editingSmtp) {
            $bootError = 'Account SMTP da modificare non trovato';
        }
    }
} catch (Throwable $e) {
    $bootError = $e->getMessage();
    $page = 'dashboard';
    error_log('Index bootstrap error: ' . $e->getMessage());
}
?>
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Paprica webmail</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: #ffffff;
            color: #333;
        }
        
        .container {
            max-width: 98vw;
            margin: 0 auto;
            padding: 20px;
        }
        
        .header {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        .nav {
            display: flex;
            gap: 10px;
        }
        
        .nav a {
            text-decoration: none;
            color: #333;
            padding: 10px 20px;
            border-radius: 4px;
            transition: background 0.3s;
        }
        
        .nav a:hover, .nav a.active {
            background: #007bff;
            color: white;
        }
        
        .card {
            background: white;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }
        
        .btn {
            display: inline-block;
            padding: 10px 20px;
            background: #007bff;
            color: white;
            text-decoration: none;
            border-radius: 4px;
            border: none;
            cursor: pointer;
            transition: background 0.3s;
        }
        
        .btn:hover {
            background: #0056b3;
        }
        
        .btn-danger {
            background: #dc3545;
        }
        
        .btn-danger:hover {
            background: #c82333;
        }
        
        .btn-success {
            background: #28a745;
        }
        
        .btn-success:hover {
            background: #218838;
        }
        
        table {
            width: 100%;
            border-collapse: collapse;
        }
        
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        
        th {
            background: #f8f9fa;
            font-weight: 600;
        }
        
        tr:hover {
            background: #f8f9fa;
        }
        
        .badge {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: 600;
        }
        
        .badge-imap {
            background: #007bff;
            color: white;
        }
        
        .badge-pop3 {
            background: #28a745;
            color: white;
        }
        
        .badge-warning {
            background: #ffc107;
            color: #212529;
        }
        
        .badge-danger {
            background: #dc3545;
            color: white;
        }
        
        .alert {
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
        }
        
        .alert-success {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        
        .form-inline {
            display: flex;
            align-items: center;
            gap: 10px;
        }
        
        .form-control {
            flex: 1;
        }
        
        code {
            background: #f8f9fa;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: monospace;
            display: block;
            margin: 10px 0;
            word-break: break-all;
        }
        
        .form-group {
            margin-bottom: 15px;
        }
        
        label {
            display: block;
            margin-bottom: 5px;
            font-weight: 500;
        }
        
        input, select, textarea {
            width: 100%;
            padding: 10px;
            border: 1px solid #ddd;
            border-radius: 4px;
            font-size: 14px;
        }
        
        .search-box {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
        }
        
        .search-box input {
            flex: 1;
        }

        .attachments-table-wrap {
            width: 100%;
            overflow-x: auto;
            border: 1px solid #eef2f7;
            border-radius: 8px;
        }

        .attachments-table {
            width: 100%;
            min-width: 1100px;
            table-layout: fixed;
        }

        .attachments-table th,
        .attachments-table td {
            vertical-align: top;
            overflow-wrap: anywhere;
            word-break: break-word;
        }

        .attachments-actions {
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            min-width: 220px;
        }

        .attachments-actions .btn,
        .attachments-actions button.btn {
            margin-bottom: 0 !important;
            padding: 7px 10px;
            font-size: 12px;
            line-height: 1.2;
        }
        
        .message-item {
            padding: 15px;
            border-bottom: 1px solid #ddd;
            cursor: pointer;
            transition: background 0.3s;
        }
        
        .message-item:hover {
            background: #f8f9fa;
        }
        
        .message-subject {
            font-weight: 600;
            margin-bottom: 5px;
        }
        
        .message-meta {
            color: #666;
            font-size: 12px;
        }
        
        .alert {
            padding: 15px;
            border-radius: 4px;
            margin-bottom: 20px;
        }
        
        .alert-success {
            background: #d4edda;
            color: #155724;
        }
        
        .alert-error {
            background: #f8d7da;
            color: #721c24;
        }

        .mail-workspace {
            display: grid;
            grid-template-columns: 260px minmax(320px, 430px) minmax(560px, 1fr);
            gap: 12px;
            min-height: 78vh;
        }

        .mail-workspace.no-message-selected {
            grid-template-columns: 260px minmax(520px, 1fr);
        }

        .mail-workspace.no-message-selected .pane-read {
            display: none;
        }

        .pane {
            background: #ffffff;
            color: #1f2937;
            border-radius: 10px;
            border: 1px solid #d9e1ea;
            overflow: hidden;
            display: flex;
            flex-direction: column;
        }

        .pane-read {
            position: relative;
        }

        .reading-loader {
            position: absolute;
            inset: 0;
            display: none;
            align-items: center;
            justify-content: center;
            background: rgba(255, 255, 255, 0.74);
            z-index: 4;
        }

        .pane-read.is-loading .reading-loader {
            display: flex;
        }

        .reading-loader-pill {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 8px 12px;
            border: 1px solid #d9e1ea;
            border-radius: 999px;
            background: #ffffff;
            color: #374151;
            font-size: 12px;
            font-weight: 600;
            box-shadow: 0 6px 20px rgba(0, 0, 0, 0.08);
        }

        .reading-loader-dot {
            width: 7px;
            height: 7px;
            border-radius: 999px;
            background: #007bff;
            animation: readingPulse 1s ease-in-out infinite;
        }

        .reading-loader-dot:nth-child(2) {
            animation-delay: .15s;
        }

        .reading-loader-dot:nth-child(3) {
            animation-delay: .3s;
        }

        @keyframes readingPulse {
            0%, 80%, 100% {
                transform: scale(0.5);
                opacity: 0.45;
            }
            40% {
                transform: scale(1);
                opacity: 1;
            }
        }

        .pane-header {
            padding: 12px 14px;
            border-bottom: 1px solid #d9e1ea;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }

        .pane-title {
            font-size: 15px;
            font-weight: 600;
            color: #111827;
        }

        .pane-content {
            padding: 10px;
            overflow-y: auto;
            flex: 1;
        }

        .pane-read .pane-content {
            padding: 0;
            overflow: hidden;
            display: flex;
            flex-direction: column;
            min-height: 0;
        }

        .mailbox-link, .folder-link, .mail-list-item {
            text-decoration: none;
            color: inherit;
            display: block;
            border-radius: 8px;
        }

        .mailbox-link {
            padding: 10px;
            margin-bottom: 8px;
            border: 1px solid #d9e1ea;
            background: #ffffff;
        }

        .mailbox-link.active {
            border-color: #007bff;
            background: #eaf4ff;
        }

        .mail-tree {
            margin-bottom: 12px;
            border: 1px solid #d9e1ea;
            background: #ffffff;
            border-radius: 8px;
            overflow: hidden;
        }

        .mail-tree.active {
            border-color: #007bff;
        }

        .mail-tree-head {
            padding: 10px;
            border-bottom: 1px solid #d9e1ea;
        }

        .mail-tree-children {
            padding: 8px;
            background: #f8fbff;
        }

        .mailbox-main {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            font-size: 14px;
            font-weight: 600;
        }

        .mailbox-meta {
            font-size: 12px;
            color: #4b5563;
            margin-top: 4px;
        }

        .folder-link {
            padding: 8px 10px;
            font-size: 13px;
            margin-bottom: 6px;
            border: 1px solid #d9e1ea;
            background: #ffffff;
            margin-left: 8px;
            cursor: grab;
            transition: border-color .15s ease, background-color .15s ease, opacity .15s ease;
        }

        .folder-link.active {
            border-color: #007bff;
            background: #eaf4ff;
        }

        .folder-link.is-dragging {
            opacity: .55;
            cursor: grabbing;
        }

        .mail-tree-children.drop-ready {
            border: 1px dashed #007bff;
            border-radius: 8px;
        }

        .mail-list-item {
            padding: 12px;
            margin-bottom: 8px;
            border: 1px solid #d9e1ea;
            background: #ffffff;
        }

        .mail-list-item.active {
            border-color: #007bff;
            background: #eaf4ff;
        }

        .mail-item-subject {
            font-size: 14px;
            font-weight: 600;
            color: #111827;
            margin-bottom: 6px;
        }

        .mail-item-from {
            font-size: 12px;
            color: #4b5563;
            margin-bottom: 4px;
        }

        .mail-item-date {
            font-size: 11px;
            color: #6b7280;
        }

        .message-search-form {
            display: flex;
            gap: 8px;
            margin-bottom: 10px;
        }

        .message-search-input {
            flex: 1;
            border: 1px solid #d9e1ea;
            border-radius: 8px;
            padding: 9px 10px;
            font-size: 13px;
            color: #111827;
        }

        .message-search-meta {
            font-size: 12px;
            color: #6b7280;
            margin-bottom: 8px;
        }

        .message-quick-filters {
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
            align-items: center;
        }

        .message-filter-pill {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border-radius: 999px;
            padding: 5px 11px;
            border: 1px solid transparent;
            color: #ffffff;
            font-size: 12px;
            text-decoration: none;
            transition: all .18s ease;
        }

        .message-filter-pill:hover {
            transform: translateY(-1px);
        }

        .message-filter-pill.active {
            box-shadow: 0 0 0 2px rgba(255, 255, 255, .22);
        }

        .message-filter-pill--all {
            background: #243147;
            border-color: #394c6b;
        }

        .message-filter-pill--all.active {
            background: #1d4ed8;
            border-color: #1d4ed8;
        }

        .message-filter-pill--read {
            background: #1f5f46;
            border-color: #2f8f69;
        }

        .message-filter-pill--read.active {
            background: #16a34a;
            border-color: #16a34a;
        }

        .message-filter-pill--unread {
            background: #6d4f16;
            border-color: #9a7424;
        }

        .message-filter-pill--unread.active {
            background: #d97706;
            border-color: #d97706;
        }

        .message-filter-pill--attachments {
            background: #5a2d85;
            border-color: #7e44b3;
        }

        .message-filter-pill--attachments.active {
            background: #9333ea;
            border-color: #9333ea;
        }

        .message-header-meta {
            margin-left: auto;
            display: inline-flex;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
            justify-content: flex-end;
        }

        .message-header-count {
            font-size: 12px;
            color: #6b7280;
        }

        .mail-list-item.unread .mail-item-subject {
            font-weight: 700;
        }

        .mail-pagination {
            margin-top: 10px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            border-top: 1px solid #e5ebf2;
            padding-top: 10px;
        }

        .mail-pagination-info {
            font-size: 12px;
            color: #4b5563;
        }

        .mail-pagination-actions {
            display: flex;
            align-items: center;
            gap: 6px;
        }

        .mail-pagination-actions .btn {
            padding: 7px 10px;
            font-size: 12px;
        }

        .mail-toolbar {
            display: flex;
            gap: 8px;
            flex-wrap: wrap;
        }

        .mail-toolbar .btn {
            padding: 8px 12px;
            font-size: 13px;
        }

        .sync-status {
            font-size: 12px;
            color: #6b7280;
            padding: 0 10px 10px 10px;
        }

        .sync-status.sync-active {
            color: #007bff;
            font-weight: 500;
            animation: pulse 1.5s infinite;
        }

        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.6; }
        }

        /* Stili allegati stile Roundcube */
        .attachment-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 12px 16px;
            margin: 8px 0;
            background: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            transition: background 0.2s;
        }

        .attachment-item:hover {
            background: #e9ecef;
        }

        .attachment-info {
            display: flex;
            align-items: center;
            gap: 8px;
            flex: 1;
            min-width: 0;
        }

        .attachment-icon {
            font-size: 20px;
        }

        .attachment-name {
            font-weight: 500;
            color: #212529;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .attachment-size {
            color: #6c757d;
            font-size: 13px;
        }

        .attachment-actions {
            display: flex;
            gap: 8px;
            flex-shrink: 0;
        }

        .attachment-actions .btn {
            padding: 6px 12px;
            font-size: 13px;
        }

        /* Loading spinner */
        .loading-message {
            text-align: center;
            padding: 40px 20px;
            color: #6c757d;
        }

        .loading-spinner {
            width: 40px;
            height: 40px;
            margin: 20px auto;
            border: 3px solid #f3f3f3;
            border-top: 3px solid #007bff;
            border-radius: 50%;
            animation: spin 1s linear infinite;
        }

        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        .sync-storage {
            font-size: 12px;
            color: #4b5563;
            padding: 0 10px 14px 10px;
        }

        .mail-view-meta {
            font-size: 13px;
            margin-bottom: 12px;
            color: #374151;
        }

        .mail-view-meta div {
            margin-bottom: 4px;
        }

        .mail-body {
            background: #ffffff;
            border: 1px solid #d9e1ea;
            border-radius: 8px;
            color: #111827;
            line-height: 1.45;
            overflow: auto;
            flex: 1;
            min-height: 0;
        }

        .mail-read-content {
            padding: 12px 12px 10px 12px;
            display: flex;
            flex-direction: column;
            gap: 10px;
            height: 100%;
            min-height: 0;
        }

        .mail-read-title {
            color: #111827;
            margin: 0;
            flex-shrink: 0;
        }

        .mail-body-plain {
            white-space: pre-wrap;
            padding: 14px;
        }

        .mail-body-html {
            white-space: normal;
            overflow-wrap: anywhere;
            padding: 0;
        }

        .mail-body-html-content {
            padding: 14px;
        }

        .mail-body-html * {
            max-width: 100%;
        }

        .mail-body-html img {
            height: auto;
            display: block;
            margin: 8px 0;
        }

        .attachments-box {
            margin-top: 0;
            padding-top: 10px;
            border-top: 1px solid #d9e1ea;
            flex-shrink: 0;
        }

        .attachment-row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 10px;
            padding: 8px 10px;
            background: #ffffff;
            border: 1px solid #d9e1ea;
            border-radius: 8px;
            margin-bottom: 8px;
        }

        .compose-modal {
            position: fixed;
            inset: 0;
            background: rgba(7, 11, 17, 0.72);
            display: none;
            align-items: center;
            justify-content: center;
            z-index: 999;
            padding: 20px;
        }

        .compose-modal.open {
            display: flex;
        }

        .compose-dialog {
            width: min(920px, 96vw);
            background: #ffffff;
            border-radius: 12px;
            box-shadow: 0 16px 40px rgba(0,0,0,0.35);
            overflow: hidden;
        }

        .compose-head {
            padding: 14px 16px;
            background: #f3f6fa;
            border-bottom: 1px solid #dde4ee;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
        }

        .compose-body {
            padding: 16px;
            max-height: 74vh;
            overflow-y: auto;
        }

        @media (max-width: 1280px) {
            .mail-workspace {
                grid-template-columns: 230px minmax(300px, 380px) minmax(320px, 1fr);
            }

            .mail-workspace.no-message-selected {
                grid-template-columns: 230px minmax(460px, 1fr);
            }
        }

        @media (max-width: 980px) {
            .mail-workspace {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Paprica webmail</h1>
            <div class="nav">
                <a href="?page=mailbox" class="<?= $page == 'mailbox' ? 'active' : '' ?>">Posta</a>
                <a href="?page=attachments" class="<?= $page == 'attachments' ? 'active' : '' ?>">Allegati</a>
                <a href="?page=stats" class="<?= $page == 'stats' ? 'active' : '' ?>">Statistiche</a>
                <a href="?page=settings" class="<?= $page == 'settings' ? 'active' : '' ?>">Impostazioni</a>
                <a href="logout.php" class="btn btn-danger" id="logoutLink">Logout</a>
            </div>
        </div>

        <?php if ($bootError !== null): ?>
            <div class="alert alert-error">
                Errore durante il caricamento della dashboard: <?= htmlspecialchars($bootError) ?>
            </div>
        <?php endif; ?>
        
        <?php if ($page == 'add-mailbox'): ?>
            <div class="card">
                <?php $isEditMode = $editingMailbox !== null; ?>
                <h2><?= $isEditMode ? 'Modifica Casella Email' : 'Aggiungi Casella Email' ?></h2>
                <?php if (isset($_GET['error'])): ?>
                    <div class="alert alert-error">
                        Errore salvataggio casella: <?= htmlspecialchars((string)$_GET['error']) ?>
                    </div>
                <?php endif; ?>
                <form method="POST" action="add-mailbox.php">
                    <input type="hidden" name="action" value="<?= $isEditMode ? 'update' : 'create' ?>">
                    <?php if ($isEditMode): ?>
                        <input type="hidden" name="mailbox_id" value="<?= (int)$editingMailbox['id'] ?>">
                    <?php endif; ?>
                    <div class="form-group">
                        <label>Nome Casella</label>
                        <input type="text" name="name" value="<?= htmlspecialchars((string)($editingMailbox['name'] ?? '')) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Tipo Protocollo</label>
                        <select name="type" required>
                            <option value="imap" <?= (($editingMailbox['type'] ?? 'imap') === 'imap') ? 'selected' : '' ?>>IMAP</option>
                            <option value="pop3" <?= (($editingMailbox['type'] ?? '') === 'pop3') ? 'selected' : '' ?>>POP3</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Host</label>
                        <input type="text" name="host" value="<?= htmlspecialchars((string)($editingMailbox['host'] ?? '')) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Porta</label>
                        <input type="number" name="port" value="<?= (int)($editingMailbox['port'] ?? 993) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Username</label>
                        <input type="text" name="username" value="<?= htmlspecialchars((string)($editingMailbox['username'] ?? '')) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Password</label>
                        <input type="password" name="password" <?= $isEditMode ? '' : 'required' ?>>
                    </div>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="use_ssl" <?= !isset($editingMailbox['use_ssl']) || (int)$editingMailbox['use_ssl'] === 1 ? 'checked' : '' ?>>
                            Usa SSL/TLS
                        </label>
                    </div>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="delete_from_server" <?= isset($editingMailbox['delete_from_server']) && (int)$editingMailbox['delete_from_server'] === 1 ? 'checked' : '' ?>>
                            Dopo il download elimina le email dal server
                        </label>
                    </div>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="local_delete_only" <?= !isset($editingMailbox['local_delete_only']) || (int)$editingMailbox['local_delete_only'] === 1 ? 'checked' : '' ?>>
                            Elimina solo nel mio archivio locale
                        </label>
                    </div>
                    <?php if (!$isEditMode): ?>
                        <div class="form-group">
                            <label>
                                <input type="checkbox" name="sync_later" value="1">
                                Sincronizza dopo (via cron o script Python)
                            </label>
                        </div>
                    <?php endif; ?>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="language_filter_enabled" <?= isset($editingMailbox['language_filter_enabled']) && (int)$editingMailbox['language_filter_enabled'] === 1 ? 'checked' : '' ?>>
                            Filtro vocabolario antispam
                        </label>
                    </div>
                    <div class="form-group">
                        <label>Lingua filtro</label>
                        <select name="language_filter_locale">
                            <option value="it" <?= (($editingMailbox['language_filter_locale'] ?? 'it') === 'it') ? 'selected' : '' ?>>Italiano</option>
                            <option value="en" <?= (($editingMailbox['language_filter_locale'] ?? '') === 'en') ? 'selected' : '' ?>>Inglese</option>
                            <option value="es" <?= (($editingMailbox['language_filter_locale'] ?? '') === 'es') ? 'selected' : '' ?>>Spagnolo</option>
                            <option value="fr" <?= (($editingMailbox['language_filter_locale'] ?? '') === 'fr') ? 'selected' : '' ?>>Francese</option>
                            <option value="de" <?= (($editingMailbox['language_filter_locale'] ?? '') === 'de') ? 'selected' : '' ?>>Tedesco</option>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>Soglia minima (%)</label>
                        <input type="number" min="40" max="100" name="language_filter_threshold" value="<?= (int)($editingMailbox['language_filter_threshold'] ?? 80) ?>">
                    </div>
                    <button type="submit" class="btn"><?= $isEditMode ? 'Aggiorna' : 'Salva' ?></button>
                    <a href="index.php" class="btn btn-danger">Annulla</a>
                </form>
            </div>
            
        <?php elseif ($page == 'mailbox'): ?>
            <?php
            $mailboxId = (int)($_GET['id'] ?? ($mailboxes[0]['id'] ?? 0));
            $activeMailbox = $mailboxId > 0 ? $db->getMailboxForUser($mailboxId, $userId) : null;
            if (!$activeMailbox && !empty($mailboxes)) {
                $mailboxId = (int)$mailboxes[0]['id'];
                $activeMailbox = $db->getMailboxForUser($mailboxId, $userId);
            }
            $mailboxStorageBytes = ($activeMailbox && $mailboxId > 0) ? $db->getMailboxStorageBytesForUser($mailboxId, $userId) : 0;
            $folders = $mailboxFoldersMap[$mailboxId] ?? [];
            $folderId = (int)($_GET['folder'] ?? ($folders[0]['id'] ?? 0));
            $folderIds = array_map(fn($f) => (int)$f['id'], $folders);
            if ($folderId > 0 && !in_array($folderId, $folderIds, true)) {
                $folderId = (int)($folders[0]['id'] ?? 0);
            }
            $activeFolder = null;
            foreach ($folders as $folderRow) {
                if ((int)($folderRow['id'] ?? 0) === $folderId) {
                    $activeFolder = $folderRow;
                    break;
                }
            }
            $activeFolderName = strtolower((string)($activeFolder['name'] ?? ''));
            $activeFolderPath = strtolower((string)($activeFolder['path'] ?? ''));
            $isSpamFolderView = str_contains($activeFolderName, 'spam') || str_contains($activeFolderPath, 'spam');
            $isTrashFolderView = str_contains($activeFolderName, 'trash') || str_contains($activeFolderPath, 'trash') || str_contains($activeFolderName, 'cestino') || str_contains($activeFolderPath, 'cestino') || str_contains($activeFolderName, 'deleted') || str_contains($activeFolderPath, 'deleted');
            $canClearCurrentFolder = $folderId > 0 && ($isSpamFolderView || $isTrashFolderView);
            $searchQuery = trim((string)($_GET['q'] ?? ''));
            $messageFilter = trim((string)($_GET['filter'] ?? 'all'));
            if (!in_array($messageFilter, ['all', 'read', 'unread', 'attachments'], true)) {
                $messageFilter = 'all';
            }
            $messagesPerPage = 10;
            $messagePage = max(1, (int)($_GET['mpage'] ?? 1));
            if ($searchQuery !== '') {
                $messagesPerPage = 100000;
                $messagePage = 1;
            }
            $messagesTotal = 0;
            $messagesTotalPages = 1;
            $messages = [];
            $messageReadLookup = [];

            if ($folderId > 0) {
                $candidateMessages = $db->getMessagesForListCipher($folderId, 100000, 0);

                $candidateMessageIds = array_map(fn($m) => (int)($m['id'] ?? 0), $candidateMessages);
                $candidateReadLookup = $db->getMessageReadLookupForUser($userId, $candidateMessageIds);
                if ($messageFilter !== 'all') {
                    $candidateMessages = array_values(array_filter($candidateMessages, static function(array $item) use ($messageFilter, $candidateReadLookup): bool {
                        $itemId = (int)($item['id'] ?? 0);
                        if ($messageFilter === 'read') {
                            return !empty($candidateReadLookup[$itemId]);
                        }
                        if ($messageFilter === 'unread') {
                            return empty($candidateReadLookup[$itemId]);
                        }
                        if ($messageFilter === 'attachments') {
                            return !empty($item['has_attachments']);
                        }
                        return true;
                    }));
                }

                $messagesTotal = count($candidateMessages);
                $messagesTotalPages = max(1, (int)ceil($messagesTotal / $messagesPerPage));
                if ($messagePage > $messagesTotalPages) {
                    $messagePage = $messagesTotalPages;
                }

                if ($searchQuery !== '') {
                    $messages = $candidateMessages;
                } else {
                    $messagesOffset = ($messagePage - 1) * $messagesPerPage;
                    $messages = array_slice($candidateMessages, $messagesOffset, $messagesPerPage);
                }
                $messageReadLookup = $db->getMessageReadLookupForUser($userId, array_map(fn($m) => (int)($m['id'] ?? 0), $messages));
            }

            $messageId = (int)($_GET['message'] ?? 0);
            if ($messageId > 0) {
                $db->markMessageReadForUser($messageId, $userId);
                $messageReadLookup[$messageId] = true;
            }

            if ($messageFilter === 'unread' && $messageId > 0) {
                $messages = array_values(array_filter($messages, static fn(array $item): bool => (int)($item['id'] ?? 0) !== $messageId));
                $messagesTotal = max(0, $messagesTotal - 1);
                $messagesTotalPages = max(1, (int)ceil($messagesTotal / $messagesPerPage));
                if ($messagePage > $messagesTotalPages) {
                    $messagePage = $messagesTotalPages;
                }
            }

            $mailboxBaseParams = [
                'page' => 'mailbox',
                'id' => (int)$mailboxId,
                'folder' => (int)$folderId
            ];
            if ($searchQuery !== '') {
                $mailboxBaseParams['q'] = $searchQuery;
            }
            if ($messageFilter !== 'all') {
                $mailboxBaseParams['filter'] = $messageFilter;
            }
            if ($messagePage > 1) {
                $mailboxBaseParams['mpage'] = $messagePage;
            }

            $messageIds = array_map(fn($m) => (int)$m['id'], $messages);
            $attachmentPresenceMap = $db->getAttachmentPresenceForMessages($userId, $messageIds);
            if ($messageId > 0 && !in_array($messageId, $messageIds, true)) {
                $messageId = 0;
            }
            $message = $messageId > 0 ? $db->getMessageCipherForUser($messageId, $userId) : null;
            $attachments = $message ? $db->getAttachmentsForMessageCipherForUser($messageId, $userId) : [];
            $hasSmtp = !empty($smtpAccounts);
            $filterLabels = [
                'all' => 'Tutte',
                'read' => 'Lette',
                'unread' => 'Non lette',
                'attachments' => 'Ha allegati'
            ];
            ?>
            <?php if (isset($_GET['sent'])): ?>
                <div class="alert alert-success">Email inviata con successo.</div>
            <?php endif; ?>
            <?php if (isset($_GET['send_error'])): ?>
                <div class="alert alert-error">Errore invio: <?= htmlspecialchars((string)$_GET['send_error']) ?></div>
            <?php endif; ?>
            <?php if (isset($_GET['mailbox_success']) && (string)$_GET['mailbox_success'] === 'moved_spam'): ?>
                <div class="alert alert-success">Messaggio spostato in Spam. I prossimi messaggi dello stesso mittente verranno filtrati automaticamente.</div>
            <?php elseif (isset($_GET['mailbox_success']) && (string)$_GET['mailbox_success'] === 'moved_trash'): ?>
                <div class="alert alert-success">Messaggio spostato nel Cestino.</div>
            <?php elseif (isset($_GET['mailbox_success']) && (string)$_GET['mailbox_success'] === 'folder_cleared'): ?>
                <div class="alert alert-success">Cartella svuotata. Messaggi eliminati: <?= (int)($_GET['deleted'] ?? 0) ?>.</div>
            <?php endif; ?>
            <?php if (isset($_GET['mailbox_error']) && (string)$_GET['mailbox_error'] !== ''): ?>
                <div class="alert alert-error">Errore mailbox: <?= htmlspecialchars((string)$_GET['mailbox_error']) ?></div>
            <?php endif; ?>
            <div class="mail-workspace <?= $message ? 'has-message-selected' : 'no-message-selected' ?>">
                <div class="pane">
                    <div class="pane-header">
                        <div class="pane-title">Caselle</div>
                    </div>
                    <div class="pane-content">
                        <?php if (empty($mailboxes)): ?>
                            <p>Nessuna casella configurata.</p>
                            <a href="?page=settings#mail-settings" class="btn" style="margin-top:10px;">Configura Casella</a>
                        <?php else: ?>
                            <?php foreach ($mailboxes as $mb): ?>
                                <?php
                                $mbId = (int)$mb['id'];
                                $mbFolders = $mailboxFoldersMap[$mbId] ?? [];
                                $mbCount = array_sum(array_map(fn($f) => (int)($f['message_count'] ?? 0), $mbFolders));
                                ?>
                                <div class="mail-tree <?= ($mbId === (int)$mailboxId) ? 'active' : '' ?>">
                                    <div class="mail-tree-head">
                                        <a class="mailbox-link <?= ($mbId === (int)$mailboxId) ? 'active' : '' ?>" data-mailbox-id="<?= $mbId ?>" href="?page=mailbox&id=<?= $mbId ?>">
                                            <div class="mailbox-main">
                                                <span><?= htmlspecialchars($mb['username']) ?></span>
                                                <span class="badge badge-<?= htmlspecialchars($mb['type']) ?>"><?= strtoupper($mb['type']) ?></span>
                                            </div>
                                            <div class="mailbox-meta"><?= htmlspecialchars($mb['name']) ?> · <?= $mbCount ?> email</div>
                                        </a>
                                    </div>
                                    <div class="mail-tree-children">
                                        <?php foreach ($mbFolders as $folder): ?>
                                            <a class="folder-link <?= ($mbId === (int)$mailboxId && (int)$folderId === (int)$folder['id']) ? 'active' : '' ?>"
                                               data-folder-id="<?= (int)$folder['id'] ?>"
                                               data-mailbox-id="<?= $mbId ?>"
                                               draggable="true"
                                               href="?page=mailbox&id=<?= $mbId ?>&folder=<?= (int)$folder['id'] ?>">
                                                <?= htmlspecialchars($folder['name']) ?> (<?= (int)$folder['message_count'] ?>)
                                            </a>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                            <a href="?page=settings#mail-settings" class="btn" style="margin-top: 8px; width:100%; text-align:center;">Configurazione caselle</a>
                            <button type="button" class="btn btn-success" id="openComposeBtn" <?= $hasSmtp ? '' : 'disabled' ?> style="margin-top: 8px; width:100%; text-align:center;">Nuova</button>
                        <?php endif; ?>
                    </div>
                    <div class="sync-status" id="syncStatus"><?= Config::MAIL_SYNC_ENABLED ? 'Sincronizzazione automatica attiva' : 'Sincronizzazione disattivata temporaneamente' ?></div>
                    <div class="sync-storage">Spazio archivio casella: <?= formatSize($mailboxStorageBytes) ?></div>
                </div>

                <div class="pane">
                    <div class="pane-header">
                        <div class="pane-title">Messaggi</div>
                        <div class="message-header-meta">
                            <div class="message-quick-filters">
                                <?php foreach ($filterLabels as $filterKey => $filterLabel):
                                    $filterParams = [
                                        'page' => 'mailbox',
                                        'id' => (int)$mailboxId,
                                        'folder' => (int)$folderId
                                    ];
                                    if ($searchQuery !== '') {
                                        $filterParams['q'] = $searchQuery;
                                    }
                                    if ($filterKey !== 'all') {
                                        $filterParams['filter'] = $filterKey;
                                    }
                                ?>
                                    <a class="message-filter-pill message-filter-pill--<?= htmlspecialchars($filterKey) ?> mail-list-nav-link <?= $messageFilter === $filterKey ? 'active' : '' ?>" href="?<?= http_build_query($filterParams) ?>"><?= $filterLabel ?></a>
                                <?php endforeach; ?>
                            </div>
                            <span class="message-header-count"><?= $messagesTotal ?> email</span>
                            <?php if ($canClearCurrentFolder): ?>
                                <form method="POST" action="index.php" style="display:inline-flex;">
                                    <input type="hidden" name="mailbox_action" value="clear_special_folder">
                                    <input type="hidden" name="folder_id" value="<?= (int)$folderId ?>">
                                    <input type="hidden" name="redirect_mailbox_id" value="<?= (int)$mailboxId ?>">
                                    <input type="hidden" name="redirect_folder_id" value="<?= (int)$folderId ?>">
                                    <input type="hidden" name="redirect_query" value="<?= htmlspecialchars($searchQuery, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_filter" value="<?= htmlspecialchars($messageFilter, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_mpage" value="<?= (int)$messagePage ?>">
                                    <button type="submit" class="btn btn-danger" onclick="return confirm('Svuotare definitivamente questa cartella?');">Svuota cartella</button>
                                </form>
                            <?php endif; ?>
                        </div>
                    </div>
                    <div class="pane-content">
                        <form id="messageSearchForm" class="message-search-form" method="GET" action="index.php">
                            <input type="hidden" name="page" value="mailbox">
                            <input type="hidden" name="id" value="<?= (int)$mailboxId ?>">
                            <input type="hidden" name="folder" value="<?= (int)$folderId ?>">
                            <input type="hidden" name="filter" value="<?= htmlspecialchars($messageFilter, ENT_QUOTES) ?>">
                            <input type="search" name="q" class="message-search-input" value="<?= htmlspecialchars($searchQuery) ?>" placeholder="Cerca per oggetto o mittente">
                            <button type="submit" class="btn">Cerca</button>
                            <?php if ($searchQuery !== ''): ?>
                                <a class="btn btn-danger mail-list-nav-link" href="?<?= http_build_query([
                                    'page' => 'mailbox',
                                    'id' => (int)$mailboxId,
                                    'folder' => (int)$folderId,
                                    'filter' => $messageFilter
                                ]) ?>">Reset</a>
                            <?php endif; ?>
                        </form>
                        <div class="message-search-meta">
                            Pagina <?= $messagePage ?> di <?= $messagesTotalPages ?>
                            <?php if ($searchQuery !== ''): ?>
                                · ricerca: "<?= htmlspecialchars($searchQuery) ?>"
                            <?php endif; ?>
                            <?php if ($messageFilter !== 'all'): ?>
                                · filtro: <?= htmlspecialchars($filterLabels[$messageFilter] ?? $messageFilter) ?>
                            <?php endif; ?>
                        </div>
                        <?php if (empty($messages)): ?>
                            <p>Nessun messaggio presente.</p>
                        <?php else: ?>
                            <?php foreach ($messages as $messageItem): ?>
                                <?php
                                $messageLinkParams = $mailboxBaseParams;
                                $messageLinkParams['message'] = (int)$messageItem['id'];
                                $itemMessageId = (int)$messageItem['id'];
                                $hasAttachments = !empty($messageItem['has_attachments']) || !empty($attachmentPresenceMap[$itemMessageId]);
                                $isRead = !empty($messageReadLookup[$itemMessageId]);
                                ?>
                                <a class="mail-list-item <?= ((int)$messageId === (int)$messageItem['id']) ? 'active' : '' ?> <?= $isRead ? 'read' : 'unread' ?>"
                                   href="?<?= http_build_query($messageLinkParams) ?>">
                                    <div class="mail-item-subject mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($messageItem['subject'] ?? ''), ENT_QUOTES) ?>">Senza oggetto</div>
                                    <div class="mail-item-from mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($messageItem['sender_email'] ?? ''), ENT_QUOTES) ?>"></div>
                                    <div class="mail-item-date">
                                        <?= date('d/m/Y H:i', strtotime($messageItem['sent_date'])) ?>
                                        <?= $hasAttachments ? ' · 📎' : '' ?>
                                    </div>
                                </a>
                            <?php endforeach; ?>
                            <?php if ($messagesTotalPages > 1): ?>
                                <?php
                                $fromItem = $messagesTotal > 0 ? (($messagePage - 1) * $messagesPerPage) + 1 : 0;
                                $toItem = min($messagesTotal, $messagePage * $messagesPerPage);
                                ?>
                                <div class="mail-pagination">
                                    <div class="mail-pagination-info">
                                        <?= $fromItem ?>-<?= $toItem ?> di <?= $messagesTotal ?>
                                    </div>
                                    <div class="mail-pagination-actions">
                                        <?php if ($messagePage > 1): ?>
                                            <a class="btn mail-list-nav-link" href="?<?= http_build_query(array_merge($mailboxBaseParams, ['mpage' => $messagePage - 1])) ?>">← Prec</a>
                                        <?php endif; ?>
                                        <?php if ($messagePage < $messagesTotalPages): ?>
                                            <a class="btn mail-list-nav-link" href="?<?= http_build_query(array_merge($mailboxBaseParams, ['mpage' => $messagePage + 1])) ?>">Succ →</a>
                                        <?php endif; ?>
                                    </div>
                                </div>
                            <?php endif; ?>
                        <?php endif; ?>
                    </div>
                </div>

                <div class="pane pane-read">
                    <div class="pane-header">
                        <div class="pane-title">Lettura</div>
                        <?php if ($message): ?>
                            <div class="mail-toolbar">
                                <button type="button" class="btn" id="replyBtn" <?= $hasSmtp ? '' : 'disabled' ?>>Rispondi</button>
                                <button type="button" class="btn" id="replyAllBtn" <?= $hasSmtp ? '' : 'disabled' ?>>Rispondi a tutti</button>
                                <button type="button" class="btn" id="forwardBtn" <?= $hasSmtp ? '' : 'disabled' ?>>Inoltra</button>
                                <form method="POST" action="index.php" style="display:inline-block; margin:0;">
                                    <input type="hidden" name="mailbox_action" value="move_to_spam">
                                    <input type="hidden" name="message_id" value="<?= (int)$message['id'] ?>">
                                    <input type="hidden" name="redirect_mailbox_id" value="<?= (int)$mailboxId ?>">
                                    <input type="hidden" name="redirect_folder_id" value="<?= (int)$folderId ?>">
                                    <input type="hidden" name="redirect_query" value="<?= htmlspecialchars($searchQuery, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_filter" value="<?= htmlspecialchars($messageFilter, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_mpage" value="<?= (int)$messagePage ?>">
                                    <button type="submit" class="btn" onclick="return confirm('Spostare il messaggio in Spam?');">Spam</button>
                                </form>
                                <form method="POST" action="index.php" style="display:inline-block; margin:0;">
                                    <input type="hidden" name="mailbox_action" value="move_to_trash">
                                    <input type="hidden" name="message_id" value="<?= (int)$message['id'] ?>">
                                    <input type="hidden" name="redirect_mailbox_id" value="<?= (int)$mailboxId ?>">
                                    <input type="hidden" name="redirect_folder_id" value="<?= (int)$folderId ?>">
                                    <input type="hidden" name="redirect_query" value="<?= htmlspecialchars($searchQuery, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_filter" value="<?= htmlspecialchars($messageFilter, ENT_QUOTES) ?>">
                                    <input type="hidden" name="redirect_mpage" value="<?= (int)$messagePage ?>">
                                    <button type="submit" class="btn">Cestino</button>
                                </form>
                                <button type="button" class="btn btn-danger" id="deleteBtn">Elimina</button>
                                <a href="?page=message&id=<?= (int)$message['id'] ?>" class="btn btn-success">Apri pagina</a>
                            </div>
                        <?php endif; ?>
                    </div>
                    <div class="reading-loader">
                        <div class="reading-loader-pill">
                            <span class="reading-loader-dot"></span>
                            <span class="reading-loader-dot"></span>
                            <span class="reading-loader-dot"></span>
                            <span>Aggiornamento lettura</span>
                        </div>
                    </div>
                    <div class="pane-content">
                        <?php if (!$message): ?>
                            <p style="padding:12px;">Seleziona un messaggio per visualizzarlo.</p>
                        <?php else: ?>
                            <div id="messageMetaData"
                                 data-message-id="<?= (int)$message['id'] ?>"
                                 data-sender-email-enc="<?= htmlspecialchars((string)$message['sender_email'], ENT_QUOTES) ?>"
                                 data-recipient-enc="<?= htmlspecialchars((string)$message['recipient'], ENT_QUOTES) ?>"
                                 data-cc-enc="<?= htmlspecialchars((string)$message['cc'], ENT_QUOTES) ?>"
                                 data-subject-enc="<?= htmlspecialchars((string)$message['subject'], ENT_QUOTES) ?>"
                                 data-sent-date="<?= htmlspecialchars((string)$message['sent_date'], ENT_QUOTES) ?>"></div>
                            <div class="mail-read-content">
                                <h2 class="mail-read-title mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['subject'] ?? ''), ENT_QUOTES) ?>">Senza oggetto</h2>
                                <div class="mail-view-meta">
                                    <div><strong>Da:</strong> <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['sender'] ?? ''), ENT_QUOTES) ?>"></span> &lt;<span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['sender_email'] ?? ''), ENT_QUOTES) ?>"></span>&gt;</div>
                                    <div><strong>A:</strong> <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['recipient'] ?? ''), ENT_QUOTES) ?>"></span></div>
                                    <div class="mail-view-cc-row" style="display:none;"><strong>CC:</strong> <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['cc'] ?? ''), ENT_QUOTES) ?>"></span></div>
                                    <div><strong>Data:</strong> <?= date('d/m/Y H:i:s', strtotime($message['sent_date'])) ?></div>
                                </div>
                                <div class="mail-body mail-body-plain mail-dec-body" data-enc-plain="<?= htmlspecialchars((string)($message['body_plain'] ?? ''), ENT_QUOTES) ?>" data-enc-html="<?= htmlspecialchars((string)($message['body_html'] ?? ''), ENT_QUOTES) ?>"></div>
                                <?php if (!empty($attachments)): ?>
                                    <div class="attachments-box">
                                        <div style="margin-bottom:8px; font-weight:600;">Allegati (<?= count($attachments) ?>)</div>
                                        <?php foreach ($attachments as $att): ?>
                                            <div class="attachment-row">
                                                <div>📎 <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($att['filename'] ?? ''), ENT_QUOTES) ?>"></span> (<?= formatSize((int)$att['size']) ?>)</div>
                                                <a href="download.php?id=<?= (int)$att['id'] ?>" class="btn btn-success attachment-client-download" data-attachment-id="<?= (int)$att['id'] ?>">Scarica</a>
                                            </div>
                                        <?php endforeach; ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                        <?php endif; ?>
                    </div>
                </div>
            </div>

            <div class="compose-modal" id="composeModal">
                <div class="compose-dialog">
                    <div class="compose-head">
                        <strong id="composeTitle">Nuovo messaggio</strong>
                        <button type="button" class="btn btn-danger" id="closeComposeBtn">Chiudi</button>
                    </div>
                    <div class="compose-body">
                        <form method="POST" action="send-email.php" id="composeForm">
                            <input type="hidden" name="redirect" value="index.php?page=mailbox&id=<?= (int)$mailboxId ?>&folder=<?= (int)$folderId ?>&message=<?= (int)$messageId ?>">
                            <div class="form-group">
                                <label>Metodo invio</label>
                                <select name="smtp_id">
                                    <option value="0" <?= $hasSmtp ? '' : 'selected' ?>>mail() interna (fallback)</option>
                                    <?php foreach ($smtpAccounts as $smtp): ?>
                                        <option value="<?= (int)$smtp['id'] ?>">
                                            SMTP · <?= htmlspecialchars($smtp['name']) ?> (<?= htmlspecialchars($smtp['from_email']) ?>)
                                        </option>
                                    <?php endforeach; ?>
                                </select>
                            </div>
                            <div class="form-group">
                                <label>A</label>
                                <input type="text" name="to" id="composeTo" required>
                            </div>
                            <div class="form-group">
                                <label>CC</label>
                                <input type="text" name="cc" id="composeCc">
                            </div>
                            <div class="form-group">
                                <label>BCC</label>
                                <input type="text" name="bcc" id="composeBcc">
                            </div>
                            <div class="form-group">
                                <label>Oggetto</label>
                                <input type="text" name="subject" id="composeSubject" required>
                            </div>
                            <div class="form-group">
                                <label>Messaggio</label>
                                <textarea name="body" id="composeBody" rows="12" required></textarea>
                            </div>
                            <button type="submit" class="btn btn-success">Invia</button>
                        </form>
                    </div>
                </div>
            </div>
            
        <?php elseif ($page == 'message'): ?>
            <?php
            $messageId = (int)($_GET['id'] ?? 0);
            $message = $db->getMessageCipherForUser($messageId, $userId);
            $attachments = $message ? $db->getAttachmentsForMessageCipherForUser($messageId, $userId) : [];
            ?>
            <div class="card">
                <a href="javascript:history.back()" class="btn">← Torna</a>
                <?php if ($message): ?>
                    <h2 class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['subject'] ?? ''), ENT_QUOTES) ?>">Senza oggetto</h2>
                    <p><strong>Da:</strong> <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['sender'] ?? ''), ENT_QUOTES) ?>"></span> &lt;<span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['sender_email'] ?? ''), ENT_QUOTES) ?>"></span>&gt;</p>
                    <p><strong>A:</strong> <span class="mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($message['recipient'] ?? ''), ENT_QUOTES) ?>"></span></p>
                    <p><strong>Data:</strong> <?= date('d/m/Y H:i:s', strtotime($message['sent_date'])) ?></p>
                    <?php if (!empty($attachments)): ?>
                        <p>📎 <strong>Allegati:</strong> <?= count($attachments) ?> file allegati</p>
                    <?php endif; ?>
                    <hr style="margin: 20px 0;">

                    <div class="mail-body mail-body-plain mail-dec-body" data-enc-plain="<?= htmlspecialchars((string)($message['body_plain'] ?? ''), ENT_QUOTES) ?>" data-enc-html="<?= htmlspecialchars((string)($message['body_html'] ?? ''), ENT_QUOTES) ?>"></div>

                    <?php if (!empty($attachments)): ?>
                        <div class="attachments-box">
                            <h3>📎 Allegati (<?= count($attachments) ?>)</h3>
                            <?php foreach ($attachments as $att): ?>
                                <div class="attachment-item">
                                    <div class="attachment-info">
                                        <span class="attachment-icon">📎</span>
                                        <span class="attachment-name mail-dec-field" data-enc-value="<?= htmlspecialchars((string)($att['filename'] ?? ''), ENT_QUOTES) ?>"></span>
                                        <span class="attachment-size">(<?= formatSize((int)$att['size']) ?>)</span>
                                    </div>
                                    <div class="attachment-actions">
                                        <a href="download.php?id=<?= $att['id'] ?>&inline=1" class="btn attachment-client-download" data-attachment-id="<?= (int)$att['id'] ?>" data-inline="1">Apri</a>
                                        <a href="download.php?id=<?= $att['id'] ?>" class="btn btn-success attachment-client-download" data-attachment-id="<?= (int)$att['id'] ?>">Scarica</a>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    <?php endif; ?>
                <?php else: ?>
                    <p>Messaggio non trovato.</p>
                <?php endif; ?>
            </div>
            
        <?php elseif ($page == 'search'): ?>
            <?php $searchMessagesCipher = $db->getSearchMessagesCipherForUser($userId, 100000); ?>
            <div class="card">
                <h2>Cerca Messaggi</h2>
                <form method="GET" action="index.php">
                    <input type="hidden" name="page" value="search">
                    <div class="search-box">
                        <input type="text" name="q" placeholder="Cerca per oggetto, mittente..." 
                               value="<?= htmlspecialchars($_GET['q'] ?? '') ?>">
                        <button type="submit" class="btn">Cerca</button>
                    </div>
                </form>
                
                <h3 id="searchResultsTitle">0 risultati trovati</h3>
                <div id="searchResultsEmpty">Nessun risultato trovato.</div>
                <div id="searchResultsList"></div>
            </div>

        <?php elseif ($page == 'compose'): ?>
            <div class="card">
                <h2>Invia Email</h2>
                <?php if (isset($_GET['sent'])): ?>
                    <div class="alert alert-success">Email inviata con successo.</div>
                <?php endif; ?>
                <?php if (isset($_GET['send_error'])): ?>
                    <div class="alert alert-error">Errore invio: <?= htmlspecialchars((string)$_GET['send_error']) ?></div>
                <?php endif; ?>
                
                <?php if (empty($smtpAccounts)): ?>
                    <div class="alert">Nessun account SMTP configurato: verrà usata la funzione mail() interna di PHP.</div>
                <?php endif; ?>
                <form method="POST" action="send-email.php">
                    <div class="form-group">
                        <label>Metodo invio</label>
                        <select name="smtp_id">
                            <option value="0" <?= empty($smtpAccounts) ? 'selected' : '' ?>>mail() interna (fallback)</option>
                            <?php foreach ($smtpAccounts as $smtp): ?>
                                <option value="<?= $smtp['id'] ?>">
                                    SMTP · <?= htmlspecialchars($smtp['name']) ?> (<?= htmlspecialchars($smtp['from_email']) ?>)
                                </option>
                            <?php endforeach; ?>
                        </select>
                    </div>
                    <div class="form-group">
                        <label>A</label>
                        <input type="text" name="to" required placeholder="destinatario@example.com">
                    </div>
                    <div class="form-group">
                        <label>CC</label>
                        <input type="text" name="cc" placeholder="cc1@example.com, cc2@example.com">
                    </div>
                    <div class="form-group">
                        <label>BCC</label>
                        <input type="text" name="bcc" placeholder="bcc1@example.com, bcc2@example.com">
                    </div>
                    <div class="form-group">
                        <label>Oggetto</label>
                        <input type="text" name="subject" required>
                    </div>
                    <div class="form-group">
                        <label>Messaggio</label>
                        <textarea name="body" rows="10" required></textarea>
                    </div>
                    <button type="submit" class="btn btn-success">Invia</button>
                </form>
            </div>

        <?php elseif ($page == 'attachments'): ?>
            <?php
            $attachmentQuery = trim((string)($_GET['q'] ?? ''));
            $attachmentSort = (string)($_GET['sort'] ?? 'date');
            $attachmentOrder = strtolower((string)($_GET['order'] ?? 'desc')) === 'asc' ? 'asc' : 'desc';
            $attachmentsPerPage = 50;
            $attachmentPage = max(1, (int)($_GET['apage'] ?? 1));
            if ($attachmentQuery !== '') {
                $attachmentsPerPage = 100000;
                $attachmentPage = 1;
            }
            $forwardAttachmentId = (int)($_GET['forward_attachment'] ?? 0);
            $allAttachmentsExplorer = $db->listAttachmentsCipherForUser($userId, $attachmentSort, $attachmentOrder);
            $attachmentsTotal = count($allAttachmentsExplorer);
            $attachmentsTotalPages = max(1, (int)ceil($attachmentsTotal / $attachmentsPerPage));
            if ($attachmentPage > $attachmentsTotalPages) {
                $attachmentPage = $attachmentsTotalPages;
            }
            $attachmentsOffset = ($attachmentPage - 1) * $attachmentsPerPage;
            $attachmentsExplorer = array_slice($allAttachmentsExplorer, $attachmentsOffset, $attachmentsPerPage);
            $forwardAttachment = $forwardAttachmentId > 0 ? $db->getAttachmentCipherForUser($forwardAttachmentId, $userId) : null;
            if (!$forwardAttachment) {
                $forwardAttachmentId = 0;
            }
            $hasSmtp = !empty($smtpAccounts);
            $attachmentsBaseParams = ['page' => 'attachments'];
            if ($attachmentQuery !== '') {
                $attachmentsBaseParams['q'] = $attachmentQuery;
            }
            $attachmentsBaseParams['sort'] = $attachmentSort;
            $attachmentsBaseParams['order'] = $attachmentOrder;
            if ($attachmentPage > 1) {
                $attachmentsBaseParams['apage'] = $attachmentPage;
            }
            ?>
            <?php if (isset($_GET['att_deleted'])): ?>
                <div class="alert alert-success">Allegato eliminato correttamente.</div>
            <?php endif; ?>
            <?php if (isset($_GET['att_error'])): ?>
                <div class="alert alert-error">Errore allegato: <?= htmlspecialchars((string)$_GET['att_error']) ?></div>
            <?php endif; ?>
            <?php if (isset($_GET['sent'])): ?>
                <div class="alert alert-success">Email inviata con successo.</div>
            <?php endif; ?>
            <?php if (isset($_GET['send_error'])): ?>
                <div class="alert alert-error">Errore invio: <?= htmlspecialchars((string)$_GET['send_error']) ?></div>
            <?php endif; ?>
            <div class="card">
                <h2>Explorer Allegati</h2>
                <form method="GET" action="index.php" class="search-box">
                    <input type="hidden" name="page" value="attachments">
                    <input type="hidden" name="sort" value="<?= htmlspecialchars($attachmentSort) ?>">
                    <input type="hidden" name="order" value="<?= htmlspecialchars($attachmentOrder) ?>">
                    <input type="search" name="q" placeholder="Cerca per file, mittente, oggetto, cartella..." value="<?= htmlspecialchars($attachmentQuery) ?>">
                    <button type="submit" class="btn">Cerca</button>
                    <?php if ($attachmentQuery !== ''): ?>
                        <a class="btn btn-danger" href="?<?= http_build_query(['page' => 'attachments', 'sort' => $attachmentSort, 'order' => $attachmentOrder]) ?>">Reset</a>
                    <?php endif; ?>
                </form>
                <p style="font-size:13px; color:#4b5563; margin-bottom:14px;">
                    Totale allegati: <?= $attachmentsTotal ?>
                    · Pagina <?= $attachmentPage ?> di <?= $attachmentsTotalPages ?>
                    · <?= $attachmentsPerPage ?> per pagina
                </p>
                <?php if (empty($attachmentsExplorer)): ?>
                    <p>Nessun allegato trovato con i filtri attuali.</p>
                <?php else: ?>
                    <?php
                    $sortLink = static function(string $column, string $label) use ($attachmentSort, $attachmentOrder, $attachmentQuery): string {
                        $nextOrder = ($attachmentSort === $column && $attachmentOrder === 'asc') ? 'desc' : 'asc';
                        $params = [
                            'page' => 'attachments',
                            'sort' => $column,
                            'order' => $nextOrder
                        ];
                        if ($attachmentQuery !== '') {
                            $params['q'] = $attachmentQuery;
                        }
                        $arrow = '';
                        if ($attachmentSort === $column) {
                            $arrow = $attachmentOrder === 'asc' ? ' ↑' : ' ↓';
                        }
                        return '<a href="?' . htmlspecialchars(http_build_query($params)) . '" style="text-decoration:none; color:inherit;">' . htmlspecialchars($label . $arrow) . '</a>';
                    };
                    $attachmentsPaginationBaseParams = [
                        'page' => 'attachments',
                        'sort' => $attachmentSort,
                        'order' => $attachmentOrder
                    ];
                    if ($attachmentQuery !== '') {
                        $attachmentsPaginationBaseParams['q'] = $attachmentQuery;
                    }
                    $renderAttachmentsPager = static function(int $currentPage, int $totalPages, array $baseParams): string {
                        if ($totalPages <= 1) {
                            return '';
                        }

                        $startPage = max(1, $currentPage - 2);
                        $endPage = min($totalPages, $currentPage + 2);
                        if ($endPage - $startPage < 4) {
                            if ($startPage === 1) {
                                $endPage = min($totalPages, $startPage + 4);
                            } elseif ($endPage === $totalPages) {
                                $startPage = max(1, $endPage - 4);
                            }
                        }

                        ob_start();
                        ?>
                        <div style="display:flex; gap:8px; align-items:center; margin:10px 0; flex-wrap:wrap;">
                            <?php if ($currentPage > 1): ?>
                                <?php $prevParams = $baseParams; $prevParams['apage'] = $currentPage - 1; ?>
                                <a class="btn" href="?<?= http_build_query($prevParams) ?>">← Precedente</a>
                            <?php endif; ?>

                            <?php if ($startPage > 1): ?>
                                <?php $firstParams = $baseParams; $firstParams['apage'] = 1; ?>
                                <a class="btn" href="?<?= http_build_query($firstParams) ?>">1</a>
                                <?php if ($startPage > 2): ?>
                                    <span style="padding:0 4px; color:#6b7280;">...</span>
                                <?php endif; ?>
                            <?php endif; ?>

                            <?php for ($p = $startPage; $p <= $endPage; $p++): ?>
                                <?php $pageParams = $baseParams; $pageParams['apage'] = $p; ?>
                                <?php if ($p === $currentPage): ?>
                                    <span class="btn btn-success" style="cursor:default;"><?= $p ?></span>
                                <?php else: ?>
                                    <a class="btn" href="?<?= http_build_query($pageParams) ?>"><?= $p ?></a>
                                <?php endif; ?>
                            <?php endfor; ?>

                            <?php if ($endPage < $totalPages): ?>
                                <?php if ($endPage < $totalPages - 1): ?>
                                    <span style="padding:0 4px; color:#6b7280;">...</span>
                                <?php endif; ?>
                                <?php $lastParams = $baseParams; $lastParams['apage'] = $totalPages; ?>
                                <a class="btn" href="?<?= http_build_query($lastParams) ?>"><?= $totalPages ?></a>
                            <?php endif; ?>

                            <?php if ($currentPage < $totalPages): ?>
                                <?php $nextParams = $baseParams; $nextParams['apage'] = $currentPage + 1; ?>
                                <a class="btn" href="?<?= http_build_query($nextParams) ?>">Successiva →</a>
                            <?php endif; ?>
                        </div>
                        <?php
                        return (string)ob_get_clean();
                    };
                    ?>
                    <?php if ($attachmentsTotalPages > 1): ?>
                        <?= $renderAttachmentsPager($attachmentPage, $attachmentsTotalPages, $attachmentsPaginationBaseParams) ?>
                    <?php endif; ?>
                    <div class="attachments-table-wrap">
                        <table class="attachments-table">
                            <thead>
                                <tr>
                                    <th><?= $sortLink('filename', 'Nome file') ?></th>
                                    <th>Tipo</th>
                                    <th><?= $sortLink('size', 'Dimensione') ?></th>
                                    <th><?= $sortLink('sender', 'Mittente') ?></th>
                                    <th>Oggetto</th>
                                    <th>Casella/Cartella</th>
                                    <th><?= $sortLink('date', 'Data email') ?></th>
                                    <th>Azioni</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($attachmentsExplorer as $attachmentItem): ?>
                                    <?php
                                    $mimeType = (string)($attachmentItem['mime_type'] ?? '');
                                    $isPdf = str_contains(strtolower($mimeType), 'pdf');
                                    $isZip = str_contains(strtolower($mimeType), 'zip');
                                    $rowParams = $attachmentsBaseParams;
                                    $rowParams['forward_attachment'] = (int)$attachmentItem['id'];
                                    ?>
                                    <tr class="attachment-row"
                                        data-filename-enc="<?= htmlspecialchars((string)$attachmentItem['filename'], ENT_QUOTES) ?>"
                                        data-sender-enc="<?= htmlspecialchars((string)$attachmentItem['sender'], ENT_QUOTES) ?>"
                                        data-sender-email-enc="<?= htmlspecialchars((string)$attachmentItem['sender_email'], ENT_QUOTES) ?>"
                                        data-subject-enc="<?= htmlspecialchars((string)$attachmentItem['subject'], ENT_QUOTES) ?>">
                                        <td class="att-dec-filename"></td>
                                        <td><?= htmlspecialchars($mimeType !== '' ? $mimeType : 'n/d') ?></td>
                                        <td><?= formatSize((int)$attachmentItem['size']) ?></td>
                                        <td><span class="att-dec-sender"></span> &lt;<span class="att-dec-sender-email"></span>&gt;</td>
                                        <td class="att-dec-subject"></td>
                                        <td><?= htmlspecialchars((string)$attachmentItem['mailbox_name']) ?> / <?= htmlspecialchars((string)$attachmentItem['folder_name']) ?></td>
                                        <td><?= date('d/m/Y H:i', strtotime((string)$attachmentItem['sent_date'])) ?></td>
                                        <td class="attachments-actions">
                                            <?php if ($isPdf): ?>
                                                <a class="btn btn-success attachment-client-download" href="#" data-attachment-id="<?= (int)$attachmentItem['id'] ?>" data-inline="1">Apri PDF</a>
                                            <?php elseif ($isZip): ?>
                                                <a class="btn btn-success attachment-client-download" href="#" data-attachment-id="<?= (int)$attachmentItem['id'] ?>" data-inline="1">Apri ZIP</a>
                                            <?php else: ?>
                                                <a class="btn btn-success attachment-client-download" href="#" data-attachment-id="<?= (int)$attachmentItem['id'] ?>" data-inline="1">Anteprima</a>
                                            <?php endif; ?>
                                            <a class="btn" href="?<?= http_build_query($rowParams) ?>#forward-pane">Inoltra</a>
                                            <a class="btn attachment-client-download" href="#" data-attachment-id="<?= (int)$attachmentItem['id'] ?>" data-inline="0">Scarica</a>
                                            <form method="POST" action="delete-attachment.php" style="display:inline-block; margin:0;">
                                                <input type="hidden" name="attachment_id" value="<?= (int)$attachmentItem['id'] ?>">
                                                <input type="hidden" name="redirect" value="index.php?<?= htmlspecialchars(http_build_query($attachmentsBaseParams)) ?>">
                                                <button type="submit" class="btn btn-danger" onclick="return confirm('Eliminare questo allegato?')">Elimina</button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                    <?php if ($attachmentsTotalPages > 1): ?>
                        <?= $renderAttachmentsPager($attachmentPage, $attachmentsTotalPages, $attachmentsPaginationBaseParams) ?>
                    <?php endif; ?>
                <?php endif; ?>
            </div>

            <?php if ($forwardAttachmentId > 0): ?>
                <div class="card" id="forward-pane">
                    <h2>Inoltro rapido allegato</h2>
                    <form method="POST" action="send-email.php">
                        <input type="hidden" name="redirect" value="index.php?<?= htmlspecialchars(http_build_query(array_merge($attachmentsBaseParams, ['forward_attachment' => $forwardAttachmentId]))) ?>#forward-pane">
                        <input type="hidden" name="attachment_ids[]" value="<?= (int)$forwardAttachmentId ?>">
                        <div class="form-group">
                            <label>File selezionato</label>
                            <input type="text" id="forwardAttachmentName" data-enc-value="<?= htmlspecialchars((string)$forwardAttachment['filename'], ENT_QUOTES) ?>" value="" readonly>
                        </div>
                        <div class="form-group">
                            <label>Metodo invio</label>
                            <select name="smtp_id">
                                <option value="0" <?= $hasSmtp ? '' : 'selected' ?>>mail() interna (fallback)</option>
                                <?php foreach ($smtpAccounts as $smtp): ?>
                                    <option value="<?= (int)$smtp['id'] ?>">
                                        SMTP · <?= htmlspecialchars($smtp['name']) ?> (<?= htmlspecialchars($smtp['from_email']) ?>)
                                    </option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>A</label>
                            <input type="text" name="to" required placeholder="destinatario@example.com">
                        </div>
                        <div class="form-group">
                            <label>CC</label>
                            <input type="text" name="cc" placeholder="cc1@example.com, cc2@example.com">
                        </div>
                        <div class="form-group">
                            <label>BCC</label>
                            <input type="text" name="bcc" placeholder="bcc1@example.com, bcc2@example.com">
                        </div>
                        <div class="form-group">
                            <label>Oggetto</label>
                            <input type="text" name="subject" required value="Fwd: allegato">
                        </div>
                        <div class="form-group">
                            <label>Messaggio</label>
                            <textarea name="body" rows="8" required>Inoltro allegato.</textarea>
                        </div>
                        <button type="submit" class="btn btn-success">Invia inoltro</button>
                    </form>
                </div>
            <?php endif; ?>

        <?php elseif ($page == 'stats'): ?>
            <?php if (isset($_GET['stats_success'])): ?>
                <div class="alert alert-success">
                    <?php if ((string)$_GET['stats_success'] === 'moved'): ?>
                        Messaggi spostati in Spam: <?= (int)($_GET['moved'] ?? 0) ?>.
                    <?php elseif ((string)$_GET['stats_success'] === 'deleted'): ?>
                        Messaggi eliminati definitivamente: <?= (int)($_GET['deleted'] ?? 0) ?>.
                    <?php elseif ((string)$_GET['stats_success'] === 'blocked'): ?>
                        Mittente bloccato correttamente.
                    <?php elseif ((string)$_GET['stats_success'] === 'unblocked'): ?>
                        Mittente sbloccato correttamente.
                    <?php else: ?>
                        Operazione completata.
                    <?php endif; ?>
                </div>
            <?php endif; ?>
            <?php if (isset($_GET['stats_error'])): ?>
                <div class="alert alert-error">Errore operazione: <?= htmlspecialchars((string)$_GET['stats_error']) ?></div>
            <?php endif; ?>

            <div class="card">
                <h2>Panoramica traffico</h2>
                <p style="margin-top:8px;" id="statsOverviewText">
                    Caricamento statistiche in corso...
                </p>
                <div id="statsProgressText" style="margin-top:8px; font-size:13px; color:#4b5563;"></div>
            </div>

            <div class="card">
                <h2>Mittenti più attivi</h2>
                <table style="margin-top:12px;">
                    <thead>
                        <tr>
                            <th>Mittente</th>
                            <th>Email</th>
                            <th>Messaggi</th>
                            <th>Moderazione rapida</th>
                        </tr>
                    </thead>
                    <tbody id="statsSendersBody">
                        <tr><td colspan="4">Caricamento dati mittenti...</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="card">
                <h2>Fasce orarie di picco</h2>
                <table style="margin-top:12px;">
                    <thead>
                        <tr>
                            <th>Ora</th>
                            <th>Messaggi</th>
                            <th>Volume</th>
                        </tr>
                    </thead>
                    <tbody id="statsHourlyBody">
                        <tr><td colspan="3">Caricamento fasce orarie...</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="card">
                <h2>Analisi allegati per mittente</h2>
                <table style="margin-top:12px;">
                    <thead>
                        <tr>
                            <th>Mittente</th>
                            <th>Email</th>
                            <th>Numero allegati</th>
                            <th>Peso totale</th>
                        </tr>
                    </thead>
                    <tbody id="statsAttachmentsBody">
                        <tr><td colspan="4">Caricamento analisi allegati...</td></tr>
                    </tbody>
                </table>
            </div>

            <div class="card">
                <h2>Gestione blacklist</h2>
                <table style="margin-top:12px;">
                    <thead>
                        <tr>
                            <th>Email bloccata</th>
                            <th>Data blocco</th>
                            <th>Azione</th>
                        </tr>
                    </thead>
                    <tbody id="statsBlacklistBody">
                        <tr><td colspan="3">Caricamento blacklist...</td></tr>
                    </tbody>
                </table>
            </div>

            <script>
                // Aspetta la fine della pagina: le funzioni delle chiavi sono definite piu' in basso.
                document.addEventListener('DOMContentLoaded', function () {
                    const overviewEl = document.getElementById('statsOverviewText');
                    const progressEl = document.getElementById('statsProgressText');
                    const sendersBody = document.getElementById('statsSendersBody');
                    const hourlyBody = document.getElementById('statsHourlyBody');
                    const attachmentsBody = document.getElementById('statsAttachmentsBody');
                    const blacklistBody = document.getElementById('statsBlacklistBody');
                    if (!overviewEl || !progressEl || !sendersBody || !hourlyBody || !attachmentsBody || !blacklistBody) {
                        return;
                    }
                    const serverClientSecretKeyB64 = <?= json_encode($clientCryptoKeyB64, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
                    const clientSecretKeyB64 = getBlindPrivateKeyB64() || serverClientSecretKeyB64;
                    let keyBytes = null;

                    function base64ToBytes(base64) {
                        const binary = atob(base64);
                        const output = new Uint8Array(binary.length);
                        for (let i = 0; i < binary.length; i += 1) {
                            output[i] = binary.charCodeAt(i);
                        }
                        return output;
                    }

                    function decryptSecretboxTextB64(encryptedBase64) {
                        const raw = String(encryptedBase64 || '');
                        if (!window.nacl || !keyBytes || raw === '') {
                            return '';
                        }
                        if (raw.startsWith('box1:')) {
                            const envelope = base64ToBytes(raw.slice(5));
                            if (envelope.length <= 56) {
                                return '';
                            }
                            const ephemeralPublicKey = envelope.slice(0, 32);
                            const nonce = envelope.slice(32, 56);
                            const cipher = envelope.slice(56);
                            const plain = window.nacl.box.open(cipher, nonce, ephemeralPublicKey, keyBytes);
                            if (!plain) {
                                return '';
                            }
                            return new TextDecoder().decode(plain);
                        }
                        const payload = base64ToBytes(raw);
                        if (payload.length <= 24) {
                            return '';
                        }
                        const nonce = payload.slice(0, 24);
                        const cipher = payload.slice(24);
                        const plain = window.nacl.secretbox.open(cipher, nonce, keyBytes);
                        if (!plain) {
                            return '';
                        }
                        return new TextDecoder().decode(plain);
                    }

                    async function ensureNaclReady() {
                        if (window.nacl && typeof window.nacl.secretbox?.open === 'function') {
                            return;
                        }
                        throw new Error('Libreria crittografica locale non disponibile');
                    }

                    const senderMap = new Map();
                    const attachmentSenderMap = new Map();
                    const hourly = Array.from({ length: 24 }, () => 0);
                    const blacklistLookup = new Set();
                    let blacklistRows = [];
                    let totals = {
                        messages_total: 0,
                        attachments_total: 0,
                        attachments_size_total: 0
                    };

                    function escapeHtml(value) {
                        return String(value || '')
                            .replaceAll('&', '&amp;')
                            .replaceAll('<', '&lt;')
                            .replaceAll('>', '&gt;')
                            .replaceAll('"', '&quot;')
                            .replaceAll("'", '&#039;');
                    }

                    function normalizeEmail(value) {
                        const lower = String(value || '').trim().toLowerCase();
                        const match = lower.match(/<([^>]+)>/);
                        const candidate = (match && match[1] ? match[1] : lower).trim().replace(/^["']+|["']+$/g, '');
                        const ok = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidate);
                        return ok ? candidate : '';
                    }

                    function formatBytes(bytes) {
                        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
                        let size = Math.max(0, Number(bytes || 0));
                        let unit = 0;
                        while (size >= 1024 && unit < units.length - 1) {
                            size /= 1024;
                            unit += 1;
                        }
                        return `${Math.round(size * 100) / 100} ${units[unit]}`;
                    }

                    function formatDateTime(value) {
                        if (!value) {
                            return 'n/d';
                        }
                        const normalized = String(value).replace(' ', 'T');
                        const dateObj = new Date(normalized);
                        if (Number.isNaN(dateObj.getTime())) {
                            return escapeHtml(value);
                        }
                        return dateObj.toLocaleString('it-IT', {
                            year: 'numeric',
                            month: '2-digit',
                            day: '2-digit',
                            hour: '2-digit',
                            minute: '2-digit'
                        });
                    }

                    function setOverviewText() {
                        overviewEl.innerHTML = `Totale messaggi analizzati: <strong>${Number(totals.messages_total || 0)}</strong> · Totale allegati: <strong>${Number(totals.attachments_total || 0)}</strong> · Peso allegati: <strong>${escapeHtml(formatBytes(totals.attachments_size_total || 0))}</strong>`;
                    }

                    function setProgressText(text) {
                        progressEl.textContent = text;
                    }

                    function renderSenders() {
                        const rows = Array.from(senderMap.values()).sort((a, b) => {
                            if (b.messages !== a.messages) {
                                return b.messages - a.messages;
                            }
                            return String(a.sender_email).localeCompare(String(b.sender_email), 'it', { sensitivity: 'base' });
                        }).slice(0, 20);

                        if (rows.length === 0) {
                            sendersBody.innerHTML = '<tr><td colspan="4">Nessun dato disponibile.</td></tr>';
                            return;
                        }

                        sendersBody.innerHTML = rows.map((row) => {
                            const senderEmail = String(row.sender_email || '');
                            const senderLabel = row.sender && String(row.sender).trim() !== '' ? row.sender : senderEmail;
                            const blockedBadge = blacklistLookup.has(senderEmail) ? ' <span class="badge badge-danger">Bloccato</span>' : '';
                            const viewLink = `index.php?page=mailbox&q=${encodeURIComponent(senderEmail)}`;
                            const blockForm = blacklistLookup.has(senderEmail)
                                ? ''
                                : `<form method="POST" action="?page=stats" style="display:inline-block; margin:0 6px 6px 0;"><input type="hidden" name="stats_action" value="blacklist_sender"><input type="hidden" name="sender_email" value="${escapeHtml(senderEmail)}"><button type="submit" class="btn btn-danger">Blocca mittente</button></form>`;
                            return `<tr><td>${escapeHtml(senderLabel)}</td><td>${escapeHtml(senderEmail)}${blockedBadge}</td><td>${Number(row.messages || 0)}</td><td><a href="${viewLink}" class="btn btn-success" style="display:inline-block; margin:0 6px 6px 0;">Visualizza</a><form method="POST" action="?page=stats" style="display:inline-block; margin:0 6px 6px 0;"><input type="hidden" name="stats_action" value="move_to_spam"><input type="hidden" name="sender_email" value="${escapeHtml(senderEmail)}"><button type="submit" class="btn">Sposta in Spam</button></form><form method="POST" action="?page=stats" style="display:inline-block; margin:0 6px 6px 0;"><input type="hidden" name="stats_action" value="delete_sender"><input type="hidden" name="sender_email" value="${escapeHtml(senderEmail)}"><button type="submit" class="btn btn-danger" onclick="return confirm('Eliminare definitivamente tutti i messaggi di questo mittente?')">Elimina tutto</button></form>${blockForm}</td></tr>`;
                        }).join('');
                    }

                    function renderHourly() {
                        const maxHourly = Math.max(...hourly, 1);
                        hourlyBody.innerHTML = Array.from({ length: 24 }, (_, hour) => {
                            const count = Number(hourly[hour] || 0);
                            const percentage = Math.round((count / maxHourly) * 100);
                            const hh = String(hour).padStart(2, '0');
                            return `<tr><td>${hh}:00 - ${hh}:59</td><td>${count}</td><td><div style="background:#e5e7eb; width:100%; border-radius:8px; height:14px; overflow:hidden;"><div style="height:14px; width:${percentage}%; background:#3b82f6;"></div></div></td></tr>`;
                        }).join('');
                    }

                    function renderAttachmentSenders() {
                        const rows = Array.from(attachmentSenderMap.values()).sort((a, b) => {
                            if (b.attachments !== a.attachments) {
                                return b.attachments - a.attachments;
                            }
                            if (b.size !== a.size) {
                                return b.size - a.size;
                            }
                            return String(a.sender_email).localeCompare(String(b.sender_email), 'it', { sensitivity: 'base' });
                        }).slice(0, 20);

                        if (rows.length === 0) {
                            attachmentsBody.innerHTML = '<tr><td colspan="4">Nessun allegato trovato.</td></tr>';
                            return;
                        }

                        attachmentsBody.innerHTML = rows.map((row) => {
                            const senderEmail = String(row.sender_email || '');
                            const senderLabel = row.sender && String(row.sender).trim() !== '' ? row.sender : senderEmail;
                            return `<tr><td>${escapeHtml(senderLabel)}</td><td>${escapeHtml(senderEmail)}</td><td>${Number(row.attachments || 0)}</td><td>${escapeHtml(formatBytes(row.size || 0))}</td></tr>`;
                        }).join('');
                    }

                    function renderBlacklist() {
                        if (blacklistRows.length === 0) {
                            blacklistBody.innerHTML = '<tr><td colspan="3">Nessun mittente bloccato.</td></tr>';
                            return;
                        }

                        blacklistBody.innerHTML = blacklistRows.map((row) => {
                            const senderEmail = String(row.sender_email || '');
                            return `<tr><td>${escapeHtml(senderEmail)}</td><td>${escapeHtml(formatDateTime(row.created_at || ''))}</td><td><form method="POST" action="?page=stats" style="display:inline-block; margin:0;"><input type="hidden" name="stats_action" value="unblock_sender"><input type="hidden" name="sender_email" value="${escapeHtml(senderEmail)}"><button type="submit" class="btn btn-success">Sblocca</button></form></td></tr>`;
                        }).join('');
                    }

                    async function fetchJson(url) {
                        const response = await fetch(url, {
                            method: 'GET',
                            credentials: 'same-origin',
                            headers: {
                                'Accept': 'application/json'
                            }
                        });
                        const payload = await response.json();
                        if (!response.ok || !payload || payload.ok !== true) {
                            throw new Error(payload && payload.error ? payload.error : `Errore HTTP ${response.status}`);
                        }
                        return payload;
                    }

                    async function processMessagesBatch(limit) {
                        let offset = 0;
                        while (true) {
                            const data = await fetchJson(`index.php?page=stats&stats_ajax=messages&offset=${offset}&limit=${limit}`);
                            const items = Array.isArray(data.items) ? data.items : [];
                            for (const item of items) {
                                const senderEmail = normalizeEmail(decryptSecretboxTextB64(item.sender_email || ''));
                                if (senderEmail !== '') {
                                    if (!senderMap.has(senderEmail)) {
                                        senderMap.set(senderEmail, {
                                            sender_email: senderEmail,
                                            sender: String(decryptSecretboxTextB64(item.sender || '')),
                                            messages: 0
                                        });
                                    }
                                    const current = senderMap.get(senderEmail);
                                    current.messages += 1;
                                    const senderLabel = decryptSecretboxTextB64(item.sender || '');
                                    if (!current.sender && senderLabel) {
                                        current.sender = String(senderLabel);
                                    }
                                }
                                const dateRef = String(item.received_date || item.sent_date || '');
                                if (dateRef) {
                                    const d = new Date(dateRef.replace(' ', 'T'));
                                    if (!Number.isNaN(d.getTime())) {
                                        hourly[d.getHours()] += 1;
                                    }
                                }
                            }
                            offset += items.length;
                            setProgressText(`Messaggi elaborati: ${offset}/${totals.messages_total}`);
                            renderSenders();
                            renderHourly();
                            if (!data.has_more || items.length === 0) {
                                break;
                            }
                        }
                    }

                    async function processAttachmentsBatch(limit) {
                        let offset = 0;
                        while (true) {
                            const data = await fetchJson(`index.php?page=stats&stats_ajax=attachments&offset=${offset}&limit=${limit}`);
                            const items = Array.isArray(data.items) ? data.items : [];
                            for (const item of items) {
                                const senderEmail = normalizeEmail(decryptSecretboxTextB64(item.sender_email || ''));
                                if (senderEmail === '') {
                                    continue;
                                }
                                if (!attachmentSenderMap.has(senderEmail)) {
                                    attachmentSenderMap.set(senderEmail, {
                                        sender_email: senderEmail,
                                        sender: String(decryptSecretboxTextB64(item.sender || '')),
                                        attachments: 0,
                                        size: 0
                                    });
                                }
                                const current = attachmentSenderMap.get(senderEmail);
                                current.attachments += 1;
                                current.size += Number(item.size || 0);
                                const senderLabel = decryptSecretboxTextB64(item.sender || '');
                                if (!current.sender && senderLabel) {
                                    current.sender = String(senderLabel);
                                }
                            }
                            offset += items.length;
                            setProgressText(`Messaggi elaborati: ${totals.messages_total}/${totals.messages_total} · Allegati elaborati: ${offset}/${totals.attachments_total}`);
                            renderAttachmentSenders();
                            if (!data.has_more || items.length === 0) {
                                break;
                            }
                        }
                    }

                    async function bootStats() {
                        try {
                            if (!clientSecretKeyB64) {
                                throw new Error('Chiave client non disponibile');
                            }
                            await ensureNaclReady();
                            keyBytes = base64ToBytes(clientSecretKeyB64);
                            setProgressText('Inizializzazione statistiche...');
                            const meta = await fetchJson('index.php?page=stats&stats_ajax=meta');
                            totals.messages_total = Number(meta.messages_total || 0);
                            totals.attachments_total = Number(meta.attachments_total || 0);
                            totals.attachments_size_total = Number(meta.attachments_size_total || 0);
                            blacklistRows = Array.isArray(meta.blacklist) ? meta.blacklist : [];
                            blacklistLookup.clear();
                            for (const item of blacklistRows) {
                                const normalized = normalizeEmail(item.sender_email || '');
                                if (normalized) {
                                    blacklistLookup.add(normalized);
                                }
                            }
                            setOverviewText();
                            renderBlacklist();

                            const chunkSize = 1500;
                            await processMessagesBatch(chunkSize);
                            await processAttachmentsBatch(chunkSize);
                            renderSenders();
                            renderHourly();
                            renderAttachmentSenders();
                            setProgressText('Statistiche completate.');
                        } catch (error) {
                            setProgressText('');
                            const message = error instanceof Error ? error.message : String(error);
                            overviewEl.textContent = `Errore caricamento statistiche: ${message}`;
                            sendersBody.innerHTML = `<tr><td colspan="4">${escapeHtml(message)}</td></tr>`;
                            hourlyBody.innerHTML = `<tr><td colspan="3">${escapeHtml(message)}</td></tr>`;
                            attachmentsBody.innerHTML = `<tr><td colspan="4">${escapeHtml(message)}</td></tr>`;
                            blacklistBody.innerHTML = `<tr><td colspan="3">${escapeHtml(message)}</td></tr>`;
                        }
                    }

                    bootStats();
                });
            </script>
            
        <?php elseif ($page == 'copy-mailbox'): ?>
            <?php
            $sourceMailboxId = (int)($_GET['id'] ?? 0);
            $sourceMailbox = $sourceMailboxId > 0 ? $db->getMailboxForUser($sourceMailboxId, $userId) : null;
            ?>
            <div class="card">
                <a href="?page=settings#mail-settings" class="btn">← Torna alle impostazioni</a>
                <h2 style="margin-top:12px;">Copia email su altro server</h2>
                <?php if (!$sourceMailbox): ?>
                    <div class="alert alert-error" style="margin-top:12px;">Casella sorgente non trovata.</div>
                <?php else: ?>
                    <p style="margin-top:12px;">
                        Origine: <strong><?= htmlspecialchars((string)$sourceMailbox['name']) ?></strong>
                        (<?= htmlspecialchars((string)$sourceMailbox['username']) ?>,
                        <?= strtoupper((string)$sourceMailbox['type']) ?>)
                    </p>
                    <p style="font-size:13px; color:#4b5563; margin-top:6px;">
                        La copia server-side è supportata verso una destinazione IMAP.
                    </p>

                    <form id="copyMailboxForm" style="margin-top:16px;">
                        <input type="hidden" name="source_mailbox_id" value="<?= (int)$sourceMailbox['id'] ?>">
                        <div class="form-group">
                            <label>Tipo destinazione</label>
                            <select name="destination_type" id="destinationType" required>
                                <option value="imap" selected>IMAP</option>
                                <option value="pop3">POP3</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label>Host destinazione</label>
                            <input type="text" name="destination_host" required placeholder="imap.example.com">
                        </div>
                        <div class="form-group">
                            <label>Porta destinazione</label>
                            <input type="number" name="destination_port" required value="993">
                        </div>
                        <div class="form-group">
                            <label>Username destinazione</label>
                            <input type="text" name="destination_username" required>
                        </div>
                        <div class="form-group">
                            <label>Password destinazione</label>
                            <input type="password" name="destination_password" required>
                        </div>
                        <div class="form-group">
                            <label>
                                <input type="checkbox" name="destination_use_ssl" value="1" checked>
                                Usa SSL
                            </label>
                        </div>
                        <button type="submit" class="btn btn-success" id="copyStartBtn">Avvia copia</button>
                    </form>

                    <div id="copyMailboxWarning" class="alert alert-error" style="display:none; margin-top:14px;"></div>
                    <div id="copyMailboxError" class="alert alert-error" style="display:none; margin-top:14px;"></div>
                    <div id="copyMailboxDone" class="alert alert-success" style="display:none; margin-top:14px;"></div>

                    <div id="copyMailboxProgressWrap" style="display:none; margin-top:14px;">
                        <div style="width:100%; height:18px; background:#e5e7eb; border-radius:8px; overflow:hidden;">
                            <div id="copyMailboxProgressBar" style="height:18px; width:0%; background:#16a34a; transition:width .25s;"></div>
                        </div>
                        <div id="copyMailboxProgressText" style="margin-top:8px; font-size:14px; color:#111827;"></div>
                        <div id="copyMailboxCounters" style="margin-top:6px; font-size:13px; color:#4b5563;"></div>
                    </div>

                    <script>
                        (function () {
                            const form = document.getElementById('copyMailboxForm');
                            const typeSelect = document.getElementById('destinationType');
                            const warningBox = document.getElementById('copyMailboxWarning');
                            const errorBox = document.getElementById('copyMailboxError');
                            const doneBox = document.getElementById('copyMailboxDone');
                            const progressWrap = document.getElementById('copyMailboxProgressWrap');
                            const progressBar = document.getElementById('copyMailboxProgressBar');
                            const progressText = document.getElementById('copyMailboxProgressText');
                            const countersText = document.getElementById('copyMailboxCounters');
                            const startBtn = document.getElementById('copyStartBtn');
                            let currentJobId = '';
                            let running = false;

                            function setWarning(message) {
                                warningBox.style.display = message ? 'block' : 'none';
                                warningBox.textContent = message || '';
                            }

                            function setError(message) {
                                errorBox.style.display = message ? 'block' : 'none';
                                errorBox.textContent = message || '';
                            }

                            function setDone(message) {
                                doneBox.style.display = message ? 'block' : 'none';
                                doneBox.textContent = message || '';
                            }

                            function refreshDestinationWarning() {
                                if (typeSelect.value === 'pop3') {
                                    setWarning('Destinazione POP3 non supportata per la copia server-side. Seleziona IMAP.');
                                } else {
                                    setWarning('');
                                }
                            }

                            function updateProgress(data) {
                                const percent = Number(data.percent || 0);
                                progressWrap.style.display = 'block';
                                progressBar.style.width = Math.max(0, Math.min(100, percent)) + '%';
                                progressText.textContent = `Avanzamento: ${percent}% (${data.processed_messages}/${data.total_messages} messaggi analizzati)`;
                                countersText.textContent = `Copiati: ${data.copied_messages} messaggi | Allegati copiati: ${data.copied_attachments} | Errori: ${data.failed_messages}`;
                            }

                            async function tickCopy() {
                                if (!running || !currentJobId) {
                                    return;
                                }
                                const payload = new FormData();
                                payload.append('action', 'tick');
                                payload.append('job_id', currentJobId);
                                try {
                                    const response = await fetch('copy-mailbox.php', { method: 'POST', body: payload });
                                    const data = await response.json();
                                    if (!data.ok) {
                                        running = false;
                                        startBtn.disabled = false;
                                        setError(data.error || 'Errore durante la copia');
                                        return;
                                    }
                                    updateProgress(data);
                                    if (data.done) {
                                        running = false;
                                        startBtn.disabled = false;
                                        const msg = `Copia completata. Messaggi copiati: ${data.copied_messages}, allegati copiati: ${data.copied_attachments}, errori: ${data.failed_messages}.`;
                                        setDone(msg);
                                        if (data.last_error) {
                                            setError(data.last_error);
                                        }
                                        return;
                                    }
                                    window.setTimeout(tickCopy, 450);
                                } catch (error) {
                                    running = false;
                                    startBtn.disabled = false;
                                    setError('Errore rete durante la copia');
                                }
                            }

                            form.addEventListener('submit', async function (event) {
                                event.preventDefault();
                                setError('');
                                setDone('');
                                refreshDestinationWarning();
                                if (typeSelect.value !== 'imap') {
                                    return;
                                }
                                const payload = new FormData(form);
                                payload.append('action', 'start');
                                startBtn.disabled = true;
                                try {
                                    const response = await fetch('copy-mailbox.php', { method: 'POST', body: payload });
                                    const data = await response.json();
                                    if (!data.ok) {
                                        startBtn.disabled = false;
                                        setError(data.error || 'Impossibile avviare la copia');
                                        return;
                                    }
                                    currentJobId = data.job_id || '';
                                    running = true;
                                    updateProgress(data);
                                    if (data.done) {
                                        running = false;
                                        startBtn.disabled = false;
                                        setDone('Nessun messaggio da copiare per questa casella.');
                                        return;
                                    }
                                    window.setTimeout(tickCopy, 200);
                                } catch (error) {
                                    startBtn.disabled = false;
                                    setError('Errore rete durante avvio copia');
                                }
                            });

                            typeSelect.addEventListener('change', refreshDestinationWarning);
                            refreshDestinationWarning();
                        })();
                    </script>
                <?php endif; ?>
            </div>

        <?php elseif ($page == 'sync'): ?>
            <?php
            // Reindirizza subito alla dashboard - la sincronizzazione avverrà in background via JS
            $mailboxId = (int)($_GET['id'] ?? 0);
            $redirectUrl = 'index.php?page=mailbox&id=' . $mailboxId . '&sync_started=1';
            header('Location: ' . $redirectUrl);
            exit;
            ?>
            
        <?php elseif ($page == 'settings'): ?>
            <div class="card">
                <h2>Impostazioni Account</h2>
                <p>Utente: <?= htmlspecialchars($_SESSION['username']) ?></p>
                <p>Il tuo database e gli allegati sono crittografati con la tua chiave di sessione.</p>
            </div>

            <div class="card" id="mail-settings">
                <h2>📬 Caselle Email</h2>
                <?php if (isset($_GET['mailbox_added'])): ?>
                    <?php if (isset($_GET['mailbox_sync']) && (string)$_GET['mailbox_sync'] === 'deferred'): ?>
                        <div class="alert alert-success">Casella aggiunta. Sincronizzazione iniziale rimandata: partirà via cron o script Python.</div>
                    <?php else: ?>
                        <div class="alert alert-success">Casella aggiunta correttamente.</div>
                    <?php endif; ?>
                <?php endif; ?>
                <?php if (isset($_GET['mailbox_updated'])): ?>
                    <div class="alert alert-success">Casella aggiornata correttamente.</div>
                <?php endif; ?>
                <?php if (isset($_GET['mailbox_deleted'])): ?>
                    <div class="alert alert-success">Casella eliminata correttamente.</div>
                <?php endif; ?>
                <?php if (isset($_GET['mailbox_restored'])): ?>
                    <div class="alert alert-success">Backup ripristinato correttamente.</div>
                <?php endif; ?>
                <?php if (isset($_GET['mailbox_error'])): ?>
                    <div class="alert alert-error">
                        Errore operazione casella: <?= htmlspecialchars((string)$_GET['mailbox_error']) ?>
                    </div>
                <?php endif; ?>
                <?php if (empty($mailboxes)): ?>
                    <p>Nessuna casella configurata.</p>
                <?php else: ?>
                    <table style="margin-top: 16px;">
                        <thead>
                            <tr>
                                <th>Nome</th>
                                <th>Utente</th>
                                <th>Tipo</th>
                                <th>Host</th>
                                <th>Ultima sync</th>
                                <th>Policy</th>
                                <th>Azioni</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($mailboxes as $mailbox): ?>
                                <tr>
                                    <td><?= htmlspecialchars($mailbox['name']) ?></td>
                                    <td><?= htmlspecialchars($mailbox['username']) ?></td>
                                    <td><span class="badge badge-<?= htmlspecialchars($mailbox['type']) ?>"><?= strtoupper($mailbox['type']) ?></span></td>
                                    <td><?= htmlspecialchars($mailbox['host']) ?>:<?= (int)$mailbox['port'] ?></td>
                                    <td><?= htmlspecialchars((string)($mailbox['last_sync'] ?? 'Mai')) ?></td>
                                    <td>
                                        <?= !empty($mailbox['local_delete_only']) ? 'Elimina locale' : 'Elimina server+locale' ?><br>
                                        <?= !empty($mailbox['language_filter_enabled']) ? 'Filtro lingua attivo' : 'Filtro lingua spento' ?>
                                    </td>
                                    <td>
                                        <a href="?page=add-mailbox&edit=<?= (int)$mailbox['id'] ?>" class="btn">Modifica</a>
                                        <?php if (!Config::BLIND_STORAGE_ENABLED): ?>
                                            <a href="?page=copy-mailbox&id=<?= (int)$mailbox['id'] ?>" class="btn btn-success">Copia</a>
                                        <?php else: ?>
                                            <button type="button" class="btn btn-success" disabled title="Disabilitato in blind storage">Copia</button>
                                        <?php endif; ?>
                                        <form method="POST" action="add-mailbox.php" style="display:inline-block; margin:0;">
                                            <input type="hidden" name="action" value="delete">
                                            <input type="hidden" name="mailbox_id" value="<?= (int)$mailbox['id'] ?>">
                                            <button type="submit" class="btn btn-danger" onclick="return confirm('Eliminare questa casella e i dati collegati?');">Elimina</button>
                                        </form>
                                        <form method="POST" action="add-mailbox.php" style="display:inline-block; margin:0;">
                                            <input type="hidden" name="action" value="backup">
                                            <input type="hidden" name="mailbox_id" value="<?= (int)$mailbox['id'] ?>">
                                            <button type="submit" class="btn">Download ZIP</button>
                                        </form>
                                        <form method="POST" action="add-mailbox.php" enctype="multipart/form-data" style="display:inline-block; margin:0;">
                                            <input type="hidden" name="action" value="restore">
                                            <input type="hidden" name="mailbox_id" value="<?= (int)$mailbox['id'] ?>">
                                            <input type="file" name="backup_zip" accept=".zip" required style="display:inline-block; width:auto;">
                                            <button type="submit" class="btn btn-success" onclick="return confirm('Ripristinare questo backup nella casella selezionata?');">Ripristina ZIP</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php endif; ?>
                <a href="?page=add-mailbox" class="btn" style="margin-top:14px;">Aggiungi Casella</a>
            </div>

            <div class="card" id="smtp-settings">
                <h2>📤 Account SMTP</h2>
                <?php if (isset($_GET['smtp_saved'])): ?>
                    <div class="alert alert-success">Account SMTP salvato con successo.</div>
                <?php endif; ?>
                <?php if (isset($_GET['smtp_updated'])): ?>
                    <div class="alert alert-success">Account SMTP aggiornato con successo.</div>
                <?php endif; ?>
                <?php if (isset($_GET['smtp_deleted'])): ?>
                    <div class="alert alert-success">Account SMTP eliminato con successo.</div>
                <?php endif; ?>
                <?php if (isset($_GET['smtp_error'])): ?>
                    <div class="alert alert-error">
                        Errore durante il salvataggio SMTP: <?= htmlspecialchars((string)$_GET['smtp_error']) ?>
                    </div>
                <?php endif; ?>
                
                <?php $isSmtpEditMode = $editingSmtp !== null; ?>
                <form method="POST" action="add-smtp.php">
                    <input type="hidden" name="action" value="<?= $isSmtpEditMode ? 'update' : 'create' ?>">
                    <?php if ($isSmtpEditMode): ?>
                        <input type="hidden" name="smtp_id" value="<?= (int)$editingSmtp['id'] ?>">
                    <?php endif; ?>
                    <div class="form-group">
                        <label>Nome Account</label>
                        <input type="text" name="name" value="<?= htmlspecialchars((string)($editingSmtp['name'] ?? '')) ?>" required placeholder="SMTP Aziendale">
                    </div>
                    <div class="form-group">
                        <label>Host SMTP</label>
                        <input type="text" name="host" value="<?= htmlspecialchars((string)($editingSmtp['host'] ?? '')) ?>" required placeholder="smtp.example.com">
                    </div>
                    <div class="form-group">
                        <label>Porta SMTP</label>
                        <input type="number" name="port" value="<?= (int)($editingSmtp['port'] ?? 587) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Username SMTP</label>
                        <input type="text" name="username" value="<?= htmlspecialchars((string)($editingSmtp['username'] ?? '')) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Password SMTP<?= $isSmtpEditMode ? ' (lascia vuoto per mantenere)' : '' ?></label>
                        <input type="password" name="password" <?= $isSmtpEditMode ? '' : 'required' ?>>
                    </div>
                    <div class="form-group">
                        <label>Email Mittente</label>
                        <input type="email" name="from_email" value="<?= htmlspecialchars((string)($editingSmtp['from_email'] ?? '')) ?>" required>
                    </div>
                    <div class="form-group">
                        <label>Nome Mittente</label>
                        <input type="text" name="from_name" value="<?= htmlspecialchars((string)($editingSmtp['from_name'] ?? '')) ?>" placeholder="Nome visualizzato">
                    </div>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="use_tls" <?= !isset($editingSmtp['use_tls']) || (int)$editingSmtp['use_tls'] === 1 ? 'checked' : '' ?>>
                            Usa STARTTLS
                        </label>
                    </div>
                    <div class="form-group">
                        <label>
                            <input type="checkbox" name="use_ssl" <?= isset($editingSmtp['use_ssl']) && (int)$editingSmtp['use_ssl'] === 1 ? 'checked' : '' ?>>
                            Usa SSL implicito
                        </label>
                    </div>
                    <button type="submit" class="btn btn-success"><?= $isSmtpEditMode ? 'Aggiorna SMTP' : 'Salva SMTP' ?></button>
                    <?php if ($isSmtpEditMode): ?>
                        <a href="?page=settings#smtp-settings" class="btn btn-danger">Annulla</a>
                    <?php endif; ?>
                </form>
                
                <?php if (!empty($smtpAccounts)): ?>
                    <table style="margin-top: 20px;">
                        <thead>
                            <tr>
                                <th>Nome</th>
                                <th>Server</th>
                                <th>Utente</th>
                                <th>Mittente</th>
                                <th>Sicurezza</th>
                                <th>Ultimo utilizzo</th>
                                <th>Azioni</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($smtpAccounts as $smtp): ?>
                                <tr>
                                    <td><?= htmlspecialchars($smtp['name']) ?></td>
                                    <td><?= htmlspecialchars($smtp['host']) ?>:<?= (int)$smtp['port'] ?></td>
                                    <td><?= htmlspecialchars($smtp['username']) ?></td>
                                    <td><?= htmlspecialchars($smtp['from_email']) ?></td>
                                    <td>
                                        <?= !empty($smtp['use_ssl']) ? 'SSL' : (!empty($smtp['use_tls']) ? 'STARTTLS' : 'Nessuna') ?>
                                    </td>
                                    <td><?= $smtp['last_used'] ? date('d/m/Y H:i', strtotime((string)$smtp['last_used'])) : 'Mai' ?></td>
                                    <td>
                                        <a href="?page=settings&edit_smtp=<?= (int)$smtp['id'] ?>#smtp-settings" class="btn">Modifica</a>
                                        <form method="POST" action="add-smtp.php" style="display:inline-block; margin:0;">
                                            <input type="hidden" name="action" value="delete">
                                            <input type="hidden" name="smtp_id" value="<?= (int)$smtp['id'] ?>">
                                            <button type="submit" class="btn btn-danger" onclick="return confirm('Eliminare questo account SMTP?');">Elimina</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php else: ?>
                    <p style="margin-top: 20px;">Nessun account SMTP configurato.</p>
                <?php endif; ?>
            </div>
            
            <div class="card">
                <h2>🔄 Token API</h2>
                <p>
                    <?php if (Config::BLIND_STORAGE_ENABLED): ?>
                        Genera token dedicati per script esterni che inviano ciphertext a blind-upload.php.
                    <?php else: ?>
                        Genera token dedicati per eseguire il sync da CLI senza password.
                    <?php endif; ?>
                </p>
                
                <?php
                if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_cron_token'])) {
                    $description = $_POST['cron_description'] ?? '';
                    $expiresIn = (int)($_POST['cron_expires_in'] ?? 24);
                    $cronToken = $db->createCronSyncToken($userId, $description, $expiresIn);
                    echo '<div class="alert alert-success">';
                    echo '<strong>✅ Token API creato con successo!</strong><br>';
                    echo '<code>' . htmlspecialchars($cronToken) . '</code><br>';
                    if (Config::BLIND_STORAGE_ENABLED) {
                        echo '<small>Usalo con header Authorization: Bearer &lt;token&gt; su blind-upload.php</small>';
                    } else {
                        echo '<small>Usalo con: MAILARCHIVE_CRON_TOKEN=' . htmlspecialchars($cronToken) . ' php cron-sync.php --json=1</small>';
                    }
                    echo '</div>';
                }

                if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['revoke_cron_token_id'])) {
                    $tokenId = (int)($_POST['revoke_cron_token_id'] ?? 0);
                    if ($tokenId > 0) {
                        $db->revokeCronSyncToken($userId, $tokenId);
                        echo '<div class="alert alert-success">Token API revocato con successo!</div>';
                    }
                }

                $cronTokens = $db->listCronSyncTokens($userId);
                ?>

                <form method="POST" class="form-inline">
                    <input type="text" name="cron_description" placeholder="Descrizione (es. Sync server)" class="form-control" style="margin-right: 10px;">
                    <select name="cron_expires_in" class="form-control" style="margin-right: 10px;">
                        <option value="1">1 ora</option>
                        <option value="24" selected>24 ore</option>
                        <option value="168">7 giorni</option>
                        <option value="720">30 giorni</option>
                    </select>
                    <button type="submit" name="create_cron_token" class="btn btn-success">Genera Token API</button>
                </form>

                <?php if (!empty($cronTokens)): ?>
                    <table style="margin-top: 20px;">
                        <thead>
                            <tr>
                                <th>Descrizione</th>
                                <th>Creato</th>
                                <th>Scadenza</th>
                                <th>Stato</th>
                                <th>Azioni</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cronTokens as $ct): ?>
                                <tr>
                                    <td><?= htmlspecialchars($ct['description'] ?: '(Senza descrizione)') ?></td>
                                    <td><?= date('d/m/Y H:i', strtotime($ct['created_at'])) ?></td>
                                    <td><?= date('d/m/Y H:i', strtotime($ct['expires_at'])) ?></td>
                                    <td>
                                        <?php if ($ct['is_revoked']): ?>
                                            <span class="badge badge-danger">Revocato</span>
                                        <?php elseif (strtotime($ct['expires_at']) < time()): ?>
                                            <span class="badge badge-warning">Scaduto</span>
                                        <?php else: ?>
                                            <span class="badge badge-success">Attivo</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (!$ct['is_revoked']): ?>
                                            <form method="POST" action="?page=settings" style="display:inline-block; margin:0;">
                                                <input type="hidden" name="revoke_cron_token_id" value="<?= (int)$ct['id'] ?>">
                                                <button type="submit" class="btn btn-danger" onclick="return confirm('Revocare questo token API?')">Revoca</button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php else: ?>
                    <p style="margin-top: 20px;">Nessun token API configurato.</p>
                <?php endif; ?>
            </div>
            
            <div class="card">
                <h2>📱 Integrazione Telegram</h2>
                <p>Genera un token per collegare il tuo account al bot Telegram.</p>
                
                <?php
                if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_token'])) {
                    $description = $_POST['description'] ?? '';
                    $expiresIn = (int)($_POST['expires_in'] ?? 24);
                    $token = $db->createTelegramToken($userId, $description, $expiresIn);
                    echo '<div class="alert alert-success">';
                    echo '<strong>✅ Token creato con successo!</strong><br>';
                    echo '<code>' . htmlspecialchars($token) . '</code><br>';
                    echo '<small>Copia questo token e usalo nel bot Telegram con: /login ' . htmlspecialchars($token) . '</small>';
                    echo '</div>';
                }
                
                if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['revoke_token'])) {
                    $token = trim((string)($_POST['revoke_token'] ?? ''));
                    if ($token !== '') {
                        $db->revokeTelegramToken($userId, $token);
                        echo '<div class="alert alert-success">Token revocato con successo!</div>';
                    }
                } elseif (isset($_GET['revoke'])) {
                    $token = trim((string)($_GET['revoke'] ?? ''));
                    if ($token !== '') {
                        $db->revokeTelegramToken($userId, $token);
                        echo '<div class="alert alert-success">Token revocato con successo!</div>';
                    }
                }
                
                $tokens = $db->listTelegramTokens($userId);
                ?>
                
                <form method="POST" class="form-inline">
                    <input type="text" name="description" placeholder="Descrizione (es. iPhone)" class="form-control" style="margin-right: 10px;">
                    <select name="expires_in" class="form-control" style="margin-right: 10px;">
                        <option value="1">1 ora</option>
                        <option value="24" selected>24 ore</option>
                        <option value="168">7 giorni</option>
                        <option value="720">30 giorni</option>
                    </select>
                    <button type="submit" name="create_token" class="btn btn-success">Genera Token</button>
                </form>
                
                <?php if (!empty($tokens)): ?>
                    <table style="margin-top: 20px;">
                        <thead>
                            <tr>
                                <th>Descrizione</th>
                                <th>Creato</th>
                                <th>Scadenza</th>
                                <th>Stato</th>
                                <th>Azioni</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($tokens as $t): ?>
                                <tr>
                                    <td><?= htmlspecialchars($t['description'] ?: '(Senza descrizione)') ?></td>
                                    <td><?= date('d/m/Y H:i', strtotime($t['created_at'])) ?></td>
                                    <td><?= date('d/m/Y H:i', strtotime($t['expires_at'])) ?></td>
                                    <td>
                                        <?php if ($t['is_revoked']): ?>
                                            <span class="badge badge-danger">Revocato</span>
                                        <?php elseif (strtotime($t['expires_at']) < time()): ?>
                                            <span class="badge badge-warning">Scaduto</span>
                                        <?php else: ?>
                                            <span class="badge badge-success">Attivo</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (!$t['is_revoked']): ?>
                                            <form method="POST" action="?page=settings" style="display:inline-block; margin:0;">
                                                <input type="hidden" name="revoke_token" value="<?= htmlspecialchars((string)$t['token']) ?>">
                                                <button type="submit" class="btn btn-danger" onclick="return confirm('Revocare questo token?')">Revoca</button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                <?php else: ?>
                    <p style="margin-top: 20px;">Nessun token generato.</p>
                <?php endif; ?>
            </div>
        <?php endif; ?>
    </div>
    <script src="assets/vendor/nacl-fast.min.js"></script>
    <script>
        const blindStorageEnabledGlobal = <?= Config::BLIND_STORAGE_ENABLED ? 'true' : 'false' ?>;
        const blindPrivateKeyStorageKey = 'paprica_blind_key_b64';
        const blindPublicKeyStorageKey = 'paprica_blind_public_key_b64';
        const blindKeyIdleTimeoutMs = 10 * 60 * 1000;
        let blindKeyIdleTimer = null;

        function readBlindKeyFromStorage(storageKey) {
            let value = '';
            try {
                value = (sessionStorage.getItem(storageKey) || '').trim();
            } catch (error) {
                value = '';
            }
            if (value !== '') {
                return value;
            }
            try {
                const legacy = (localStorage.getItem(storageKey) || '').trim();
                if (legacy !== '') {
                    sessionStorage.setItem(storageKey, legacy);
                    localStorage.removeItem(storageKey);
                    return legacy;
                }
            } catch (error) {
                return '';
            }
            return '';
        }

        function clearBlindKeysFromStorage() {
            [blindPrivateKeyStorageKey, blindPublicKeyStorageKey].forEach((storageKey) => {
                try {
                    sessionStorage.removeItem(storageKey);
                } catch (error) {
                }
                try {
                    localStorage.removeItem(storageKey);
                } catch (error) {
                }
            });
        }

        function getBlindPrivateKeyB64() {
            if (!blindStorageEnabledGlobal) {
                return '';
            }
            return readBlindKeyFromStorage(blindPrivateKeyStorageKey);
        }

        function bindLogoutKeyWipe() {
            const logoutLink = document.getElementById('logoutLink');
            if (!logoutLink) {
                return;
            }
            logoutLink.addEventListener('click', () => {
                clearBlindKeysFromStorage();
            });
        }

        function resetBlindKeyIdleTimer() {
            if (!blindStorageEnabledGlobal || getBlindPrivateKeyB64() === '') {
                return;
            }
            if (blindKeyIdleTimer !== null) {
                clearTimeout(blindKeyIdleTimer);
            }
            blindKeyIdleTimer = window.setTimeout(() => {
                clearBlindKeysFromStorage();
                window.location.href = 'logout.php';
            }, blindKeyIdleTimeoutMs);
        }

        function bindBlindKeyIdleProtection() {
            if (!blindStorageEnabledGlobal || getBlindPrivateKeyB64() === '') {
                return;
            }
            ['click', 'keydown', 'mousemove', 'scroll', 'touchstart'].forEach((eventName) => {
                window.addEventListener(eventName, resetBlindKeyIdleTimer, { passive: true });
            });
            document.addEventListener('visibilitychange', () => {
                if (!document.hidden) {
                    resetBlindKeyIdleTimer();
                }
            });
            resetBlindKeyIdleTimer();
        }

        bindLogoutKeyWipe();
        bindBlindKeyIdleProtection();
    </script>
    <?php if ($page == 'mailbox'): ?>
    <script>
        const mailSyncEnabled = <?= Config::MAIL_SYNC_ENABLED ? 'true' : 'false' ?>;
        const blindStorageEnabled = <?= Config::BLIND_STORAGE_ENABLED ? 'true' : 'false' ?>;
        const serverClientSecretKeyB64 = <?= json_encode($clientCryptoKeyB64, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
        const clientSecretKeyB64 = getBlindPrivateKeyB64() || serverClientSecretKeyB64;
        let syncPointer = 0;
        let syncInProgress = false;
        let draggedFolderLink = null;

        function base64ToBytes(base64) {
            const binary = atob(base64);
            const output = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                output[i] = binary.charCodeAt(i);
            }
            return output;
        }

        function decryptSecretboxBytesB64(encryptedBase64, keyBytes) {
            const raw = String(encryptedBase64 || '');
            if (raw === '') {
                return new Uint8Array();
            }
            if (raw.startsWith('box1:')) {
                const envelope = base64ToBytes(raw.slice(5));
                if (envelope.length <= 56) {
                    throw new Error('Envelope non valido');
                }
                const ephemeralPublicKey = envelope.slice(0, 32);
                const nonce = envelope.slice(32, 56);
                const cipher = envelope.slice(56);
                const plain = window.nacl.box.open(cipher, nonce, ephemeralPublicKey, keyBytes);
                if (!plain) {
                    throw new Error('Decriptazione box fallita');
                }
                return plain;
            }
            const payload = base64ToBytes(raw);
            const maybeText = new TextDecoder().decode(payload);
            if (maybeText.startsWith('box1:')) {
                return decryptSecretboxBytesB64(maybeText, keyBytes);
            }
            if (payload.length <= 24) {
                return new Uint8Array();
            }
            const nonce = payload.slice(0, 24);
            const cipher = payload.slice(24);
            const plain = window.nacl.secretbox.open(cipher, nonce, keyBytes);
            if (!plain) {
                throw new Error('Decriptazione fallita');
            }
            return plain;
        }

        function decryptSecretboxTextB64(encryptedBase64, keyBytes) {
            return new TextDecoder().decode(decryptSecretboxBytesB64(encryptedBase64, keyBytes));
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.secretbox?.open === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        async function applyMailboxDecryption() {
            if (!clientSecretKeyB64) {
                return;
            }
            await ensureNaclReady();
            const keyBytes = base64ToBytes(clientSecretKeyB64);
            document.querySelectorAll('.mail-dec-field[data-enc-value]').forEach((node) => {
                const encrypted = node.getAttribute('data-enc-value') || '';
                try {
                    const decrypted = decryptSecretboxTextB64(encrypted, keyBytes);
                    node.textContent = decrypted || (node.classList.contains('mail-item-subject') ? 'Senza oggetto' : '');
                } catch (error) {
                    node.textContent = '';
                }
            });
            document.querySelectorAll('.mail-dec-body').forEach((node) => {
                const encryptedBody = node.getAttribute('data-enc-plain') || '';
                try {
                    node.textContent = decryptSecretboxTextB64(encryptedBody, keyBytes);
                } catch (error) {
                    node.textContent = '';
                }
            });
            const meta = document.getElementById('messageMetaData');
            if (meta) {
                const map = [
                    ['senderEmailEnc', 'senderEmail'],
                    ['recipientEnc', 'recipient'],
                    ['ccEnc', 'cc'],
                    ['subjectEnc', 'subject']
                ];
                map.forEach(([encName, plainName]) => {
                    try {
                        const encrypted = meta.dataset[encName] || '';
                        meta.dataset[plainName] = decryptSecretboxTextB64(encrypted, keyBytes);
                    } catch (error) {
                        meta.dataset[plainName] = '';
                    }
                });
                const ccRow = document.querySelector('.mail-view-cc-row');
                if (ccRow) {
                    ccRow.style.display = (meta.dataset.cc || '').trim() === '' ? 'none' : '';
                }
            }
            document.querySelectorAll('.attachment-client-download').forEach((link) => {
                link.onclick = async (event) => {
                    event.preventDefault();
                    const attachmentId = Number(link.getAttribute('data-attachment-id') || 0);
                    if (attachmentId <= 0) {
                        return;
                    }
                    const inline = link.getAttribute('data-inline') === '1' ? '1' : '0';
                    const response = await fetch('download.php?id=' + attachmentId + '&cipher=1&inline=' + inline, {
                        headers: { 'Accept': 'application/json' }
                    });
                    const payload = await response.json();
                    if (!payload?.ok) {
                        alert(payload?.error ? String(payload.error) : 'Download non disponibile');
                        return;
                    }
                    const fileName = decryptSecretboxTextB64(String(payload.filename_encrypted || ''), keyBytes) || 'allegato.bin';
                    const fileBytes = decryptSecretboxBytesB64(String(payload.content_encrypted || ''), keyBytes);
                    const blob = new Blob([fileBytes], { type: String(payload.mime_type || 'application/octet-stream') });
                    const url = URL.createObjectURL(blob);
                    if (inline === '1') {
                        window.open(url, '_blank', 'noopener');
                        setTimeout(() => URL.revokeObjectURL(url), 5000);
                        return;
                    }
                    const tmp = document.createElement('a');
                    tmp.href = url;
                    tmp.download = fileName;
                    document.body.appendChild(tmp);
                    tmp.click();
                    tmp.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 5000);
                };
            });
            applyMailboxSearchFilter();
        }

        function applyMailboxSearchFilter() {
            const params = new URLSearchParams(window.location.search);
            const query = (params.get('q') || '').trim().toLowerCase();
            const allRows = Array.from(document.querySelectorAll('.mail-list-item'));
            if (allRows.length === 0) {
                return;
            }
            let visible = 0;
            allRows.forEach((row) => {
                if (query === '') {
                    row.style.display = '';
                    visible += 1;
                    return;
                }
                const subject = (row.querySelector('.mail-item-subject')?.textContent || '').trim().toLowerCase();
                const sender = (row.querySelector('.mail-item-from')?.textContent || '').trim().toLowerCase();
                const ok = subject.includes(query) || sender.includes(query);
                row.style.display = ok ? '' : 'none';
                if (ok) {
                    visible += 1;
                }
            });
            const counter = document.querySelector('.message-header-count');
            if (counter) {
                counter.textContent = `${visible} email`;
            }
        }

        function getActiveMailboxIdFromUrl() {
            const params = new URLSearchParams(window.location.search);
            const mailboxId = Number(params.get('id') || 0);
            return Number.isFinite(mailboxId) ? mailboxId : 0;
        }

        function getMailboxIdsFromDom() {
            const ids = [];
            document.querySelectorAll('a.mailbox-link[data-mailbox-id]').forEach((link) => {
                const id = Number(link.dataset.mailboxId || 0);
                if (id > 0 && !ids.includes(id)) {
                    ids.push(id);
                }
            });
            return ids;
        }

        async function refreshMailboxWorkspace(url, pushState = true) {
            setReadingLoading(true);
            try {
                const response = await fetch(url, {
                    headers: { 'X-Requested-With': 'XMLHttpRequest' }
                });

                const html = await response.text();
                const doc = new DOMParser().parseFromString(html, 'text/html');
                const nextWorkspace = doc.querySelector('.mail-workspace');
                const currentWorkspace = document.querySelector('.mail-workspace');

                if (!nextWorkspace || !currentWorkspace) {
                    window.location.href = url;
                    return;
                }

                currentWorkspace.replaceWith(nextWorkspace);
                if (pushState) {
                    window.history.pushState({ mailboxAjax: true }, '', url);
                }
                bindMailboxAjaxEvents();
                await applyMailboxDecryption();
            } finally {
                setReadingLoading(false);
            }
        }

        function setReadingLoading(isLoading) {
            const pane = document.querySelector('.pane-read');
            if (!pane) {
                return;
            }
            pane.classList.toggle('is-loading', Boolean(isLoading));
        }

        function getMessageDataFromDom() {
            const meta = document.getElementById('messageMetaData');
            if (!meta) {
                return null;
            }

            const bodyNode = document.querySelector('.mail-body');
            return {
                message_id: Number(meta.dataset.messageId || 0),
                sender_email: meta.dataset.senderEmail || '',
                recipient: meta.dataset.recipient || '',
                cc: meta.dataset.cc || '',
                subject: meta.dataset.subject || '',
                sent_date: meta.dataset.sentDate || '',
                body_plain: bodyNode ? bodyNode.textContent.trim() : ''
            };
        }

        function bindComposeEvents() {
            const composeModal = document.getElementById('composeModal');
            const openComposeBtn = document.getElementById('openComposeBtn');
            const closeComposeBtn = document.getElementById('closeComposeBtn');
            const replyBtn = document.getElementById('replyBtn');
            const replyAllBtn = document.getElementById('replyAllBtn');
            const forwardBtn = document.getElementById('forwardBtn');
            const deleteBtn = document.getElementById('deleteBtn');
            const composeTitle = document.getElementById('composeTitle');
            const composeTo = document.getElementById('composeTo');
            const composeCc = document.getElementById('composeCc');
            const composeBcc = document.getElementById('composeBcc');
            const composeSubject = document.getElementById('composeSubject');
            const composeBody = document.getElementById('composeBody');

            function openModal() {
                if (!composeModal) return;
                composeModal.classList.add('open');
            }

            function closeModal() {
                if (!composeModal) return;
                composeModal.classList.remove('open');
            }

            function setCompose(mode) {
                if (!composeTitle || !composeTo || !composeCc || !composeBcc || !composeSubject || !composeBody) return;
                const selectedMessage = getMessageDataFromDom();
                const now = new Date().toLocaleString('it-IT');

                if (mode === 'new' || !selectedMessage) {
                    composeTitle.textContent = 'Nuovo messaggio';
                    composeTo.value = '';
                    composeCc.value = '';
                    composeBcc.value = '';
                    composeSubject.value = '';
                    composeBody.value = '';
                    openModal();
                    return;
                }

                const quoted = "\n\n--- Messaggio originale ---\nData: " + selectedMessage.sent_date + "\nDa: " + selectedMessage.sender_email + "\nA: " + selectedMessage.recipient + "\nOggetto: " + selectedMessage.subject + "\n\n" + selectedMessage.body_plain;

                if (mode === 'reply') {
                    composeTitle.textContent = 'Rispondi';
                    composeTo.value = selectedMessage.sender_email || '';
                    composeCc.value = '';
                    composeBcc.value = '';
                    composeSubject.value = selectedMessage.subject.startsWith('Re:') ? selectedMessage.subject : 'Re: ' + selectedMessage.subject;
                    composeBody.value = "\n\nInviato il " + now + "\n" + quoted;
                } else if (mode === 'reply_all') {
                    composeTitle.textContent = 'Rispondi a tutti';
                    composeTo.value = selectedMessage.sender_email || '';
                    composeCc.value = selectedMessage.cc || '';
                    composeBcc.value = '';
                    composeSubject.value = selectedMessage.subject.startsWith('Re:') ? selectedMessage.subject : 'Re: ' + selectedMessage.subject;
                    composeBody.value = "\n\nInviato il " + now + "\n" + quoted;
                } else if (mode === 'forward') {
                    composeTitle.textContent = 'Inoltra';
                    composeTo.value = '';
                    composeCc.value = '';
                    composeBcc.value = '';
                    composeSubject.value = selectedMessage.subject.startsWith('Fwd:') ? selectedMessage.subject : 'Fwd: ' + selectedMessage.subject;
                    composeBody.value = "\n\nInoltrato il " + now + "\n" + quoted;
                }

                openModal();
            }

            if (openComposeBtn) openComposeBtn.onclick = () => setCompose('new');
            if (closeComposeBtn) closeComposeBtn.onclick = closeModal;
            if (replyBtn) replyBtn.onclick = () => setCompose('reply');
            if (replyAllBtn) replyAllBtn.onclick = () => setCompose('reply_all');
            if (forwardBtn) forwardBtn.onclick = () => setCompose('forward');
            if (deleteBtn) {
                deleteBtn.onclick = async () => {
                    const selectedMessage = getMessageDataFromDom();
                    if (!selectedMessage || !selectedMessage.message_id) {
                        return;
                    }
                    if (!window.confirm('Eliminare il messaggio selezionato?')) {
                        return;
                    }

                    const body = new URLSearchParams({ message_id: String(selectedMessage.message_id) });
                    const response = await fetch('delete-message.php', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                        body
                    });
                    const payload = await response.json();
                    if (!payload || !payload.ok) {
                        alert(payload?.error ? String(payload.error) : 'Errore durante eliminazione');
                        return;
                    }

                    const url = new URL(window.location.href);
                    url.searchParams.delete('message');
                    await refreshMailboxWorkspace(url.toString(), true);
                };
            }
            if (composeModal) {
                composeModal.onclick = (e) => {
                    if (e.target === composeModal) {
                        closeModal();
                    }
                };
            }
        }

        function bindMailboxAjaxEvents() {
            document.querySelectorAll('a.mailbox-link, a.folder-link, a.mail-list-item, a.mail-list-nav-link').forEach((link) => {
                link.onclick = async (event) => {
                    if (link.classList.contains('folder-link') && link.dataset.skipClick === '1') {
                        link.dataset.skipClick = '0';
                        event.preventDefault();
                        return;
                    }
                    event.preventDefault();
                    await refreshMailboxWorkspace(link.href);
                };
            });
            const searchForm = document.getElementById('messageSearchForm');
            if (searchForm) {
                searchForm.onsubmit = async (event) => {
                    event.preventDefault();
                    const formData = new FormData(searchForm);
                    const params = new URLSearchParams();
                    formData.forEach((value, key) => {
                        const normalized = String(value ?? '').trim();
                        if (normalized !== '') {
                            params.append(key, normalized);
                        }
                    });
                    params.set('mpage', '1');
                    params.delete('message');
                    await refreshMailboxWorkspace('index.php?' + params.toString(), true);
                };
            }
            bindFolderDnD();
            bindComposeEvents();
        }

        function bindFolderDnD() {
            document.querySelectorAll('.mail-tree-children').forEach((container) => {
                const folderLinks = Array.from(container.querySelectorAll('a.folder-link[data-folder-id][data-mailbox-id]'));
                if (folderLinks.length < 2) {
                    return;
                }

                let currentOrder = folderLinks.map((link) => Number(link.dataset.folderId || 0)).filter((id) => id > 0);
                const mailboxId = Number(folderLinks[0]?.dataset.mailboxId || 0);
                if (mailboxId <= 0) {
                    return;
                }

                folderLinks.forEach((link) => {
                    link.ondragstart = (event) => {
                        draggedFolderLink = link;
                        link.classList.add('is-dragging');
                        if (event.dataTransfer) {
                            event.dataTransfer.effectAllowed = 'move';
                            event.dataTransfer.setData('text/plain', String(link.dataset.folderId || ''));
                        }
                    };

                    link.ondragend = () => {
                        link.classList.remove('is-dragging');
                        if (draggedFolderLink === link) {
                            draggedFolderLink = null;
                        }
                    };
                });

                container.ondragover = (event) => {
                    if (!draggedFolderLink || !container.contains(draggedFolderLink)) {
                        return;
                    }
                    event.preventDefault();
                    container.classList.add('drop-ready');
                    const siblings = Array.from(container.querySelectorAll('a.folder-link:not(.is-dragging)'));
                    const nextSibling = siblings.find((item) => event.clientY <= item.getBoundingClientRect().top + (item.offsetHeight / 2));
                    if (nextSibling) {
                        container.insertBefore(draggedFolderLink, nextSibling);
                    } else {
                        container.appendChild(draggedFolderLink);
                    }
                };

                container.ondragleave = () => {
                    container.classList.remove('drop-ready');
                };

                container.ondrop = async (event) => {
                    event.preventDefault();
                    container.classList.remove('drop-ready');
                    if (!draggedFolderLink || !container.contains(draggedFolderLink)) {
                        return;
                    }

                    const nextOrder = Array.from(container.querySelectorAll('a.folder-link[data-folder-id]'))
                        .map((item) => Number(item.dataset.folderId || 0))
                        .filter((id) => id > 0);
                    const changed = nextOrder.length === currentOrder.length
                        && nextOrder.some((id, index) => id !== currentOrder[index]);
                    if (!changed) {
                        return;
                    }

                    draggedFolderLink.dataset.skipClick = '1';
                    try {
                        const body = new URLSearchParams({
                            mailbox_id: String(mailboxId),
                            folder_ids: JSON.stringify(nextOrder)
                        });
                        const response = await fetch('reorder-folders.php', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                            body
                        });
                        const payload = await response.json();
                        if (!payload || !payload.ok) {
                            throw new Error(payload?.error ? String(payload.error) : 'Riordino cartelle non riuscito');
                        }
                        currentOrder = nextOrder;
                    } catch (error) {
                        alert(error instanceof Error ? error.message : 'Riordino cartelle non riuscito');
                        await refreshMailboxWorkspace(window.location.href, false);
                    }
                };
            });
        }

        async function autoSyncTick() {
            if (!mailSyncEnabled) return;
            const mailboxIds = getMailboxIdsFromDom();
            if (syncInProgress || mailboxIds.length === 0) return;

            const mailboxId = mailboxIds[syncPointer % mailboxIds.length];
            syncPointer++;
            syncInProgress = true;

            const syncStatus = document.getElementById('syncStatus');
            if (syncStatus) {
                syncStatus.textContent = 'Sincronizzazione in corso...';
            }

            try {
                const body = new URLSearchParams({ mailbox_id: String(mailboxId) });
                const response = await fetch('sync-mailbox.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                    body
                });

                const payload = await response.json();
                if (payload && payload.ok) {
                    const skipped = Boolean(payload.skipped);
                    const synced = Number(payload.stats?.messages_synced || 0);
                    const currentSyncStatus = document.getElementById('syncStatus');
                    if (currentSyncStatus) {
                        currentSyncStatus.textContent = skipped
                            ? 'Dati locali aggiornati · sync automatica ogni 60s'
                            : (synced > 0
                            ? 'Nuove email sincronizzate: ' + synced
                            : 'Sincronizzazione automatica attiva');
                    }

                    if (synced > 0 && mailboxId === getActiveMailboxIdFromUrl()) {
                        await refreshMailboxWorkspace(window.location.href, false);
                    }
                } else {
                    const currentSyncStatus = document.getElementById('syncStatus');
                    if (currentSyncStatus) {
                        currentSyncStatus.textContent = payload?.error ? String(payload.error) : 'Errore sincronizzazione automatica';
                    }
                }
            } catch (err) {
                const currentSyncStatus = document.getElementById('syncStatus');
                if (currentSyncStatus) {
                    currentSyncStatus.textContent = 'Errore sincronizzazione automatica';
                }
            } finally {
                syncInProgress = false;
            }
        }

        window.addEventListener('popstate', async () => {
            if (window.location.search.includes('page=mailbox')) {
                await refreshMailboxWorkspace(window.location.href, false);
            }
        });

        bindMailboxAjaxEvents();
        applyMailboxDecryption();

        // Avvia sync manuale se richiesto dall'URL
        const urlParams = new URLSearchParams(window.location.search);
        const syncStarted = urlParams.get('sync_started');
        const mailboxIdFromUrl = urlParams.get('id');
        if (!blindStorageEnabled && mailSyncEnabled && syncStarted === '1' && mailboxIdFromUrl) {
            // Rimuovi il parametro dall'URL senza ricaricare
            urlParams.delete('sync_started');
            const newUrl = window.location.pathname + '?' + urlParams.toString();
            window.history.replaceState({}, '', newUrl);
            // Avvia sync immediato per la casella specificata
            triggerManualSync(parseInt(mailboxIdFromUrl, 10));
        }

        if (!blindStorageEnabled && mailSyncEnabled) {
            setTimeout(autoSyncTick, 1500);
            setInterval(autoSyncTick, 60000);
        }

        // Funzione per sync manuale non bloccante
        async function triggerManualSync(mailboxId) {
            if (blindStorageEnabled) {
                const syncStatus = document.getElementById('syncStatus');
                if (syncStatus) {
                    syncStatus.textContent = 'Blind storage attivo: sync server-side non disponibile';
                    syncStatus.classList.remove('sync-active');
                }
                return;
            }
            if (!mailSyncEnabled) return;
            if (syncInProgress || !mailboxId) return;

            syncInProgress = true;
            const syncStatus = document.getElementById('syncStatus');
            if (syncStatus) {
                syncStatus.textContent = 'Sincronizzazione manuale in corso...';
                syncStatus.classList.add('sync-active');
            }

            try {
                const body = new URLSearchParams({ mailbox_id: String(mailboxId) });
                const response = await fetch('sync-mailbox.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                    body
                });

                const payload = await response.json();
                if (payload && payload.ok) {
                    const synced = Number(payload.stats?.messages_synced || 0);
                    const currentSyncStatus = document.getElementById('syncStatus');
                    if (currentSyncStatus) {
                        currentSyncStatus.textContent = synced > 0
                            ? 'Sincronizzazione completata: ' + synced + ' nuove email'
                            : 'Sincronizzazione completata';
                        currentSyncStatus.classList.remove('sync-active');
                    }

                    if (synced > 0 && mailboxId === getActiveMailboxIdFromUrl()) {
                        await refreshMailboxWorkspace(window.location.href, false);
                    }
                } else {
                    const currentSyncStatus = document.getElementById('syncStatus');
                    if (currentSyncStatus) {
                        currentSyncStatus.textContent = payload?.error ? String(payload.error) : 'Errore sincronizzazione';
                        currentSyncStatus.classList.remove('sync-active');
                    }
                }
            } catch (err) {
                const currentSyncStatus = document.getElementById('syncStatus');
                if (currentSyncStatus) {
                    currentSyncStatus.textContent = 'Errore sincronizzazione';
                    currentSyncStatus.classList.remove('sync-active');
                }
            } finally {
                syncInProgress = false;
            }
        }
    </script>
    <?php elseif ($page == 'search'): ?>
    <script>
        const serverClientSecretKeyB64 = <?= json_encode($clientCryptoKeyB64, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
        const clientSecretKeyB64 = getBlindPrivateKeyB64() || serverClientSecretKeyB64;
        const searchMessagesCipher = <?= json_encode($searchMessagesCipher ?? [], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;

        function base64ToBytes(base64) {
            const binary = atob(base64);
            const output = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                output[i] = binary.charCodeAt(i);
            }
            return output;
        }

        function decryptSecretboxTextB64(encryptedBase64, keyBytes) {
            const raw = String(encryptedBase64 || '');
            if (raw === '') {
                return '';
            }
            if (raw.startsWith('box1:')) {
                const envelope = base64ToBytes(raw.slice(5));
                if (envelope.length <= 56) {
                    return '';
                }
                const ephemeralPublicKey = envelope.slice(0, 32);
                const nonce = envelope.slice(32, 56);
                const cipher = envelope.slice(56);
                const plain = window.nacl.box.open(cipher, nonce, ephemeralPublicKey, keyBytes);
                if (!plain) {
                    return '';
                }
                return new TextDecoder().decode(plain);
            }
            const payload = base64ToBytes(raw);
            if (payload.length <= 24) {
                return '';
            }
            const nonce = payload.slice(0, 24);
            const cipher = payload.slice(24);
            const plain = window.nacl.secretbox.open(cipher, nonce, keyBytes);
            if (!plain) {
                return '';
            }
            return new TextDecoder().decode(plain);
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.secretbox?.open === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        function formatDate(value) {
            const d = new Date(String(value || '').replace(' ', 'T'));
            if (Number.isNaN(d.getTime())) {
                return '';
            }
            return d.toLocaleString('it-IT', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
        }

        async function runSearchClientSide() {
            const input = document.querySelector('input[name="q"]');
            const list = document.getElementById('searchResultsList');
            const empty = document.getElementById('searchResultsEmpty');
            const title = document.getElementById('searchResultsTitle');
            if (!input || !list || !empty || !title || !clientSecretKeyB64) {
                return;
            }
            await ensureNaclReady();
            const keyBytes = base64ToBytes(clientSecretKeyB64);
            const query = String(input.value || '').trim().toLowerCase();
            const hits = [];
            if (query !== '') {
                for (const item of searchMessagesCipher) {
                    const subject = decryptSecretboxTextB64(item.subject || '', keyBytes);
                    const senderEmail = decryptSecretboxTextB64(item.sender_email || '', keyBytes);
                    if (!subject.toLowerCase().includes(query) && !senderEmail.toLowerCase().includes(query)) {
                        continue;
                    }
                    hits.push({
                        id: Number(item.id || 0),
                        subject: subject || 'Senza oggetto',
                        sender_email: senderEmail,
                        sent_date: formatDate(item.sent_date || '')
                    });
                }
            }
            title.textContent = `${hits.length} risultati trovati`;
            empty.style.display = hits.length === 0 ? '' : 'none';
            list.innerHTML = hits.map((row) => (
                `<div class="message-item" onclick="location.href='?page=message&id=${row.id}'"><div class="message-subject">${String(row.subject).replaceAll('<','&lt;').replaceAll('>','&gt;')}</div><div class="message-meta">Da: ${String(row.sender_email).replaceAll('<','&lt;').replaceAll('>','&gt;')} | Data: ${String(row.sent_date).replaceAll('<','&lt;').replaceAll('>','&gt;')}</div></div>`
            )).join('');
        }

        runSearchClientSide();
    </script>
    <?php elseif ($page == 'attachments'): ?>
    <script>
        const serverClientSecretKeyB64 = <?= json_encode($clientCryptoKeyB64, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
        const clientSecretKeyB64 = getBlindPrivateKeyB64() || serverClientSecretKeyB64;

        function base64ToBytes(base64) {
            const binary = atob(base64);
            const output = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                output[i] = binary.charCodeAt(i);
            }
            return output;
        }

        function decryptSecretboxBytesB64(encryptedBase64, keyBytes) {
            const raw = String(encryptedBase64 || '');
            if (raw === '') {
                return new Uint8Array();
            }
            if (raw.startsWith('box1:')) {
                const envelope = base64ToBytes(raw.slice(5));
                if (envelope.length <= 56) {
                    return new Uint8Array();
                }
                const ephemeralPublicKey = envelope.slice(0, 32);
                const nonce = envelope.slice(32, 56);
                const cipher = envelope.slice(56);
                const plain = window.nacl.box.open(cipher, nonce, ephemeralPublicKey, keyBytes);
                return plain || new Uint8Array();
            }
            const payload = base64ToBytes(raw);
            const maybeText = new TextDecoder().decode(payload);
            if (maybeText.startsWith('box1:')) {
                return decryptSecretboxBytesB64(maybeText, keyBytes);
            }
            if (payload.length <= 24) {
                return new Uint8Array();
            }
            const nonce = payload.slice(0, 24);
            const cipher = payload.slice(24);
            const plain = window.nacl.secretbox.open(cipher, nonce, keyBytes);
            if (!plain) {
                return new Uint8Array();
            }
            return plain;
        }

        function decryptSecretboxTextB64(encryptedBase64, keyBytes) {
            return new TextDecoder().decode(decryptSecretboxBytesB64(encryptedBase64, keyBytes));
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.secretbox?.open === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        async function setupAttachmentsPage() {
            if (!clientSecretKeyB64) {
                return;
            }
            await ensureNaclReady();
            const keyBytes = base64ToBytes(clientSecretKeyB64);
            const query = (new URLSearchParams(window.location.search).get('q') || '').trim().toLowerCase();

            let visibleRows = 0;
            document.querySelectorAll('tr.attachment-row').forEach((row) => {
                const filename = decryptSecretboxTextB64(row.dataset.filenameEnc || '', keyBytes);
                const sender = decryptSecretboxTextB64(row.dataset.senderEnc || '', keyBytes);
                const senderEmail = decryptSecretboxTextB64(row.dataset.senderEmailEnc || '', keyBytes);
                const subject = decryptSecretboxTextB64(row.dataset.subjectEnc || '', keyBytes);
                const nameNode = row.querySelector('.att-dec-filename');
                const senderNode = row.querySelector('.att-dec-sender');
                const senderEmailNode = row.querySelector('.att-dec-sender-email');
                const subjectNode = row.querySelector('.att-dec-subject');
                if (nameNode) nameNode.textContent = filename;
                if (senderNode) senderNode.textContent = sender;
                if (senderEmailNode) senderEmailNode.textContent = senderEmail;
                if (subjectNode) subjectNode.textContent = subject;

                const haystack = `${filename} ${sender} ${senderEmail} ${subject}`.toLowerCase();
                const visible = query === '' || haystack.includes(query);
                row.style.display = visible ? '' : 'none';
                if (visible) {
                    visibleRows += 1;
                }
            });

            const info = document.querySelector('.card p[style*="font-size:13px"]');
            if (info) {
                info.textContent = `Allegati visibili: ${visibleRows}`;
            }

            const forwardName = document.getElementById('forwardAttachmentName');
            if (forwardName) {
                forwardName.value = decryptSecretboxTextB64(forwardName.dataset.encValue || '', keyBytes);
            }

            document.querySelectorAll('.attachment-client-download').forEach((link) => {
                link.onclick = async (event) => {
                    event.preventDefault();
                    const attachmentId = Number(link.getAttribute('data-attachment-id') || 0);
                    if (attachmentId <= 0) {
                        return;
                    }
                    const inline = link.getAttribute('data-inline') === '1' ? '1' : '0';
                    const response = await fetch('download.php?id=' + attachmentId + '&cipher=1&inline=' + inline, {
                        headers: { 'Accept': 'application/json' }
                    });
                    const payload = await response.json();
                    if (!payload?.ok) {
                        alert(payload?.error ? String(payload.error) : 'Download non disponibile');
                        return;
                    }
                    const fileName = decryptSecretboxTextB64(String(payload.filename_encrypted || ''), keyBytes) || 'allegato.bin';
                    const fileBytes = decryptSecretboxBytesB64(String(payload.content_encrypted || ''), keyBytes);
                    const blob = new Blob([fileBytes], { type: String(payload.mime_type || 'application/octet-stream') });
                    const url = URL.createObjectURL(blob);
                    if (inline === '1') {
                        window.open(url, '_blank', 'noopener');
                        setTimeout(() => URL.revokeObjectURL(url), 5000);
                        return;
                    }
                    const tmp = document.createElement('a');
                    tmp.href = url;
                    tmp.download = fileName;
                    document.body.appendChild(tmp);
                    tmp.click();
                    tmp.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 5000);
                };
            });
        }

        setupAttachmentsPage();
    </script>
    <?php elseif ($page == 'message'): ?>
    <script>
        const serverClientSecretKeyB64 = <?= json_encode($clientCryptoKeyB64, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
        const clientSecretKeyB64 = getBlindPrivateKeyB64() || serverClientSecretKeyB64;

        function base64ToBytes(base64) {
            const binary = atob(base64);
            const output = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                output[i] = binary.charCodeAt(i);
            }
            return output;
        }

        function decryptSecretboxBytesB64(encryptedBase64, keyBytes) {
            const raw = String(encryptedBase64 || '');
            if (raw === '') {
                return new Uint8Array();
            }
            if (raw.startsWith('box1:')) {
                const envelope = base64ToBytes(raw.slice(5));
                if (envelope.length <= 56) {
                    throw new Error('Envelope non valido');
                }
                const ephemeralPublicKey = envelope.slice(0, 32);
                const nonce = envelope.slice(32, 56);
                const cipher = envelope.slice(56);
                const plain = window.nacl.box.open(cipher, nonce, ephemeralPublicKey, keyBytes);
                if (!plain) {
                    throw new Error('Decriptazione box fallita');
                }
                return plain;
            }
            const payload = base64ToBytes(raw);
            const maybeText = new TextDecoder().decode(payload);
            if (maybeText.startsWith('box1:')) {
                return decryptSecretboxBytesB64(maybeText, keyBytes);
            }
            if (payload.length <= 24) {
                return new Uint8Array();
            }
            const nonce = payload.slice(0, 24);
            const cipher = payload.slice(24);
            const plain = window.nacl.secretbox.open(cipher, nonce, keyBytes);
            if (!plain) {
                throw new Error('Decriptazione fallita');
            }
            return plain;
        }

        function decryptSecretboxTextB64(encryptedBase64, keyBytes) {
            return new TextDecoder().decode(decryptSecretboxBytesB64(encryptedBase64, keyBytes));
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.secretbox?.open === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        async function decryptMessagePage() {
            if (!clientSecretKeyB64) {
                return;
            }
            await ensureNaclReady();
            const keyBytes = base64ToBytes(clientSecretKeyB64);
            document.querySelectorAll('.mail-dec-field[data-enc-value]').forEach((node) => {
                try {
                    node.textContent = decryptSecretboxTextB64(node.getAttribute('data-enc-value') || '', keyBytes);
                } catch (error) {
                    node.textContent = '';
                }
            });
            document.querySelectorAll('.mail-dec-body').forEach((node) => {
                try {
                    node.textContent = decryptSecretboxTextB64(node.getAttribute('data-enc-plain') || '', keyBytes);
                } catch (error) {
                    node.textContent = '';
                }
            });
            document.querySelectorAll('.attachment-client-download').forEach((link) => {
                link.onclick = async (event) => {
                    event.preventDefault();
                    const attachmentId = Number(link.getAttribute('data-attachment-id') || 0);
                    if (attachmentId <= 0) {
                        return;
                    }
                    const inline = link.getAttribute('data-inline') === '1' ? '1' : '0';
                    const response = await fetch('download.php?id=' + attachmentId + '&cipher=1&inline=' + inline, {
                        headers: { 'Accept': 'application/json' }
                    });
                    const payload = await response.json();
                    if (!payload?.ok) {
                        alert(payload?.error ? String(payload.error) : 'Download non disponibile');
                        return;
                    }
                    const fileName = decryptSecretboxTextB64(String(payload.filename_encrypted || ''), keyBytes) || 'allegato.bin';
                    const fileBytes = decryptSecretboxBytesB64(String(payload.content_encrypted || ''), keyBytes);
                    const blob = new Blob([fileBytes], { type: String(payload.mime_type || 'application/octet-stream') });
                    const url = URL.createObjectURL(blob);
                    if (inline === '1') {
                        window.open(url, '_blank', 'noopener');
                        setTimeout(() => URL.revokeObjectURL(url), 5000);
                        return;
                    }
                    const tmp = document.createElement('a');
                    tmp.href = url;
                    tmp.download = fileName;
                    document.body.appendChild(tmp);
                    tmp.click();
                    tmp.remove();
                    setTimeout(() => URL.revokeObjectURL(url), 5000);
                };
            });
        }

        decryptMessagePage();
    </script>
    <?php endif; ?>
</body>
</html>

<?php
function normalizeSenderEmail(string $senderEmail): string {
    $value = trim(mb_strtolower($senderEmail, 'UTF-8'));
    if ($value === '') {
        return '';
    }
    if (preg_match('/<([^>]+)>/', $value, $matches)) {
        $value = trim($matches[1]);
    }
    $value = trim($value, " \t\n\r\0\x0B\"'");
    return filter_var($value, FILTER_VALIDATE_EMAIL) ? $value : '';
}

function renderEmailBody(array $message, array $attachments = []): string {
    $bodyHtml = trim((string)($message['body_html'] ?? ''));
    if ($bodyHtml !== '') {
        if (!containsHtmlMarkup($bodyHtml)) {
            $plainBody = trim((string)($message['body_plain'] ?? ''));
            if ($plainBody === '') {
                $plainBody = $bodyHtml;
            }
            return '<div class="mail-body mail-body-plain">' . htmlspecialchars(normalizePlainTextBody($plainBody)) . '</div>';
        }

        $safeHtml = sanitizeEmailHtml(resolveInlineImageSources($bodyHtml, $attachments));
        if ($safeHtml !== '') {
            return '<div class="mail-body mail-body-html"><div class="mail-body-html-content">' . $safeHtml . '</div></div>';
        }
    }

    return '<div class="mail-body mail-body-plain">' . htmlspecialchars(normalizePlainTextBody((string)($message['body_plain'] ?? ''))) . '</div>';
}

function normalizePlainTextBody(string $body): string {
    if ($body === '') {
        return '';
    }

    $normalized = str_replace(["\r\n", "\r"], "\n", $body);
    $normalized = str_replace("\0", '', $normalized);
    return $normalized;
}

function containsHtmlMarkup(string $content): bool {
    return preg_match('/<(?:!doctype|html|head|body|div|p|br|span|strong|em|b|i|u|ul|ol|li|table|thead|tbody|tr|td|th|blockquote|pre|code|a|img|hr|h[1-6])\b/i', $content) === 1;
}

function resolveInlineImageSources(string $html, array $attachments): string {
    if ($html === '' || empty($attachments)) {
        return $html;
    }

    $cidToAttachmentMap = [];
    foreach ($attachments as $attachment) {
        $attachmentId = (int)($attachment['id'] ?? 0);
        if ($attachmentId <= 0) {
            continue;
        }

        $contentId = normalizeInlineContentId((string)($attachment['content_id'] ?? ''));
        if ($contentId !== '') {
            $cidToAttachmentMap[$contentId] = $attachmentId;
        }

        $filename = trim((string)($attachment['filename'] ?? ''));
        if ($filename !== '') {
            $cidToAttachmentMap[strtolower($filename)] = $attachmentId;
        }
    }

    if (empty($cidToAttachmentMap)) {
        return $html;
    }

    $html = (string)preg_replace_callback(
        '/(\bsrc\s*=\s*["\'])\s*cid:([^"\']+)(["\'])/i',
        static function(array $matches) use ($cidToAttachmentMap): string {
            $attachmentId = resolveInlineAttachmentIdFromCid((string)($matches[2] ?? ''), $cidToAttachmentMap);
            if ($attachmentId === null) {
                return (string)$matches[0];
            }

            $inlineUrl = htmlspecialchars(buildInlineAttachmentUrl((int)$attachmentId), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            return (string)$matches[1] . $inlineUrl . (string)$matches[3];
        },
        $html
    );

    return (string)preg_replace_callback(
        '/(\bsrc\s*=\s*)cid:([^\s>"\']+)/i',
        static function(array $matches) use ($cidToAttachmentMap): string {
            $attachmentId = resolveInlineAttachmentIdFromCid((string)($matches[2] ?? ''), $cidToAttachmentMap);
            if ($attachmentId === null) {
                return (string)$matches[0];
            }

            $inlineUrl = htmlspecialchars(buildInlineAttachmentUrl((int)$attachmentId), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
            return (string)$matches[1] . $inlineUrl;
        },
        $html
    );
}

function normalizeInlineContentId(string $value): string {
    $normalized = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($normalized === '') {
        return '';
    }

    if (str_starts_with(strtolower($normalized), 'cid:')) {
        $normalized = substr($normalized, 4);
    }

    $normalized = trim($normalized, " \t\n\r\0\x0B<>\"'");
    return strtolower($normalized);
}

function resolveInlineAttachmentIdFromCid(string $rawCid, array $cidToAttachmentMap): ?int {
    $normalizedCid = normalizeInlineContentId($rawCid);
    if ($normalizedCid === '') {
        return null;
    }

    $attachmentId = $cidToAttachmentMap[$normalizedCid] ?? null;
    if ($attachmentId === null) {
        $decodedCid = normalizeInlineContentId(rawurldecode($rawCid));
        if ($decodedCid !== '') {
            $attachmentId = $cidToAttachmentMap[$decodedCid] ?? null;
        }
    }
    if ($attachmentId === null) {
        $basenameCid = basename($normalizedCid);
        $attachmentId = $cidToAttachmentMap[strtolower($basenameCid)] ?? null;
    }

    return $attachmentId !== null ? (int)$attachmentId : null;
}

function buildInlineAttachmentUrl(int $attachmentId): string {
    $basePath = '';
    if (!empty($_SERVER['SCRIPT_NAME'])) {
        $scriptDir = str_replace('\\', '/', dirname((string)$_SERVER['SCRIPT_NAME']));
        $scriptDir = trim($scriptDir);
        if ($scriptDir !== '' && $scriptDir !== '.' && $scriptDir !== '/') {
            $basePath = '/' . trim($scriptDir, '/');
        }
    }

    return $basePath . '/download.php?id=' . $attachmentId . '&inline=1';
}

function sanitizeEmailHtml(string $html): string {
    $html = trim($html);
    if ($html === '') {
        return '';
    }

    $fallbackAllowedTags = '<a><p><br><div><span><strong><em><b><i><u><ul><ol><li><table><thead><tbody><tr><td><th><blockquote><pre><code><img><hr><h1><h2><h3><h4><h5><h6>';

    if (!class_exists('DOMDocument')) {
        return strip_tags($html, $fallbackAllowedTags);
    }

    $internalErrors = libxml_use_internal_errors(true);
    $dom = new DOMDocument('1.0', 'UTF-8');
    $loaded = $dom->loadHTML(
        '<?xml encoding="utf-8" ?><!DOCTYPE html><html><body>' . $html . '</body></html>',
        LIBXML_HTML_NOIMPLIED | LIBXML_HTML_NODEFDTD
    );
    libxml_clear_errors();
    libxml_use_internal_errors($internalErrors);

    if (!$loaded) {
        return strip_tags($html, $fallbackAllowedTags);
    }

    $forbiddenTags = ['script', 'style', 'iframe', 'object', 'embed', 'form', 'input', 'button', 'textarea', 'select', 'option', 'link', 'meta', 'base', 'svg', 'math'];
    foreach ($forbiddenTags as $forbiddenTag) {
        while (true) {
            $nodes = $dom->getElementsByTagName($forbiddenTag);
            if ($nodes->length === 0) {
                break;
            }
            $nodes->item(0)->parentNode?->removeChild($nodes->item(0));
        }
    }

    $allowedTags = ['html', 'body', 'a', 'p', 'br', 'div', 'span', 'strong', 'em', 'b', 'i', 'u', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tr', 'td', 'th', 'blockquote', 'pre', 'code', 'img', 'hr', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6'];
    $allowedAttributes = ['href', 'src', 'srcset', 'data-src', 'data-original', 'alt', 'title', 'width', 'height', 'colspan', 'rowspan', 'style', 'class'];

    $allNodes = [];
    foreach ($dom->getElementsByTagName('*') as $node) {
        $allNodes[] = $node;
    }

    foreach ($allNodes as $node) {
        if (!$node instanceof DOMElement) {
            continue;
        }

        $tagName = strtolower($node->tagName);
        if (!in_array($tagName, $allowedTags, true)) {
            $textNode = $dom->createTextNode($node->textContent);
            $node->parentNode?->replaceChild($textNode, $node);
            continue;
        }

        for ($i = $node->attributes->length - 1; $i >= 0; $i--) {
            $attr = $node->attributes->item($i);
            if (!$attr) {
                continue;
            }
            $attrName = strtolower($attr->name);
            if (str_starts_with($attrName, 'on')) {
                $node->removeAttributeNode($attr);
                continue;
            }
            if (!in_array($attrName, $allowedAttributes, true)) {
                $node->removeAttributeNode($attr);
                continue;
            }
            if ($attrName === 'style') {
                $safeStyle = sanitizeEmailInlineStyle($attr->value);
                if ($safeStyle === '') {
                    $node->removeAttribute('style');
                } else {
                    $node->setAttribute('style', $safeStyle);
                }
                continue;
            }
            if ($attrName === 'href') {
                $safeHref = sanitizeEmailHtmlUri($attr->value, false);
                if ($safeHref === null) {
                    $node->removeAttribute('href');
                } else {
                    $node->setAttribute('href', $safeHref);
                    if ($tagName === 'a') {
                        $node->setAttribute('target', '_blank');
                        $node->setAttribute('rel', 'noopener noreferrer nofollow');
                    }
                }
                continue;
            }
            if ($attrName === 'src') {
                $safeSrc = sanitizeEmailHtmlUri($attr->value, true);
                if ($safeSrc === null) {
                    $node->removeAttribute('src');
                } else {
                    $node->setAttribute('src', $safeSrc);
                }
                continue;
            }
            if ($attrName === 'srcset') {
                $safeSrc = sanitizeEmailSrcset($attr->value);
                if ($safeSrc === null) {
                    $node->removeAttribute('srcset');
                } else {
                    $node->setAttribute('srcset', $safeSrc);
                }
            }
        }

        if ($tagName === 'img' && !$node->hasAttribute('src')) {
            $fallbackSrc = '';
            if ($node->hasAttribute('data-src')) {
                $fallbackSrc = (string)$node->getAttribute('data-src');
            } elseif ($node->hasAttribute('data-original')) {
                $fallbackSrc = (string)$node->getAttribute('data-original');
            }
            if ($fallbackSrc !== '') {
                $safeFallbackSrc = sanitizeEmailHtmlUri($fallbackSrc, true);
                if ($safeFallbackSrc !== null) {
                    $node->setAttribute('src', $safeFallbackSrc);
                }
            }
        }

        if ($tagName === 'img' && !$node->hasAttribute('src')) {
            $node->parentNode?->removeChild($node);
        }
    }

    $bodyNode = $dom->getElementsByTagName('body')->item(0);
    if (!$bodyNode) {
        return strip_tags($html, $fallbackAllowedTags);
    }

    $result = '';
    foreach ($bodyNode->childNodes as $child) {
        $result .= $dom->saveHTML($child);
    }

    $result = trim($result);
    if ($result === '') {
        return strip_tags($html, $fallbackAllowedTags);
    }

    return $result;
}

function sanitizeEmailHtmlUri(string $value, bool $isImage): ?string {
    $uri = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($uri === '') {
        return null;
    }

    $normalized = strtolower($uri);
    if (str_starts_with($normalized, 'javascript:') || str_starts_with($normalized, 'vbscript:') || str_starts_with($normalized, 'file:')) {
        return null;
    }

    if ($isImage) {
        if (str_starts_with($normalized, 'http://') || str_starts_with($normalized, 'https://') || str_starts_with($normalized, '//')) {
            return Config::MAIL_REMOTE_IMAGES_ENABLED ? $uri : null;
        }
        if (str_starts_with($normalized, 'data:')) {
            if (preg_match('/^data:image\/(png|jpe?g|gif|webp|bmp);base64,/i', $uri) !== 1) {
                return null;
            }
            return $uri;
        }
        if (str_starts_with($normalized, 'cid:') || str_starts_with($normalized, '/')) {
            return $uri;
        }
        return null;
    }

    if (preg_match('#^(https?://|mailto:|tel:|/|\#)#i', $uri) === 1) {
        return $uri;
    }

    return null;
}

function sanitizeEmailInlineStyle(string $value): string {
    $style = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($style === '') {
        return '';
    }

    $style = preg_replace('/[\x00-\x1F\x7F]/u', '', $style) ?? '';
    if ($style === '') {
        return '';
    }

    $normalized = mb_strtolower($style, 'UTF-8');
    if (str_contains($normalized, 'expression(') || str_contains($normalized, '@import') || str_contains($normalized, 'javascript:') || str_contains($normalized, 'vbscript:') || str_contains($normalized, 'behavior:')) {
        return '';
    }

    return $style;
}

function sanitizeEmailSrcset(string $value): ?string {
    $source = trim(html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    if ($source === '') {
        return null;
    }

    $candidates = array_filter(array_map('trim', explode(',', $source)));
    $safe = [];
    foreach ($candidates as $candidate) {
        $parts = preg_split('/\s+/', $candidate, 2);
        $url = (string)($parts[0] ?? '');
        $descriptor = isset($parts[1]) ? trim($parts[1]) : '';
        $safeUrl = sanitizeEmailHtmlUri($url, true);
        if ($safeUrl === null) {
            continue;
        }
        $safe[] = $descriptor !== '' ? ($safeUrl . ' ' . $descriptor) : $safeUrl;
    }

    if (empty($safe)) {
        return null;
    }

    return implode(', ', $safe);
}

function formatSize($bytes) {
    $units = ['B', 'KB', 'MB', 'GB'];
    $bytes = max($bytes, 0);
    $pow = floor(($bytes ? log($bytes) : 0) / log(1024));
    $pow = min($pow, count($units) - 1);
    $bytes /= pow(1024, $pow);
    return round($bytes, 2) . ' ' . $units[$pow];
}
?>
