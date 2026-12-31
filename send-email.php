<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'SmtpClient.php';
require_once 'SyncManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

function normalizeRecipientsList(string $raw): array {
    $raw = str_replace(';', ',', $raw);
    $items = array_filter(array_map('trim', explode(',', $raw)));
    $valid = [];
    foreach ($items as $item) {
        if (preg_match('/<([^>]+)>/', $item, $matches)) {
            $item = trim($matches[1]);
        }
        if (filter_var($item, FILTER_VALIDATE_EMAIL)) {
            $valid[] = strtolower($item);
        }
    }
    return array_values(array_unique($valid));
}

function encodeMailHeader(string $value): string {
    $value = trim($value);
    if ($value === '') {
        return '';
    }
    if (function_exists('mb_encode_mimeheader')) {
        return mb_encode_mimeheader($value, 'UTF-8', 'B', "\r\n");
    }
    return '=?UTF-8?B?' . base64_encode($value) . '?=';
}

function normalizeMailBody(string $body): string {
    $body = str_replace(["\r\n", "\r"], "\n", $body);
    return str_replace("\n", "\r\n", $body);
}

function buildFromHeader(?string $email, string $name = ''): ?string {
    $email = trim((string)$email);
    if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return null;
    }
    $name = trim($name);
    if ($name === '') {
        return $email;
    }
    return encodeMailHeader($name) . " <{$email}>";
}

function sendWithPhpMail(array $mailData): void {
    $to = normalizeRecipientsList((string)($mailData['to'] ?? ''));
    $cc = normalizeRecipientsList((string)($mailData['cc'] ?? ''));
    $bcc = normalizeRecipientsList((string)($mailData['bcc'] ?? ''));
    $allRecipients = array_values(array_unique(array_merge($to, $cc, $bcc)));
    if (empty($allRecipients)) {
        throw new Exception('Inserisci almeno un destinatario');
    }

    $subject = trim((string)($mailData['subject'] ?? ''));
    $body = normalizeMailBody((string)($mailData['body'] ?? ''));
    $attachments = is_array($mailData['attachments'] ?? null) ? $mailData['attachments'] : [];
    $headers = ['MIME-Version: 1.0'];

    $fromHeader = buildFromHeader((string)($mailData['from_email'] ?? ''), (string)($mailData['from_name'] ?? ''));
    if ($fromHeader !== null) {
        $headers[] = 'From: ' . $fromHeader;
        if (preg_match('/<([^>]+)>/', $fromHeader, $m)) {
            $headers[] = 'Reply-To: ' . trim($m[1]);
        } else {
            $headers[] = 'Reply-To: ' . trim($fromHeader);
        }
    }
    if (!empty($cc)) {
        $headers[] = 'Cc: ' . implode(', ', $cc);
    }
    if (!empty($bcc)) {
        $headers[] = 'Bcc: ' . implode(', ', $bcc);
    }

    $validAttachments = array_values(array_filter($attachments, static function($item): bool {
        return is_array($item)
            && isset($item['filename'], $item['content'])
            && is_string($item['filename'])
            && is_string($item['content'])
            && trim($item['filename']) !== '';
    }));

    if (empty($validAttachments)) {
        $headers[] = 'Content-Type: text/plain; charset=UTF-8';
        $headers[] = 'Content-Transfer-Encoding: 8bit';
        $messageBody = $body;
    } else {
        $boundary = 'paprica_' . bin2hex(random_bytes(12));
        $headers[] = 'Content-Type: multipart/mixed; boundary="' . $boundary . '"';
        $messageBody = '--' . $boundary . "\r\n";
        $messageBody .= "Content-Type: text/plain; charset=UTF-8\r\n";
        $messageBody .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
        $messageBody .= $body . "\r\n";

        foreach ($validAttachments as $attachment) {
            $filename = str_replace(["\r", "\n", '"'], [' ', ' ', "'"], (string)$attachment['filename']);
            $mimeType = trim((string)($attachment['mime_type'] ?? 'application/octet-stream'));
            if ($mimeType === '') {
                $mimeType = 'application/octet-stream';
            }
            $messageBody .= '--' . $boundary . "\r\n";
            $messageBody .= 'Content-Type: ' . $mimeType . '; name="' . $filename . '"' . "\r\n";
            $messageBody .= "Content-Transfer-Encoding: base64\r\n";
            $messageBody .= 'Content-Disposition: attachment; filename="' . $filename . '"' . "\r\n\r\n";
            $messageBody .= chunk_split(base64_encode((string)$attachment['content']), 76, "\r\n");
        }
        $messageBody .= '--' . $boundary . "--\r\n";
    }

    $toHeader = implode(', ', $to);
    if ($toHeader === '') {
        $toHeader = implode(', ', $allRecipients);
    }
    $subjectHeader = encodeMailHeader($subject);
    $additionalParams = '';
    $fromEmail = trim((string)($mailData['from_email'] ?? ''));
    if ($fromEmail !== '' && filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
        $additionalParams = '-f ' . $fromEmail;
    }

    $sent = $additionalParams !== ''
        ? @mail($toHeader, $subjectHeader, $messageBody, implode("\r\n", $headers), $additionalParams)
        : @mail($toHeader, $subjectHeader, $messageBody, implode("\r\n", $headers));
    if (!$sent) {
        throw new Exception('Invio fallito con mail() interna. Verifica la configurazione sendmail/SMTP di PHP.');
    }
}

session_start();
Config::init();

$db = new Database(Config::DB_PATH);
$auth = new AuthManager($db);
$auth->requireAuth();
$auth->setupCrypto();

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.php?page=compose');
    exit;
}

$userId = (int)$_SESSION['user_id'];
$smtpId = (int)($_POST['smtp_id'] ?? 0);
$redirect = (string)($_POST['redirect'] ?? 'index.php?page=compose');
if ($redirect === '' || !str_starts_with($redirect, 'index.php')) {
    $redirect = 'index.php?page=compose';
}
$separator = str_contains($redirect, '?') ? '&' : '?';

try {
    $smtpAccount = null;
    if ($smtpId > 0) {
        $smtpAccount = $db->getSmtpAccount($smtpId, $userId);
        if (!$smtpAccount) {
            throw new Exception('Account SMTP non trovato');
        }
    }

    $rawAttachmentIds = $_POST['attachment_ids'] ?? [];
    if (!is_array($rawAttachmentIds)) {
        $rawAttachmentIds = [$rawAttachmentIds];
    }
    $attachmentIds = [];
    foreach ($rawAttachmentIds as $rawAttachmentId) {
        $attachmentId = (int)$rawAttachmentId;
        if ($attachmentId > 0 && !in_array($attachmentId, $attachmentIds, true)) {
            $attachmentIds[] = $attachmentId;
        }
    }

    $attachments = [];
    if (!empty($attachmentIds)) {
        $syncManager = new SyncManager($db, $_SESSION['crypto_manager']);
        foreach ($attachmentIds as $attachmentId) {
            $attachment = $db->getAttachmentForUser($attachmentId, $userId);
            if (!$attachment) {
                continue;
            }
            $attachments[] = [
                'filename' => (string)$attachment['filename'],
                'mime_type' => (string)($attachment['mime_type'] ?? 'application/octet-stream'),
                'content' => $syncManager->getAttachmentContent($attachmentId)
            ];
        }
    }

    $mailData = [
        'from_email' => '',
        'from_name' => '',
        'to' => trim((string)($_POST['to'] ?? '')),
        'cc' => trim((string)($_POST['cc'] ?? '')),
        'bcc' => trim((string)($_POST['bcc'] ?? '')),
        'subject' => trim((string)($_POST['subject'] ?? '')),
        'body' => (string)($_POST['body'] ?? ''),
        'attachments' => $attachments
    ];

    if ($smtpAccount) {
        $client = new SmtpClient(
            $smtpAccount['host'],
            (int)$smtpAccount['port'],
            $smtpAccount['username'],
            $smtpAccount['password'],
            (bool)$smtpAccount['use_ssl'],
            (bool)$smtpAccount['use_tls']
        );
        $mailData['from_email'] = (string)$smtpAccount['from_email'];
        $mailData['from_name'] = (string)($smtpAccount['from_name'] ?? '');
        $client->send($mailData);
        $db->touchSmtpLastUsed($smtpId);
    } else {
        $mailboxes = $db->getMailboxes($userId);
        foreach ($mailboxes as $mailbox) {
            $candidate = trim((string)($mailbox['username'] ?? ''));
            if (filter_var($candidate, FILTER_VALIDATE_EMAIL)) {
                $mailData['from_email'] = $candidate;
                $mailData['from_name'] = (string)($mailbox['name'] ?? '');
                break;
            }
        }
        sendWithPhpMail($mailData);
    }

    header("Location: {$redirect}{$separator}sent=1");
    exit;
} catch (Throwable $e) {
    $message = urlencode($e->getMessage());
    header("Location: {$redirect}{$separator}send_error={$message}");
    exit;
}
