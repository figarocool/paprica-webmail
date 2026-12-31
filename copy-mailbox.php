<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';
require_once 'EmailClient.php';
require_once 'SyncManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();

header('Content-Type: application/json; charset=utf-8');

if (Config::BLIND_STORAGE_ENABLED) {
    http_response_code(403);
    echo json_encode([
        'ok' => false,
        'error' => 'Modalità blind storage attiva: copia server-side disabilitata'
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function normalizeLineBreaks(string $value): string {
    $value = str_replace(["\r\n", "\r"], "\n", $value);
    return str_replace("\n", "\r\n", $value);
}

function sanitizeHeaderValue(string $value): string {
    return trim(str_replace(["\r", "\n"], ' ', $value));
}

function encodeHeaderValue(string $value): string {
    $safe = sanitizeHeaderValue($value);
    if ($safe === '') {
        return '';
    }
    return '=?UTF-8?B?' . base64_encode($safe) . '?=';
}

function buildRawMessagePayload(array $message, array $attachments, SyncManager $syncManager): array {
    $fromEmail = trim((string)($message['sender_email'] ?? ''));
    if (!filter_var($fromEmail, FILTER_VALIDATE_EMAIL)) {
        $fromEmail = 'archive@localhost.localdomain';
    }
    $fromName = trim((string)($message['sender'] ?? ''));
    $fromHeader = $fromName !== '' ? encodeHeaderValue($fromName) . " <{$fromEmail}>" : "<{$fromEmail}>";

    $toHeader = sanitizeHeaderValue((string)($message['recipient'] ?? ''));
    if ($toHeader === '') {
        $toHeader = '<' . $fromEmail . '>';
    }
    $ccHeader = sanitizeHeaderValue((string)($message['cc'] ?? ''));
    $bccHeader = sanitizeHeaderValue((string)($message['bcc'] ?? ''));
    $subject = encodeHeaderValue((string)($message['subject'] ?? 'Senza oggetto'));
    $sentDate = trim((string)($message['sent_date'] ?? ''));
    $dateHeader = $sentDate !== '' && strtotime($sentDate) !== false
        ? date(DATE_RFC2822, strtotime($sentDate))
        : date(DATE_RFC2822);

    $bodyPlain = normalizeLineBreaks((string)($message['body_plain'] ?? ''));
    $bodyHtml = normalizeLineBreaks((string)($message['body_html'] ?? ''));
    if ($bodyPlain === '' && $bodyHtml === '') {
        $bodyPlain = '(messaggio copiato da archivio)';
    }

    $headers = [];
    $headers[] = 'From: ' . $fromHeader;
    $headers[] = 'To: ' . $toHeader;
    if ($ccHeader !== '') {
        $headers[] = 'Cc: ' . $ccHeader;
    }
    if ($bccHeader !== '') {
        $headers[] = 'Bcc: ' . $bccHeader;
    }
    $headers[] = 'Subject: ' . $subject;
    $headers[] = 'Date: ' . $dateHeader;
    $headers[] = 'MIME-Version: 1.0';
    $headers[] = 'X-Paprica-Copied: 1';
    $headers[] = 'X-Paprica-Source-Message-Id: ' . (int)($message['id'] ?? 0);

    $attachmentPayloads = [];
    foreach ($attachments as $attachment) {
        try {
            $attachmentPayloads[] = [
                'filename' => (string)$attachment['filename'],
                'mime_type' => (string)($attachment['mime_type'] ?? 'application/octet-stream'),
                'content' => $syncManager->getAttachmentContent((int)$attachment['id'])
            ];
        } catch (Throwable $e) {
        }
    }

    $body = '';
    if (empty($attachmentPayloads)) {
        if ($bodyHtml !== '' && $bodyPlain !== '') {
            $altBoundary = 'paprica_alt_' . bin2hex(random_bytes(10));
            $headers[] = 'Content-Type: multipart/alternative; boundary="' . $altBoundary . '"';
            $body .= '--' . $altBoundary . "\r\n";
            $body .= "Content-Type: text/plain; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyPlain . "\r\n";
            $body .= '--' . $altBoundary . "\r\n";
            $body .= "Content-Type: text/html; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyHtml . "\r\n";
            $body .= '--' . $altBoundary . "--\r\n";
        } elseif ($bodyHtml !== '') {
            $headers[] = 'Content-Type: text/html; charset=UTF-8';
            $headers[] = 'Content-Transfer-Encoding: 8bit';
            $body .= $bodyHtml;
        } else {
            $headers[] = 'Content-Type: text/plain; charset=UTF-8';
            $headers[] = 'Content-Transfer-Encoding: 8bit';
            $body .= $bodyPlain;
        }
    } else {
        $mixedBoundary = 'paprica_mix_' . bin2hex(random_bytes(10));
        $headers[] = 'Content-Type: multipart/mixed; boundary="' . $mixedBoundary . '"';
        if ($bodyHtml !== '' && $bodyPlain !== '') {
            $altBoundary = 'paprica_alt_' . bin2hex(random_bytes(8));
            $body .= '--' . $mixedBoundary . "\r\n";
            $body .= 'Content-Type: multipart/alternative; boundary="' . $altBoundary . '"' . "\r\n\r\n";
            $body .= '--' . $altBoundary . "\r\n";
            $body .= "Content-Type: text/plain; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyPlain . "\r\n";
            $body .= '--' . $altBoundary . "\r\n";
            $body .= "Content-Type: text/html; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyHtml . "\r\n";
            $body .= '--' . $altBoundary . "--\r\n";
        } elseif ($bodyHtml !== '') {
            $body .= '--' . $mixedBoundary . "\r\n";
            $body .= "Content-Type: text/html; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyHtml . "\r\n";
        } else {
            $body .= '--' . $mixedBoundary . "\r\n";
            $body .= "Content-Type: text/plain; charset=UTF-8\r\n";
            $body .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $body .= $bodyPlain . "\r\n";
        }

        foreach ($attachmentPayloads as $attachmentPayload) {
            $attachmentName = str_replace(["\r", "\n", '"'], [' ', ' ', "'"], (string)$attachmentPayload['filename']);
            $mimeType = trim((string)$attachmentPayload['mime_type']);
            if ($mimeType === '') {
                $mimeType = 'application/octet-stream';
            }
            $body .= '--' . $mixedBoundary . "\r\n";
            $body .= 'Content-Type: ' . $mimeType . '; name="' . $attachmentName . '"' . "\r\n";
            $body .= "Content-Transfer-Encoding: base64\r\n";
            $body .= 'Content-Disposition: attachment; filename="' . $attachmentName . '"' . "\r\n\r\n";
            $body .= chunk_split(base64_encode((string)$attachmentPayload['content']), 76, "\r\n");
        }
        $body .= '--' . $mixedBoundary . "--\r\n";
    }

    $body = preg_replace('/^\./m', '..', $body);
    return [
        'raw' => implode("\r\n", $headers) . "\r\n\r\n" . $body,
        'sent_date' => (string)($message['sent_date'] ?? ''),
        'attachments_count' => count($attachmentPayloads)
    ];
}

function jobResponse(array $job): array {
    $totalMessages = max(0, (int)($job['total_messages'] ?? 0));
    $offset = max(0, (int)($job['offset'] ?? 0));
    $percent = $totalMessages > 0 ? (int)floor(($offset / $totalMessages) * 100) : 100;
    return [
        'ok' => true,
        'job_id' => (string)($job['job_id'] ?? ''),
        'total_messages' => $totalMessages,
        'processed_messages' => $offset,
        'copied_messages' => (int)($job['copied_messages'] ?? 0),
        'copied_attachments' => (int)($job['copied_attachments'] ?? 0),
        'failed_messages' => (int)($job['failed_messages'] ?? 0),
        'done' => (bool)($job['done'] ?? false),
        'percent' => min(100, max(0, $percent)),
        'last_error' => (string)($job['last_error'] ?? '')
    ];
}

try {
    $db = new Database(Config::DB_PATH);
    $auth = new AuthManager($db);
    $auth->requireAuth();
    $auth->setupCrypto();

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        http_response_code(405);
        echo json_encode(['ok' => false, 'error' => 'Metodo non consentito'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    $userId = (int)$_SESSION['user_id'];
    $action = trim((string)($_POST['action'] ?? ''));
    $_SESSION['copy_mailbox_jobs'] = is_array($_SESSION['copy_mailbox_jobs'] ?? null) ? $_SESSION['copy_mailbox_jobs'] : [];

    if ($action === 'start') {
        $sourceMailboxId = (int)($_POST['source_mailbox_id'] ?? 0);
        $destinationType = strtolower(trim((string)($_POST['destination_type'] ?? 'imap')));
        $destinationHost = trim((string)($_POST['destination_host'] ?? ''));
        $destinationPort = (int)($_POST['destination_port'] ?? 0);
        $destinationUsername = trim((string)($_POST['destination_username'] ?? ''));
        $destinationPassword = (string)($_POST['destination_password'] ?? '');
        $destinationUseSsl = (int)($_POST['destination_use_ssl'] ?? 0) === 1;

        if ($sourceMailboxId <= 0) {
            throw new RuntimeException('Casella sorgente non valida');
        }
        $sourceMailbox = $db->getMailboxForUser($sourceMailboxId, $userId);
        if (!$sourceMailbox) {
            throw new RuntimeException('Casella sorgente non trovata');
        }
        if ($destinationType !== 'imap') {
            throw new RuntimeException('La copia server-side è disponibile solo verso destinazioni IMAP');
        }
        if ($destinationHost === '' || $destinationPort <= 0 || $destinationUsername === '' || $destinationPassword === '') {
            throw new RuntimeException('Compila tutti i dati della destinazione');
        }

        $connectionCheck = new EmailClient(
            $destinationHost,
            $destinationPort,
            $destinationUsername,
            $destinationPassword,
            $destinationType,
            $destinationUseSsl
        );
        if (!$connectionCheck->connect()) {
            throw new RuntimeException('Connessione alla destinazione non riuscita');
        }
        $connectionCheck->disconnect();

        $totalMessages = $db->countMailboxMessagesForUser($sourceMailboxId, $userId);
        $jobId = bin2hex(random_bytes(16));
        $_SESSION['copy_mailbox_jobs'][$jobId] = [
            'job_id' => $jobId,
            'user_id' => $userId,
            'source_mailbox_id' => $sourceMailboxId,
            'source_mailbox_name' => (string)$sourceMailbox['name'],
            'total_messages' => $totalMessages,
            'offset' => 0,
            'copied_messages' => 0,
            'copied_attachments' => 0,
            'failed_messages' => 0,
            'last_error' => '',
            'done' => $totalMessages === 0,
            'destination' => [
                'type' => $destinationType,
                'host' => $destinationHost,
                'port' => $destinationPort,
                'username' => $destinationUsername,
                'password' => $destinationPassword,
                'use_ssl' => $destinationUseSsl
            ],
            'started_at' => date('Y-m-d H:i:s')
        ];

        echo json_encode(jobResponse($_SESSION['copy_mailbox_jobs'][$jobId]), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    if ($action === 'tick') {
        set_time_limit(25);
        $jobId = trim((string)($_POST['job_id'] ?? ''));
        if ($jobId === '' || !isset($_SESSION['copy_mailbox_jobs'][$jobId])) {
            throw new RuntimeException('Processo copia non trovato');
        }
        $job = $_SESSION['copy_mailbox_jobs'][$jobId];
        if ((int)($job['user_id'] ?? 0) !== $userId) {
            throw new RuntimeException('Processo copia non autorizzato');
        }
        if (!empty($job['done'])) {
            echo json_encode(jobResponse($job), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }

        $destination = $job['destination'];
        $destinationClient = new EmailClient(
            (string)$destination['host'],
            (int)$destination['port'],
            (string)$destination['username'],
            (string)$destination['password'],
            (string)$destination['type'],
            (bool)$destination['use_ssl']
        );
        if (!$destinationClient->connect()) {
            $job['last_error'] = 'Connessione destinazione non riuscita durante la copia';
            $_SESSION['copy_mailbox_jobs'][$jobId] = $job;
            throw new RuntimeException($job['last_error']);
        }

        $batchSize = 8;
        $batchMessages = $db->getMailboxMessagesBatchForUser(
            (int)$job['source_mailbox_id'],
            $userId,
            $batchSize,
            (int)$job['offset']
        );
        $syncManager = new SyncManager($db, $_SESSION['crypto_manager']);

        foreach ($batchMessages as $message) {
            try {
                $attachments = $db->getAttachmentsForMessageForUser((int)$message['id'], $userId);
                $payload = buildRawMessagePayload($message, $attachments, $syncManager);
                $folderPath = trim((string)($message['folder_path'] ?? 'INBOX'));
                if ($folderPath === '') {
                    $folderPath = 'INBOX';
                }
                $ok = $destinationClient->appendRawMessage(
                    (string)$payload['raw'],
                    $folderPath,
                    (string)$payload['sent_date']
                );
                if ($ok) {
                    $job['copied_messages'] = (int)$job['copied_messages'] + 1;
                    $job['copied_attachments'] = (int)$job['copied_attachments'] + (int)$payload['attachments_count'];
                } else {
                    $job['failed_messages'] = (int)$job['failed_messages'] + 1;
                    $job['last_error'] = 'Append IMAP fallito per messaggio ID ' . (int)$message['id'];
                }
            } catch (Throwable $inner) {
                $job['failed_messages'] = (int)$job['failed_messages'] + 1;
                $job['last_error'] = $inner->getMessage();
            } finally {
                $job['offset'] = (int)$job['offset'] + 1;
            }
        }

        if ((int)$job['offset'] >= (int)$job['total_messages']) {
            $job['done'] = true;
        }

        $destinationClient->disconnect();
        $_SESSION['copy_mailbox_jobs'][$jobId] = $job;

        echo json_encode(jobResponse($job), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    if ($action === 'cancel') {
        $jobId = trim((string)($_POST['job_id'] ?? ''));
        if ($jobId !== '' && isset($_SESSION['copy_mailbox_jobs'][$jobId])) {
            unset($_SESSION['copy_mailbox_jobs'][$jobId]);
        }
        echo json_encode(['ok' => true], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    throw new RuntimeException('Azione non valida');
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'ok' => false,
        'error' => $e->getMessage()
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
