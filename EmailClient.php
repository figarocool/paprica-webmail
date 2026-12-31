<?php

class EmailClient {
    private string $host;
    private int $port;
    private string $username;
    private string $password;
    private bool $useSsl;
    private string $type;
    private $imapConnection = null;
    private $pop3Connection = null;
    
    public function __construct(string $host, int $port, string $username, string $password, string $type, bool $useSsl = true) {
        $this->host = $host;
        $this->port = $port;
        $this->username = $username;
        $this->password = $password;
        $this->type = strtolower($type);
        $this->useSsl = $useSsl;
    }
    
    public function connect(): bool {
        if ($this->type === 'imap') {
            return $this->connectIMAP();
        } elseif ($this->type === 'pop3') {
            return $this->connectPOP3();
        }
        
        return false;
    }
    
    private function connectIMAP(): bool {
        if (!function_exists('imap_open')) {
            throw new RuntimeException('Estensione IMAP non disponibile sul server');
        }

        $mailbox = $this->buildImapMailboxPath('INBOX');
        
        $this->imapConnection = imap_open(
            $mailbox,
            $this->username,
            $this->password,
            OP_SILENT
        );
        
        return $this->imapConnection !== false;
    }
    
    private function connectPOP3(): bool {
        $ssl = $this->useSsl ? 'ssl://' : '';
        $this->pop3Connection = fsockopen(
            $ssl . $this->host,
            $this->port,
            $errno,
            $errstr,
            30
        );
        
        if (!$this->pop3Connection) {
            return false;
        }
        
        $response = fgets($this->pop3Connection, 512);
        if (substr($response, 0, 3) !== '+OK') {
            fclose($this->pop3Connection);
            return false;
        }
        
        fputs($this->pop3Connection, "USER {$this->username}\r\n");
        $response = fgets($this->pop3Connection, 512);
        
        fputs($this->pop3Connection, "PASS {$this->password}\r\n");
        $response = fgets($this->pop3Connection, 512);
        
        return substr($response, 0, 3) === '+OK';
    }
    
    public function getFolders(): array {
        if ($this->type === 'imap' && $this->imapConnection) {
            return $this->getIMAPFolders();
        } elseif ($this->type === 'pop3') {
            return [['name' => 'INBOX', 'path' => 'INBOX']];
        }
        
        return [];
    }
    
    private function getIMAPFolders(): array {
        $folders = [];
        $mailboxes = imap_list($this->imapConnection, $this->buildImapMailboxPath(''), '*');
        
        if ($mailboxes !== false && !empty($mailboxes)) {
            foreach ($mailboxes as $mailbox) {
                $folderPath = $this->normalizeImapFolderPath((string)$mailbox);
                $displayName = $folderPath === '' ? 'INBOX' : $folderPath;
                $folders[] = [
                    'name' => $displayName,
                    'path' => $folderPath === '' ? 'INBOX' : $folderPath,
                    'message_count' => 0
                ];
            }
        } else {
            $folders[] = [
                'name' => 'INBOX',
                'path' => 'INBOX',
                'message_count' => (int)imap_num_msg($this->imapConnection)
            ];
        }
        
        return $folders;
    }
    
    public function getMessages(string $folderPath = 'INBOX', int $limit = 100, int $offset = 0, bool $fastMode = false): array {
        if ($this->type === 'imap') {
            return $this->getIMAPMessages($folderPath, $limit, $offset, $fastMode);
        } elseif ($this->type === 'pop3') {
            return $this->getPOP3Messages($limit, $offset);
        }
        
        return [];
    }
    
    private function getIMAPMessages(string $folderPath, int $limit, int $offset, bool $fastMode = false): array {
        $messages = [];
        $mailbox = $this->buildImapMailboxPath($folderPath);
        
        if (!imap_reopen($this->imapConnection, $mailbox)) {
            throw new RuntimeException("Impossibile aprire la cartella IMAP: {$folderPath}");
        }

        $total = (int)imap_num_msg($this->imapConnection);
        if ($total <= 0) {
            return [];
        }

        $startFromNewest = $total - $offset;
        if ($startFromNewest <= 0) {
            return [];
        }
        $endFromNewest = max(1, $startFromNewest - $limit + 1);
        $overview = imap_fetch_overview($this->imapConnection, "{$endFromNewest}:{$startFromNewest}", 0);
        
        if ($overview === false) {
            return [];
        }
        $ordered = array_reverse($overview);

        // In fast mode, usa solo l'overview per velocizzare la sincronizzazione iniziale
        if ($fastMode) {
            foreach ($ordered as $msg) {
                $messages[] = $this->parseIMAPMessageFromOverview($msg);
            }
        } else {
            foreach ($ordered as $msg) {
                $messages[] = $this->parseIMAPMessage($msg->msgno);
            }
        }
        
        return $messages;
    }

    private function parseIMAPMessageFromOverview(object $msg): array {
        // L'overview restituisce 'from' e 'to' come stringhe, non array
        $from = $msg->from ?? '';
        $to = $msg->to ?? '';
        
        // Estrai email mittente dalla stringa
        $senderEmail = $this->extractEmailFromOverviewString((string)$from);
        $senderName = $this->decodeMimeHeader((string)$from);
        
        // Estrai destinatario dalla stringa
        $recipient = $this->decodeMimeHeader((string)$to);
        
        return [
            'uid' => $msg->uid ?? '',
            'msgno' => $msg->msgno ?? 0,
            'subject' => $this->decodeMimeHeader($msg->subject ?? ''),
            'sender' => $senderName,
            'sender_email' => $senderEmail,
            'recipient' => $recipient,
            'cc' => '',
            'bcc' => '',
            'sent_date' => date('Y-m-d H:i:s', $msg->udate ?? time()),
            'size' => $msg->size ?? 0,
            'has_attachments' => false, // Non possiamo sapere dall'overview
            'body_plain' => '', // Non scaricato in fast mode
            'body_html' => '' // Non scaricato in fast mode
        ];
    }

    private function extractEmailFromOverviewString(string $str): string {
        if (preg_match('/<([^>]+)>/', $str, $matches)) {
            return $matches[1];
        }
        if (preg_match('/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/', $str, $matches)) {
            return $matches[1];
        }
        return $str;
    }
    
    private function getPOP3Messages(int $limit, int $offset): array {
        $messages = [];
        
        fputs($this->pop3Connection, "STAT\r\n");
        $response = fgets($this->pop3Connection, 512);
        list($status, $count) = explode(' ', trim($response));
        
        $startFromNewest = $count - $offset;
        if ($startFromNewest <= 0) {
            return [];
        }
        $endFromNewest = max(1, $startFromNewest - $limit + 1);
        
        for ($i = $startFromNewest; $i >= $endFromNewest; $i--) {
            fputs($this->pop3Connection, "RETR {$i}\r\n");
            $messageData = '';
            
            while ($line = fgets($this->pop3Connection, 4096)) {
                if (trim($line) === '.') {
                    break;
                }
                $messageData .= $line;
            }
            
            $messages[] = $this->parseRawMessage($messageData, (string)$i);
        }
        
        return $messages;
    }

    public function getFolderMessageCount(string $folderPath = 'INBOX'): int {
        if ($this->type === 'imap') {
            if (!$this->imapConnection) {
                return 0;
            }
            $mailbox = $this->buildImapMailboxPath($folderPath);
            if (!imap_reopen($this->imapConnection, $mailbox)) {
                return 0;
            }
            return (int)imap_num_msg($this->imapConnection);
        }

        if ($this->type === 'pop3') {
            if (!$this->pop3Connection) {
                return 0;
            }
            fputs($this->pop3Connection, "STAT\r\n");
            $response = trim((string)fgets($this->pop3Connection, 512));
            $parts = explode(' ', $response);
            return isset($parts[1]) ? max(0, (int)$parts[1]) : 0;
        }

        return 0;
    }
    
    private function parseIMAPMessage(int $msgno): array {
        $header = imap_headerinfo($this->imapConnection, $msgno);
        $structure = imap_fetchstructure($this->imapConnection, $msgno);
        $fromMailbox = $header->from[0]->mailbox ?? 'unknown';
        $fromHost = $header->from[0]->host ?? 'unknown';
        
        $message = [
            'uid' => imap_uid($this->imapConnection, $msgno),
            'msgno' => $msgno,
            'subject' => $this->decodeMimeHeader($header->subject ?? ''),
            'sender' => $this->decodeMimeHeader($header->from[0]->personal ?? ''),
            'sender_email' => $fromMailbox . '@' . $fromHost,
            'recipient' => $this->decodeRecipients($header->to ?? []),
            'cc' => $this->decodeRecipients($header->cc ?? []),
            'bcc' => $this->decodeRecipients($header->bcc ?? []),
            'sent_date' => date('Y-m-d H:i:s', $header->udate ?? time()),
            'size' => $header->Size ?? 0,
            'has_attachments' => $this->hasAttachments($structure)
        ];
        
        $body = $this->getMessageBody($msgno, $structure);
        $message['body_plain'] = $body['plain'] ?? '';
        $message['body_html'] = $body['html'] ?? '';
        
        return $message;
    }
    
    private function parseRawMessage(string $rawData, string $uid): array {
        $lines = explode("\r\n", $rawData);
        $headers = [];
        $bodyStart = 0;
        
        foreach ($lines as $i => $line) {
            if ($line === '') {
                $bodyStart = $i + 1;
                break;
            }
            if (strpos($line, ':') !== false) {
                list($key, $value) = explode(':', $line, 2);
                $headers[trim($key)] = trim($value);
            }
        }
        
        $body = array_slice($lines, $bodyStart);
        
        return [
            'uid' => $uid,
            'subject' => $this->decodeMimeHeader($headers['Subject'] ?? ''),
            'sender' => $this->decodeMimeHeader($headers['From'] ?? ''),
            'sender_email' => $this->extractEmail($headers['From'] ?? ''),
            'recipient' => $headers['To'] ?? '',
            'cc' => $headers['Cc'] ?? '',
            'bcc' => $headers['Bcc'] ?? '',
            'sent_date' => $this->parseDate($headers['Date'] ?? ''),
            'size' => strlen($rawData),
            'has_attachments' => isset($headers['Content-Type']) && strpos($headers['Content-Type'], 'multipart/mixed') !== false,
            'body_plain' => implode("\n", $body)
        ];
    }
    
    private function getMessageBody(int $msgno, $structure): array {
        $body = ['plain' => '', 'html' => ''];
        
        if (!isset($structure->parts) || !is_array($structure->parts) || count($structure->parts) === 0) {
            $bodyText = imap_body($this->imapConnection, $msgno, FT_PEEK);
            $decodedBody = $this->decodePartData((string)$bodyText, (int)($structure->encoding ?? 0));
            $decodedBody = $this->convertPartDataToUtf8($decodedBody, $structure);
            $subtype = strtoupper((string)($structure->subtype ?? ''));
            if ($subtype === 'HTML') {
                $body['html'] = $decodedBody;
            } else {
                $body['plain'] = $decodedBody;
            }
            return $body;
        }

        foreach ($structure->parts as $partNum => $part) {
            $this->extractBodyFromPart($msgno, $part, (string)($partNum + 1), $body);
        }
        
        return $body;
    }
    
    private function hasAttachments($structure): bool {
        if (!isset($structure->parts) || !is_array($structure->parts) || count($structure->parts) === 0) {
            return false;
        }
        
        foreach ($structure->parts as $part) {
            if ($this->isAttachmentPart($part)) {
                return true;
            }

            if (isset($part->parts) && is_array($part->parts) && !empty($part->parts)) {
                if ($this->hasAttachments($part)) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    private function decodeMimeHeader(string $header): string {
        $elements = imap_mime_header_decode($header);
        if ($elements === false || empty($elements)) {
            return $header;
        }
        $decoded = '';
        
        foreach ($elements as $element) {
            $charset = (string)($element->charset ?? 'UTF-8');
            $text = (string)($element->text ?? '');
            $text = $this->convertMimeChunkToUtf8($text, $charset);
            $decoded .= $text;
        }
        
        return $decoded;
    }

    private function convertMimeChunkToUtf8(string $text, string $charset): string {
        $normalizedCharset = $this->normalizeMimeCharset($charset);
        if ($normalizedCharset === 'UTF-8') {
            return $text;
        }

        try {
            return mb_convert_encoding($text, 'UTF-8', $normalizedCharset);
        } catch (ValueError $e) {
            $fallback = mb_detect_encoding($text, ['UTF-8', 'Windows-1252', 'Windows-1251', 'Windows-1250', 'ISO-8859-1', 'ISO-8859-2', 'ISO-8859-15', 'KOI8-R'], true);
            if (is_string($fallback) && $fallback !== '') {
                try {
                    return mb_convert_encoding($text, 'UTF-8', $fallback);
                } catch (ValueError $ignored) {
                    return $text;
                }
            }
            return $text;
        }
    }

    private function normalizeMimeCharset(string $charset): string {
        $charset = trim($charset, " \t\n\r\0\x0B\"'");
        if ($charset === '' || strtolower($charset) === 'default') {
            return 'UTF-8';
        }

        $candidate = strtoupper(str_replace('_', '-', $charset));

        $aliases = [
            'UTF8' => 'UTF-8',
            'US-ASCII' => 'ASCII',
            'UNKNOWN-8BIT' => 'ISO-8859-1',
            'CP1250' => 'Windows-1250',
            'CP1251' => 'Windows-1251',
            'CP1252' => 'Windows-1252',
            'WINDOWS-150' => 'Windows-1250'
        ];

        if (isset($aliases[$candidate])) {
            $candidate = $aliases[$candidate];
        }

        if (preg_match('/^WINDOWS-1([0-9]{2})$/', $candidate, $matches)) {
            $candidate = 'Windows-12' . $matches[1];
        }

        static $encodingLookup = null;
        if ($encodingLookup === null) {
            $encodingLookup = [];
            foreach (mb_list_encodings() as $encoding) {
                $encodingLookup[strtoupper($encoding)] = $encoding;
            }
        }

        $key = strtoupper($candidate);
        if (isset($encodingLookup[$key])) {
            return $encodingLookup[$key];
        }

        return 'UTF-8';
    }
    
    private function decodeRecipients(array $recipients): string {
        $decoded = [];
        
        foreach ($recipients as $recipient) {
            $personal = $this->decodeMimeHeader($recipient->personal ?? '');
            $email = $recipient->mailbox . '@' . $recipient->host;
            
            if ($personal) {
                $decoded[] = "{$personal} <{$email}>";
            } else {
                $decoded[] = $email;
            }
        }
        
        return implode(', ', $decoded);
    }
    
    private function extractEmail(string $string): string {
        if (preg_match('/<([^>]+)>/', $string, $matches)) {
            return $matches[1];
        }
        
        if (preg_match('/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/', $string, $matches)) {
            return $matches[1];
        }
        
        return $string;
    }
    
    private function parseDate(string $dateString): string {
        try {
            $date = new DateTime($dateString);
            return $date->format('Y-m-d H:i:s');
        } catch (Exception $e) {
            return date('Y-m-d H:i:s');
        }
    }

    public function deleteMessage(string $uid, string $folderPath = 'INBOX'): bool {
        if ($this->type === 'imap') {
            return $this->deleteIMAPMessage($uid, $folderPath);
        }

        if ($this->type === 'pop3') {
            return $this->deletePOP3Message($uid);
        }

        return false;
    }

    private function deleteIMAPMessage(string $uid, string $folderPath): bool {
        if (!$this->imapConnection) {
            return false;
        }
        
        $mailbox = $this->buildImapMailboxPath($folderPath);
        if (!imap_reopen($this->imapConnection, $mailbox)) {
            return false;
        }
        
        $deleted = imap_delete($this->imapConnection, $uid, FT_UID);
        
        if ($deleted) {
            imap_expunge($this->imapConnection);
        }
        
        return $deleted;
    }

    private function deletePOP3Message(string $uid): bool {
        if (!$this->pop3Connection) {
            return false;
        }
        
        fputs($this->pop3Connection, "DELE {$uid}\r\n");
        $response = fgets($this->pop3Connection, 512);
        
        return str_starts_with($response, '+OK');
    }
    
    public function disconnect(): void {
        if ($this->imapConnection) {
            imap_close($this->imapConnection);
        }
        
        if ($this->pop3Connection) {
            fputs($this->pop3Connection, "QUIT\r\n");
            fclose($this->pop3Connection);
        }
    }
    
    public function getAttachments(int $msgno): array {
        if ($this->type !== 'imap' || !$this->imapConnection) {
            return [];
        }
        
        $structure = imap_fetchstructure($this->imapConnection, $msgno);
        $attachments = [];
        
        if (!isset($structure->parts) || !is_array($structure->parts) || count($structure->parts) === 0) {
            return $attachments;
        }
        
        foreach ($structure->parts as $partNum => $part) {
            $this->extractAttachmentsFromPart($msgno, $part, (string)($partNum + 1), $attachments);
        }
        
        return $attachments;
    }

    public function getMessageNumberFromUid(string $uid, string $folderPath = 'INBOX'): int {
        if ($this->type !== 'imap' || !$this->imapConnection) {
            return 0;
        }

        $mailbox = $this->buildImapMailboxPath($folderPath);
        if (!imap_reopen($this->imapConnection, $mailbox)) {
            return 0;
        }

        return (int)imap_msgno($this->imapConnection, (int)$uid);
    }

    public function appendRawMessage(string $rawMessage, string $folderPath = 'INBOX', ?string $sentDate = null): bool {
        if ($this->type !== 'imap' || !$this->imapConnection) {
            return false;
        }

        $folderPath = trim($folderPath);
        if ($folderPath === '') {
            $folderPath = 'INBOX';
        }

        if (!$this->ensureImapFolderExists($folderPath)) {
            return false;
        }

        $mailbox = $this->buildImapMailboxPath($folderPath);
        $internalDate = null;
        if ($sentDate !== null && trim($sentDate) !== '') {
            $timestamp = strtotime($sentDate);
            if ($timestamp !== false) {
                $internalDate = date('d-M-Y H:i:s O', $timestamp);
            }
        }

        if (!str_ends_with($rawMessage, "\r\n")) {
            $rawMessage .= "\r\n";
        }

        return imap_append(
            $this->imapConnection,
            $mailbox,
            $rawMessage,
            '',
            $internalDate ?: null
        );
    }
    
    private function getMimeType($structure): string {
        $primaryMime = [
            'TEXT', 'MULTIPART', 'MESSAGE', 'APPLICATION', 'AUDIO',
            'IMAGE', 'VIDEO', 'OTHER'
        ];
        
        $mime = $primaryMime[$structure->type] ?? 'UNKNOWN';
        $mime .= '/' . strtolower($structure->subtype);
        
        return $mime;
    }

    private function extractBodyFromPart(int $msgno, $part, string $partNumber, array &$body): void {
        if (isset($part->parts) && is_array($part->parts) && !empty($part->parts)) {
            foreach ($part->parts as $childIndex => $childPart) {
                $nextPartNumber = $partNumber . '.' . ($childIndex + 1);
                $this->extractBodyFromPart($msgno, $childPart, $nextPartNumber, $body);
            }
            return;
        }

        $subtype = strtoupper((string)($part->subtype ?? ''));
        if ($subtype !== 'PLAIN' && $subtype !== 'HTML') {
            return;
        }

        $raw = imap_fetchbody($this->imapConnection, $msgno, $partNumber, FT_PEEK);
        if ($raw === false) {
            return;
        }

        $data = $this->decodePartData((string)$raw, (int)($part->encoding ?? 0));
        $data = $this->convertPartDataToUtf8($data, $part);
        if ($data === '') {
            return;
        }

        if ($subtype === 'HTML') {
            $body['html'] = $body['html'] === '' ? $data : ($body['html'] . "\n" . $data);
            return;
        }

        $body['plain'] = $body['plain'] === '' ? $data : ($body['plain'] . "\n" . $data);
    }

    private function extractAttachmentsFromPart(int $msgno, $part, string $partNumber, array &$attachments): void {
        if (isset($part->parts) && is_array($part->parts) && !empty($part->parts)) {
            foreach ($part->parts as $childIndex => $childPart) {
                $nextPartNumber = $partNumber . '.' . ($childIndex + 1);
                $this->extractAttachmentsFromPart($msgno, $childPart, $nextPartNumber, $attachments);
            }
        }

        if (!$this->isAttachmentPart($part)) {
            return;
        }

        $filename = $this->extractAttachmentFilename($part);
        if ($filename === '') {
            $filename = 'allegato.bin';
        }

        $raw = imap_fetchbody($this->imapConnection, $msgno, $partNumber, FT_PEEK);
        if ($raw === false) {
            return;
        }

        $data = $this->decodePartData((string)$raw, (int)($part->encoding ?? 0));
        $contentId = $this->extractAttachmentContentId($part);
        $contentDisposition = strtolower((string)($part->disposition ?? ''));
        if ($contentDisposition === '') {
            $contentDisposition = null;
        }
        $attachments[] = [
            'filename' => $filename,
            'mime_type' => $this->getMimeType($part),
            'content_id' => $contentId,
            'content_disposition' => $contentDisposition,
            'data' => $data,
            'size' => strlen($data)
        ];
    }

    private function isAttachmentPart($part): bool {
        $disposition = strtolower((string)($part->disposition ?? ''));
        $filename = $this->extractAttachmentFilename($part);
        $contentId = $this->extractAttachmentContentId($part);
        $mimeType = strtolower($this->getMimeType($part));
        if ($disposition === 'attachment') {
            return true;
        }

        if ($disposition === 'inline' && ($filename !== '' || $contentId !== null)) {
            return true;
        }

        if ($filename !== '') {
            return true;
        }

        if ($contentId !== null) {
            return true;
        }

        if (str_starts_with($mimeType, 'image/') && $disposition === 'inline') {
            return true;
        }

        return false;
    }

    private function extractAttachmentFilename($part): string {
        if (!empty($part->ifdparameters) && is_array($part->dparameters)) {
            foreach ($part->dparameters as $param) {
                $attribute = strtolower((string)($param->attribute ?? ''));
                if ($attribute === 'filename' || $attribute === 'name') {
                    return $this->decodeMimeHeader((string)($param->value ?? ''));
                }
            }
        }

        if (!empty($part->ifparameters) && is_array($part->parameters)) {
            foreach ($part->parameters as $param) {
                $attribute = strtolower((string)($param->attribute ?? ''));
                if ($attribute === 'name' || $attribute === 'filename') {
                    return $this->decodeMimeHeader((string)($param->value ?? ''));
                }
            }
        }

        return '';
    }

    private function extractAttachmentContentId($part): ?string {
        $candidates = [];

        if (!empty($part->id)) {
            $candidates[] = (string)$part->id;
        }

        if (!empty($part->ifparameters) && is_array($part->parameters)) {
            foreach ($part->parameters as $param) {
                $attribute = strtolower((string)($param->attribute ?? ''));
                if ($attribute === 'content-id' || $attribute === 'content_id') {
                    $candidates[] = (string)($param->value ?? '');
                }
            }
        }

        if (!empty($part->ifdparameters) && is_array($part->dparameters)) {
            foreach ($part->dparameters as $param) {
                $attribute = strtolower((string)($param->attribute ?? ''));
                if ($attribute === 'content-id' || $attribute === 'content_id') {
                    $candidates[] = (string)($param->value ?? '');
                }
            }
        }

        foreach ($candidates as $candidate) {
            $normalized = trim($candidate, " \t\n\r\0\x0B<>\"'");
            if ($normalized !== '') {
                return $normalized;
            }
        }

        return null;
    }

    private function decodePartData(string $rawData, int $encoding): string {
        return match ($encoding) {
            3 => (string)base64_decode($rawData, true),
            4 => quoted_printable_decode($rawData),
            default => $rawData
        };
    }

    private function convertPartDataToUtf8(string $content, $part): string {
        if ($content === '') {
            return '';
        }

        $charset = $this->extractPartCharset($part);
        if ($charset === '') {
            if (mb_check_encoding($content, 'UTF-8')) {
                return $content;
            }
            return mb_convert_encoding($content, 'UTF-8', 'UTF-8,ISO-8859-1,Windows-1252,Windows-1251,Windows-1250');
        }

        return $this->convertMimeChunkToUtf8($content, $charset);
    }

    private function extractPartCharset($part): string {
        if (!empty($part->ifparameters) && is_array($part->parameters)) {
            foreach ($part->parameters as $param) {
                if (strtolower((string)($param->attribute ?? '')) === 'charset') {
                    return (string)($param->value ?? '');
                }
            }
        }

        if (!empty($part->ifdparameters) && is_array($part->dparameters)) {
            foreach ($part->dparameters as $param) {
                if (strtolower((string)($param->attribute ?? '')) === 'charset') {
                    return (string)($param->value ?? '');
                }
            }
        }

        return '';
    }

    private function buildImapMailboxPath(string $folderPath): string {
        $ssl = $this->useSsl ? '/ssl' : '';
        $base = "{{$this->host}:{$this->port}/imap{$ssl}}";
        $trimmed = trim($folderPath);

        if ($trimmed === '' || $trimmed === '{}') {
            return $base;
        }

        if (str_starts_with($trimmed, '{')) {
            return $trimmed;
        }

        return $base . ltrim($trimmed, '/');
    }

    private function ensureImapFolderExists(string $folderPath): bool {
        if (!$this->imapConnection) {
            return false;
        }

        $normalized = trim($folderPath);
        if ($normalized === '' || strtoupper($normalized) === 'INBOX') {
            return true;
        }

        $parts = array_values(array_filter(explode('/', $normalized), static fn($part) => $part !== ''));
        if (empty($parts)) {
            return true;
        }

        $current = '';
        foreach ($parts as $part) {
            $current = $current === '' ? $part : $current . '/' . $part;
            if ($this->imapFolderExists($current)) {
                continue;
            }
            $mailbox = $this->buildImapMailboxPath($current);
            $encoded = imap_utf7_encode($mailbox);
            if (!imap_createmailbox($this->imapConnection, $encoded) && !$this->imapFolderExists($current)) {
                return false;
            }
        }

        return true;
    }

    private function imapFolderExists(string $folderPath): bool {
        if (!$this->imapConnection) {
            return false;
        }
        $mailbox = $this->buildImapMailboxPath($folderPath);
        return imap_reopen($this->imapConnection, $mailbox);
    }

    private function normalizeImapFolderPath(string $rawMailbox): string {
        $normalized = preg_replace('/^\{[^}]+\}/', '', $rawMailbox);
        return trim((string)$normalized);
    }
}
