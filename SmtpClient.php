<?php

class SmtpClient {
    private string $host;
    private int $port;
    private string $username;
    private string $password;
    private bool $useSsl;
    private bool $useTls;
    private $socket = null;
    
    public function __construct(string $host, int $port, string $username, string $password, bool $useSsl = false, bool $useTls = true) {
        $this->host = $host;
        $this->port = $port;
        $this->username = $username;
        $this->password = $password;
        $this->useSsl = $useSsl;
        $this->useTls = $useTls;
    }
    
    public function send(array $mailData): void {
        $this->connect();
        
        try {
            $this->authenticate();
            $this->sendMessage($mailData);
            $this->command('QUIT', [221]);
        } finally {
            $this->disconnect();
        }
    }

    public function testConnection(): void {
        $this->connect();
        
        try {
            $this->authenticate();
            $this->command('QUIT', [221]);
        } finally {
            $this->disconnect();
        }
    }
    
    private function connect(): void {
        $transport = $this->useSsl ? 'ssl://' : '';
        $this->socket = fsockopen($transport . $this->host, $this->port, $errno, $errstr, 30);
        
        if (!$this->socket) {
            throw new Exception("Connessione SMTP fallita: {$errstr} ({$errno})");
        }
        
        stream_set_timeout($this->socket, 30);
        $this->readResponse([220]);
        
        $hostname = gethostname() ?: 'localhost';
        $this->command("EHLO {$hostname}", [250]);
        
        if ($this->useTls && !$this->useSsl) {
            $this->command('STARTTLS', [220]);
            
            if (!stream_socket_enable_crypto($this->socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                throw new Exception('Impossibile attivare TLS su SMTP');
            }
            
            $this->command("EHLO {$hostname}", [250]);
        }
    }
    
    private function authenticate(): void {
        $this->command('AUTH LOGIN', [334]);
        $this->command(base64_encode($this->username), [334]);
        $this->command(base64_encode($this->password), [235]);
    }
    
    private function sendMessage(array $mailData): void {
        $fromEmail = trim((string)$mailData['from_email']);
        $fromName = trim((string)($mailData['from_name'] ?? ''));
        $to = $this->normalizeRecipients((string)($mailData['to'] ?? ''));
        $cc = $this->normalizeRecipients((string)($mailData['cc'] ?? ''));
        $bcc = $this->normalizeRecipients((string)($mailData['bcc'] ?? ''));
        $subject = trim((string)($mailData['subject'] ?? ''));
        $body = (string)($mailData['body'] ?? '');
        $attachments = is_array($mailData['attachments'] ?? null) ? $mailData['attachments'] : [];
        
        if (empty($to) && empty($cc) && empty($bcc)) {
            throw new Exception('Inserisci almeno un destinatario');
        }
        
        $this->command("MAIL FROM:<{$fromEmail}>", [250]);
        
        foreach (array_merge($to, $cc, $bcc) as $recipient) {
            $this->command("RCPT TO:<{$recipient}>", [250, 251]);
        }
        
        $this->command('DATA', [354]);
        $headers = [];
        $headers[] = 'From: ' . $this->formatAddress($fromEmail, $fromName);
        $headers[] = 'To: ' . $this->joinAddresses($to);
        
        if (!empty($cc)) {
            $headers[] = 'Cc: ' . $this->joinAddresses($cc);
        }
        
        $headers[] = 'Subject: ' . $this->encodeHeader($subject);
        $headers[] = 'Date: ' . date(DATE_RFC2822);
        $headers[] = 'MIME-Version: 1.0';
        $normalizedBody = $this->normalizeBody($body);
        $validAttachments = array_values(array_filter($attachments, static function($item): bool {
            return is_array($item)
                && isset($item['content'], $item['filename'])
                && is_string($item['content'])
                && is_string($item['filename'])
                && $item['filename'] !== '';
        }));

        if (empty($validAttachments)) {
            $headers[] = 'Content-Type: text/plain; charset=UTF-8';
            $headers[] = 'Content-Transfer-Encoding: 8bit';
            $payloadBody = $normalizedBody;
        } else {
            $boundary = 'paprica_' . bin2hex(random_bytes(12));
            $headers[] = 'Content-Type: multipart/mixed; boundary="' . $boundary . '"';
            $payloadBody = '--' . $boundary . "\r\n";
            $payloadBody .= "Content-Type: text/plain; charset=UTF-8\r\n";
            $payloadBody .= "Content-Transfer-Encoding: 8bit\r\n\r\n";
            $payloadBody .= $normalizedBody . "\r\n";

            foreach ($validAttachments as $attachment) {
                $attachmentName = str_replace(["\r", "\n", '"'], [' ', ' ', "'"], (string)$attachment['filename']);
                $mimeType = trim((string)($attachment['mime_type'] ?? 'application/octet-stream'));
                if ($mimeType === '') {
                    $mimeType = 'application/octet-stream';
                }
                $payloadBody .= '--' . $boundary . "\r\n";
                $payloadBody .= 'Content-Type: ' . $mimeType . '; name="' . $attachmentName . '"' . "\r\n";
                $payloadBody .= "Content-Transfer-Encoding: base64\r\n";
                $payloadBody .= 'Content-Disposition: attachment; filename="' . $attachmentName . '"' . "\r\n\r\n";
                $payloadBody .= chunk_split(base64_encode((string)$attachment['content']), 76, "\r\n");
            }
            $payloadBody .= '--' . $boundary . "--\r\n";
        }

        $payloadBody = preg_replace('/^\./m', '..', $payloadBody);
        $payload = implode("\r\n", $headers) . "\r\n\r\n" . $payloadBody . "\r\n.";
        
        $this->write($payload);
        $this->readResponse([250]);
    }

    private function normalizeBody(string $body): string {
        $body = str_replace(["\r\n", "\r"], "\n", $body);
        return str_replace("\n", "\r\n", $body);
    }
    
    private function normalizeRecipients(string $raw): array {
        $items = array_filter(array_map('trim', explode(',', $raw)));
        $valid = [];
        
        foreach ($items as $item) {
            if (preg_match('/<([^>]+)>/', $item, $matches)) {
                $item = trim($matches[1]);
            }
            
            if (filter_var($item, FILTER_VALIDATE_EMAIL)) {
                $valid[] = $item;
            }
        }
        
        return array_values(array_unique($valid));
    }
    
    private function joinAddresses(array $emails): string {
        return implode(', ', array_map(fn($email) => "<{$email}>", $emails));
    }
    
    private function formatAddress(string $email, string $name = ''): string {
        if ($name === '') {
            return "<{$email}>";
        }
        
        return $this->encodeHeader($name) . " <{$email}>";
    }
    
    private function encodeHeader(string $value): string {
        if ($value === '') {
            return '';
        }
        
        return '=?UTF-8?B?' . base64_encode($value) . '?=';
    }
    
    private function command(string $command, array $expectedCodes): string {
        $this->write($command);
        return $this->readResponse($expectedCodes);
    }
    
    private function write(string $data): void {
        if (!$this->socket) {
            throw new Exception('Socket SMTP non disponibile');
        }
        
        fwrite($this->socket, $data . "\r\n");
    }
    
    private function readResponse(array $expectedCodes): string {
        if (!$this->socket) {
            throw new Exception('Socket SMTP non disponibile');
        }
        
        $response = '';
        
        while (($line = fgets($this->socket, 1024)) !== false) {
            $response .= $line;
            if (preg_match('/^\d{3}\s/', $line)) {
                break;
            }
        }
        
        $code = (int)substr($response, 0, 3);
        if (!in_array($code, $expectedCodes, true)) {
            throw new Exception('SMTP errore [' . $code . ']: ' . trim($response));
        }
        
        return $response;
    }
    
    private function disconnect(): void {
        if ($this->socket) {
            fclose($this->socket);
            $this->socket = null;
        }
    }
}
