<?php

require_once 'EmailClient.php';

class SyncManager {
    private Database $db;
    private $crypto;
    
    public function __construct(Database $db, $crypto) {
        $this->db = $db;
        $this->crypto = $crypto;
        
        if (!is_object($this->crypto) || !method_exists($this->crypto, 'encryptFile') || !method_exists($this->crypto, 'decryptFile')) {
            throw new InvalidArgumentException('Crypto manager non valido');
        }
    }
    
    public function syncMailbox(int $mailboxId, array $options = []): array {
        $mailbox = $this->db->getMailboxById($mailboxId);
        
        if (!$mailbox) {
            throw new Exception('Mailbox not found');
        }
        
        $password = $this->db->getMailboxPassword($mailboxId);
        
        $client = new EmailClient(
            $mailbox['host'],
            $mailbox['port'],
            $mailbox['username'],
            $password,
            $mailbox['type'],
            $mailbox['use_ssl']
        );
        
        if (!$client->connect()) {
            throw new Exception('Failed to connect to mail server');
        }
        
        try {
            $folders = $client->getFolders();
            if (empty($folders)) {
                throw new RuntimeException('Nessuna cartella trovata sulla casella IMAP');
            }
            $maxMessagesPerFolder = null;
            if (isset($options['max_messages_per_folder'])) {
                $candidate = (int)$options['max_messages_per_folder'];
                if ($candidate > 0) {
                    $maxMessagesPerFolder = $candidate;
                }
            }
            $stats = [
                'folders_synced' => 0,
                'messages_synced' => 0,
                'attachments_saved' => 0,
                'deleted_from_server' => 0
            ];
            $deleteFromServer = (int)($mailbox['delete_from_server'] ?? 0) === 1;
            
            foreach ($folders as $folder) {
                $folderId = $this->getOrCreateFolder($mailboxId, $folder);
                
                if ($folderId) {
                    $folderStats = $this->syncFolder($client, $mailbox, $folderId, $folder, $deleteFromServer, $maxMessagesPerFolder);
                    $stats['folders_synced']++;
                    $stats['messages_synced'] += $folderStats['messages'];
                    $stats['attachments_saved'] += $folderStats['attachments'];
                    $stats['deleted_from_server'] += $folderStats['deleted'];
                }
            }
            
            $this->updateLastSync($mailboxId);
            
            return $stats;
        } finally {
            $client->disconnect();
        }
    }
    
    private function getOrCreateFolder(int $mailboxId, array $folderInfo): ?int {
        $existing = $this->db->findFolderByPath($mailboxId, (string)$folderInfo['path']);
        
        if ($existing) {
            return $existing['id'];
        }
        
        return $this->db->addFolder($mailboxId, $folderInfo['name'], $folderInfo['path']);
    }
    
    private function syncFolder(EmailClient $client, array $mailbox, int $folderId, array $folderInfo, bool $deleteFromServer, ?int $maxMessagesPerFolder = null): array {
        $stats = ['messages' => 0, 'attachments' => 0, 'deleted' => 0];
        $batchSize = 100;
        $offset = 0;
        $touchedFolderIds = [$folderId => true];
        $blacklistLookup = [];
        $mailboxUserId = (int)($mailbox['user_id'] ?? 0);
        if ($mailboxUserId > 0) {
            $blacklistLookup = $this->db->getBlacklistLookupForUser($mailboxUserId);
        }
        $filterEnabled = (int)($mailbox['language_filter_enabled'] ?? 0) === 1;
        $language = strtolower((string)($mailbox['language_filter_locale'] ?? 'it'));
        $threshold = (int)($mailbox['language_filter_threshold'] ?? 80);
        $threshold = max(40, min(100, $threshold));

        while (true) {
            if ($maxMessagesPerFolder !== null && $offset >= $maxMessagesPerFolder) {
                break;
            }
            $currentBatchSize = $batchSize;
            if ($maxMessagesPerFolder !== null) {
                $remaining = $maxMessagesPerFolder - $offset;
                if ($remaining <= 0) {
                    break;
                }
                $currentBatchSize = min($batchSize, $remaining);
            }
            $messages = $client->getMessages((string)$folderInfo['path'], $currentBatchSize, $offset);

            if (empty($messages)) {
                break;
            }

            foreach ($messages as $messageData) {
                if ($this->db->isMessageMarkedDeletedLocally((int)$mailbox['id'], (string)$folderInfo['path'], (string)$messageData['uid'])) {
                    continue;
                }
                $normalizedSender = $this->extractNormalizedSenderEmail((string)($messageData['sender_email'] ?? ''));
                $targetFolderId = $folderId;
                if ($normalizedSender !== '' && isset($blacklistLookup[$normalizedSender])) {
                    $targetFolderId = $this->getSpamFolderId((int)$mailbox['id']);
                    $touchedFolderIds[$targetFolderId] = true;
                } elseif ($filterEnabled && $this->shouldMoveToSpamByLanguage($messageData, $language, $threshold)) {
                    $targetFolderId = $this->getSpamFolderId((int)$mailbox['id']);
                    $touchedFolderIds[$targetFolderId] = true;
                }
                if (!$this->messageExists($targetFolderId, (string)$messageData['uid'])) {
                    $messageData['folder_id'] = $targetFolderId;
                    $messageId = $this->db->addMessage($messageData);
                    $stats['messages']++;
                    
                    if ($messageData['has_attachments']) {
                        $attachments = $this->saveAttachments(
                            $client,
                            (string)$folderInfo['path'],
                            (string)$messageData['uid'],
                            isset($messageData['msgno']) ? (int)$messageData['msgno'] : null
                        );
                        
                        foreach ($attachments as $attachment) {
                            $this->db->addAttachment($messageId, $attachment);
                            $stats['attachments']++;
                        }
                    }

                    if ($deleteFromServer && $client->deleteMessage((string)$messageData['uid'], (string)$folderInfo['path'])) {
                        $stats['deleted']++;
                    }
                }
            }

            if (count($messages) < $currentBatchSize) {
                break;
            }

            $offset += $currentBatchSize;
        }
        
        foreach (array_keys($touchedFolderIds) as $touchedFolderId) {
            $this->updateFolderCount((int)$touchedFolderId);
        }
        
        return $stats;
    }

    private function getSpamFolderId(int $mailboxId): int {
        $folders = $this->db->getFolders($mailboxId);
        foreach ($folders as $folder) {
            $name = strtolower((string)($folder['name'] ?? ''));
            $path = strtolower((string)($folder['path'] ?? ''));
            if (str_contains($name, 'spam') || str_contains($path, 'spam')) {
                return (int)$folder['id'];
            }
        }

        return $this->db->addFolder($mailboxId, 'Spam (filtro lingua)', '__local_spam__');
    }

    private function shouldMoveToSpamByLanguage(array $messageData, string $language, int $threshold): bool {
        $text = trim((string)($messageData['subject'] ?? '') . ' ' . (string)($messageData['body_plain'] ?? ''));
        if ($text === '') {
            return false;
        }

        $score = $this->calculateLanguageScore($text, $language);
        return $score < $threshold;
    }

    private function calculateLanguageScore(string $text, string $language): int {
        $dictionaries = [
            'it' => ['il','lo','la','gli','le','un','una','e','di','a','da','in','con','su','per','che','non','sono','sei','siamo','voi','grazie','buongiorno','cordiali','saluti','messaggio','posta','allegato','ricevuto','inviato'],
            'en' => ['the','and','for','you','your','with','this','that','from','have','not','are','was','were','hello','thanks','regards','message','email','attachment','received','sent'],
            'es' => ['el','la','los','las','un','una','y','de','a','con','por','para','que','no','hola','gracias','saludos','mensaje','correo','adjunto'],
            'fr' => ['le','la','les','un','une','et','de','du','des','avec','pour','que','pas','bonjour','merci','cordialement','message','courriel','piece'],
            'de' => ['der','die','das','ein','eine','und','mit','für','von','nicht','hallo','danke','grüße','nachricht','mail','anhang']
        ];

        $tokens = preg_split('/[^[:alpha:]]+/u', mb_strtolower($text, 'UTF-8'), -1, PREG_SPLIT_NO_EMPTY);
        if (!$tokens) {
            return 100;
        }

        $filtered = array_values(array_filter($tokens, static fn(string $token): bool => mb_strlen($token, 'UTF-8') >= 2));
        if (count($filtered) < 12) {
            return 100;
        }

        $dictionary = $dictionaries[$language] ?? $dictionaries['it'];
        $dictionaryMap = array_fill_keys($dictionary, true);
        $hits = 0;
        foreach ($filtered as $token) {
            if (isset($dictionaryMap[$token])) {
                $hits++;
            }
        }

        return (int)round(($hits / count($filtered)) * 100);
    }
    
    private function messageExists(int $folderId, string $uid): bool {
        return $this->db->messageExistsByFolderAndUid($folderId, $uid);
    }
    
    private function saveAttachments(EmailClient $client, string $folderPath, string $uid, ?int $msgNoHint = null): array {
        $attachments = [];
        
        try {
            $msgno = $msgNoHint !== null && $msgNoHint > 0 ? $msgNoHint : $this->getMsgNoFromUid($client, $folderPath, $uid);
            if ($msgno <= 0) {
                return [];
            }
            $emailAttachments = $client->getAttachments($msgno);
            
            foreach ($emailAttachments as $att) {
                // Nome file completamente casuale, nessun riferimento al nome originale
                $safeFilename = bin2hex(random_bytes(16)) . '.enc';
                $filePath = Config::ATTACHMENTS_DIR . '/' . $safeFilename;
                
                $this->crypto->encryptFile(
                    'data://text/plain;base64,' . base64_encode($att['data']),
                    $filePath
                );
                
                $attachments[] = [
                    'filename' => $att['filename'],
                    'mime_type' => $att['mime_type'],
                    'content_id' => $att['content_id'] ?? null,
                    'content_disposition' => $att['content_disposition'] ?? null,
                    'size' => $att['size'],
                    'file_path' => $safeFilename
                ];
            }
        } catch (Throwable $e) {
            error_log("Failed to save attachments: " . $e->getMessage());
        }
        
        return $attachments;
    }
    
    private function getMsgNoFromUid(EmailClient $client, string $folderPath, string $uid): int {
        return $client->getMessageNumberFromUid($uid, $folderPath);
    }
    
    private function sanitizeFilename(string $filename): string {
        $filename = preg_replace('/[^a-zA-Z0-9._-]/', '_', $filename);
        return substr($filename, 0, 255);
    }

    private function extractNormalizedSenderEmail(string $senderEmail): string {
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
    
    private function updateFolderCount(int $folderId): void {
        $this->db->updateFolderSyncData($folderId);
    }
    
    private function updateLastSync(int $mailboxId): void {
        $this->db->updateMailboxLastSync($mailboxId);
    }
    
    public function getAttachmentContent(int $attachmentId): string {
        $attachment = $this->db->getAttachment($attachmentId);
        
        if (!$attachment) {
            throw new Exception('Attachment not found');
        }
        
        $filePath = Config::ATTACHMENTS_DIR . '/' . $attachment['file_path'];
        
        return $this->crypto->decryptFile($filePath);
    }
    
    public function deleteAttachmentFile(int $attachmentId): void {
        $attachment = $this->db->getAttachment($attachmentId);
        
        if ($attachment) {
            $filePath = Config::ATTACHMENTS_DIR . '/' . $attachment['file_path'];
            if (file_exists($filePath)) {
                unlink($filePath);
            }
        }
    }
}
