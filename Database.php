<?php

class Database {
    private PDO $db;
    private $crypto;

    private function requireCrypto(): void {
        if (!is_object($this->crypto) || !method_exists($this->crypto, 'encrypt') || !method_exists($this->crypto, 'decrypt')) {
            throw new RuntimeException('Sessione crittografica non valida. Esegui nuovamente il login.');
        }
    }
    
    public function __construct(string $dbPath, $crypto = null) {
        $this->db = new PDO('sqlite:' . $dbPath);
        $this->db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $this->crypto = $crypto;
    }
    
    public function setCrypto($crypto): void {
        $this->crypto = $crypto;
    }
    
    public function createUser(string $username, string $password, string $signingPublicKey): int {
        $encryptionKey = CryptoManager::generateKey();
        $passwordHash = CryptoManager::hashPassword($password);
        $storedEncryptionKey = CryptoManager::wrapUserKey($encryptionKey);
        
        $stmt = $this->db->prepare('
            INSERT INTO users (username, password_hash, encryption_key, signing_public_key) 
            VALUES (:username, :password_hash, :encryption_key, :signing_public_key)
        ');
        
        $stmt->execute([
            ':username' => $username,
            ':password_hash' => $passwordHash,
            ':encryption_key' => $storedEncryptionKey,
            ':signing_public_key' => $signingPublicKey
        ]);
        
        return (int)$this->db->lastInsertId();
    }
    
    public function verifyUser(string $username, string $password): ?array {
        $stmt = $this->db->prepare('
            SELECT id, username, password_hash, encryption_key, signing_public_key
            FROM users WHERE username = :username
        ');
        
        $stmt->execute([':username' => $username]);
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if ($user && CryptoManager::verifyPassword($password, $user['password_hash'])) {
            $encryptionKey = CryptoManager::unwrapUserKey((string)$user['encryption_key']);
            if (!str_starts_with((string)$user['encryption_key'], 'v2:')) {
                $this->upgradeLegacyUserEncryptionKey((int)$user['id'], $encryptionKey);
            }

            return [
                'id' => $user['id'],
                'username' => $user['username'],
                'encryption_key' => $encryptionKey,
                'signing_public_key' => (string)($user['signing_public_key'] ?? '')
            ];
        }
        
        return null;
    }

    public function getUserLoginChallengeData(string $username): ?array {
        $stmt = $this->db->prepare('
            SELECT id, username, signing_public_key
            FROM users WHERE username = :username
        ');
        $stmt->execute([':username' => $username]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return null;
        }
        return [
            'id' => (int)$row['id'],
            'username' => (string)$row['username'],
            'signing_public_key' => (string)($row['signing_public_key'] ?? '')
        ];
    }
    
    public function createSession(int $userId, string $sessionId, string $ip, string $ua): void {
        $expiresAt = date('Y-m-d H:i:s', time() + Config::SESSION_TIMEOUT);
        
        $stmt = $this->db->prepare('
            INSERT INTO sessions (user_id, session_id, ip_address, user_agent, expires_at)
            VALUES (:user_id, :session_id, :ip_address, :user_agent, :expires_at)
        ');
        
        $stmt->execute([
            ':user_id' => $userId,
            ':session_id' => $sessionId,
            ':ip_address' => $ip,
            ':user_agent' => $ua,
            ':expires_at' => $expiresAt
        ]);
    }
    
    public function validateSession(string $sessionId): ?array {
        $stmt = $this->db->prepare('
            SELECT s.*, u.username, u.encryption_key
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.session_id = :session_id 
            AND s.expires_at > :now
        ');
        
        $stmt->execute([
            ':session_id' => $sessionId,
            ':now' => date('Y-m-d H:i:s')
        ]);
        
        $session = $stmt->fetch(PDO::FETCH_ASSOC);
        return $session ?: null;
    }

    public function extendSession(string $sessionId): void {
        $expiresAt = date('Y-m-d H:i:s', time() + Config::SESSION_TIMEOUT);
        $stmt = $this->db->prepare('
            UPDATE sessions
            SET expires_at = :expires_at
            WHERE session_id = :session_id
        ');
        $stmt->execute([
            ':expires_at' => $expiresAt,
            ':session_id' => $sessionId
        ]);
    }

    public function deleteSession(string $sessionId): void {
        $stmt = $this->db->prepare('DELETE FROM sessions WHERE session_id = :session_id');
        $stmt->execute([':session_id' => $sessionId]);
    }
    
    public function addMailbox(array $mailboxData): int {
        $this->requireCrypto();

        $stmt = $this->db->prepare('
            INSERT INTO mailboxes (
                user_id, name, type, host, port, username, password, use_ssl, delete_from_server,
                local_delete_only, language_filter_enabled, language_filter_locale, language_filter_threshold
            )
            VALUES (
                :user_id, :name, :type, :host, :port, :username, :password, :use_ssl, :delete_from_server,
                :local_delete_only, :language_filter_enabled, :language_filter_locale, :language_filter_threshold
            )
        ');
        
        $stmt->execute([
            ':user_id' => $mailboxData['user_id'],
            ':name' => $mailboxData['name'],
            ':type' => $mailboxData['type'],
            ':host' => $mailboxData['host'],
            ':port' => $mailboxData['port'],
            ':username' => $mailboxData['username'],
            ':password' => $this->crypto->encrypt($mailboxData['password']),
            ':use_ssl' => $mailboxData['use_ssl'] ?? 1,
            ':delete_from_server' => $mailboxData['delete_from_server'] ?? 0,
            ':local_delete_only' => $mailboxData['local_delete_only'] ?? 1,
            ':language_filter_enabled' => $mailboxData['language_filter_enabled'] ?? 0,
            ':language_filter_locale' => $mailboxData['language_filter_locale'] ?? 'it',
            ':language_filter_threshold' => $mailboxData['language_filter_threshold'] ?? 80
        ]);
        
        return (int)$this->db->lastInsertId();
    }
    
    public function getMailboxes(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT id, name, type, host, port, username, use_ssl, delete_from_server, local_delete_only,
                   language_filter_enabled, language_filter_locale, language_filter_threshold, last_sync
            FROM mailboxes WHERE user_id = :user_id
        ');
        
        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getMailboxById(int $mailboxId): ?array {
        $stmt = $this->db->prepare('SELECT * FROM mailboxes WHERE id = :id');
        $stmt->execute([':id' => $mailboxId]);
        $mailbox = $stmt->fetch(PDO::FETCH_ASSOC);
        return $mailbox ?: null;
    }

    public function getMailboxForUser(int $mailboxId, int $userId): ?array {
        $stmt = $this->db->prepare('
            SELECT id, user_id, name, type, host, port, username, use_ssl, delete_from_server, local_delete_only,
                   language_filter_enabled, language_filter_locale, language_filter_threshold, last_sync
            FROM mailboxes
            WHERE id = :id AND user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':id' => $mailboxId,
            ':user_id' => $userId
        ]);
        $mailbox = $stmt->fetch(PDO::FETCH_ASSOC);
        return $mailbox ?: null;
    }
    
    public function getMailboxPassword(int $mailboxId): string {
        $this->requireCrypto();

        $stmt = $this->db->prepare('SELECT password FROM mailboxes WHERE id = :id');
        $stmt->execute([':id' => $mailboxId]);
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if (!$result) {
            throw new Exception('Mailbox not found');
        }
        
        return $this->crypto->decrypt($result['password']);
    }

    public function updateMailboxForUser(int $mailboxId, int $userId, array $mailboxData, ?string $password = null): bool {
        $params = [
            ':id' => $mailboxId,
            ':user_id' => $userId,
            ':name' => $mailboxData['name'],
            ':type' => $mailboxData['type'],
            ':host' => $mailboxData['host'],
            ':port' => $mailboxData['port'],
            ':username' => $mailboxData['username'],
            ':use_ssl' => $mailboxData['use_ssl'] ?? 0,
            ':delete_from_server' => $mailboxData['delete_from_server'] ?? 0,
            ':local_delete_only' => $mailboxData['local_delete_only'] ?? 1,
            ':language_filter_enabled' => $mailboxData['language_filter_enabled'] ?? 0,
            ':language_filter_locale' => $mailboxData['language_filter_locale'] ?? 'it',
            ':language_filter_threshold' => $mailboxData['language_filter_threshold'] ?? 80
        ];

        if ($password !== null && $password !== '') {
            $this->requireCrypto();
            $params[':password'] = $this->crypto->encrypt($password);
            $stmt = $this->db->prepare('
                UPDATE mailboxes
                SET name = :name,
                    type = :type,
                    host = :host,
                    port = :port,
                    username = :username,
                    password = :password,
                    use_ssl = :use_ssl,
                    delete_from_server = :delete_from_server,
                    local_delete_only = :local_delete_only,
                    language_filter_enabled = :language_filter_enabled,
                    language_filter_locale = :language_filter_locale,
                    language_filter_threshold = :language_filter_threshold
                WHERE id = :id AND user_id = :user_id
            ');
        } else {
            $stmt = $this->db->prepare('
                UPDATE mailboxes
                SET name = :name,
                    type = :type,
                    host = :host,
                    port = :port,
                    username = :username,
                    use_ssl = :use_ssl,
                    delete_from_server = :delete_from_server,
                    local_delete_only = :local_delete_only,
                    language_filter_enabled = :language_filter_enabled,
                    language_filter_locale = :language_filter_locale,
                    language_filter_threshold = :language_filter_threshold
                WHERE id = :id AND user_id = :user_id
            ');
        }

        $stmt->execute($params);
        return $stmt->rowCount() > 0;
    }

    public function getAttachmentPathsByMailboxForUser(int $mailboxId, int $userId): array {
        $stmt = $this->db->prepare('
            SELECT a.file_path
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
        ');
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':user_id' => $userId
        ]);
        return array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'file_path');
    }

    public function deleteMailboxForUser(int $mailboxId, int $userId): bool {
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare('
                DELETE FROM attachments
                WHERE message_id IN (
                    SELECT m.id
                    FROM messages m
                    JOIN folders f ON f.id = m.folder_id
                    WHERE f.mailbox_id = :mailbox_id
                )
                AND message_id IN (
                    SELECT m2.id
                    FROM messages m2
                    JOIN folders f2 ON f2.id = m2.folder_id
                    JOIN mailboxes mb2 ON mb2.id = f2.mailbox_id
                    WHERE mb2.id = :mailbox_id AND mb2.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM messages
                WHERE folder_id IN (
                    SELECT f.id
                    FROM folders f
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM folders
                WHERE mailbox_id IN (
                    SELECT id FROM mailboxes WHERE id = :mailbox_id AND user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM local_deleted_messages
                WHERE mailbox_id IN (
                    SELECT id FROM mailboxes WHERE id = :mailbox_id AND user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('DELETE FROM mailboxes WHERE id = :id AND user_id = :user_id');
            $stmt->execute([
                ':id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $deleted = $stmt->rowCount() > 0;
            $this->db->commit();
            return $deleted;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }
    
    public function addFolder(int $mailboxId, string $name, string $path): int {
        $stmt = $this->db->prepare('
            INSERT INTO folders (mailbox_id, name, path, sort_order)
            VALUES (
                :mailbox_id,
                :name,
                :path,
                COALESCE((SELECT MAX(sort_order) + 1 FROM folders WHERE mailbox_id = :mailbox_id), 0)
            )
        ');
        
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':name' => $name,
            ':path' => $path
        ]);
        
        return (int)$this->db->lastInsertId();
    }
    
    public function getFolders(int $mailboxId): array {
        $stmt = $this->db->prepare('
            SELECT id, name, path, message_count, last_sync, sort_order
            FROM folders
            WHERE mailbox_id = :mailbox_id
            ORDER BY sort_order ASC, id ASC
        ');
        
        $stmt->execute([':mailbox_id' => $mailboxId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function reorderFoldersForUser(int $mailboxId, int $userId, array $folderIds): bool {
        $normalized = array_values(array_map('intval', $folderIds));
        $normalized = array_values(array_filter($normalized, static fn(int $id): bool => $id > 0));
        if (empty($normalized) || count($normalized) !== count(array_unique($normalized))) {
            return false;
        }

        $stmt = $this->db->prepare('
            SELECT f.id
            FROM folders f
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE f.mailbox_id = :mailbox_id AND mb.user_id = :user_id
        ');
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':user_id' => $userId
        ]);
        $existingIds = array_map('intval', array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'id'));
        if (count($existingIds) !== count($normalized)) {
            return false;
        }

        sort($existingIds);
        $inputIds = $normalized;
        sort($inputIds);
        if ($existingIds !== $inputIds) {
            return false;
        }

        $this->db->beginTransaction();
        try {
            $update = $this->db->prepare('
                UPDATE folders
                SET sort_order = :sort_order
                WHERE id = :id AND mailbox_id = :mailbox_id
            ');
            foreach ($normalized as $index => $folderId) {
                $update->execute([
                    ':sort_order' => $index,
                    ':id' => $folderId,
                    ':mailbox_id' => $mailboxId
                ]);
            }
            $this->db->commit();
            return true;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    public function findFolderByPath(int $mailboxId, string $path): ?array {
        $stmt = $this->db->prepare('
            SELECT id, name, path
            FROM folders
            WHERE mailbox_id = :mailbox_id AND path = :path
            LIMIT 1
        ');
        
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':path' => $path
        ]);
        
        $folder = $stmt->fetch(PDO::FETCH_ASSOC);
        return $folder ?: null;
    }
    
    public function addMessage(array $messageData): int {
        $encryptedBody = $this->crypto->encrypt($messageData['body_plain'] ?? '');
        $encryptedHtml = $this->crypto->encrypt($messageData['body_html'] ?? '');
        
        $stmt = $this->db->prepare('
            INSERT INTO messages (
                folder_id, uid, subject, sender, sender_email, recipient,
                cc, bcc, body_plain, body_html, sent_date, received_date,
                size, has_attachments
            ) VALUES (
                :folder_id, :uid, :subject, :sender, :sender_email, :recipient,
                :cc, :bcc, :body_plain, :body_html, :sent_date, :received_date,
                :size, :has_attachments
            )
        ');
        
        $stmt->execute([
            ':folder_id' => $messageData['folder_id'],
            ':uid' => $messageData['uid'],
            ':subject' => $this->crypto->encrypt($messageData['subject'] ?? ''),
            ':sender' => $this->crypto->encrypt($messageData['sender'] ?? ''),
            ':sender_email' => $this->crypto->encrypt($messageData['sender_email'] ?? ''),
            ':recipient' => $this->crypto->encrypt($messageData['recipient'] ?? ''),
            ':cc' => $this->crypto->encrypt($messageData['cc'] ?? ''),
            ':bcc' => $this->crypto->encrypt($messageData['bcc'] ?? ''),
            ':body_plain' => $encryptedBody,
            ':body_html' => $encryptedHtml,
            ':sent_date' => $messageData['sent_date'],
            ':received_date' => $messageData['received_date'] ?? date('Y-m-d H:i:s'),
            ':size' => $messageData['size'] ?? 0,
            ':has_attachments' => $messageData['has_attachments'] ?? 0
        ]);
        
        return (int)$this->db->lastInsertId();
    }

    public function addMessageCipher(array $messageData): int {
        $stmt = $this->db->prepare('
            INSERT INTO messages (
                folder_id, uid, subject, sender, sender_email, recipient,
                cc, bcc, body_plain, body_html, sent_date, received_date,
                size, has_attachments, encrypted
            ) VALUES (
                :folder_id, :uid, :subject, :sender, :sender_email, :recipient,
                :cc, :bcc, :body_plain, :body_html, :sent_date, :received_date,
                :size, :has_attachments, 1
            )
        ');

        $stmt->execute([
            ':folder_id' => $messageData['folder_id'],
            ':uid' => $messageData['uid'],
            ':subject' => $messageData['subject'] ?? '',
            ':sender' => $messageData['sender'] ?? '',
            ':sender_email' => $messageData['sender_email'] ?? '',
            ':recipient' => $messageData['recipient'] ?? '',
            ':cc' => $messageData['cc'] ?? '',
            ':bcc' => $messageData['bcc'] ?? '',
            ':body_plain' => $messageData['body_plain'] ?? '',
            ':body_html' => $messageData['body_html'] ?? '',
            ':sent_date' => $messageData['sent_date'],
            ':received_date' => $messageData['received_date'] ?? date('Y-m-d H:i:s'),
            ':size' => $messageData['size'] ?? 0,
            ':has_attachments' => $messageData['has_attachments'] ?? 0
        ]);

        return (int)$this->db->lastInsertId();
    }
    
    public function getMessage(int $messageId): ?array {
        $stmt = $this->db->prepare('SELECT * FROM messages WHERE id = :id');
        $stmt->execute([':id' => $messageId]);
        $message = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if (!$message) {
            return null;
        }
        
        return $this->decryptMessage($message);
    }
    
    public function getMessages(int $folderId, int $limit = 50, int $offset = 0): array {
        $stmt = $this->db->prepare('
            SELECT * FROM messages 
            WHERE folder_id = :folder_id 
            ORDER BY received_date DESC
            LIMIT :limit OFFSET :offset
        ');
        
        $stmt->execute([
            ':folder_id' => $folderId,
            ':limit' => $limit,
            ':offset' => $offset
        ]);
        
        $messages = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'decryptMessage'], $messages);
    }

    public function getMessagesForList(int $folderId, int $limit = 50, int $offset = 0): array {
        $stmt = $this->db->prepare('
            SELECT id, folder_id, uid, subject, sender, sender_email, sent_date, received_date, size, has_attachments, encrypted
            FROM messages
            WHERE folder_id = :folder_id
            ORDER BY received_date DESC
            LIMIT :limit OFFSET :offset
        ');

        $stmt->execute([
            ':folder_id' => $folderId,
            ':limit' => $limit,
            ':offset' => $offset
        ]);

        $messages = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'decryptMessagePreview'], $messages);
    }

    public function getMessagesForListCipher(int $folderId, int $limit = 50, int $offset = 0): array {
        $stmt = $this->db->prepare('
            SELECT id, folder_id, uid, subject, sender, sender_email, sent_date, received_date, size, has_attachments, encrypted
            FROM messages
            WHERE folder_id = :folder_id
            ORDER BY received_date DESC
            LIMIT :limit OFFSET :offset
        ');

        $stmt->execute([
            ':folder_id' => $folderId,
            ':limit' => $limit,
            ':offset' => $offset
        ]);

        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function countMessagesInFolder(int $folderId): int {
        $stmt = $this->db->prepare('
            SELECT COUNT(*) AS count
            FROM messages
            WHERE folder_id = :folder_id
        ');
        $stmt->execute([':folder_id' => $folderId]);
        return (int)$stmt->fetch(PDO::FETCH_ASSOC)['count'];
    }

    public function markMessageReadForUser(int $messageId, int $userId): bool {
        if ($messageId <= 0 || $userId <= 0) {
            return false;
        }

        $stmt = $this->db->prepare('
            INSERT INTO message_read_state (user_id, message_id, read_at)
            VALUES (:user_id, :message_id, :read_at)
            ON CONFLICT(user_id, message_id) DO UPDATE SET read_at = excluded.read_at
        ');
        return $stmt->execute([
            ':user_id' => $userId,
            ':message_id' => $messageId,
            ':read_at' => date('Y-m-d H:i:s')
        ]);
    }

    public function getMessageReadLookupForUser(int $userId, array $messageIds): array {
        if ($userId <= 0 || empty($messageIds)) {
            return [];
        }

        $normalizedIds = array_values(array_unique(array_filter(array_map('intval', $messageIds), static fn(int $id): bool => $id > 0)));
        if (empty($normalizedIds)) {
            return [];
        }

        $placeholders = implode(',', array_fill(0, count($normalizedIds), '?'));
        $stmt = $this->db->prepare("
            SELECT message_id
            FROM message_read_state
            WHERE user_id = ?
            AND message_id IN ($placeholders)
        ");
        $params = array_merge([$userId], $normalizedIds);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_COLUMN);

        $lookup = [];
        foreach ($rows as $messageId) {
            $lookup[(int)$messageId] = true;
        }
        return $lookup;
    }

    public function searchMessagesInFolder(int $folderId, string $query, int $limit = 50, int $offset = 0): array {
        $query = mb_strtolower(trim($query), 'UTF-8');
        if ($query === '') {
            return $this->getMessagesForList($folderId, $limit, $offset);
        }

        $messages = $this->getMessagesForList($folderId, 100000, 0);
        $matches = array_values(array_filter($messages, static function(array $message) use ($query): bool {
            $subject = mb_strtolower((string)($message['subject'] ?? ''), 'UTF-8');
            $senderEmail = mb_strtolower((string)($message['sender_email'] ?? ''), 'UTF-8');
            $sender = mb_strtolower((string)($message['sender'] ?? ''), 'UTF-8');
            return str_contains($subject, $query)
                || str_contains($senderEmail, $query)
                || str_contains($sender, $query);
        }));

        return array_slice($matches, max(0, $offset), max(1, $limit));
    }

    public function countSearchMessagesInFolder(int $folderId, string $query): int {
        $query = mb_strtolower(trim($query), 'UTF-8');
        if ($query === '') {
            return $this->countMessagesInFolder($folderId);
        }

        $messages = $this->getMessagesForList($folderId, 100000, 0);
        $count = 0;
        foreach ($messages as $message) {
            $subject = mb_strtolower((string)($message['subject'] ?? ''), 'UTF-8');
            $senderEmail = mb_strtolower((string)($message['sender_email'] ?? ''), 'UTF-8');
            $sender = mb_strtolower((string)($message['sender'] ?? ''), 'UTF-8');
            if (str_contains($subject, $query) || str_contains($senderEmail, $query) || str_contains($sender, $query)) {
                $count++;
            }
        }

        return $count;
    }

    public function countMailboxMessagesForUser(int $mailboxId, int $userId): int {
        $stmt = $this->db->prepare('
            SELECT COUNT(*) AS count
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
        ');
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':user_id' => $userId
        ]);
        return (int)($stmt->fetch(PDO::FETCH_ASSOC)['count'] ?? 0);
    }

    public function countMessagesForUser(int $userId): int {
        $stmt = $this->db->prepare('
            SELECT COUNT(*) AS count
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
        ');
        $stmt->execute([':user_id' => $userId]);
        return (int)($stmt->fetch(PDO::FETCH_ASSOC)['count'] ?? 0);
    }

    public function countAttachmentsForUser(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT COUNT(a.id) AS attachments_total, COALESCE(SUM(a.size), 0) AS attachments_size_total
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
        ');
        $stmt->execute([':user_id' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC) ?: ['attachments_total' => 0, 'attachments_size_total' => 0];
        return [
            'attachments_total' => (int)($row['attachments_total'] ?? 0),
            'attachments_size_total' => (int)($row['attachments_size_total'] ?? 0)
        ];
    }

    public function getStatsMessagesBatchForUser(int $userId, int $limit = 1500, int $offset = 0): array {
        $limit = max(1, $limit);
        $offset = max(0, $offset);
        $stmt = $this->db->prepare('
            SELECT m.sender, m.sender_email, m.sent_date, m.received_date, m.encrypted
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY m.id ASC
            LIMIT :limit OFFSET :offset
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'decryptSenderPreview'], $rows);
    }

    public function getStatsMessagesBatchCipherForUser(int $userId, int $limit = 1500, int $offset = 0): array {
        $limit = max(1, $limit);
        $offset = max(0, $offset);
        $stmt = $this->db->prepare('
            SELECT m.sender, m.sender_email, m.sent_date, m.received_date
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY m.id ASC
            LIMIT :limit OFFSET :offset
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getStatsAttachmentsBatchForUser(int $userId, int $limit = 1500, int $offset = 0): array {
        $limit = max(1, $limit);
        $offset = max(0, $offset);
        $stmt = $this->db->prepare('
            SELECT m.sender, m.sender_email, m.encrypted, a.size
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY a.id ASC
            LIMIT :limit OFFSET :offset
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'decryptSenderPreview'], $rows);
    }

    public function getStatsAttachmentsBatchCipherForUser(int $userId, int $limit = 1500, int $offset = 0): array {
        $limit = max(1, $limit);
        $offset = max(0, $offset);
        $stmt = $this->db->prepare('
            SELECT m.sender, m.sender_email, a.size
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY a.id ASC
            LIMIT :limit OFFSET :offset
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getMailboxMessagesBatchForUser(int $mailboxId, int $userId, int $limit = 20, int $offset = 0): array {
        $limit = max(1, $limit);
        $offset = max(0, $offset);
        $stmt = $this->db->prepare('
            SELECT m.*, f.path AS folder_path, f.name AS folder_name
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
            ORDER BY COALESCE(m.received_date, m.sent_date) ASC, m.id ASC
            LIMIT :limit OFFSET :offset
        ');
        $stmt->bindValue(':mailbox_id', $mailboxId, PDO::PARAM_INT);
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->bindValue(':offset', $offset, PDO::PARAM_INT);
        $stmt->execute();
        $messages = $stmt->fetchAll(PDO::FETCH_ASSOC);

        return array_map(function(array $message): array {
            $decrypted = $this->decryptMessage($message);
            $decrypted['folder_path'] = (string)($message['folder_path'] ?? 'INBOX');
            $decrypted['folder_name'] = (string)($message['folder_name'] ?? 'INBOX');
            return $decrypted;
        }, $messages);
    }

    public function addSenderToBlacklist(int $userId, string $senderEmail): bool {
        $normalizedEmail = $this->normalizeSenderEmail($senderEmail);
        if ($normalizedEmail === '') {
            return false;
        }

        $stmt = $this->db->prepare('
            INSERT OR IGNORE INTO sender_blacklist (user_id, sender_email)
            VALUES (:user_id, :sender_email)
        ');
        $stmt->execute([
            ':user_id' => $userId,
            ':sender_email' => $normalizedEmail
        ]);
        return true;
    }

    public function removeSenderFromBlacklist(int $userId, string $senderEmail): bool {
        $normalizedEmail = $this->normalizeSenderEmail($senderEmail);
        if ($normalizedEmail === '') {
            return false;
        }

        $stmt = $this->db->prepare('
            DELETE FROM sender_blacklist
            WHERE user_id = :user_id AND sender_email = :sender_email
        ');
        return $stmt->execute([
            ':user_id' => $userId,
            ':sender_email' => $normalizedEmail
        ]);
    }

    public function getBlacklistedSenders(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT sender_email, created_at
            FROM sender_blacklist
            WHERE user_id = :user_id
            ORDER BY sender_email ASC
        ');
        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function isSenderBlacklisted(int $userId, string $senderEmail): bool {
        $normalizedEmail = $this->normalizeSenderEmail($senderEmail);
        if ($normalizedEmail === '') {
            return false;
        }

        $stmt = $this->db->prepare('
            SELECT COUNT(*) AS count
            FROM sender_blacklist
            WHERE user_id = :user_id AND sender_email = :sender_email
        ');
        $stmt->execute([
            ':user_id' => $userId,
            ':sender_email' => $normalizedEmail
        ]);
        return (int)$stmt->fetch(PDO::FETCH_ASSOC)['count'] > 0;
    }

    public function getBlacklistLookupForUser(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT sender_email
            FROM sender_blacklist
            WHERE user_id = :user_id
        ');
        $stmt->execute([':user_id' => $userId]);
        $emails = $stmt->fetchAll(PDO::FETCH_COLUMN);
        $lookup = [];
        foreach ($emails as $email) {
            $normalized = $this->normalizeSenderEmail((string)$email);
            if ($normalized !== '') {
                $lookup[$normalized] = true;
            }
        }
        return $lookup;
    }

    public function getAllMessagesForUser(int $userId, int $limit = 100000): array {
        $limit = max(1, $limit);
        $stmt = $this->db->prepare('
            SELECT m.*, f.path AS folder_path, f.name AS folder_name, f.mailbox_id,
                   mb.name AS mailbox_name
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY COALESCE(m.received_date, m.sent_date) DESC, m.id DESC
            LIMIT :limit
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();
        $messages = $stmt->fetchAll(PDO::FETCH_ASSOC);

        return array_map(function(array $message): array {
            $decrypted = $this->decryptMessage($message);
            $decrypted['folder_path'] = (string)($message['folder_path'] ?? '');
            $decrypted['folder_name'] = (string)($message['folder_name'] ?? '');
            $decrypted['mailbox_id'] = (int)($message['mailbox_id'] ?? 0);
            $decrypted['mailbox_name'] = (string)($message['mailbox_name'] ?? '');
            return $decrypted;
        }, $messages);
    }

    public function moveMessagesBySenderToSpamForUser(int $userId, string $senderEmail): int {
        $normalizedSender = $this->normalizeSenderEmail($senderEmail);
        if ($normalizedSender === '') {
            return 0;
        }

        $messages = $this->getAllMessagesForUser($userId);
        $targetUpdates = [];
        foreach ($messages as $message) {
            $currentSender = $this->normalizeSenderEmail((string)($message['sender_email'] ?? ''));
            if ($currentSender !== $normalizedSender) {
                continue;
            }
            $mailboxId = (int)($message['mailbox_id'] ?? 0);
            if ($mailboxId <= 0) {
                continue;
            }
            $targetUpdates[] = [
                'id' => (int)$message['id'],
                'source_folder_id' => (int)$message['folder_id'],
                'target_folder_id' => $this->getOrCreateSpamFolderForMailbox($mailboxId)
            ];
        }

        if (empty($targetUpdates)) {
            return 0;
        }

        $touchedFolderIds = [];
        $moved = 0;
        $stmt = $this->db->prepare('
            UPDATE messages
            SET folder_id = :target_folder_id
            WHERE id = :message_id
        ');

        $this->db->beginTransaction();
        try {
            foreach ($targetUpdates as $update) {
                if ($update['source_folder_id'] === $update['target_folder_id']) {
                    continue;
                }
                $stmt->execute([
                    ':target_folder_id' => $update['target_folder_id'],
                    ':message_id' => $update['id']
                ]);
                if ($stmt->rowCount() > 0) {
                    $moved++;
                    $touchedFolderIds[$update['source_folder_id']] = true;
                    $touchedFolderIds[$update['target_folder_id']] = true;
                }
            }
            $this->db->commit();
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }

        foreach (array_keys($touchedFolderIds) as $folderId) {
            $this->updateFolderSyncData((int)$folderId);
        }

        return $moved;
    }

    public function moveMessageToSpamForUser(int $messageId, int $userId): bool {
        return $this->moveMessageToSpecialFolderForUser($messageId, $userId, 'spam');
    }

    public function moveMessageToTrashForUser(int $messageId, int $userId): bool {
        return $this->moveMessageToSpecialFolderForUser($messageId, $userId, 'trash');
    }

    public function clearSpamOrTrashFolderForUser(int $folderId, int $userId): array {
        $folderStmt = $this->db->prepare('
            SELECT f.id, f.name, f.path
            FROM folders f
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE f.id = :folder_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $folderStmt->execute([
            ':folder_id' => $folderId,
            ':user_id' => $userId
        ]);
        $folder = $folderStmt->fetch(PDO::FETCH_ASSOC);
        if (!$folder) {
            throw new RuntimeException('Cartella non trovata');
        }

        if (
            !$this->folderMatchesKeywords((string)($folder['name'] ?? ''), (string)($folder['path'] ?? ''), ['spam']) &&
            !$this->folderMatchesKeywords((string)($folder['name'] ?? ''), (string)($folder['path'] ?? ''), ['trash', 'cestino', 'deleted'])
        ) {
            throw new RuntimeException('Operazione consentita solo su Spam o Cestino');
        }

        $pathsStmt = $this->db->prepare('
            SELECT a.file_path
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            WHERE m.folder_id = :folder_id
        ');
        $pathsStmt->execute([':folder_id' => $folderId]);
        $filePaths = array_map(static fn($path): string => (string)$path, $pathsStmt->fetchAll(PDO::FETCH_COLUMN));

        $this->db->beginTransaction();
        try {
            $deleteAttachmentsStmt = $this->db->prepare('
                DELETE FROM attachments
                WHERE message_id IN (
                    SELECT id FROM messages WHERE folder_id = :folder_id
                )
            ');
            $deleteAttachmentsStmt->execute([':folder_id' => $folderId]);

            $deleteMessagesStmt = $this->db->prepare('
                DELETE FROM messages
                WHERE folder_id = :folder_id
            ');
            $deleteMessagesStmt->execute([':folder_id' => $folderId]);
            $deleted = (int)$deleteMessagesStmt->rowCount();

            $this->db->commit();
            $this->updateFolderSyncData($folderId);
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }

        return [
            'deleted' => $deleted,
            'file_paths' => $filePaths
        ];
    }

    public function deleteMessagesBySenderForUser(int $userId, string $senderEmail): array {
        $normalizedSender = $this->normalizeSenderEmail($senderEmail);
        if ($normalizedSender === '') {
            return ['deleted' => 0, 'file_paths' => []];
        }

        $messages = $this->getAllMessagesForUser($userId);
        $messageIds = [];
        $folderIds = [];
        foreach ($messages as $message) {
            $currentSender = $this->normalizeSenderEmail((string)($message['sender_email'] ?? ''));
            if ($currentSender !== $normalizedSender) {
                continue;
            }
            $messageIds[] = (int)$message['id'];
            $folderIds[(int)$message['folder_id']] = true;
        }

        if (empty($messageIds)) {
            return ['deleted' => 0, 'file_paths' => []];
        }

        $placeholders = implode(',', array_fill(0, count($messageIds), '?'));
        $filePaths = [];
        $deleted = 0;

        $this->db->beginTransaction();
        try {
            $pathsStmt = $this->db->prepare("
                SELECT file_path
                FROM attachments
                WHERE message_id IN ($placeholders)
            ");
            $pathsStmt->execute($messageIds);
            $filePaths = array_map(static fn($path): string => (string)$path, $pathsStmt->fetchAll(PDO::FETCH_COLUMN));

            $deleteAttachmentsStmt = $this->db->prepare("
                DELETE FROM attachments
                WHERE message_id IN ($placeholders)
            ");
            $deleteAttachmentsStmt->execute($messageIds);

            $deleteMessagesStmt = $this->db->prepare("
                DELETE FROM messages
                WHERE id IN ($placeholders)
            ");
            $deleteMessagesStmt->execute($messageIds);
            $deleted = (int)$deleteMessagesStmt->rowCount();

            $this->db->commit();
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }

        foreach (array_keys($folderIds) as $folderId) {
            $this->updateFolderSyncData((int)$folderId);
        }

        return [
            'deleted' => $deleted,
            'file_paths' => $filePaths
        ];
    }

    public function messageExistsByFolderAndUid(int $folderId, string $uid): bool {
        $stmt = $this->db->prepare('
            SELECT COUNT(*) as count
            FROM messages
            WHERE folder_id = :folder_id AND uid = :uid
        ');
        
        $stmt->execute([
            ':folder_id' => $folderId,
            ':uid' => $uid
        ]);
        
        return (int)$stmt->fetch(PDO::FETCH_ASSOC)['count'] > 0;
    }

    public function getExistingUidsForFolder(int $folderId): array {
        $stmt = $this->db->prepare('
            SELECT uid
            FROM messages
            WHERE folder_id = :folder_id
        ');
        $stmt->execute([':folder_id' => $folderId]);
        $uids = $stmt->fetchAll(PDO::FETCH_COLUMN);
        $lookup = [];
        foreach ($uids as $uid) {
            $lookup[(string)$uid] = true;
        }
        return $lookup;
    }

    public function markMessageDeletedLocally(int $mailboxId, string $folderPath, string $uid): void {
        $stmt = $this->db->prepare('
            INSERT OR IGNORE INTO local_deleted_messages (mailbox_id, folder_path, uid)
            VALUES (:mailbox_id, :folder_path, :uid)
        ');
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':folder_path' => $folderPath,
            ':uid' => $uid
        ]);
    }

    public function isMessageMarkedDeletedLocally(int $mailboxId, string $folderPath, string $uid): bool {
        $stmt = $this->db->prepare('
            SELECT COUNT(*) AS count
            FROM local_deleted_messages
            WHERE mailbox_id = :mailbox_id
              AND folder_path = :folder_path
              AND uid = :uid
        ');
        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':folder_path' => $folderPath,
            ':uid' => $uid
        ]);
        return (int)$stmt->fetch(PDO::FETCH_ASSOC)['count'] > 0;
    }

    public function updateFolderSyncData(int $folderId): void {
        $stmt = $this->db->prepare('
            UPDATE folders
            SET message_count = (SELECT COUNT(*) FROM messages WHERE folder_id = :folder_id),
                last_sync = :now
            WHERE id = :folder_id
        ');
        
        $stmt->execute([
            ':folder_id' => $folderId,
            ':now' => date('Y-m-d H:i:s')
        ]);
    }

    public function updateMailboxLastSync(int $mailboxId): void {
        $stmt = $this->db->prepare('
            UPDATE mailboxes
            SET last_sync = :now
            WHERE id = :id
        ');
        
        $stmt->execute([
            ':id' => $mailboxId,
            ':now' => date('Y-m-d H:i:s')
        ]);
    }
    
    public function searchMessages(int $userId, string $query): array {
        $stmt = $this->db->prepare('
            SELECT m.* FROM messages m
            JOIN folders f ON m.folder_id = f.id
            JOIN mailboxes mb ON f.mailbox_id = mb.id
            WHERE mb.user_id = :user_id
            AND (
                m.subject LIKE :query OR
                m.sender_email LIKE :query OR
                m.sender LIKE :query
            )
            ORDER BY m.received_date DESC
            LIMIT 100
        ');
        
        $stmt->execute([
            ':user_id' => $userId,
            ':query' => "%$query%"
        ]);
        
        $messages = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'decryptMessage'], $messages);
    }

    public function getMailboxStorageBytesForUser(int $mailboxId, int $userId): int {
        $stmt = $this->db->prepare('
            SELECT
                COALESCE((
                    SELECT SUM(COALESCE(m.size, 0))
                    FROM messages m
                    JOIN folders f ON f.id = m.folder_id
                    WHERE f.mailbox_id = mb.id
                ), 0) AS message_bytes,
                COALESCE((
                    SELECT SUM(COALESCE(a.size, 0))
                    FROM attachments a
                    JOIN messages m ON m.id = a.message_id
                    JOIN folders f ON f.id = m.folder_id
                    WHERE f.mailbox_id = mb.id
                ), 0) AS attachment_bytes
            FROM mailboxes mb
            WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
        ');

        $stmt->execute([
            ':mailbox_id' => $mailboxId,
            ':user_id' => $userId
        ]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC) ?: ['message_bytes' => 0, 'attachment_bytes' => 0];
        return (int)$row['message_bytes'] + (int)$row['attachment_bytes'];
    }

    public function getMessageContextForUser(int $messageId, int $userId): ?array {
        $stmt = $this->db->prepare('
            SELECT m.id, m.uid, f.path AS folder_path, f.id AS folder_id,
                   mb.id AS mailbox_id, mb.host, mb.port, mb.username, mb.type, mb.use_ssl, mb.local_delete_only
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return $row ?: null;
    }

    public function getMessageSenderEmailForUser(int $messageId, int $userId): string {
        $stmt = $this->db->prepare('
            SELECT m.sender_email, m.encrypted
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            return '';
        }

        $senderEmail = (string)($row['sender_email'] ?? '');
        if ($this->crypto && !empty($row['encrypted'])) {
            $senderEmail = $this->crypto->decrypt($senderEmail);
        }
        return $this->normalizeSenderEmail($senderEmail);
    }

    public function getAttachmentPathsByMessageForUser(int $messageId, int $userId): array {
        $stmt = $this->db->prepare('
            SELECT a.file_path
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        return array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'file_path');
    }

    public function deleteMessageForUser(int $messageId, int $userId): bool {
        $this->db->beginTransaction();
        try {
            $folderStmt = $this->db->prepare('
                SELECT f.id AS folder_id
                FROM messages m
                JOIN folders f ON f.id = m.folder_id
                JOIN mailboxes mb ON mb.id = f.mailbox_id
                WHERE m.id = :message_id AND mb.user_id = :user_id
                LIMIT 1
            ');
            $folderStmt->execute([
                ':message_id' => $messageId,
                ':user_id' => $userId
            ]);
            $folder = $folderStmt->fetch(PDO::FETCH_ASSOC);
            if (!$folder) {
                $this->db->rollBack();
                return false;
            }

            $stmt = $this->db->prepare('
                DELETE FROM attachments
                WHERE message_id = :message_id
                AND message_id IN (
                    SELECT m.id
                    FROM messages m
                    JOIN folders f ON f.id = m.folder_id
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE m.id = :message_id AND mb.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':message_id' => $messageId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM messages
                WHERE id = :message_id
                AND folder_id IN (
                    SELECT f.id
                    FROM folders f
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE mb.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':message_id' => $messageId,
                ':user_id' => $userId
            ]);

            $deleted = $stmt->rowCount() > 0;
            if ($deleted) {
                $this->updateFolderSyncData((int)$folder['folder_id']);
            }
            $this->db->commit();
            return $deleted;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    public function clearMailboxArchiveForUser(int $mailboxId, int $userId): array {
        $paths = $this->getAttachmentPathsByMailboxForUser($mailboxId, $userId);
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare('
                DELETE FROM attachments
                WHERE message_id IN (
                    SELECT m.id
                    FROM messages m
                    JOIN folders f ON f.id = m.folder_id
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM messages
                WHERE folder_id IN (
                    SELECT f.id
                    FROM folders f
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE mb.id = :mailbox_id AND mb.user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM folders
                WHERE mailbox_id = :mailbox_id
                AND mailbox_id IN (
                    SELECT id FROM mailboxes WHERE id = :mailbox_id AND user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);

            $stmt = $this->db->prepare('
                DELETE FROM local_deleted_messages
                WHERE mailbox_id IN (
                    SELECT id FROM mailboxes WHERE id = :mailbox_id AND user_id = :user_id
                )
            ');
            $stmt->execute([
                ':mailbox_id' => $mailboxId,
                ':user_id' => $userId
            ]);
            $this->db->commit();
            return $paths;
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    public function buildMailboxBackupPayloadForUser(int $mailboxId, int $userId): array {
        $mailbox = $this->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            throw new RuntimeException('Casella non trovata');
        }

        $payload = [
            'meta' => [
                'version' => 1,
                'exported_at' => date('c'),
                'mailbox' => [
                    'id' => (int)$mailbox['id'],
                    'name' => (string)$mailbox['name'],
                    'username' => (string)$mailbox['username'],
                    'type' => (string)$mailbox['type']
                ]
            ],
            'folders' => []
        ];

        $folders = $this->getFolders($mailboxId);
        foreach ($folders as $folder) {
            $folderId = (int)$folder['id'];
            $messages = $this->getMessages($folderId, 100000, 0);
            $messagePayload = [];
            foreach ($messages as $message) {
                $attachments = $this->getAttachments((int)$message['id']);
                $messagePayload[] = [
                    'uid' => (string)$message['uid'],
                    'subject' => (string)$message['subject'],
                    'sender' => (string)$message['sender'],
                    'sender_email' => (string)$message['sender_email'],
                    'recipient' => (string)$message['recipient'],
                    'cc' => (string)$message['cc'],
                    'bcc' => (string)$message['bcc'],
                    'body_plain' => (string)$message['body_plain'],
                    'body_html' => (string)$message['body_html'],
                    'sent_date' => (string)$message['sent_date'],
                    'received_date' => (string)$message['received_date'],
                    'size' => (int)$message['size'],
                    'has_attachments' => (int)$message['has_attachments'],
                    'attachments' => array_map(static function(array $att): array {
                        return [
                            'filename' => (string)$att['filename'],
                            'mime_type' => (string)($att['mime_type'] ?? ''),
                            'content_id' => (string)($att['content_id'] ?? ''),
                            'content_disposition' => (string)($att['content_disposition'] ?? ''),
                            'size' => (int)($att['size'] ?? 0),
                            'file_path' => (string)$att['file_path']
                        ];
                    }, $attachments)
                ];
            }

            $payload['folders'][] = [
                'name' => (string)$folder['name'],
                'path' => (string)$folder['path'],
                'messages' => $messagePayload
            ];
        }

        return $payload;
    }

    public function buildMailboxBackupPayloadCipherForUser(int $mailboxId, int $userId): array {
        $mailbox = $this->getMailboxForUser($mailboxId, $userId);
        if (!$mailbox) {
            throw new RuntimeException('Casella non trovata');
        }

        $payload = [
            'meta' => [
                'version' => 2,
                'ciphertext' => true,
                'exported_at' => date('c'),
                'mailbox' => [
                    'id' => (int)$mailbox['id'],
                    'name' => (string)$mailbox['name'],
                    'username' => (string)$mailbox['username'],
                    'type' => (string)$mailbox['type']
                ]
            ],
            'folders' => []
        ];

        $folders = $this->getFolders($mailboxId);
        foreach ($folders as $folder) {
            $folderId = (int)$folder['id'];
            $messagesPreview = $this->getMessagesForListCipher($folderId, 100000, 0);
            $messagePayload = [];

            foreach ($messagesPreview as $messagePreview) {
                $messageId = (int)($messagePreview['id'] ?? 0);
                if ($messageId <= 0) {
                    continue;
                }
                $message = $this->getMessageCipherForUser($messageId, $userId);
                if (!$message) {
                    continue;
                }
                $attachments = $this->getAttachmentsForMessageCipherForUser($messageId, $userId);
                $messagePayload[] = [
                    'uid' => (string)($message['uid'] ?? ''),
                    'subject' => (string)($message['subject'] ?? ''),
                    'sender' => (string)($message['sender'] ?? ''),
                    'sender_email' => (string)($message['sender_email'] ?? ''),
                    'recipient' => (string)($message['recipient'] ?? ''),
                    'cc' => (string)($message['cc'] ?? ''),
                    'bcc' => (string)($message['bcc'] ?? ''),
                    'body_plain' => (string)($message['body_plain'] ?? ''),
                    'body_html' => (string)($message['body_html'] ?? ''),
                    'sent_date' => (string)($message['sent_date'] ?? ''),
                    'received_date' => (string)($message['received_date'] ?? ''),
                    'size' => (int)($message['size'] ?? 0),
                    'has_attachments' => (int)($message['has_attachments'] ?? 0),
                    'attachments' => array_map(static function(array $att): array {
                        return [
                            'filename' => (string)($att['filename'] ?? ''),
                            'mime_type' => (string)($att['mime_type'] ?? ''),
                            'content_id' => (string)($att['content_id'] ?? ''),
                            'content_disposition' => (string)($att['content_disposition'] ?? ''),
                            'size' => (int)($att['size'] ?? 0),
                            'file_path' => (string)($att['file_path'] ?? '')
                        ];
                    }, $attachments)
                ];
            }

            $payload['folders'][] = [
                'name' => (string)$folder['name'],
                'path' => (string)$folder['path'],
                'messages' => $messagePayload
            ];
        }

        return $payload;
    }

    private function getOrCreateSpamFolderForMailbox(int $mailboxId): int {
        $folders = $this->getFolders($mailboxId);
        foreach ($folders as $folder) {
            if ($this->folderMatchesKeywords((string)($folder['name'] ?? ''), (string)($folder['path'] ?? ''), ['spam'])) {
                return (int)$folder['id'];
            }
        }
        return $this->addFolder($mailboxId, 'Spam (moderazione)', '__local_spam__');
    }

    private function getOrCreateTrashFolderForMailbox(int $mailboxId): int {
        $folders = $this->getFolders($mailboxId);
        foreach ($folders as $folder) {
            if ($this->folderMatchesKeywords((string)($folder['name'] ?? ''), (string)($folder['path'] ?? ''), ['trash', 'cestino', 'deleted'])) {
                return (int)$folder['id'];
            }
        }
        return $this->addFolder($mailboxId, 'Cestino (locale)', '__local_trash__');
    }

    private function folderMatchesKeywords(string $name, string $path, array $keywords): bool {
        $normalizedName = strtolower(trim($name));
        $normalizedPath = strtolower(trim($path));
        foreach ($keywords as $keyword) {
            $needle = strtolower(trim((string)$keyword));
            if ($needle === '') {
                continue;
            }
            if (str_contains($normalizedName, $needle) || str_contains($normalizedPath, $needle)) {
                return true;
            }
        }
        return false;
    }

    private function moveMessageToSpecialFolderForUser(int $messageId, int $userId, string $targetType): bool {
        $contextStmt = $this->db->prepare('
            SELECT m.id AS message_id, m.folder_id AS source_folder_id, f.mailbox_id
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $contextStmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        $context = $contextStmt->fetch(PDO::FETCH_ASSOC);
        if (!$context) {
            return false;
        }

        $mailboxId = (int)($context['mailbox_id'] ?? 0);
        $sourceFolderId = (int)($context['source_folder_id'] ?? 0);
        if ($mailboxId <= 0 || $sourceFolderId <= 0) {
            return false;
        }

        if ($targetType === 'spam') {
            $targetFolderId = $this->getOrCreateSpamFolderForMailbox($mailboxId);
        } elseif ($targetType === 'trash') {
            $targetFolderId = $this->getOrCreateTrashFolderForMailbox($mailboxId);
        } else {
            throw new InvalidArgumentException('Cartella di destinazione non supportata');
        }

        if ($targetFolderId === $sourceFolderId) {
            return true;
        }

        $updateStmt = $this->db->prepare('
            UPDATE messages
            SET folder_id = :target_folder_id
            WHERE id = :message_id
        ');
        $updateStmt->execute([
            ':target_folder_id' => $targetFolderId,
            ':message_id' => $messageId
        ]);
        if ($updateStmt->rowCount() <= 0) {
            return false;
        }

        $this->updateFolderSyncData($sourceFolderId);
        $this->updateFolderSyncData($targetFolderId);
        return true;
    }

    private function normalizeSenderEmail(string $senderEmail): string {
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
    
    private function decryptMessage(array $message): array {
        if ($this->crypto && $message['encrypted']) {
            $message['subject'] = $this->crypto->decrypt($message['subject']);
            $message['sender'] = $this->crypto->decrypt($message['sender']);
            $message['sender_email'] = $this->crypto->decrypt($message['sender_email']);
            $message['recipient'] = $this->crypto->decrypt($message['recipient']);
            $message['cc'] = $this->crypto->decrypt($message['cc']);
            $message['bcc'] = $this->crypto->decrypt($message['bcc']);
            $message['body_plain'] = $this->crypto->decrypt($message['body_plain']);
            $message['body_html'] = $this->crypto->decrypt($message['body_html']);
        }
        return $message;
    }

    private function decryptMessagePreview(array $message): array {
        if ($this->crypto && !empty($message['encrypted'])) {
            $message['subject'] = $this->crypto->decrypt((string)$message['subject']);
            $message['sender'] = $this->crypto->decrypt((string)$message['sender']);
            $message['sender_email'] = $this->crypto->decrypt((string)$message['sender_email']);
        }
        return $message;
    }

    private function decryptSenderPreview(array $row): array {
        if ($this->crypto && !empty($row['encrypted'])) {
            $row['sender'] = $this->crypto->decrypt((string)($row['sender'] ?? ''));
            $row['sender_email'] = $this->crypto->decrypt((string)($row['sender_email'] ?? ''));
        }
        return $row;
    }
    
    public function addAttachment(int $messageId, array $attachmentData): int {
        $stmt = $this->db->prepare('
            INSERT INTO attachments (message_id, filename, mime_type, content_id, content_disposition, size, file_path)
            VALUES (:message_id, :filename, :mime_type, :content_id, :content_disposition, :size, :file_path)
        ');
        
        $stmt->execute([
            ':message_id' => $messageId,
            ':filename' => $this->crypto->encrypt($attachmentData['filename']),
            ':mime_type' => $attachmentData['mime_type'],
            ':content_id' => $attachmentData['content_id'] ?? null,
            ':content_disposition' => $attachmentData['content_disposition'] ?? null,
            ':size' => $attachmentData['size'],
            ':file_path' => $attachmentData['file_path']
        ]);

        $flagStmt = $this->db->prepare('UPDATE messages SET has_attachments = 1 WHERE id = :message_id');
        $flagStmt->execute([':message_id' => $messageId]);
        
        return (int)$this->db->lastInsertId();
    }

    public function addAttachmentCipher(int $messageId, array $attachmentData): int {
        $stmt = $this->db->prepare('
            INSERT INTO attachments (message_id, filename, mime_type, content_id, content_disposition, size, file_path)
            VALUES (:message_id, :filename, :mime_type, :content_id, :content_disposition, :size, :file_path)
        ');

        $stmt->execute([
            ':message_id' => $messageId,
            ':filename' => $attachmentData['filename'],
            ':mime_type' => $attachmentData['mime_type'],
            ':content_id' => $attachmentData['content_id'] ?? null,
            ':content_disposition' => $attachmentData['content_disposition'] ?? null,
            ':size' => $attachmentData['size'],
            ':file_path' => $attachmentData['file_path']
        ]);

        $flagStmt = $this->db->prepare('UPDATE messages SET has_attachments = 1 WHERE id = :message_id');
        $flagStmt->execute([':message_id' => $messageId]);

        return (int)$this->db->lastInsertId();
    }
    
    public function getAttachments(int $messageId): array {
        $stmt = $this->db->prepare('SELECT * FROM attachments WHERE message_id = :message_id');
        $stmt->execute([':message_id' => $messageId]);
        $attachments = $stmt->fetchAll(PDO::FETCH_ASSOC);
        
        return array_map(function($att) {
            $att['filename'] = $this->crypto->decrypt($att['filename']);
            return $att;
        }, $attachments);
    }
    
    public function getAttachment(int $attachmentId): ?array {
        $stmt = $this->db->prepare('SELECT * FROM attachments WHERE id = :id');
        $stmt->execute([':id' => $attachmentId]);
        $attachment = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if (!$attachment) {
            return null;
        }
        
        $attachment['filename'] = $this->crypto->decrypt($attachment['filename']);
        return $attachment;
    }

    public function getAttachmentsForMessageForUser(int $messageId, int $userId): array {
        $stmt = $this->db->prepare('
            SELECT a.*
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            ORDER BY a.id ASC
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        $attachments = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map(function(array $att): array {
            $att['filename'] = $this->crypto->decrypt((string)$att['filename']);
            return $att;
        }, $attachments);
    }

    public function getAttachmentsForMessageCipherForUser(int $messageId, int $userId): array {
        $stmt = $this->db->prepare('
            SELECT a.*
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            ORDER BY a.id ASC
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getAttachmentPresenceForMessages(int $userId, array $messageIds): array {
        $normalizedIds = array_values(array_unique(array_filter(array_map('intval', $messageIds), static fn(int $id): bool => $id > 0)));
        if (empty($normalizedIds)) {
            return [];
        }

        $placeholders = implode(',', array_fill(0, count($normalizedIds), '?'));
        $sql = "
            SELECT m.id AS message_id, COUNT(a.id) AS attachment_count
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            LEFT JOIN attachments a ON a.message_id = m.id
            WHERE mb.user_id = ?
              AND m.id IN ({$placeholders})
            GROUP BY m.id
        ";
        $stmt = $this->db->prepare($sql);
        $stmt->execute(array_merge([$userId], $normalizedIds));
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $presence = [];
        foreach ($rows as $row) {
            $presence[(int)$row['message_id']] = (int)$row['attachment_count'] > 0;
        }

        return $presence;
    }

    public function getAttachmentForUser(int $attachmentId, int $userId): ?array {
        $stmt = $this->db->prepare('
            SELECT a.*, m.subject, m.sender, m.sender_email, m.sent_date, mb.name AS mailbox_name
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE a.id = :attachment_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':attachment_id' => $attachmentId,
            ':user_id' => $userId
        ]);
        $attachment = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$attachment) {
            return null;
        }

        $attachment['filename'] = $this->crypto->decrypt((string)$attachment['filename']);
        $attachment['subject'] = $this->crypto->decrypt((string)$attachment['subject']);
        $attachment['sender'] = $this->crypto->decrypt((string)$attachment['sender']);
        $attachment['sender_email'] = $this->crypto->decrypt((string)$attachment['sender_email']);
        return $attachment;
    }

    public function getAttachmentCipherForUser(int $attachmentId, int $userId): ?array {
        $stmt = $this->db->prepare('
            SELECT a.*, m.subject, m.sender, m.sender_email, m.sent_date, mb.name AS mailbox_name
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE a.id = :attachment_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':attachment_id' => $attachmentId,
            ':user_id' => $userId
        ]);
        $attachment = $stmt->fetch(PDO::FETCH_ASSOC);
        return $attachment ?: null;
    }

    public function getMessageCipherForUser(int $messageId, int $userId): ?array {
        $stmt = $this->db->prepare('
            SELECT m.*
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE m.id = :message_id AND mb.user_id = :user_id
            LIMIT 1
        ');
        $stmt->execute([
            ':message_id' => $messageId,
            ':user_id' => $userId
        ]);
        $message = $stmt->fetch(PDO::FETCH_ASSOC);
        return $message ?: null;
    }

    public function listAttachmentsForUser(int $userId, string $query = '', string $sort = 'date', string $order = 'desc'): array {
        $allowedSort = ['date', 'size', 'filename', 'sender'];
        $sort = in_array($sort, $allowedSort, true) ? $sort : 'date';
        $order = strtolower($order) === 'asc' ? 'asc' : 'desc';

        $orderBySql = match ($sort) {
            'size' => 'a.size',
            'filename' => 'a.filename',
            'sender' => 'm.sender_email',
            default => 'm.sent_date'
        };

        $stmt = $this->db->prepare("
            SELECT a.id, a.message_id, a.filename, a.mime_type, a.size, a.file_path,
                   m.subject, m.sender, m.sender_email, m.sent_date,
                   mb.name AS mailbox_name, f.name AS folder_name
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY {$orderBySql} " . strtoupper($order) . ", a.id DESC
        ");
        $stmt->execute([':user_id' => $userId]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $query = mb_strtolower(trim($query), 'UTF-8');
        $result = [];

        foreach ($rows as $row) {
            $row['filename'] = $this->crypto->decrypt((string)$row['filename']);
            $row['subject'] = $this->crypto->decrypt((string)$row['subject']);
            $row['sender'] = $this->crypto->decrypt((string)$row['sender']);
            $row['sender_email'] = $this->crypto->decrypt((string)$row['sender_email']);

            if ($query !== '') {
                $haystack = mb_strtolower(implode(' ', [
                    (string)$row['filename'],
                    (string)$row['subject'],
                    (string)$row['sender'],
                    (string)$row['sender_email'],
                    (string)$row['mailbox_name'],
                    (string)$row['folder_name']
                ]), 'UTF-8');
                if (!str_contains($haystack, $query)) {
                    continue;
                }
            }

            $result[] = $row;
        }

        if ($sort === 'filename' || $sort === 'sender') {
            usort($result, static function(array $a, array $b) use ($sort, $order): int {
                $left = $sort === 'filename' ? (string)$a['filename'] : (string)$a['sender_email'];
                $right = $sort === 'filename' ? (string)$b['filename'] : (string)$b['sender_email'];
                $cmp = strcasecmp($left, $right);
                if ($cmp === 0) {
                    return ((int)$b['id']) <=> ((int)$a['id']);
                }
                return $order === 'asc' ? $cmp : -$cmp;
            });
        }

        return $result;
    }

    public function listAttachmentsCipherForUser(int $userId, string $sort = 'date', string $order = 'desc'): array {
        $allowedSort = ['date', 'size', 'filename', 'sender'];
        $sort = in_array($sort, $allowedSort, true) ? $sort : 'date';
        $order = strtolower($order) === 'asc' ? 'asc' : 'desc';

        $orderBySql = match ($sort) {
            'size' => 'a.size',
            'filename' => 'a.filename',
            'sender' => 'm.sender_email',
            default => 'm.sent_date'
        };

        $stmt = $this->db->prepare("
            SELECT a.id, a.message_id, a.filename, a.mime_type, a.size, a.file_path,
                   m.subject, m.sender, m.sender_email, m.sent_date,
                   mb.name AS mailbox_name, f.name AS folder_name
            FROM attachments a
            JOIN messages m ON m.id = a.message_id
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY {$orderBySql} " . strtoupper($order) . ", a.id DESC
        ");
        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getSearchMessagesCipherForUser(int $userId, int $limit = 100000): array {
        $limit = max(1, $limit);
        $stmt = $this->db->prepare('
            SELECT m.id, m.subject, m.sender_email, m.sent_date
            FROM messages m
            JOIN folders f ON f.id = m.folder_id
            JOIN mailboxes mb ON mb.id = f.mailbox_id
            WHERE mb.user_id = :user_id
            ORDER BY COALESCE(m.received_date, m.sent_date) DESC, m.id DESC
            LIMIT :limit
        ');
        $stmt->bindValue(':user_id', $userId, PDO::PARAM_INT);
        $stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function deleteAttachmentForUser(int $attachmentId, int $userId): ?array {
        $this->db->beginTransaction();
        try {
            $attachment = $this->getAttachmentForUser($attachmentId, $userId);
            if (!$attachment) {
                $this->db->rollBack();
                return null;
            }

            $deleteStmt = $this->db->prepare('
                DELETE FROM attachments
                WHERE id = :attachment_id
                AND message_id IN (
                    SELECT m.id
                    FROM messages m
                    JOIN folders f ON f.id = m.folder_id
                    JOIN mailboxes mb ON mb.id = f.mailbox_id
                    WHERE mb.user_id = :user_id
                )
            ');
            $deleteStmt->execute([
                ':attachment_id' => $attachmentId,
                ':user_id' => $userId
            ]);

            if ($deleteStmt->rowCount() <= 0) {
                $this->db->rollBack();
                return null;
            }

            $countStmt = $this->db->prepare('SELECT COUNT(*) AS cnt FROM attachments WHERE message_id = :message_id');
            $countStmt->execute([':message_id' => (int)$attachment['message_id']]);
            $remaining = (int)($countStmt->fetch(PDO::FETCH_ASSOC)['cnt'] ?? 0);
            if ($remaining === 0) {
                $updateStmt = $this->db->prepare('UPDATE messages SET has_attachments = 0 WHERE id = :message_id');
                $updateStmt->execute([':message_id' => (int)$attachment['message_id']]);
            }

            $this->db->commit();
            return [
                'file_path' => (string)$attachment['file_path'],
                'message_id' => (int)$attachment['message_id']
            ];
        } catch (Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    public function addSmtpAccount(array $smtpData): int {
        $this->requireCrypto();

        $stmt = $this->db->prepare('
            INSERT INTO smtp_accounts (
                user_id, name, host, port, username, password, from_email, from_name, use_ssl, use_tls
            ) VALUES (
                :user_id, :name, :host, :port, :username, :password, :from_email, :from_name, :use_ssl, :use_tls
            )
        ');
        
        $stmt->execute([
            ':user_id' => $smtpData['user_id'],
            ':name' => $smtpData['name'],
            ':host' => $smtpData['host'],
            ':port' => $smtpData['port'],
            ':username' => $smtpData['username'],
            ':password' => $this->crypto->encrypt($smtpData['password']),
            ':from_email' => $smtpData['from_email'],
            ':from_name' => $smtpData['from_name'] ?? '',
            ':use_ssl' => $smtpData['use_ssl'] ?? 0,
            ':use_tls' => $smtpData['use_tls'] ?? 1
        ]);
        
        return (int)$this->db->lastInsertId();
    }

    public function getSmtpAccounts(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT id, name, host, port, username, from_email, from_name, use_ssl, use_tls, last_used
            FROM smtp_accounts
            WHERE user_id = :user_id
            ORDER BY id DESC
        ');
        
        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function getSmtpAccount(int $smtpId, int $userId): ?array {
        $this->requireCrypto();

        $stmt = $this->db->prepare('
            SELECT id, user_id, name, host, port, username, password, from_email, from_name, use_ssl, use_tls
            FROM smtp_accounts
            WHERE id = :id AND user_id = :user_id
        ');
        
        $stmt->execute([
            ':id' => $smtpId,
            ':user_id' => $userId
        ]);
        
        $account = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$account) {
            return null;
        }
        
        $account['password'] = $this->crypto->decrypt($account['password']);
        return $account;
    }

    public function updateSmtpAccountForUser(int $smtpId, int $userId, array $smtpData, ?string $password = null): bool {
        $this->requireCrypto();

        $params = [
            ':id' => $smtpId,
            ':user_id' => $userId,
            ':name' => $smtpData['name'],
            ':host' => $smtpData['host'],
            ':port' => $smtpData['port'],
            ':username' => $smtpData['username'],
            ':from_email' => $smtpData['from_email'],
            ':from_name' => $smtpData['from_name'] ?? '',
            ':use_ssl' => $smtpData['use_ssl'] ?? 0,
            ':use_tls' => $smtpData['use_tls'] ?? 1
        ];

        if ($password !== null) {
            $stmt = $this->db->prepare('
                UPDATE smtp_accounts
                SET name = :name,
                    host = :host,
                    port = :port,
                    username = :username,
                    password = :password,
                    from_email = :from_email,
                    from_name = :from_name,
                    use_ssl = :use_ssl,
                    use_tls = :use_tls
                WHERE id = :id AND user_id = :user_id
            ');
            $params[':password'] = $this->crypto->encrypt($password);
            return $stmt->execute($params);
        }

        $stmt = $this->db->prepare('
            UPDATE smtp_accounts
            SET name = :name,
                host = :host,
                port = :port,
                username = :username,
                from_email = :from_email,
                from_name = :from_name,
                use_ssl = :use_ssl,
                use_tls = :use_tls
            WHERE id = :id AND user_id = :user_id
        ');

        return $stmt->execute($params);
    }

    public function deleteSmtpAccountForUser(int $smtpId, int $userId): bool {
        $stmt = $this->db->prepare('
            DELETE FROM smtp_accounts
            WHERE id = :id AND user_id = :user_id
        ');

        return $stmt->execute([
            ':id' => $smtpId,
            ':user_id' => $userId
        ]);
    }

    public function touchSmtpLastUsed(int $smtpId): void {
        $stmt = $this->db->prepare('
            UPDATE smtp_accounts
            SET last_used = :now
            WHERE id = :id
        ');
        
        $stmt->execute([
            ':id' => $smtpId,
            ':now' => date('Y-m-d H:i:s')
        ]);
    }
    
    public function createTelegramToken(int $userId, string $description = '', int $expiresInHours = 24): string {
        $token = bin2hex(random_bytes(32));
        $expiresAt = date('Y-m-d H:i:s', time() + ($expiresInHours * 3600));
        
        $stmt = $this->db->prepare('
            INSERT INTO telegram_tokens (user_id, token, description, expires_at)
            VALUES (:user_id, :token, :description, :expires_at)
        ');
        
        $stmt->execute([
            ':user_id' => $userId,
            ':token' => $token,
            ':description' => $description,
            ':expires_at' => $expiresAt
        ]);
        
        return $token;
    }
    
    public function verifySessionToken(string $token): ?array {
        $stmt = $this->db->prepare('
            SELECT t.*, u.username, u.encryption_key
            FROM telegram_tokens t
            JOIN users u ON t.user_id = u.id
            WHERE t.token = :token
            AND t.expires_at > :now
            AND t.is_revoked = 0
        ');
        
        $stmt->execute([
            ':token' => $token,
            ':now' => date('Y-m-d H:i:s')
        ]);
        
        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        
        if (!$result) {
            return null;
        }
        
        return [
            'id' => $result['user_id'],
            'username' => $result['username'],
            'encryption_key' => CryptoManager::unwrapUserKey((string)$result['encryption_key'])
        ];
    }

    private function upgradeLegacyUserEncryptionKey(int $userId, string $encryptionKey): void {
        $stmt = $this->db->prepare('
            UPDATE users
            SET encryption_key = :encryption_key
            WHERE id = :user_id
        ');

        $stmt->execute([
            ':encryption_key' => CryptoManager::wrapUserKey($encryptionKey),
            ':user_id' => $userId
        ]);
    }
    
    public function revokeTelegramToken(int $userId, string $token): bool {
        $stmt = $this->db->prepare('
            UPDATE telegram_tokens
            SET is_revoked = 1
            WHERE user_id = :user_id
            AND token = :token
        ');
        
        return $stmt->execute([
            ':user_id' => $userId,
            ':token' => $token
        ]);
    }
    
    public function listTelegramTokens(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT id, token, description, created_at, expires_at, is_revoked
            FROM telegram_tokens
            WHERE user_id = :user_id
            ORDER BY created_at DESC
        ');
        
        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    public function createCronSyncToken(int $userId, string $description = '', int $expiresInHours = 24): string {
        $token = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $token);
        $expiresAt = date('Y-m-d H:i:s', time() + ($expiresInHours * 3600));

        $stmt = $this->db->prepare('
            INSERT INTO cron_sync_tokens (user_id, token_hash, description, expires_at)
            VALUES (:user_id, :token_hash, :description, :expires_at)
        ');

        $stmt->execute([
            ':user_id' => $userId,
            ':token_hash' => $tokenHash,
            ':description' => $description,
            ':expires_at' => $expiresAt
        ]);

        return $token;
    }

    public function verifyCronSyncToken(string $token): ?array {
        $tokenHash = hash('sha256', $token);
        $stmt = $this->db->prepare('
            SELECT t.user_id, u.username, u.encryption_key
            FROM cron_sync_tokens t
            JOIN users u ON t.user_id = u.id
            WHERE t.token_hash = :token_hash
            AND t.expires_at > :now
            AND t.is_revoked = 0
        ');

        $stmt->execute([
            ':token_hash' => $tokenHash,
            ':now' => date('Y-m-d H:i:s')
        ]);

        $result = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!$result) {
            return null;
        }

        return [
            'id' => $result['user_id'],
            'username' => $result['username'],
            'encryption_key' => CryptoManager::unwrapUserKey((string)$result['encryption_key'])
        ];
    }

    public function revokeCronSyncToken(int $userId, int $tokenId): bool {
        $stmt = $this->db->prepare('
            UPDATE cron_sync_tokens
            SET is_revoked = 1
            WHERE user_id = :user_id
            AND id = :token_id
        ');

        return $stmt->execute([
            ':user_id' => $userId,
            ':token_id' => $tokenId
        ]);
    }

    public function listCronSyncTokens(int $userId): array {
        $stmt = $this->db->prepare('
            SELECT id, description, created_at, expires_at, is_revoked
            FROM cron_sync_tokens
            WHERE user_id = :user_id
            ORDER BY created_at DESC
        ');

        $stmt->execute([':user_id' => $userId]);
        return $stmt->fetchAll(PDO::FETCH_ASSOC);
    }
}
