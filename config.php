<?php

class Config {
    public const DB_PATH = __DIR__ . '/data/mailarchive.db';
    public const ATTACHMENTS_DIR = __DIR__ . '/data/attachments';
    public const ENCRYPTION_KEY_LENGTH = 32;
    public const SESSION_TIMEOUT = 3600;
    public const USE_LAYERED_CRYPTOGRAPHY = true;
    public const ANTI_DEBUG_ENABLED = true;
    public const MAIL_SYNC_ENABLED = false;
    public const MAIL_REMOTE_IMAGES_ENABLED = true;
    public const BLIND_STORAGE_ENABLED = true;
    
    public static function init() {
        if (!file_exists(self::ATTACHMENTS_DIR)) {
            mkdir(self::ATTACHMENTS_DIR, 0700, true);
        }
        
        if (!file_exists(self::DB_PATH)) {
            self::createDatabase();
        } else {
            self::ensureSchema();
        }
    }
    
    private static function createDatabase() {
        $db = new PDO('sqlite:' . self::DB_PATH);
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        
        $db->exec('
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                encryption_key TEXT NOT NULL,
                signing_public_key TEXT NOT NULL DEFAULT "",
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ');
        
        $db->exec('
            CREATE TABLE mailboxes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                type TEXT NOT NULL CHECK(type IN ("imap", "pop3")),
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                use_ssl BOOLEAN DEFAULT 1,
                delete_from_server BOOLEAN DEFAULT 0,
                local_delete_only BOOLEAN DEFAULT 1,
                language_filter_enabled BOOLEAN DEFAULT 0,
                language_filter_locale TEXT DEFAULT "it",
                language_filter_threshold INTEGER DEFAULT 80,
                last_sync DATETIME,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');
        
        $db->exec('
            CREATE TABLE folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                sort_order INTEGER DEFAULT 0,
                message_count INTEGER DEFAULT 0,
                last_sync DATETIME,
                FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE
            )
        ');
        
        $db->exec('
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id INTEGER NOT NULL,
                uid TEXT NOT NULL,
                subject TEXT,
                sender TEXT,
                sender_email TEXT,
                recipient TEXT,
                cc TEXT,
                bcc TEXT,
                body_plain TEXT,
                body_html TEXT,
                sent_date DATETIME,
                received_date DATETIME,
                size INTEGER,
                has_attachments BOOLEAN DEFAULT 0,
                encrypted BOOLEAN DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (folder_id) REFERENCES folders(id) ON DELETE CASCADE,
                UNIQUE(folder_id, uid)
            )
        ');
        
        $db->exec('
            CREATE TABLE attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                mime_type TEXT,
                content_id TEXT,
                content_disposition TEXT,
                size INTEGER,
                file_path TEXT NOT NULL,
                encrypted BOOLEAN DEFAULT 1,
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
            )
        ');

        $db->exec('
            CREATE TABLE local_deleted_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                folder_path TEXT NOT NULL,
                uid TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
                UNIQUE(mailbox_id, folder_path, uid)
            )
        ');

        $db->exec('
            CREATE TABLE sender_blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                sender_email TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                UNIQUE(user_id, sender_email)
            )
        ');

        $db->exec('
            CREATE TABLE message_read_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                read_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
                UNIQUE(user_id, message_id)
            )
        ');
        
        $db->exec('
            CREATE TABLE sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_id TEXT UNIQUE NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');
        
        $db->exec('
            CREATE TABLE telegram_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME NOT NULL,
                is_revoked BOOLEAN DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');

        $db->exec('
            CREATE TABLE cron_sync_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME NOT NULL,
                is_revoked BOOLEAN DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');

        $db->exec('
            CREATE TABLE smtp_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                from_email TEXT NOT NULL,
                from_name TEXT,
                use_ssl BOOLEAN DEFAULT 0,
                use_tls BOOLEAN DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_used DATETIME,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');
        
        $db->exec('
            CREATE INDEX idx_messages_folder ON messages(folder_id);
            CREATE INDEX idx_messages_folder_uid ON messages(folder_id, uid);
            CREATE INDEX idx_messages_folder_received ON messages(folder_id, received_date DESC);
            CREATE INDEX idx_messages_date ON messages(sent_date);
            CREATE INDEX idx_messages_search ON messages(subject, sender_email);
            CREATE INDEX idx_attachments_message ON attachments(message_id);
            CREATE INDEX idx_local_deleted_lookup ON local_deleted_messages(mailbox_id, folder_path, uid);
            CREATE INDEX idx_sender_blacklist_user ON sender_blacklist(user_id);
            CREATE INDEX idx_sender_blacklist_lookup ON sender_blacklist(user_id, sender_email);
            CREATE INDEX idx_sessions_user ON sessions(user_id);
            CREATE INDEX idx_telegram_tokens_user ON telegram_tokens(user_id);
            CREATE INDEX idx_cron_sync_tokens_user ON cron_sync_tokens(user_id);
            CREATE INDEX idx_cron_sync_tokens_hash ON cron_sync_tokens(token_hash);
            CREATE INDEX idx_smtp_accounts_user ON smtp_accounts(user_id);
        ');
    }

    private static function ensureSchema(): void {
        $db = new PDO('sqlite:' . self::DB_PATH);
        $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $userColumns = $db->query('PRAGMA table_info(users)')->fetchAll(PDO::FETCH_ASSOC);
        $userColumnNames = array_column($userColumns, 'name');
        if (!in_array('signing_public_key', $userColumnNames, true)) {
            $db->exec('ALTER TABLE users ADD COLUMN signing_public_key TEXT NOT NULL DEFAULT ""');
        }
        $columns = $db->query('PRAGMA table_info(mailboxes)')->fetchAll(PDO::FETCH_ASSOC);
        $columnNames = array_column($columns, 'name');
        
        if (!in_array('delete_from_server', $columnNames, true)) {
            $db->exec('ALTER TABLE mailboxes ADD COLUMN delete_from_server BOOLEAN DEFAULT 0');
        }

        if (!in_array('local_delete_only', $columnNames, true)) {
            $db->exec('ALTER TABLE mailboxes ADD COLUMN local_delete_only BOOLEAN DEFAULT 1');
        }

        if (!in_array('language_filter_enabled', $columnNames, true)) {
            $db->exec('ALTER TABLE mailboxes ADD COLUMN language_filter_enabled BOOLEAN DEFAULT 0');
        }

        if (!in_array('language_filter_locale', $columnNames, true)) {
            $db->exec('ALTER TABLE mailboxes ADD COLUMN language_filter_locale TEXT DEFAULT "it"');
        }

        if (!in_array('language_filter_threshold', $columnNames, true)) {
            $db->exec('ALTER TABLE mailboxes ADD COLUMN language_filter_threshold INTEGER DEFAULT 80');
        }

        $folderColumns = $db->query('PRAGMA table_info(folders)')->fetchAll(PDO::FETCH_ASSOC);
        $folderColumnNames = array_column($folderColumns, 'name');
        $folderSortCreated = false;
        if (!in_array('sort_order', $folderColumnNames, true)) {
            $db->exec('ALTER TABLE folders ADD COLUMN sort_order INTEGER DEFAULT 0');
            $folderSortCreated = true;
        }
        if ($folderSortCreated) {
            $mailboxIds = $db->query('SELECT DISTINCT mailbox_id FROM folders')->fetchAll(PDO::FETCH_COLUMN);
            $updateSortStmt = $db->prepare('UPDATE folders SET sort_order = :sort_order WHERE id = :id');
            $selectFoldersStmt = $db->prepare('SELECT id FROM folders WHERE mailbox_id = :mailbox_id ORDER BY id ASC');
            foreach ($mailboxIds as $mailboxId) {
                $selectFoldersStmt->execute([':mailbox_id' => (int)$mailboxId]);
                $folderIds = $selectFoldersStmt->fetchAll(PDO::FETCH_COLUMN);
                foreach ($folderIds as $index => $folderId) {
                    $updateSortStmt->execute([
                        ':sort_order' => (int)$index,
                        ':id' => (int)$folderId
                    ]);
                }
            }
        }

        $db->exec('
            CREATE TABLE IF NOT EXISTS local_deleted_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id INTEGER NOT NULL,
                folder_path TEXT NOT NULL,
                uid TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (mailbox_id) REFERENCES mailboxes(id) ON DELETE CASCADE,
                UNIQUE(mailbox_id, folder_path, uid)
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_local_deleted_lookup ON local_deleted_messages(mailbox_id, folder_path, uid)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_messages_folder_received ON messages(folder_id, received_date DESC)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_messages_folder_uid ON messages(folder_id, uid)');
        $db->exec('
            CREATE TABLE IF NOT EXISTS attachments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id INTEGER NOT NULL,
                filename TEXT NOT NULL,
                mime_type TEXT,
                content_id TEXT,
                content_disposition TEXT,
                size INTEGER,
                file_path TEXT NOT NULL,
                encrypted BOOLEAN DEFAULT 1,
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id)');
        $attachmentColumns = $db->query('PRAGMA table_info(attachments)')->fetchAll(PDO::FETCH_ASSOC);
        $attachmentColumnNames = array_column($attachmentColumns, 'name');
        if (!in_array('content_id', $attachmentColumnNames, true)) {
            $db->exec('ALTER TABLE attachments ADD COLUMN content_id TEXT');
        }
        if (!in_array('content_disposition', $attachmentColumnNames, true)) {
            $db->exec('ALTER TABLE attachments ADD COLUMN content_disposition TEXT');
        }

        $db->exec('
            CREATE TABLE IF NOT EXISTS sender_blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                sender_email TEXT NOT NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                UNIQUE(user_id, sender_email)
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sender_blacklist_user ON sender_blacklist(user_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_sender_blacklist_lookup ON sender_blacklist(user_id, sender_email)');

        $db->exec('
            CREATE TABLE IF NOT EXISTS message_read_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                message_id INTEGER NOT NULL,
                read_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE,
                UNIQUE(user_id, message_id)
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_message_read_state_user ON message_read_state(user_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_message_read_state_lookup ON message_read_state(user_id, message_id)');
        $db->exec('
            CREATE TABLE IF NOT EXISTS cron_sync_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                expires_at DATETIME NOT NULL,
                is_revoked BOOLEAN DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_cron_sync_tokens_user ON cron_sync_tokens(user_id)');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_cron_sync_tokens_hash ON cron_sync_tokens(token_hash)');

        $db->exec('
            CREATE TABLE IF NOT EXISTS smtp_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                from_email TEXT NOT NULL,
                from_name TEXT,
                use_ssl BOOLEAN DEFAULT 0,
                use_tls BOOLEAN DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                last_used DATETIME,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        ');
        $db->exec('CREATE INDEX IF NOT EXISTS idx_smtp_accounts_user ON smtp_accounts(user_id)');

        $smtpColumns = $db->query('PRAGMA table_info(smtp_accounts)')->fetchAll(PDO::FETCH_ASSOC);
        $smtpColumnNames = array_column($smtpColumns, 'name');

        if (!in_array('created_at', $smtpColumnNames, true)) {
            $db->exec('ALTER TABLE smtp_accounts ADD COLUMN created_at DATETIME DEFAULT CURRENT_TIMESTAMP');
        }

        if (!in_array('last_used', $smtpColumnNames, true)) {
            $db->exec('ALTER TABLE smtp_accounts ADD COLUMN last_used DATETIME');
        }
    }
}
