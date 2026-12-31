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

class TelegramBot {
    private string $botToken;
    private string $apiUrl;
    private ?int $chatId;
    private ?int $lastUpdateId;
    private Database $db;
    private AuthManager $auth;
    private array $userSessions;
    
    public function __construct(string $botToken) {
        $this->botToken = $botToken;
        $this->apiUrl = "https://api.telegram.org/bot{$botToken}/";
        $this->chatId = null;
        $this->lastUpdateId = 0;
        $this->userSessions = [];
        
        Config::init();
        $this->db = new Database(Config::DB_PATH);
        $this->auth = new AuthManager($this->db);
    }
    
    public function setWebhook(string $url): bool {
        $params = [
            'url' => $url
        ];
        
        $response = $this->apiCall('setWebhook', $params);
        return $response['ok'] ?? false;
    }
    
    public function deleteWebhook(): bool {
        $response = $this->apiCall('deleteWebhook');
        return $response['ok'] ?? false;
    }
    
    public function getUpdates(): array {
        $params = [
            'offset' => $this->lastUpdateId + 1,
            'timeout' => 30,
            'allowed_updates' => ['message', 'callback_query']
        ];
        
        $response = $this->apiCall('getUpdates', $params);
        
        if ($response['ok'] ?? false) {
            return $response['result'] ?? [];
        }
        
        return [];
    }
    
    public function processUpdates(): void {
        $updates = $this->getUpdates();
        
        foreach ($updates as $update) {
            $this->lastUpdateId = $update['update_id'];
            
            if (isset($update['message'])) {
                $this->handleMessage($update['message']);
            } elseif (isset($update['callback_query'])) {
                $this->handleCallbackQuery($update['callback_query']);
            }
        }
    }
    
    private function handleMessage(array $message): void {
        $chatId = $message['chat']['id'];
        $text = trim($message['text'] ?? '');
        $userId = $message['from']['id'];
        $username = $message['from']['username'] ?? '';
        
        $this->chatId = $chatId;
        
        if (empty($text)) {
            return;
        }
        
        if (strpos($text, '/') === 0) {
            $this->handleCommand($text, $userId, $username);
        } else {
            $this->handleSearch($text, $userId);
        }
    }
    
    private function handleCommand(string $command, int $telegramUserId, string $username): void {
        $parts = explode(' ', $command, 2);
        $cmd = $parts[0];
        $arg = $parts[1] ?? '';
        
        switch ($cmd) {
            case '/start':
                $this->sendWelcome();
                break;
                
            case '/help':
                $this->sendHelp();
                break;
                
            case '/login':
                $this->handleLogin($arg, $telegramUserId, $username);
                break;
                
            case '/logout':
                $this->handleLogout($telegramUserId);
                break;
                
            case '/mailbox':
                $this->handleMailboxList($telegramUserId);
                break;
                
            case '/search':
                $this->handleSearch($arg, $telegramUserId);
                break;
                
            case '/read':
                $this->handleReadEmail($arg, $telegramUserId);
                break;
                
            case '/folders':
                $this->handleFolderList($telegramUserId);
                break;
                
            case '/sync':
                $this->handleSync($telegramUserId);
                break;
                
            case '/stats':
                $this->handleStats($telegramUserId);
                break;
                
            default:
                $this->sendMessage("Comando non riconosciuto. Usa /help per vedere i comandi disponibili.");
        }
    }
    
    private function handleLogin(string $token, int $telegramUserId, string $username): void {
        if (empty($token)) {
            $this->sendMessage("❌ Token mancante.\n\nUso: /login <token>");
            return;
        }
        
        $user = $this->db->verifySessionToken($token);
        
        if (!$user) {
            $this->sendMessage("❌ Token non valido o scaduto.\n\n⚠️ Genera un nuovo token dall'interfaccia web.");
            return;
        }
        
        $this->userSessions[$telegramUserId] = [
            'user_id' => $user['id'],
            'username' => $user['username'],
            'encryption_key' => $user['encryption_key'],
            'login_time' => time()
        ];
        
        $this->sendMessage("✅ Login effettuato con successo!\n\n👤 Utente: {$user['username']}\n📧 Puoi ora usare i comandi per leggere le email.");
    }
    
    private function handleLogout(int $telegramUserId): void {
        if (!isset($this->userSessions[$telegramUserId])) {
            $this->sendMessage("❌ Non sei loggato.");
            return;
        }
        
        unset($this->userSessions[$telegramUserId]);
        $this->sendMessage("✅ Logout effettuato con successo!");
    }
    
    private function handleMailboxList(int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $mailboxes = $this->db->getMailboxes($userId);
        
        if (empty($mailboxes)) {
            $this->sendMessage("📭 Nessuna casella configurata.");
            return;
        }
        
        $message = "📬 **Caselle Email Configurate:**\n\n";
        
        foreach ($mailboxes as $mailbox) {
            $icon = $mailbox['type'] === 'imap' ? '📥' : '📤';
            $message .= "{$icon} {$mailbox['name']}\n";
            $message .= "   └─ {$mailbox['username']}@{$mailbox['host']}:{$mailbox['port']}\n\n";
        }
        
        $this->sendMessage($message);
    }
    
    private function handleSearch(string $query, int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        if (empty($query)) {
            $this->sendMessage("❌ Query di ricerca mancante.\n\nUso: /search <query>");
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $encryptionKey = $this->userSessions[$telegramUserId]['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            $crypto = new LayeredCryptoManager($encryptionKey);
        } else {
            $crypto = new CryptoManager($encryptionKey);
        }
        
        $this->db->setCrypto($crypto);
        
        $results = $this->db->searchMessages($userId, $query);
        
        if (empty($results)) {
            $this->sendMessage("🔍 Nessun risultato per: \"{$query}\"");
            return;
        }
        
        $message = "🔍 **Risultati per:** \"{$query}\"\n\n";
        $count = 0;
        
        foreach ($results as $email) {
            if ($count >= 10) {
                $message .= "\n... e altri " . (count($results) - 10) . " risultati";
                break;
            }
            
            $date = date('d/m/Y H:i', strtotime($email['date']));
            $subject = $email['subject'] ?: '(Senza oggetto)';
            $sender = $email['sender'] ?: $email['sender_email'] ?: 'Sconosciuto';
            
            $message .= "📧 *ID {$email['id']}*\n";
            $message .= "👤 Da: {$sender}\n";
            $message .= "📅 Data: {$date}\n";
            $message .= "📝 Oggetto: {$subject}\n\n";
            
            $count++;
        }
        
        $this->sendMessage($message);
    }
    
    private function handleReadEmail(string $emailId, int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        if (empty($emailId) || !is_numeric($emailId)) {
            $this->sendMessage("❌ ID email non valido.\n\nUso: /read <id>");
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $encryptionKey = $this->userSessions[$telegramUserId]['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            $crypto = new LayeredCryptoManager($encryptionKey);
        } else {
            $crypto = new CryptoManager($encryptionKey);
        }
        
        $this->db->setCrypto($crypto);
        
        $email = $this->db->getMessage($userId, (int)$emailId);
        
        if (!$email) {
            $this->sendMessage("❌ Email non trovata o accesso negato.");
            return;
        }
        
        $date = date('d/m/Y H:i', strtotime($email['date']));
        $subject = $email['subject'] ?: '(Senza oggetto)';
        $sender = $email['sender'] ?: $email['sender_email'] ?: 'Sconosciuto';
        $recipient = $email['recipient'] ?: '';
        $body = $email['body_plain'] ?: $email['body_html'] ?: '(Nessun contenuto)';
        
        $message = "📧 **Email #{$emailId}**\n\n";
        $message .= "📅 Data: {$date}\n";
        $message .= "👤 Da: {$sender}\n";
        $message .= "📥 A: {$recipient}\n";
        
        if ($email['cc']) {
            $message .= "📋 CC: {$email['cc']}\n";
        }
        
        $message .= "\n📝 **Oggetto:**\n{$subject}\n\n";
        $message .= "📄 **Contenuto:**\n";
        
        $maxBodyLength = 3500;
        if (strlen($body) > $maxBodyLength) {
            $body = substr($body, 0, $maxBodyLength) . "\n\n... (contenuto troncato)";
        }
        
        $message .= $body;
        
        $attachments = $this->db->getAttachments($emailId);
        if (!empty($attachments)) {
            $message .= "\n\n📎 **Allegati:**\n";
            foreach ($attachments as $att) {
                $message .= "• {$att['filename']} ({$att['size']} bytes)\n";
            }
        }
        
        $this->sendMessage($message);
    }
    
    private function handleFolderList(int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $encryptionKey = $this->userSessions[$telegramUserId]['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            $crypto = new LayeredCryptoManager($encryptionKey);
        } else {
            $crypto = new CryptoManager($encryptionKey);
        }
        
        $this->db->setCrypto($crypto);
        
        $mailboxes = $this->db->getMailboxes($userId);
        
        if (empty($mailboxes)) {
            $this->sendMessage("📭 Nessuna casella configurata.");
            return;
        }
        
        $message = "📁 **Cartelle Email:**\n\n";
        
        foreach ($mailboxes as $mailbox) {
            $message .= "📬 **{$mailbox['name']}**\n";
            
            try {
                $password = $this->db->getMailboxPassword((int)$mailbox['id']);
                $emailClient = new EmailClient(
                    (string)$mailbox['host'],
                    (int)$mailbox['port'],
                    (string)$mailbox['username'],
                    $password,
                    (string)$mailbox['type'],
                    (bool)$mailbox['use_ssl']
                );

                if (!$emailClient->connect()) {
                    throw new Exception('Connessione alla casella non riuscita');
                }

                $folders = $emailClient->getFolders();
                
                foreach ($folders as $folder) {
                    $folderName = (string)($folder['name'] ?? '');
                    $icon = strtoupper($folderName) === 'INBOX' ? '📥' : '📁';
                    $message .= "   {$icon} {$folderName}\n";
                }
                
                $emailClient->disconnect();
            } catch (Exception $e) {
                $message .= "   ⚠️ Errore: {$e->getMessage()}\n";
            }
            
            $message .= "\n";
        }
        
        $this->sendMessage($message);
    }
    
    private function handleSync(int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $encryptionKey = $this->userSessions[$telegramUserId]['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            $crypto = new LayeredCryptoManager($encryptionKey);
        } else {
            $crypto = new CryptoManager($encryptionKey);
        }
        
        $this->db->setCrypto($crypto);
        
        $mailboxes = $this->db->getMailboxes($userId);
        
        if (empty($mailboxes)) {
            $this->sendMessage("📭 Nessuna casella configurata.");
            return;
        }
        
        $this->sendMessage("⏳ Sincronizzazione in corso...");
        
        $syncManager = new SyncManager($this->db, $crypto);
        $totalEmails = 0;
        
        foreach ($mailboxes as $mailbox) {
            try {
                $synced = $syncManager->syncMailbox((int)$mailbox['id']);
                $totalEmails += (int)($synced['messages_synced'] ?? 0);
            } catch (Exception $e) {
                $this->sendMessage("❌ Errore sync {$mailbox['name']}: {$e->getMessage()}");
            }
        }
        
        $this->sendMessage("✅ Sincronizzazione completata!\n📧 Totale email sincronizzate: {$totalEmails}");
    }
    
    private function handleStats(int $telegramUserId): void {
        if (!$this->requireAuth($telegramUserId)) {
            return;
        }
        
        $userId = $this->userSessions[$telegramUserId]['user_id'];
        $encryptionKey = $this->userSessions[$telegramUserId]['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            $crypto = new LayeredCryptoManager($encryptionKey);
        } else {
            $crypto = new CryptoManager($encryptionKey);
        }
        
        $this->db->setCrypto($crypto);
        
        $mailboxes = $this->db->getMailboxes($userId);
        $totalMailboxes = count($mailboxes);
        $totalEmails = 0;
        
        foreach ($mailboxes as $mailbox) {
            $folders = $this->db->getFolders((int)$mailbox['id']);
            foreach ($folders as $folder) {
                $totalEmails += (int)($folder['message_count'] ?? 0);
            }
        }
        
        $message = "📊 **Statistiche Account:**\n\n";
        $message .= "📬 Caselle: {$totalMailboxes}\n";
        $message .= "📧 Totale Email: {$totalEmails}\n";
        $message .= "👤 Utente: {$this->userSessions[$telegramUserId]['username']}\n";
        $message .= "⏱️ Sessione attiva da: " . $this->formatDuration(time() - $this->userSessions[$telegramUserId]['login_time']);
        
        $this->sendMessage($message);
    }
    
    private function handleCallbackQuery(array $callbackQuery): void {
        $chatId = $callbackQuery['message']['chat']['id'];
        $data = $callbackQuery['data'] ?? '';
        
        $this->chatId = $chatId;
        
        $this->answerCallbackQuery($callbackQuery['id']);
        
        if (empty($data)) {
            return;
        }
        
        $parts = explode(':', $data);
        $action = $parts[0];
        $param = $parts[1] ?? '';
        
        switch ($action) {
            case 'read':
                $this->handleReadEmail($param, $callbackQuery['from']['id']);
                break;
                
            case 'search':
                $this->sendMessage("🔍 Usa il comando: /search {$param}");
                break;
        }
    }
    
    private function sendWelcome(): void {
        $message = "👋 Benvenuto nel **Mail Archive Bot**!\n\n";
        $message .= "Questo bot ti permette di:\n";
        $message .= "📧 Leggere le tue email\n";
        $message .= "🔍 Cercare nei messaggi\n";
        $message .= "📬 Gestire le caselle\n";
        $message .= "📁 Navigare le cartelle\n\n";
        $message .= "🚀 Per iniziare, usa /help";
        
        $this->sendMessage($message);
    }
    
    private function sendHelp(): void {
        $message = "📖 **Guida Comandi:**\n\n";
        $message .= "/start - Inizializza il bot\n";
        $message .= "/login <token> - Autenticati con token\n";
        $message .= "/logout - Logout dal bot\n";
        $message .= "/mailbox - Lista caselle email\n";
        $message .= "/search <query> - Cerca email\n";
        $message .= "/read <id> - Leggi email specifica\n";
        $message .= "/folders - Lista cartelle\n";
        $message .= "/sync - Sincronizza mailbox\n";
        $message .= "/stats - Statistiche account\n\n";
        $message .= "💡 **Nota:** Genera il token dall'interfaccia web per il login sicuro.";
        
        $this->sendMessage($message);
    }
    
    private function requireAuth(int $telegramUserId): bool {
        if (!isset($this->userSessions[$telegramUserId])) {
            $this->sendMessage("❌ Non sei autenticato.\n\nUsa /login <token> per accedere.");
            return false;
        }
        
        $sessionTime = time() - $this->userSessions[$telegramUserId]['login_time'];
        if ($sessionTime > 3600) {
            unset($this->userSessions[$telegramUserId]);
            $this->sendMessage("❌ Sessione scaduta.\n\nUsa /login <token> per rientrare.");
            return false;
        }
        
        return true;
    }
    
    private function sendMessage(string $text, array $keyboard = null): void {
        $params = [
            'chat_id' => $this->chatId,
            'text' => $text,
            'parse_mode' => 'Markdown'
        ];
        
        if ($keyboard) {
            $params['reply_markup'] = json_encode(['inline_keyboard' => $keyboard]);
        }
        
        $this->apiCall('sendMessage', $params);
    }
    
    private function answerCallbackQuery(string $callbackQueryId, string $text = ''): void {
        $params = [
            'callback_query_id' => $callbackQueryId,
            'text' => $text
        ];
        
        $this->apiCall('answerCallbackQuery', $params);
    }
    
    private function apiCall(string $method, array $params = []): array {
        $url = $this->apiUrl . $method;
        
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($params));
        curl_setopt($ch, CURLOPT_HTTPHEADER, ['Content-Type: application/json']);
        
        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        
        if ($httpCode !== 200) {
            return ['ok' => false, 'error' => "HTTP {$httpCode}"];
        }
        
        return json_decode($response, true) ?? ['ok' => false];
    }
    
    private function formatDuration(int $seconds): string {
        $hours = floor($seconds / 3600);
        $minutes = floor(($seconds % 3600) / 60);
        
        if ($hours > 0) {
            return "{$hours}h {$minutes}m";
        }
        
        return "{$minutes}m";
    }
}
