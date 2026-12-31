<?php

class AuthManager {
    private Database $db;
    
    public function __construct(Database $db) {
        $this->db = $db;
    }
    
    public function login(string $username, string $password): ?string {
        $user = $this->db->verifyUser($username, $password);
        
        if (!$user) {
            return null;
        }
        
        $sessionId = bin2hex(random_bytes(32));
        $this->db->createSession(
            $user['id'],
            $sessionId,
            $_SERVER['REMOTE_ADDR'] ?? 'unknown',
            $_SERVER['HTTP_USER_AGENT'] ?? 'unknown'
        );
        
        $_SESSION['user_id'] = $user['id'];
        $_SESSION['username'] = $user['username'];
        $_SESSION['session_id'] = $sessionId;
        $_SESSION['encryption_key'] = $user['encryption_key'];
        
        if (Config::USE_LAYERED_CRYPTOGRAPHY) {
            require_once 'LayeredCryptoManager.php';
            $crypto = new LayeredCryptoManager($user['encryption_key']);
        } else {
            $crypto = new CryptoManager($user['encryption_key']);
        }
        
        $_SESSION['crypto_manager'] = $crypto;
        $this->db->setCrypto($crypto);
        
        if (Config::ANTI_DEBUG_ENABLED) {
            require_once 'AntiDebug.php';
            AntiDebug::initialize();
        }
        
        return $sessionId;
    }
    
    public function logout(): void {
        if (isset($_SESSION['crypto_manager'])) {
            if (($_SESSION['crypto_manager'] instanceof CryptoManager || $_SESSION['crypto_manager'] instanceof LayeredCryptoManager) && method_exists($_SESSION['crypto_manager'], 'destroyKey')) {
                $_SESSION['crypto_manager']->destroyKey();
            }
            unset($_SESSION['crypto_manager']);
        }
        
        if (isset($_SESSION['session_id'])) {
            $this->db->deleteSession($_SESSION['session_id']);
        }
        
        session_destroy();
    }
    
    public function isAuthenticated(): bool {
        if (!isset($_SESSION['session_id'])) {
            return false;
        }
        
        $session = $this->db->validateSession($_SESSION['session_id']);
        if ($session === null) {
            return false;
        }

        $this->db->extendSession($_SESSION['session_id']);
        $_SESSION['user_id'] = (int)$session['user_id'];
        $_SESSION['username'] = (string)$session['username'];
        $decodedKey = CryptoManager::unwrapUserKey((string)$session['encryption_key']);
        if (is_string($decodedKey) && $decodedKey !== '') {
            $_SESSION['encryption_key'] = $decodedKey;
        }
        return true;
    }
    
    public function getCurrentUser(): ?array {
        if (!$this->isAuthenticated()) {
            return null;
        }
        
        return [
            'id' => $_SESSION['user_id'],
            'username' => $_SESSION['username'],
            'encryption_key' => $_SESSION['encryption_key']
        ];
    }
    
    public function requireAuth(): void {
        if (!$this->isAuthenticated()) {
            header('Location: login.php');
            exit;
        }
    }
    
    public function setupCrypto(): void {
        if (isset($_SESSION['crypto_manager']) && method_exists($_SESSION['crypto_manager'], 'isKeyActive')) {
            if ($_SESSION['crypto_manager']->isKeyActive()) {
                $this->db->setCrypto($_SESSION['crypto_manager']);
                
                if (Config::ANTI_DEBUG_ENABLED) {
                    require_once 'AntiDebug.php';
                    AntiDebug::checkDebugging();
                }
                
                return;
            }
        }
        
        $user = $this->getCurrentUser();
        if ($user && isset($user['encryption_key'])) {
            if (Config::USE_LAYERED_CRYPTOGRAPHY) {
                require_once 'LayeredCryptoManager.php';
                $crypto = new LayeredCryptoManager($user['encryption_key']);
            } else {
                $crypto = new CryptoManager($user['encryption_key']);
            }
            
            $_SESSION['crypto_manager'] = $crypto;
            $this->db->setCrypto($crypto);
            
            if (Config::ANTI_DEBUG_ENABLED) {
                require_once 'AntiDebug.php';
                AntiDebug::initialize();
            }
        }
    }
}
