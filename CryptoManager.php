<?php

class CryptoManager {
    private string $masterKey;
    private ?int $keyCreationTime;
    private int $keyTimeout;
    private bool $keyActive;
    
    public function __construct(string $sessionKey, int $timeoutSeconds = 900) {
        $this->masterKey = $sessionKey;
        $this->keyCreationTime = time();
        $this->keyTimeout = $timeoutSeconds;
        $this->keyActive = true;
    }
    
    private function checkKeyTimeout(): void {
        if (!$this->keyActive) {
            throw new Exception('Encryption key has been destroyed');
        }
        
        if (time() - $this->keyCreationTime > $this->keyTimeout) {
            $this->destroyKey();
            throw new Exception('Encryption key expired due to timeout');
        }

        $this->keyCreationTime = time();
    }
    
    public function encrypt(string $data): string {
        $this->checkKeyTimeout();
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox(
            $data,
            $nonce,
            $this->masterKey
        );
        return base64_encode($nonce . $ciphertext);
    }
    
    public function decrypt(string $encrypted): string {
        $this->checkKeyTimeout();
        $decoded = base64_decode($encrypted);
        $nonce = mb_substr($decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, '8bit');
        $ciphertext = mb_substr($decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, null, '8bit');
        
        $plaintext = sodium_crypto_secretbox_open(
            $ciphertext,
            $nonce,
            $this->masterKey
        );
        
        if ($plaintext === false) {
            throw new Exception('Decryption failed');
        }
        
        return $plaintext;
    }
    
    public function destroyKey(): void {
        if ($this->keyActive) {
            $this->masterKey = str_repeat("\0", strlen($this->masterKey));
            $this->keyActive = false;
            $this->keyCreationTime = null;
            sodium_memzero($this->masterKey);
        }
    }
    
    public function isKeyActive(): bool {
        return $this->keyActive && ($this->keyCreationTime === null || time() - $this->keyCreationTime <= $this->keyTimeout);
    }
    
    public function refreshKey(string $newKey): void {
        $this->destroyKey();
        $this->masterKey = $newKey;
        $this->keyCreationTime = time();
        $this->keyActive = true;
    }

    public function exportClientKeyB64(): string {
        $this->checkKeyTimeout();
        return base64_encode($this->masterKey);
    }
    
    public function encryptFile(string $sourcePath, string $destPath): void {
        $data = file_get_contents($sourcePath);
        $encrypted = $this->encrypt($data);
        file_put_contents($destPath, $encrypted);
    }
    
    public function decryptFile(string $encryptedPath): string {
        if (!file_exists($encryptedPath)) {
            throw new Exception('File not found');
        }
        
        $encrypted = file_get_contents($encryptedPath);
        return $this->decrypt($encrypted);
    }
    
    public static function generateKey(): string {
        return random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
    }

    public static function wrapUserKey(string $userKey): string {
        if (strlen($userKey) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('Invalid user key length');
        }

        $masterKey = self::getMasterWrappingKey();
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox($userKey, $nonce, $masterKey);
        sodium_memzero($masterKey);

        return 'v2:' . base64_encode($nonce . $ciphertext);
    }

    public static function unwrapUserKey(string $storedValue): string {
        if (str_starts_with($storedValue, 'v2:')) {
            $encoded = substr($storedValue, 3);
            $decoded = base64_decode($encoded, true);
            if ($decoded === false || strlen($decoded) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
                throw new RuntimeException('Invalid wrapped key payload');
            }

            $nonce = mb_substr($decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, '8bit');
            $ciphertext = mb_substr($decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, null, '8bit');
            $masterKey = self::getMasterWrappingKey();
            $plain = sodium_crypto_secretbox_open($ciphertext, $nonce, $masterKey);
            sodium_memzero($masterKey);

            if ($plain === false || strlen($plain) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
                throw new RuntimeException('Unable to unwrap encryption key');
            }

            return $plain;
        }

        $legacy = base64_decode($storedValue, true);
        if ($legacy === false || strlen($legacy) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('Invalid legacy encryption key');
        }

        return $legacy;
    }
    
    public static function hashPassword(string $password): string {
        return password_hash($password, PASSWORD_ARGON2ID, [
            'memory_cost' => 65536,
            'time_cost' => 4,
            'threads' => 3
        ]);
    }
    
    public static function verifyPassword(string $password, string $hash): bool {
        return password_verify($password, $hash);
    }
    
    public static function deriveKey(string $password, string $salt): string {
        return sodium_crypto_pwhash(
            SODIUM_CRYPTO_SECRETBOX_KEYBYTES,
            $password,
            $salt,
            SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
        );
    }

    private static function getMasterWrappingKey(): string {
        $encoded = getenv('PAPRICA_MASTER_KEY_B64');
        if (!is_string($encoded) || trim($encoded) === '') {
            $encoded = self::getOrCreateLocalMasterWrappingKey();
        }

        $masterKey = base64_decode(trim($encoded), true);
        if ($masterKey === false || strlen($masterKey) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new RuntimeException('Invalid PAPRICA_MASTER_KEY_B64 value');
        }

        return $masterKey;
    }

    private static function getOrCreateLocalMasterWrappingKey(): string {
        $dataDir = __DIR__ . '/data';
        if (!is_dir($dataDir)) {
            mkdir($dataDir, 0700, true);
        }
        $keyPath = $dataDir . '/master_wrapping_key.b64';

        if (is_file($keyPath)) {
            $existing = trim((string)file_get_contents($keyPath));
            $decoded = base64_decode($existing, true);
            if ($decoded !== false && strlen($decoded) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
                putenv('PAPRICA_MASTER_KEY_B64=' . $existing);
                $_ENV['PAPRICA_MASTER_KEY_B64'] = $existing;
                return $existing;
            }
        }

        $generated = base64_encode(random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
        file_put_contents($keyPath, $generated, LOCK_EX);
        @chmod($keyPath, 0600);
        putenv('PAPRICA_MASTER_KEY_B64=' . $generated);
        $_ENV['PAPRICA_MASTER_KEY_B64'] = $generated;
        return $generated;
    }
}
