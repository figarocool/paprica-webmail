<?php

class LayeredCryptoManager {
    private array $keyParts;
    private array $layerKeys;
    private ?int $keyCreationTime;
    private int $keyTimeout;
    private bool $keyActive;
    private int $currentRotation;
    private string $keyShufflePattern;
    
    public function __construct(string $masterKey, int $timeoutSeconds = 900) {
        $this->keyShufflePattern = $this->generateShufflePattern();
        $plainParts = $this->splitKey($masterKey);
        $scrambledParts = $this->scrambleKeyParts($plainParts);
        $this->layerKeys = $this->generateLayerKeys();
        $this->keyParts = [];
        
        for ($i = 0; $i < count($scrambledParts); $i++) {
            $this->keyParts[] = $this->encryptKeyPart($scrambledParts[$i], $i);
        }
        
        $this->wipeBinaryArray($plainParts);
        $this->wipeBinaryArray($scrambledParts);
        $this->keyCreationTime = time();
        $this->keyTimeout = $timeoutSeconds;
        $this->keyActive = true;
        $this->currentRotation = 0;
    }
    
    private function splitKey(string $key): array {
        $parts = [];
        $keyLength = strlen($key);
        $numParts = 8;
        $partSize = (int)($keyLength / $numParts);
        
        for ($i = 0; $i < $numParts; $i++) {
            $start = $i * $partSize;
            $end = ($i === $numParts - 1) ? $keyLength : $start + $partSize;
            $parts[] = substr($key, $start, $end - $start);
        }
        
        return $parts;
    }
    
    private function generateLayerKeys(): array {
        $keys = [];
        for ($i = 0; $i < 4; $i++) {
            $keys[] = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
        }
        return $keys;
    }
    
    private function generateShufflePattern(): string {
        $pattern = '';
        $indices = range(0, 7);
        shuffle($indices);
        return implode(',', $indices);
    }
    
    private function scrambleKeyParts(array $parts): array {
        $pattern = array_map('intval', explode(',', $this->keyShufflePattern));
        $scrambled = [];
        foreach ($pattern as $index) {
            $scrambled[] = $parts[$index];
        }
        return $scrambled;
    }
    
    private function unscrambleKeyParts(array $parts): array {
        $pattern = array_map('intval', explode(',', $this->keyShufflePattern));
        $unscrambled = [];
        for ($i = 0; $i < count($pattern); $i++) {
            $unscrambled[$pattern[$i]] = $parts[$i];
        }
        ksort($unscrambled);
        return array_values($unscrambled);
    }
    
    private function decryptKeyPart(int $partIndex): string {
        if (!$this->keyActive) {
            throw new Exception('Key has been destroyed');
        }
        
        $layer = $partIndex % 4;
        $encryptedPart = $this->keyParts[$partIndex];
        
        $decrypted = sodium_crypto_secretbox_open(
            substr($encryptedPart, 24),
            substr($encryptedPart, 0, 24),
            $this->layerKeys[$layer]
        );
        
        if ($decrypted === false) {
            throw new Exception('Key part decryption failed');
        }
        
        return $decrypted;
    }
    
    private function assembleKey(): string {
        $decryptedParts = [];
        for ($i = 0; $i < count($this->keyParts); $i++) {
            $decryptedParts[] = $this->decryptKeyPart($i);
        }
        
        $unscrambledParts = $this->unscrambleKeyParts($decryptedParts);
        $key = implode('', $unscrambledParts);
        
        $this->wipeBinaryArray($decryptedParts);
        $this->wipeBinaryArray($unscrambledParts);
        
        return $key;
    }
    
    private function encryptKeyPart(string $part, int $partIndex): string {
        $layer = $partIndex % 4;
        $nonce = random_bytes(24);
        $encrypted = sodium_crypto_secretbox($part, $nonce, $this->layerKeys[$layer]);
        return $nonce . $encrypted;
    }
    
    private function shuffleKeyParts(): void {
        $decryptedParts = [];
        for ($i = 0; $i < count($this->keyParts); $i++) {
            $decryptedParts[] = $this->decryptKeyPart($i);
        }
        
        $this->keyShufflePattern = $this->generateShufflePattern();
        $scrambledParts = $this->scrambleKeyParts($decryptedParts);
        
        for ($i = 0; $i < count($scrambledParts); $i++) {
            $this->keyParts[$i] = $this->encryptKeyPart($scrambledParts[$i], $i);
        }
        
        $this->wipeBinaryArray($decryptedParts);
        $this->wipeBinaryArray($scrambledParts);
        $this->currentRotation++;
    }
    
    public function encrypt(string $data): string {
        $this->checkKeyTimeout();
        
        if ($this->currentRotation > 0 && $this->currentRotation % 3 === 0) {
            $this->shuffleKeyParts();
        }
        
        $key = $this->assembleKey();
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox($data, $nonce, $key);
        sodium_memzero($key);
        
        return base64_encode($nonce . $ciphertext);
    }
    
    public function decrypt(string $encrypted): string {
        $this->checkKeyTimeout();
        
        $key = $this->assembleKey();
        $decoded = base64_decode($encrypted);
        $nonce = mb_substr($decoded, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, '8bit');
        $ciphertext = mb_substr($decoded, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES, null, '8bit');
        
        $plaintext = sodium_crypto_secretbox_open($ciphertext, $nonce, $key);
        sodium_memzero($key);
        
        if ($plaintext === false) {
            throw new Exception('Decryption failed');
        }
        
        return $plaintext;
    }
    
    public function rotateLayerKeys(): void {
        $this->checkKeyTimeout();
        
        $newLayerKeys = [];
        for ($i = 0; $i < 4; $i++) {
            $newLayerKeys[] = random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES);
        }
        
        $decryptedParts = [];
        for ($i = 0; $i < count($this->keyParts); $i++) {
            $decryptedParts[] = $this->decryptKeyPart($i);
        }
        
        $this->layerKeys = $newLayerKeys;
        
        for ($i = 0; $i < count($decryptedParts); $i++) {
            $this->keyParts[$i] = $this->encryptKeyPart($decryptedParts[$i], $i);
        }
        
        $this->wipeBinaryArray($decryptedParts);
        $this->currentRotation++;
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
    
    public function destroyKey(): void {
        if ($this->keyActive) {
            $this->wipeBinaryArray($this->keyParts);
            $this->wipeBinaryArray($this->layerKeys);
            
            $this->keyActive = false;
            $this->keyCreationTime = null;
        }
    }
    
    private function wipeBinaryArray(array &$values): void {
        foreach ($values as &$value) {
            if (is_string($value) && function_exists('sodium_memzero')) {
                sodium_memzero($value);
            }
        }
        $values = [];
    }
    
    public function isKeyActive(): bool {
        return $this->keyActive && ($this->keyCreationTime === null || time() - $this->keyCreationTime <= $this->keyTimeout);
    }
    
    public function getKeyRotationCount(): int {
        return $this->currentRotation;
    }
    
    public function getKeyPartsCount(): int {
        return count($this->keyParts);
    }
    
    public function getLayerKeysCount(): int {
        return count($this->layerKeys);
    }

    public function exportClientKeyB64(): string {
        $this->checkKeyTimeout();
        $key = $this->assembleKey();
        $encoded = base64_encode($key);
        sodium_memzero($key);
        return $encoded;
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
}
