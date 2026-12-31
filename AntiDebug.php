<?php

class AntiDebug {
    private static bool $initialized = false;
    private static array $checkPoints = [];
    private static float $lastCheckTime = 0.0;
    private static string $integrityHash;
    
    public static function initialize(): void {
        if (self::$initialized) {
            return;
        }
        
        self::$initialized = true;
        self::$lastCheckTime = microtime(true);
        self::$integrityHash = self::calculateIntegrityHash();
        
        register_shutdown_function([self::class, 'onShutdown']);
    }
    
    private static function calculateIntegrityHash(): string {
        $data = [
            __FILE__,
            $_SERVER['SCRIPT_FILENAME'] ?? '',
            __DIR__,
            getmypid()
        ];
        return hash('sha256', implode('|', $data));
    }
    
    public static function checkDebugging(): void {
        if (!self::$initialized) {
            self::initialize();
        }
        
        self::checkIntegrity();
        self::checkTiming();
        self::checkMemoryAnomalies();
        self::registerCheckPoint();
    }
    
    private static function checkIntegrity(): void {
        $currentHash = self::calculateIntegrityHash();
        
        if ($currentHash !== self::$integrityHash) {
            self::triggerAntiDebug();
        }
    }
    
    private static function checkTiming(): void {
        $currentTime = microtime(true);
        $timeDiff = $currentTime - self::$lastCheckTime;
        
        if ($timeDiff > 0.1) {
            self::$lastCheckTime = $currentTime;
        } elseif (count(self::$checkPoints) > 10 && $timeDiff < 0.0001) {
            self::triggerAntiDebug();
        }
    }
    
    private static function checkMemoryAnomalies(): void {
        $currentMemory = memory_get_usage(true);
        
        if (count(self::$checkPoints) > 0) {
            $lastMemory = self::$checkPoints[count(self::$checkPoints) - 1]['memory'];
            $memoryDiff = abs($currentMemory - $lastMemory);
            
            if ($memoryDiff > 10 * 1024 * 1024) {
                self::triggerAntiDebug();
            }
        }
    }
    
    private static function registerCheckPoint(): void {
        self::$checkPoints[] = [
            'time' => microtime(true),
            'memory' => memory_get_usage(true),
            'pid' => getmypid(),
            'memory_peak' => memory_get_peak_usage(true)
        ];
        
        if (count(self::$checkPoints) > 100) {
            array_shift(self::$checkPoints);
        }
    }
    
    private static function triggerAntiDebug(): void {
        self::destroySensitiveData();
        session_destroy();
        die('Security violation detected. Session terminated.');
    }
    
    private static function destroySensitiveData(): void {
        if (isset($_SESSION['crypto_manager'])) {
            if (is_object($_SESSION['crypto_manager']) && method_exists($_SESSION['crypto_manager'], 'destroyKey')) {
                $_SESSION['crypto_manager']->destroyKey();
            }
            unset($_SESSION['crypto_manager']);
        }
        
        if (isset($_SESSION['encryption_key']) && is_string($_SESSION['encryption_key']) && function_exists('sodium_memzero')) {
            $key = $_SESSION['encryption_key'];
            sodium_memzero($key);
            unset($_SESSION['encryption_key']);
        }
    }
    
    public static function onShutdown(): void {
        self::$checkPoints = [];
        self::$initialized = false;
    }
    
    public static function obfuscateString(string $data): string {
        $obfuscated = '';
        $length = strlen($data);
        
        for ($i = 0; $i < $length; $i++) {
            $char = ord($data[$i]);
            $xorKey = ($i % 7) + 1;
            $obfuscatedChar = chr($char ^ $xorKey);
            $obfuscated .= $obfuscatedChar;
        }
        
        return base64_encode($obfuscated);
    }
    
    public static function deobfuscateString(string $data): string {
        $decoded = base64_decode($data);
        $original = '';
        $length = strlen($decoded);
        
        for ($i = 0; $i < $length; $i++) {
            $char = ord($decoded[$i]);
            $xorKey = ($i % 7) + 1;
            $originalChar = chr($char ^ $xorKey);
            $original .= $originalChar;
        }
        
        return $original;
    }
    
    public static function getMemoryInfo(): array {
        return [
            'current' => memory_get_usage(true),
            'peak' => memory_get_peak_usage(true),
            'checkpoints' => count(self::$checkPoints),
            'pid' => getmypid()
        ];
    }
    
    public static function randomDelay(int $minMicroseconds = 1000, int $maxMicroseconds = 10000): void {
        $delay = random_int($minMicroseconds, $maxMicroseconds);
        usleep($delay);
    }
    
    public static function executeWithChecks(callable $callback) {
        self::checkDebugging();
        self::randomDelay();
        $result = $callback();
        self::checkDebugging();
        return $result;
    }
}
