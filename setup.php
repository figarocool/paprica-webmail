<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');

$message = '';
$messageType = '';
$requiredExtensions = ['sodium', 'pdo_sqlite', 'mbstring'];
$missingExtensions = [];

foreach ($requiredExtensions as $extension) {
    if (!extension_loaded($extension)) {
        $missingExtensions[] = $extension;
    }
}

if (!empty($missingExtensions)) {
    $message = 'Estensioni PHP mancanti: ' . implode(', ', $missingExtensions) . '. Abilita le estensioni in php.ini e riavvia Apache.';
    $messageType = 'error';
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'generate_signing_key') {
    header('Content-Type: application/json; charset=utf-8');
    if (!empty($missingExtensions)) {
        echo json_encode(['ok' => false, 'error' => 'Estensioni PHP mancanti per la generazione chiavi'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
    try {
        $keypair = sodium_crypto_sign_keypair();
        $publicKey = sodium_crypto_sign_publickey($keypair);
        $privateKey = sodium_crypto_sign_secretkey($keypair);
        echo json_encode([
            'ok' => true,
            'publicKeyB64' => base64_encode($publicKey),
            'privateKeyB64' => base64_encode($privateKey),
            'algorithm' => 'ed25519-raw'
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'error' => 'Generazione chiave non riuscita'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($missingExtensions)) {
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';
    $signingPublicKey = trim((string)($_POST['signing_public_key'] ?? ''));
    
    if (empty($username) || empty($password)) {
        $message = 'Compila tutti i campi';
        $messageType = 'error';
    } elseif ($password !== $confirmPassword) {
        $message = 'Le password non coincidono';
        $messageType = 'error';
    } elseif (strlen($password) < 8) {
        $message = 'La password deve essere almeno di 8 caratteri';
        $messageType = 'error';
    } elseif ($signingPublicKey === '') {
        $message = 'Genera la chiave privata locale prima di creare l’account';
        $messageType = 'error';
    } else {
        try {
            $decodedPublicKey = base64_decode($signingPublicKey, true);
            if ($decodedPublicKey === false || strlen($decodedPublicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                throw new RuntimeException('Chiave pubblica non valida');
            }
            $db = new Database(Config::DB_PATH);
            $userId = $db->createUser($username, $password, $signingPublicKey);
            
            $message = 'Utente creato con successo! Ora puoi effettuare il login.';
            $messageType = 'success';
        } catch (PDOException $e) {
            if (strpos($e->getMessage(), 'UNIQUE constraint failed') !== false) {
                $message = 'Username già in uso';
                $messageType = 'error';
            } else {
                $message = 'Errore: ' . $e->getMessage();
                $messageType = 'error';
            }
        } catch (Throwable $e) {
            $message = 'Errore di configurazione PHP: ' . $e->getMessage();
            $messageType = 'error';
        }
    }
}
?>
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Setup - Paprica webmail</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .setup-container {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            width: 100%;
            max-width: 450px;
        }
        
        h1 {
            text-align: center;
            margin-bottom: 10px;
            color: #333;
        }
        
        .subtitle {
            text-align: center;
            color: #666;
            margin-bottom: 30px;
            font-size: 14px;
        }
        
        .form-group {
            margin-bottom: 20px;
        }
        
        label {
            display: block;
            margin-bottom: 8px;
            color: #555;
            font-weight: 500;
        }
        
        input {
            width: 100%;
            padding: 12px;
            border: 2px solid #ddd;
            border-radius: 6px;
            font-size: 14px;
            transition: border-color 0.3s;
        }

        textarea {
            width: 100%;
            padding: 12px;
            border: 2px solid #ddd;
            border-radius: 6px;
            font-size: 12px;
            transition: border-color 0.3s;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
            min-height: 120px;
            resize: vertical;
        }
        
        input:focus {
            outline: none;
            border-color: #667eea;
        }
        
        .btn {
            width: 100%;
            padding: 12px;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            border: none;
            border-radius: 6px;
            font-size: 16px;
            font-weight: 600;
            cursor: pointer;
            transition: transform 0.2s;
        }
        
        .btn:hover {
            transform: translateY(-2px);
        }
        
        .alert {
            padding: 12px;
            border-radius: 6px;
            margin-bottom: 20px;
        }
        
        .alert-success {
            background: #d4edda;
            color: #155724;
            border: 1px solid #c3e6cb;
        }
        
        .alert-error {
            background: #f8d7da;
            color: #721c24;
            border: 1px solid #f5c6cb;
        }
        
        .info {
            background: #e7f3ff;
            padding: 15px;
            border-radius: 6px;
            margin-bottom: 20px;
            border: 1px solid #b8daff;
            font-size: 13px;
            line-height: 1.6;
        }
        
        .info strong {
            color: #004085;
        }
        
        .back-link {
            display: block;
            text-align: center;
            margin-top: 20px;
            color: #667eea;
            text-decoration: none;
        }
        
        .back-link:hover {
            text-decoration: underline;
        }

        .row {
            display: flex;
            gap: 10px;
        }

        .btn-secondary {
            background: #f3f4f6;
            color: #111827;
            border: 1px solid #d1d5db;
            margin-top: 10px;
        }

        .key-status {
            font-size: 12px;
            margin-top: 8px;
            color: #374151;
        }

        .checkbox-label {
            display: flex;
            align-items: flex-start;
            gap: 8px;
            font-size: 13px;
            color: #374151;
            line-height: 1.4;
        }

        .checkbox-label input {
            width: auto;
            margin-top: 2px;
        }
    </style>
</head>
<body>
    <div class="setup-container">
        <h1>Setup Iniziale</h1>
        <p class="subtitle">Crea il tuo account utente</p>
        
        <div class="info">
            <strong>🔐 Importante - Sistema di Crittografia</strong><br><br>
            Questo sistema utilizza crittografia end-to-end per proteggere i tuoi dati:<br>
            • Tutti i messaggi nel database sono criptati<br>
            • Tutti gli allegati sono criptati sul server<br>
            • La chiave di crittografia è derivata dalla tua password<br>
            • Se perdi la password, non sarà possibile recuperare i dati<br>
            • Il provider hosting NON può leggere i tuoi dati
        </div>
        
        <?php if ($message): ?>
            <div class="alert alert-<?= $messageType ?>">
                <?= htmlspecialchars($message) ?>
            </div>
        <?php endif; ?>
        
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required 
                       value="<?= htmlspecialchars($_POST['username'] ?? '') ?>">
            </div>
            <div class="form-group">
                <label for="password">Password (minimo 8 caratteri)</label>
                <input type="password" id="password" name="password" required>
            </div>
            <div class="form-group">
                <label for="confirm_password">Conferma Password</label>
                <input type="password" id="confirm_password" name="confirm_password" required>
            </div>
            <div class="form-group">
                <label for="private_key_preview">Chiave privata locale (salvala offline)</label>
                <textarea id="private_key_preview" readonly placeholder="Clicca 'Genera chiave privata'"></textarea>
                <button type="button" class="btn btn-secondary" id="generate_key_btn">Genera chiave privata</button>
                <div class="key-status" id="key_status">Nessuna chiave generata</div>
                <input type="hidden" id="signing_public_key" name="signing_public_key" value="">
            </div>
            <div class="form-group">
                <label class="checkbox-label" for="saved_private_key">
                    <input type="checkbox" id="saved_private_key" name="saved_private_key" value="1" required>
                    <span>Confermo di aver salvato la chiave privata. Senza questa chiave non posso completare il login sicuro.</span>
                </label>
            </div>
            <button type="submit" class="btn">Crea Account</button>
        </form>
        
        <a href="login.php" class="back-link">← Torna al Login</a>
    </div>
    <script src="assets/vendor/nacl-fast.min.js"></script>
    <script>
        const form = document.querySelector('form');
        const generateBtn = document.getElementById('generate_key_btn');
        const keyStatus = document.getElementById('key_status');
        const privateKeyPreview = document.getElementById('private_key_preview');
        const signingPublicKey = document.getElementById('signing_public_key');
        const savedPrivateKey = document.getElementById('saved_private_key');

        function arrayBufferToBase64(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.length; i += 1) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.sign?.keyPair === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        async function generateSigningKeyWithWebCrypto() {
            if (!window.crypto || !window.crypto.subtle) {
                throw new Error('WebCrypto non disponibile');
            }
            const keyPair = await window.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
            const publicRaw = await window.crypto.subtle.exportKey('raw', keyPair.publicKey);
            const privatePkcs8 = await window.crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
            return { publicKeyB64: arrayBufferToBase64(publicRaw), privateKeyB64: arrayBufferToBase64(privatePkcs8), algorithm: 'ed25519-pkcs8' };
        }

        function generateSigningKeyWithNacl() {
            if (!window.nacl || typeof window.nacl.sign?.keyPair !== 'function') {
                throw new Error('TweetNaCl non disponibile');
            }
            const keyPair = window.nacl.sign.keyPair();
            return {
                publicKeyB64: btoa(String.fromCharCode(...keyPair.publicKey)),
                privateKeyB64: btoa(String.fromCharCode(...keyPair.secretKey)),
                algorithm: 'ed25519-raw'
            };
        }

        async function generateSigningKeyOnServer() {
            const response = await fetch('setup.php?action=generate_signing_key', {
                method: 'GET',
                headers: { 'Accept': 'application/json' }
            });
            const payload = await response.json();
            if (!response.ok || !payload?.ok) {
                throw new Error(payload?.error ? String(payload.error) : 'Generazione chiave server non riuscita');
            }
            return {
                publicKeyB64: String(payload.publicKeyB64 || ''),
                privateKeyB64: String(payload.privateKeyB64 || ''),
                algorithm: String(payload.algorithm || 'ed25519-raw')
            };
        }

        async function generateSigningKey() {
            try {
                return await generateSigningKeyWithWebCrypto();
            } catch (webCryptoError) {
                try {
                    await ensureNaclReady();
                    return generateSigningKeyWithNacl();
                } catch (naclError) {
                    return generateSigningKeyOnServer();
                }
            }
        }

        function downloadPrivateKey(content) {
            const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = url;
            anchor.download = 'paprica-private-key.txt';
            document.body.appendChild(anchor);
            anchor.click();
            document.body.removeChild(anchor);
            URL.revokeObjectURL(url);
        }

        generateBtn.addEventListener('click', async () => {
            generateBtn.disabled = true;
            keyStatus.textContent = 'Generazione chiave in corso...';
            try {
                const generated = await generateSigningKey();
                signingPublicKey.value = generated.publicKeyB64;
                privateKeyPreview.value = generated.privateKeyB64;
                const sourceLabel = generated.algorithm === 'ed25519-pkcs8'
                    ? 'WebCrypto'
                    : (generated.algorithm === 'ed25519-raw' ? 'compatibilità estesa' : 'fallback');
                keyStatus.textContent = 'Chiave generata (' + sourceLabel + '). Salvala ora in un posto sicuro.';
                savedPrivateKey.checked = false;
                downloadPrivateKey(generated.privateKeyB64);
            } catch (error) {
                keyStatus.textContent = 'Errore generazione chiave: ' + error.message;
                signingPublicKey.value = '';
                privateKeyPreview.value = '';
            } finally {
                generateBtn.disabled = false;
            }
        });

        form.addEventListener('submit', (event) => {
            if (!signingPublicKey.value) {
                event.preventDefault();
                keyStatus.textContent = 'Genera la chiave privata prima di creare l’account.';
                return;
            }
            if (!savedPrivateKey.checked) {
                event.preventDefault();
                keyStatus.textContent = 'Conferma di aver salvato la chiave privata.';
            }
        });
    </script>
</body>
</html>
