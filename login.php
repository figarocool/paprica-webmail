<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';
require_once 'AuthManager.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
$requiredExtensions = ['sodium', 'pdo_sqlite', 'mbstring'];
$missingExtensions = [];

foreach ($requiredExtensions as $extension) {
    if (!extension_loaded($extension)) {
        $missingExtensions[] = $extension;
    }
}

if (!empty($missingExtensions)) {
    $error = 'Estensioni PHP mancanti: ' . implode(', ', $missingExtensions) . '. Abilita le estensioni in php.ini e riavvia Apache.';
}

function decodeBase64Strict(string $value): ?string {
    $decoded = base64_decode($value, true);
    return $decoded === false ? null : $decoded;
}

if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'challenge') {
    header('Content-Type: application/json; charset=utf-8');
    if (!empty($missingExtensions)) {
        echo json_encode(['ok' => false, 'error' => 'Ambiente PHP incompleto'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
    $username = trim((string)($_GET['username'] ?? ''));
    if ($username === '') {
        echo json_encode(['ok' => false, 'error' => 'Username mancante'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
    try {
        $db = new Database(Config::DB_PATH);
        $challengeUser = $db->getUserLoginChallengeData($username);
        if (!$challengeUser || (string)$challengeUser['signing_public_key'] === '') {
            echo json_encode(['ok' => false, 'error' => 'Utente non pronto per login con chiave privata'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }
        $challengeId = bin2hex(random_bytes(16));
        $nonce = base64_encode(random_bytes(32));
        if (!isset($_SESSION['login_challenges']) || !is_array($_SESSION['login_challenges'])) {
            $_SESSION['login_challenges'] = [];
        }
        $now = time();
        foreach ($_SESSION['login_challenges'] as $storedChallengeId => $storedChallenge) {
            if (!is_array($storedChallenge) || (int)($storedChallenge['expires_at'] ?? 0) < $now) {
                unset($_SESSION['login_challenges'][$storedChallengeId]);
            }
        }
        $_SESSION['login_challenges'][$challengeId] = [
            'user_id' => (int)$challengeUser['id'],
            'nonce' => $nonce,
            'expires_at' => time() + 300
        ];
        echo json_encode([
            'ok' => true,
            'challenge_id' => $challengeId,
            'nonce' => $nonce
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    } catch (Throwable $e) {
        echo json_encode(['ok' => false, 'error' => 'Errore challenge'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($missingExtensions)) {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $challengeId = trim((string)($_POST['challenge_id'] ?? ''));
    $challengeSignature = trim((string)($_POST['challenge_signature'] ?? ''));

    try {
        $db = new Database(Config::DB_PATH);
        $user = $db->verifyUser($username, $password);
        if (!$user) {
            $error = 'Credenziali non valide';
        } elseif ((string)($user['signing_public_key'] ?? '') === '') {
            $error = 'Account non configurato per login con chiave privata. Rigenera l’account da setup.';
        } else {
            $challenges = $_SESSION['login_challenges'] ?? [];
            $challengeData = is_array($challenges) && isset($challenges[$challengeId]) ? $challenges[$challengeId] : null;
            if (is_array($challenges) && $challengeId !== '' && isset($_SESSION['login_challenges'][$challengeId])) {
                unset($_SESSION['login_challenges'][$challengeId]);
            }
            if (!is_array($challengeData)) {
                $error = 'Challenge login non valida';
            } elseif ((int)($challengeData['user_id'] ?? 0) !== (int)$user['id']) {
                $error = 'Challenge login non associata all’utente';
            } elseif ((int)($challengeData['expires_at'] ?? 0) < time()) {
                $error = 'Challenge login scaduta';
            } else {
                $signatureBin = decodeBase64Strict($challengeSignature);
                $publicKeyBin = decodeBase64Strict((string)$user['signing_public_key']);
                $nonce = (string)($challengeData['nonce'] ?? '');
                if ($signatureBin === null || strlen($signatureBin) !== SODIUM_CRYPTO_SIGN_BYTES) {
                    $error = 'Firma challenge non valida';
                } elseif ($publicKeyBin === null || strlen($publicKeyBin) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    $error = 'Chiave pubblica non valida';
                } else {
                    $verified = sodium_crypto_sign_verify_detached($signatureBin, $nonce, $publicKeyBin);
                    if (!$verified) {
                        $error = 'Firma chiave privata non valida';
                    } else {
                        unset($_SESSION['login_challenges'][$challengeId]);
                        $auth = new AuthManager($db);
                        $sessionId = $auth->login($username, $password);
                        if ($sessionId) {
                            header('Location: index.php');
                            exit;
                        }
                        $error = 'Credenziali non valide';
                    }
                }
            }
        }
    } catch (Throwable $e) {
        $error = 'Errore di configurazione PHP: ' . $e->getMessage();
    }
}

if (isset($_GET['session']) && $_GET['session'] === 'expired') {
    $error = 'La sessione di crittografia è scaduta. Effettua nuovamente il login.';
}
?>
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - Paprica webmail</title>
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
        
        .login-container {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            width: 100%;
            max-width: 400px;
        }
        
        h1 {
            text-align: center;
            margin-bottom: 30px;
            color: #333;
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
            background: #f8d7da;
            color: #721c24;
            padding: 12px;
            border-radius: 6px;
            margin-bottom: 20px;
            border: 1px solid #f5c6cb;
        }
        
        .info {
            background: #d1ecf1;
            color: #0c5460;
            padding: 12px;
            border-radius: 6px;
            margin-bottom: 20px;
            border: 1px solid #bee5eb;
            font-size: 13px;
        }

        .key-status {
            font-size: 12px;
            color: #374151;
            margin-top: 8px;
        }
    </style>
</head>
<body>
    <div class="login-container">
        <h1>Paprica webmail</h1>
        
        <?php if (isset($error)): ?>
            <div class="alert"><?= htmlspecialchars($error) ?></div>
        <?php endif; ?>
        
        <div class="info">
            ℹ️ Per il primo accesso, registra un utente utilizzando il file setup.php
        </div>
        
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required>
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
            <div class="form-group">
                <label for="private_key">Chiave privata (base64)</label>
                <textarea id="private_key" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Incolla qui la chiave privata salvata al setup"></textarea>
                <div class="key-status" id="key_status">La chiave privata resta nel browser e serve per firmare la challenge.</div>
            </div>
            <?php if (Config::BLIND_STORAGE_ENABLED): ?>
            <div class="form-group">
                <label for="blind_key_b64">Chiave blind locale (base64)</label>
                <textarea id="blind_key_b64" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Incolla la chiave di cifratura locale usata dal client/script esterno"></textarea>
                <div class="key-status">Viene salvata solo nel browser locale e non viene inviata al server.</div>
            </div>
            <div class="form-group">
                <label for="blind_public_key_b64">Chiave pubblica blind (base64)</label>
                <textarea id="blind_public_key_b64" readonly autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Usa questa chiave nel cron Python (--recipient-public-key-b64)"></textarea>
                <button type="button" class="btn" id="generate_blind_pair" style="margin-top:8px;">Genera nuova coppia blind</button>
            </div>
            <?php endif; ?>
            <input type="hidden" id="challenge_id" name="challenge_id" value="">
            <input type="hidden" id="challenge_signature" name="challenge_signature" value="">
            <button type="submit" class="btn">Accedi</button>
        </form>
    </div>
    <script src="assets/vendor/nacl-fast.min.js"></script>
    <script>
        const loginForm = document.querySelector('form');
        const usernameInput = document.getElementById('username');
        const privateKeyInput = document.getElementById('private_key');
        const blindKeyInput = document.getElementById('blind_key_b64');
        const blindPublicKeyInput = document.getElementById('blind_public_key_b64');
        const generateBlindPairButton = document.getElementById('generate_blind_pair');
        const challengeIdInput = document.getElementById('challenge_id');
        const challengeSignatureInput = document.getElementById('challenge_signature');
        const keyStatus = document.getElementById('key_status');
        const blindStorageEnabled = <?= Config::BLIND_STORAGE_ENABLED ? 'true' : 'false' ?>;
        const blindPrivateKeyStorageKey = 'paprica_blind_key_b64';
        const blindPublicKeyStorageKey = 'paprica_blind_public_key_b64';

        function readStoredBlindKey(storageKey) {
            let value = '';
            try {
                value = (sessionStorage.getItem(storageKey) || '').trim();
            } catch (error) {
                value = '';
            }
            if (value !== '') {
                return value;
            }
            try {
                const legacy = (localStorage.getItem(storageKey) || '').trim();
                if (legacy !== '') {
                    sessionStorage.setItem(storageKey, legacy);
                    localStorage.removeItem(storageKey);
                    return legacy;
                }
            } catch (error) {
                return '';
            }
            return '';
        }

        function storeBlindKey(storageKey, value) {
            const normalized = String(value || '').trim();
            try {
                if (normalized === '') {
                    sessionStorage.removeItem(storageKey);
                } else {
                    sessionStorage.setItem(storageKey, normalized);
                }
            } catch (error) {
            }
            try {
                localStorage.removeItem(storageKey);
            } catch (error) {
            }
        }

        if (blindStorageEnabled && blindKeyInput) {
            blindKeyInput.value = readStoredBlindKey(blindPrivateKeyStorageKey);
        }
        if (blindStorageEnabled && blindPublicKeyInput) {
            blindPublicKeyInput.value = readStoredBlindKey(blindPublicKeyStorageKey);
        }

        function base64ToArrayBuffer(base64) {
            const binary = atob(base64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes.buffer;
        }

        function arrayBufferToBase64(buffer) {
            const bytes = new Uint8Array(buffer);
            let binary = '';
            for (let i = 0; i < bytes.length; i += 1) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        }

        function base64ToUint8Array(base64) {
            const binary = atob(base64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i += 1) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes;
        }

        async function ensureNaclReady() {
            if (window.nacl && typeof window.nacl.sign?.detached === 'function') {
                return;
            }
            throw new Error('Libreria crittografica locale non disponibile');
        }

        function uint8ArrayToBase64(bytes) {
            let binary = '';
            for (let i = 0; i < bytes.length; i += 1) {
                binary += String.fromCharCode(bytes[i]);
            }
            return btoa(binary);
        }

        async function fetchChallenge(username) {
            const response = await fetch('login.php?action=challenge&username=' + encodeURIComponent(username), {
                method: 'GET',
                headers: { 'Accept': 'application/json' }
            });
            const payload = await response.json();
            if (!payload.ok) {
                throw new Error(payload.error || 'Impossibile ottenere challenge');
            }
            return payload;
        }

        async function importPrivateKey(privateKeyBase64) {
            return window.crypto.subtle.importKey(
                'pkcs8',
                base64ToArrayBuffer(privateKeyBase64),
                { name: 'Ed25519' },
                false,
                ['sign']
            );
        }

        async function signChallenge(privateKeyBase64, nonceBase64) {
            if (window.crypto && window.crypto.subtle) {
                try {
                    const key = await importPrivateKey(privateKeyBase64);
                    const signature = await window.crypto.subtle.sign(
                        { name: 'Ed25519' },
                        key,
                        new TextEncoder().encode(nonceBase64)
                    );
                    return arrayBufferToBase64(signature);
                } catch (error) {
                }
            }
            await ensureNaclReady();
            const secretKey = base64ToUint8Array(privateKeyBase64);
            if (secretKey.length !== 64) {
                throw new Error('Formato chiave privata non supportato');
            }
            const message = new TextEncoder().encode(nonceBase64);
            const signature = window.nacl.sign.detached(message, secretKey);
            return btoa(String.fromCharCode(...signature));
        }

        async function generateBlindKeyPair() {
            await ensureNaclReady();
            const pair = window.nacl.box.keyPair();
            const privateB64 = uint8ArrayToBase64(pair.secretKey);
            const publicB64 = uint8ArrayToBase64(pair.publicKey);
            if (blindKeyInput) {
                blindKeyInput.value = privateB64;
            }
            if (blindPublicKeyInput) {
                blindPublicKeyInput.value = publicB64;
            }
            storeBlindKey(blindPrivateKeyStorageKey, privateB64);
            storeBlindKey(blindPublicKeyStorageKey, publicB64);
            keyStatus.textContent = 'Coppia blind generata localmente.';
        }

        if (blindStorageEnabled && generateBlindPairButton) {
            generateBlindPairButton.addEventListener('click', async () => {
                try {
                    await generateBlindKeyPair();
                } catch (error) {
                    keyStatus.textContent = 'Errore generazione chiavi blind: ' + error.message;
                }
            });
        }

        loginForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            keyStatus.textContent = 'Preparazione challenge...';
            const username = usernameInput.value.trim();
            const privateKey = privateKeyInput.value.trim();
            const blindKey = blindKeyInput ? blindKeyInput.value.trim() : '';
            if (!username || !privateKey) {
                keyStatus.textContent = 'Inserisci username e chiave privata.';
                return;
            }
            if (blindStorageEnabled) {
                if (!blindKey) {
                    keyStatus.textContent = 'Inserisci la chiave blind locale.';
                    return;
                }
                storeBlindKey(blindPrivateKeyStorageKey, blindKey);
                if (blindPublicKeyInput && String(blindPublicKeyInput.value || '').trim() !== '') {
                    storeBlindKey(blindPublicKeyStorageKey, String(blindPublicKeyInput.value || '').trim());
                }
            }
            try {
                const challenge = await fetchChallenge(username);
                const signature = await signChallenge(privateKey, challenge.nonce);
                challengeIdInput.value = challenge.challenge_id;
                challengeSignatureInput.value = signature;
                keyStatus.textContent = 'Firma generata localmente, invio login...';
                loginForm.submit();
            } catch (error) {
                keyStatus.textContent = 'Errore login con chiave privata: ' + error.message;
            }
        });
    </script>
</body>
</html>
