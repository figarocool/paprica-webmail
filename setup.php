<?php

require_once 'config.php';
require_once 'CryptoManager.php';
require_once 'Database.php';

if (Config::USE_LAYERED_CRYPTOGRAPHY) {
    require_once 'LayeredCryptoManager.php';
}

session_start();
Config::init();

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

if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($missingExtensions)) {
    $username = $_POST['username'] ?? '';
    $password = $_POST['password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';
    
    if (empty($username) || empty($password)) {
        $message = 'Compila tutti i campi';
        $messageType = 'error';
    } elseif ($password !== $confirmPassword) {
        $message = 'Le password non coincidono';
        $messageType = 'error';
    } elseif (strlen($password) < 8) {
        $message = 'La password deve essere almeno di 8 caratteri';
        $messageType = 'error';
    } else {
        try {
            $db = new Database(Config::DB_PATH);
            $userId = $db->createUser($username, $password);
            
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
            <button type="submit" class="btn">Crea Account</button>
        </form>
        
        <a href="login.php" class="back-link">← Torna al Login</a>
    </div>
</body>
</html>
