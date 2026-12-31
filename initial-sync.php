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

$db = new Database(Config::DB_PATH);
$auth = new AuthManager($db);
$auth->requireAuth();
$auth->setupCrypto();

$userId = (int)$_SESSION['user_id'];
$mailboxId = (int)($_GET['mailbox_id'] ?? 0);
$mailbox = $db->getMailboxForUser($mailboxId, $userId);

if ($mailboxId <= 0 || !$mailbox) {
    header('Location: index.php?page=settings#mail-settings&mailbox_error=casella_non_trovata');
    exit;
}
?>
<!DOCTYPE html>
<html lang="it">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sincronizzazione iniziale - <?= htmlspecialchars((string)$mailbox['name']) ?></title>
    <style>
        body {
            margin: 0;
            min-height: 100vh;
            font-family: Arial, sans-serif;
            background: #f3f4f6;
            color: #111827;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 24px;
            box-sizing: border-box;
        }
        .card {
            width: 100%;
            max-width: 680px;
            background: #ffffff;
            border: 1px solid #d9e1ea;
            border-radius: 12px;
            box-shadow: 0 10px 24px rgba(17, 24, 39, 0.08);
            padding: 24px;
        }
        h1 {
            margin: 0 0 8px;
            font-size: 22px;
        }
        .subtitle {
            margin: 0 0 18px;
            font-size: 14px;
            color: #4b5563;
        }
        .progress-track {
            width: 100%;
            height: 18px;
            border-radius: 999px;
            background: #e5ebf2;
            overflow: hidden;
            margin-bottom: 10px;
        }
        .progress-bar {
            width: 0%;
            height: 100%;
            background: linear-gradient(90deg, #007bff 0%, #3b82f6 100%);
            transition: width .25s ease;
        }
        .row {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            margin-bottom: 8px;
            font-size: 13px;
            color: #374151;
        }
        .status-box {
            margin-top: 14px;
            border: 1px solid #d9e1ea;
            border-radius: 10px;
            padding: 12px;
            background: #f9fafb;
            font-size: 13px;
            line-height: 1.5;
        }
        .error {
            color: #991b1b;
            border-color: #fecaca;
            background: #fef2f2;
        }
        .ok {
            color: #14532d;
            border-color: #bbf7d0;
            background: #f0fdf4;
        }
        .btn {
            border: none;
            background: #007bff;
            color: #ffffff;
            padding: 9px 14px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 13px;
        }
        .btn:disabled {
            opacity: .6;
            cursor: not-allowed;
        }
        .footer-actions {
            margin-top: 14px;
            display: flex;
            gap: 8px;
        }
    </style>
</head>
<body>
<div class="card">
    <h1>Sincronizzazione iniziale in corso</h1>
    <p class="subtitle">
        Casella: <strong><?= htmlspecialchars((string)$mailbox['name']) ?></strong> ·
        Protocollo: <strong><?= strtoupper((string)$mailbox['type']) ?></strong>
    </p>

    <div class="progress-track">
        <div class="progress-bar" id="progressBar"></div>
    </div>
    <div class="row">
        <span id="progressLabel">0%</span>
        <span id="counterLabel">0 / 0 messaggi analizzati</span>
    </div>
    <div class="status-box" id="statusBox">
        Avvio sincronizzazione...
    </div>
    <div class="footer-actions">
        <button class="btn" id="retryBtn" style="display:none;">Riprova</button>
    </div>
</div>

<script>
    (function () {
        const mailboxId = <?= (int)$mailboxId ?>;
        const blindStorageEnabled = <?= Config::BLIND_STORAGE_ENABLED ? 'true' : 'false' ?>;
        const progressBar = document.getElementById('progressBar');
        const progressLabel = document.getElementById('progressLabel');
        const counterLabel = document.getElementById('counterLabel');
        const statusBox = document.getElementById('statusBox');
        const retryBtn = document.getElementById('retryBtn');
        let token = '';
        let running = false;

        function setProgress(percent, processed, total) {
            const safePercent = Math.max(0, Math.min(100, Number(percent || 0)));
            progressBar.style.width = safePercent + '%';
            progressLabel.textContent = Math.round(safePercent) + '%';
            counterLabel.textContent = Number(processed || 0) + ' / ' + Number(total || 0) + ' messaggi analizzati';
        }

        function setStatus(text, mode) {
            statusBox.classList.remove('error', 'ok');
            if (mode === 'error') {
                statusBox.classList.add('error');
            }
            if (mode === 'ok') {
                statusBox.classList.add('ok');
            }
            statusBox.textContent = text;
        }

        async function stepSync() {
            if (running) {
                return;
            }
            running = true;
            retryBtn.style.display = 'none';

            try {
                const body = new URLSearchParams({
                    mailbox_id: String(mailboxId),
                    token: token
                });
                const response = await fetch('initial-sync-step.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
                    body
                });

                if (response.redirected && response.url.includes('login.php')) {
                    window.location.href = response.url;
                    return;
                }

                const rawPayload = await response.text();
                let payload = null;
                try {
                    payload = JSON.parse(rawPayload);
                } catch (parseError) {
                    if (rawPayload.includes('<!DOCTYPE html') || rawPayload.includes('<title>Login')) {
                        window.location.href = 'login.php?session=expired';
                        return;
                    }
                    const details = rawPayload ? rawPayload.slice(0, 220) : 'risposta vuota dal server';
                    throw new Error('Risposta non valida dal server: ' + details);
                }

                if (!payload || !payload.ok) {
                    if (payload && payload.session_expired) {
                        window.location.href = payload.login_url || 'login.php?session=expired';
                        return;
                    }
                    throw new Error(payload && payload.error ? String(payload.error) : 'Errore durante la sincronizzazione iniziale');
                }

                token = payload.token || token;
                const progress = payload.progress || {};
                const stats = payload.stats || {};
                setProgress(progress.percent || 0, progress.processed || 0, progress.total || 0);

                const folderLabel = progress.current_folder ? ('Cartella corrente: ' + progress.current_folder + '. ') : '';
                setStatus(
                    folderLabel +
                    'Messaggi salvati: ' + Number(stats.messages_synced || 0) +
                    ' · Allegati salvati: ' + Number(stats.attachments_saved || 0) +
                    ' · Eliminati dal server: ' + Number(stats.deleted_from_server || 0),
                    payload.done ? 'ok' : ''
                );

                if (payload.done) {
                    setProgress(100, progress.total || progress.processed || 0, progress.total || progress.processed || 0);
                    setStatus('Sincronizzazione completata. Reindirizzamento alla mailbox...', 'ok');
                    window.setTimeout(() => {
                        window.location.href = payload.redirect_url || ('index.php?page=mailbox&id=' + mailboxId);
                    }, 900);
                    return;
                }

                window.setTimeout(stepSync, 250);
            } catch (error) {
                setStatus(error instanceof Error ? error.message : 'Errore imprevisto durante la sincronizzazione', 'error');
                retryBtn.style.display = 'inline-block';
            } finally {
                running = false;
            }
        }

        retryBtn.addEventListener('click', () => {
            stepSync();
        });

        if (blindStorageEnabled) {
            setProgress(0, 0, 0);
            setStatus('Blind storage attivo: sincronizzazione iniziale server-side disabilitata. Usa import/copia cifrata.', 'error');
            return;
        }

        stepSync();
    })();
</script>
</body>
</html>
