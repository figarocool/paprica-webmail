# 📱 Integrazione Telegram Bot

## 🚀 Guida Rapida

### **1. Crea il Bot su Telegram**

1. Apri Telegram e cerca **@BotFather**
2. Invia il comando `/newbot`
3. Segui le istruzioni per:
   - Assegnare un nome al bot
   - Creare un username (deve finire con `bot`)
4. Copia il **Token API** che ricevi

**Esempio:**
```
Nome: Mail Archive Bot
Username: MyMailArchiveBot
Token: 1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ
```

---

### **2. Configura il Bot**

Modifica il file `telegram.php`:

```php
$botToken = 'INSERISCI_QUI_IL_TUO_BOT_TOKEN_DA_BOTFATHER';
```

---

### **3. Avvia il Bot**

#### **Metodo 1: Polling (Semplice, nessun HTTPS richiesto)**

```bash
php telegram.php
```

Il bot rimarrà in esecuzione e verificherà nuovi messaggi ogni 100ms.

#### **Metodo 2: Webhook (Richiede HTTPS)**

1. Ottieni un certificato SSL valido (Let's Encrypt, Cloudflare, etc.)
2. Imposta il webhook:

```php
<?php
require_once 'TelegramBot.php';

$botToken = 'IL_TUO_BOT_TOKEN';
$webhookUrl = 'https://tuo-dominio.com/telegram-webhook.php';

$bot = new TelegramBot($botToken);
$bot->setWebhook($webhookUrl);

echo "Webhook impostato su: {$webhookUrl}";
```

3. Crea il file `telegram-webhook.php`:

```php
<?php
require_once 'TelegramBot.php';

$botToken = 'IL_TUO_BOT_TOKEN';

$bot = new TelegramBot($botToken);
$bot->handleWebhook();
```

---

## 🔑 Autenticazione

### **Genera un Token dal Web Interface**

1. Accedi al tuo account Mail Archive
2. Vai in **Impostazioni** → **Integrazione Telegram**
3. Compila il form:
   - **Descrizione**: es. "iPhone", "Ufficio", etc.
   - **Scadenza**: 1 ora, 24 ore, 7 giorni, 30 giorni
4. Clicca **Genera Token**
5. Copia il token generato

### **Login nel Bot**

Nel bot Telegram, invia:

```
/login IL_TUO_TOKEN_GENERATO
```

Esempio:
```
/login a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6
```

---

## 📋 Comandi Disponibili

```
/start       - Inizializza il bot
/help        - Mostra la guida comandi
/login <token> - Autenticati con il token
/logout      - Logout dal bot
/mailbox     - Lista caselle email configurate
/search <query> - Cerca email
/read <id>   - Leggi email specifica
/folders     - Lista cartelle delle caselle
/sync        - Sincronizza tutte le caselle
/stats       - Statistiche del account
```

---

## 💡 Esempi di Utilizzo

### **Cercare Email**

```
/search fattura
```

```
/search important
```

### **Leggere una Email**

```
/read 123
```

Dove `123` è l'ID dell'email (visibile nei risultati di ricerca).

### **Vedere le Caselle**

```
/mailbox
```

Output:
```
📬 Caselle Email Configurate:

📥 Gmail
   └─ mario.rossi@gmail.com@imap.gmail.com:993

📤 Work
   └─ mario@azienda.com@mail.azienda.com:993
```

### **Sincronizzare**

```
/sync
```

Sincronizza tutte le caselle email configurate.

### **Statistiche**

```
/stats
```

Output:
```
📊 Statistiche Account:

📬 Caselle: 2
📧 Totale Email: 1,234
👤 Utente: mario.rossi
⏱️ Sessione attiva da: 15m
```

---

## 🔒 Sicurezza

### **Best Practices**

1. ✅ **Usa token temporanei** (24 ore o meno)
2. ✅ **Revoca token inutilizzati**
3. ✅ **Limita la scadenza dei token**
4. ✅ **Monitora i token attivi**
5. ✅ **Usa descrizioni per identificare i dispositivi**

### **Requisiti di Sicurezza**

- ✅ Password MAI trasmesse via Telegram
- ✅ Token one-time e revocabili
- ✅ Sessioni con timeout (1 ora)
- ✅ Crittografia end-to-end per i dati
- ✅ Log degli accessi nel database

---

## ⚙️ Configurazione Avanzata

### **Timeout Sessione**

In `TelegramBot.php`, modifica:

```php
if ($sessionTime > 3600) {  // 3600 = 1 ora
    unset($this->userSessions[$telegramUserId]);
    $this->sendMessage("❌ Sessione scaduta.");
    return false;
}
```

### **Limiti Ricerca**

Modifica il numero di risultati:

```php
foreach ($results as $email) {
    if ($count >= 10) {  // Cambia 10 per più/meno risultati
        $message .= "\n... e altri " . (count($results) - 10) . " risultati";
        break;
    }
    // ...
}
```

### **Lunghezza Massima Email**

```php
$maxBodyLength = 3500;  // Cambia per messaggi più lunghi
```

---

## 🚨 Risoluzione Problemi

### **Bot non risponde**

1. Verifica che `telegram.php` sia in esecuzione:
   ```bash
   ps aux | grep telegram.php
   ```

2. Controlla i log PHP:
   ```bash
   tail -f /var/log/php/error.log
   ```

3. Verifica il token API:
   - Accedi a: `https://api.telegram.org/botTOKENDIBOT/getMe`
   - Dovresti vedere le info del bot

### **Token non valido**

- ✅ Verifica di aver copiato l'intero token
- ✅ Assicurati che il token non sia scaduto
- ✅ Controlla che non sia stato revocato

### **Connessione Database**

- ✅ Verifica che `data/mailarchive.db` esista
- ✅ Controlla i permessi del file
- ✅ Verifica la configurazione in `config.php`

### **Errore cURL**

```bash
# Installa cURL
apt-get install php-curl  # Debian/Ubuntu
yum install php-curl      # CentOS/RHEL
```

---

## 📊 Architettura

```
Telegram Bot API
    ↓
TelegramBot.php (Polling/Webhook)
    ↓
Database.php (SQLite)
    ↓
CryptoManager / LayeredCryptoManager
    ↓
EmailClient / SyncManager
```

---

## 🔧 Opzioni di Deploy

### **Opzione 1: Hosting Condiviso**

**Vantaggi:**
- ✅ Economico
- ✅ Facile da configurare
- ✅ Nessuna gestione server

**Svantaggi:**
- ❌ Risorse limitate
- ❌ Polling obbligatorio (no webhook)
- ❌ Potrebbe non supportare processi in background

**Consigliato per:** Uso personale, basso volume

---

### **Opzione 2: VPS**

**Vantaggi:**
- ✅ Risorse dedicate
- ✅ Full controllo
- ✅ Webhook supportato

**Svantaggi:**
- ❌ Costo mensile
- ❌ Configurazione richiesta

**Consigliato per:** Uso professionale, alto volume

**Provider:**
- DigitalOcean ($5/mese)
- Linode ($5/mese)
- Vultr ($5/mese)
- Hetzner (€4/mese)

---

### **Opzione 3: Cloud Serverless**

**Vantaggi:**
- ✅ Pay-as-you-go
- ✅ Scalabile automaticamente
- ✅ Nessuna gestione infrastruttura

**Svantaggi:**
- ❌ Cold start
- ❌ Limiti di esecuzione
- ❌ Configurazione complessa

**Provider:**
- AWS Lambda
- Google Cloud Functions
- Azure Functions

---

## 📈 Performance

### **Risorse Richieste**

| Operazione | CPU | RAM | Network |
|-----------|-----|-----|---------|
| Polling | ~1% | ~20MB | ~1KB/min |
| Webhook | ~0.1% | ~10MB | ~0.5KB/richiesta |
| Search | ~5% | ~30MB | ~5KB |
| Sync | ~20% | ~100MB | ~10MB |

### **Capacity**

- **Utenti simultanei**: ~10 (shared hosting)
- **Utenti simultanei**: ~100 (VPS)
- **Email/day**: ~10,000 (VPS)

---

## 📞 Supporto

Per problemi o domande:

1. Controlla la documentazione
2. Verifica i log
3. Consulta la community PHP

---

**Versione:** 1.0  
**Ultimo Aggiornamento:** 2025-03-05  
**Stato:** Production Ready
