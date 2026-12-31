# Paprica webmail

Un archivio di posta che tieni sul tuo server: scarica le email dalle tue caselle IMAP o POP3, le salva **cifrate** in un database SQLite e te le fa leggere dal browser.

*Self-hosted PHP webmail that archives IMAP/POP3 mail, encrypted, in SQLite. The interface is in Italian.*

![Lettura di un messaggio](immagini/messaggio.png)

| Statistiche dei mittenti | Caselle e impostazioni |
|---|---|
| ![Statistiche](immagini/stats.png) | ![Impostazioni](immagini/settings.png) |

Le schermate usano solo messaggi e indirizzi inventati.

## Come funziona, in breve

1. Crei l'utente con `setup.php`. Il browser genera una **chiave privata**: salvala, serve per entrare insieme alla password.
2. Aggiungi una o piu' caselle.
3. La posta viene scaricata e cifrata; la leggi, cerchi, filtri e pulisci dal browser.

Ci sono due modi di lavorare, scelti con `BLIND_STORAGE_ENABLED` in `config.php`:

| Valore | Chi scarica la posta | Chi puo' decifrarla |
|---|---|---|
| `true` (predefinito) | `imap_sync.py`, da un altro computer, che cifra con la tua chiave pubblica e invia a `blind-upload.php` | il tuo browser, con la chiave blind privata |
| `false` | il server stesso, con `cron-sync.php` o dal sito | anche il server |

## Panoramica

- Interfaccia web stile client desktop con cartelle, lista messaggi e pannello lettura
- Import e sincronizzazione periodica via PHP (`SyncManager`) e script Python (`imap_sync.py`)
- Gestione allegati cifrati su filesystem con metadati nel database
- Autenticazione locale con password hash Argon2ID
- Ricerca rapida su messaggi, mittenti e contenuti indicizzati

## Funzionalità principali

- Supporto account IMAP e POP3
- Cifratura dati applicativa con Libsodium
- Cartelle standard e personalizzate per casella
- Spostamento rapido email in Spam e Cestino dall’area lettura
- Svuotamento completo cartella per Spam/Cestino
- Visualizzazione inline immagini CID quando presenti nelle email HTML
- Configurazione opzionale “Sincronizza dopo” durante aggiunta account
- Gestione SMTP dedicata per invio messaggi
- Integrazione Telegram per notifiche/automazioni

## Requisiti tecnici

- PHP >= 8.0
- Python 3 (per `imap_sync.py`)
- SQLite 3
- Estensioni PHP:
  - `pdo`
  - `pdo_sqlite`
  - `imap`
  - `sodium`
  - `mbstring`

## Installazione

1. Copia il progetto sotto la root web (XAMPP, Apache o Nginx+PHP-FPM)
2. Assicurati che PHP abbia le estensioni richieste abilitate
3. Verifica che `data/` e `data/attachments/` siano scrivibili dal processo web
4. Apri `setup.php` per inizializzare utente e configurazione base
5. Accedi da `login.php` e aggiungi la prima casella

## Primo avvio e setup account

1. Vai in **Impostazioni** → **Aggiungi Casella**
2. Inserisci parametri server (host, porta, SSL/TLS, credenziali)
3. Scegli se attivare **Sincronizza dopo**:
   - non selezionato: parte subito la sincronizzazione iniziale
   - selezionato: la sincronizzazione viene rinviata a cron/script Python
4. Salva e verifica lo stato nella dashboard

## Flusso sincronizzazione

### Sincronizzazione applicativa (PHP)

- `SyncManager.php` orchestra connessioni, fetch e persistenza
- `EmailClient.php` gestisce protocollo IMAP/POP3
- `Database.php` salva messaggi, cartelle, metadati allegati

### Sincronizzazione batch (Python)

- `imap_sync.py` consente run pianificati
- Vengono salvati anche `content_id` e `content_disposition` degli allegati
- I CID normalizzati permettono il rendering inline di immagini nel corpo HTML

## Gestione messaggi e cartelle

- In lettura messaggio sono presenti azioni rapide:
  - **Sposta in Spam**
  - **Sposta in Cestino**
- Nelle cartelle Spam/Cestino è disponibile:
  - **Svuota Cartella** per cancellazione massiva
- Le operazioni sono gestite lato server in transazione per consistenza dati

## Sicurezza

- Cifratura messaggi e allegati con Libsodium
- Password utente con hashing Argon2ID
- Sessioni applicative gestite su tabella dedicata
- Validazioni lato server su input e stato autenticazione
- Nessuna dipendenza da storage esterno per i dati sensibili

Nota operativa: la perdita della password principale può impedire il recupero dei dati cifrati.

## Struttura progetto

```text
paprica/
├── index.php
├── login.php
├── setup.php
├── add-mailbox.php
├── add-smtp.php
├── copy-mailbox.php
├── cron-sync.php
├── initial-sync.php
├── Database.php
├── AuthManager.php
├── CryptoManager.php
├── LayeredCryptoManager.php
├── EmailClient.php
├── SmtpClient.php
├── SyncManager.php
├── TelegramBot.php
├── imap_sync.py
├── composer.json
└── data/
    ├── mailarchive.db
    └── attachments/
```

## Schema database (alto livello)

- `users`: utenti applicativi
- `sessions`: sessioni login
- `mailboxes`: account email configurati
- `folders`: cartelle per mailbox
- `messages`: metadata e contenuti messaggi
- `attachments`: allegati cifrati e metadati MIME/CID
- tabelle ausiliarie per indicizzazione e configurazioni

## Comandi utili

Verifica sintassi file PHP principali:

```bash
php -l index.php
php -l add-mailbox.php
php -l Database.php
```

Verifica script Python:

```bash
python -m py_compile imap_sync.py
```

Sincronizzazione dal server (solo con `BLIND_STORAGE_ENABLED = false`; il token si crea in Impostazioni):

```bash
MAILARCHIVE_CRON_TOKEN=IL_TUO_TOKEN php cron-sync.php --json=1
```

Sincronizzazione da un altro computer (con `BLIND_STORAGE_ENABLED = true`):

```bash
pip install -r requirements.txt
export PAPRICA_BLIND_UPLOAD_URL=https://posta.example.com/blind-upload.php
export PAPRICA_API_TOKEN=IL_TUO_TOKEN
export PAPRICA_MAILBOX_ID=1
export PAPRICA_IMAP_HOST=imap.example.com
export PAPRICA_IMAP_USERNAME=utente@example.com
export PAPRICA_IMAP_PASSWORD=la-password
export PAPRICA_RECIPIENT_PUBLIC_KEY_B64=LA_TUA_CHIAVE_PUBBLICA_BLIND
python imap_sync.py
```

## Troubleshooting rapido

- Connessione IMAP/POP3 fallita:
  - controlla host/porta/SSL
  - verifica credenziali o password applicativa
- Allegati o immagini inline mancanti:
  - riesegui sync e verifica metadati CID nelle nuove mail
- Permessi filesystem:
  - assicurati che PHP scriva in `data/` e `data/attachments/`
- Prestazioni:
  - usa job schedulati per sync pesanti e riduci sync concorrenti

## Prima di metterlo in rete

- `data/` contiene database, allegati e chiave: **non deve essere raggiungibile dal web**. Per Apache ci pensa `.htaccess` (servono `mod_rewrite` e `AllowOverride All`), per IIS `web.config`. Con **Nginx** aggiungi tu:

  ```nginx
  location ~ ^/(data|logs)(/|$) { deny all; }
  ```

  Controlla che `https://tuo-sito/data/master_wrapping_key.b64` risponda 403 o 404.
- Dopo aver creato il tuo utente **togli `setup.php` e `test.php`** dal server: chi apre `setup.php` puo' creare altri utenti.
- Il codice non ha avuto una verifica di sicurezza indipendente.

## Note operative

- In produzione usa HTTPS obbligatorio
- Pianifica backup regolare di `data/`
- Mantieni PHP e librerie aggiornate per patch di sicurezza

## Licenza

MIT, vedi [LICENSE](LICENSE). `assets/vendor/nacl-fast.min.js` e' TweetNaCl.js.
