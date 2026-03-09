# Paprica webmail

Paprica webmail è un client web in PHP per archiviare email IMAP/POP3 in modo sicuro, con cifratura dei contenuti e allegati su database SQLite.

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

Sincronizzazione pianificata:

```bash
php cron-sync.php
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

## Note operative

- In produzione usa HTTPS obbligatorio
- Pianifica backup regolare di `data/`
- Mantieni PHP e librerie aggiornate per patch di sicurezza
