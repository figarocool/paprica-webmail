<?php

if (!extension_loaded('imap')) {
    die('Estensione IMAP non caricata. Assicurati di avere installato php-imap.');
}

if (!extension_loaded('sodium')) {
    die('Estensione Sodium non caricata. Assicurati di avere installato libsodium per PHP.');
}

if (!extension_loaded('pdo_sqlite')) {
    die('Estensione PDO SQLite non caricata. Assicurati di avere installato php-sqlite3.');
}

if (!extension_loaded('mbstring')) {
    die('Estensione MBString non caricata. Assicurati di avere installato php-mbstring.');
}