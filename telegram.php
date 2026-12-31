<?php

require_once 'TelegramBot.php';

$botToken = 'INSERISCI_QUI_IL_TUO_BOT_TOKEN_DA_BOTFATHER';

$bot = new TelegramBot($botToken);

echo "🤖 Mail Archive Bot in esecuzione...\n";
echo "Premi CTRL+C per terminare\n\n";

while (true) {
    try {
        $bot->processUpdates();
        usleep(100000);
    } catch (Exception $e) {
        echo "Errore: {$e->getMessage()}\n";
        sleep(5);
    }
}
