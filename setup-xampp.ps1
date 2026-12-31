# Script PowerShell per configurare XAMPP per webmail.example.test
# Esegui questo script come AMMINISTRATORE (tasto destro → Esegui come amministratore)

Write-Host "🚀 Configurazione XAMPP per webmail.example.test" -ForegroundColor Green
Write-Host "======================================" -ForegroundColor Green
Write-Host ""

# Verifica esecuzione come amministratore
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "❌ ERRORE: Esegui questo script come AMMINISTRATORE!" -ForegroundColor Red
    Write-Host "   Tasto destro su PowerShell → Esegui come amministratore" -ForegroundColor Yellow
    pause
    exit 1
}

# Percorsi file
$vhostsFile = "C:\xampp\apache\conf\extra\httpd-vhosts.conf"
$hostsFile = "C:\Windows\System32\drivers\etc\hosts"
$projectDir = "C:\xampp\htdocs\paprica"

# Verifica esistenza file
if (-not (Test-Path $vhostsFile)) {
    Write-Host "❌ ERRORE: File httpd-vhosts.conf non trovato in: $vhostsFile" -ForegroundColor Red
    pause
    exit 1
}

if (-not (Test-Path $projectDir)) {
    Write-Host "❌ ERRORE: Directory progetto non trovata in: $projectDir" -ForegroundColor Red
    pause
    exit 1
}

Write-Host "✅ Verifica permessi... OK" -ForegroundColor Green

# Backup file
Write-Host "📦 Backup file di configurazione..." -ForegroundColor Yellow
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
Copy-Item $vhostsFile "$vhostsFile.backup_$timestamp"
Write-Host "✅ Backup creato: $vhostsFile.backup_$timestamp" -ForegroundColor Green

if (Test-Path $hostsFile) {
    Copy-Item $hostsFile "$hostsFile.backup_$timestamp"
    Write-Host "✅ Backup creato: $hostsFile.backup_$timestamp" -ForegroundColor Green
}

# Configurazione Virtual Hosts
Write-Host ""
Write-Host "🌐 Configurazione Virtual Host Apache..." -ForegroundColor Yellow

$vhostsConfig = @"

<VirtualHost *:80>
    DocumentRoot "C:\xampp\htdocs\paprica"
    ServerName webmail.example.test
    ServerAlias www.webmail.example.test
    <Directory "C:\xampp\htdocs\paprica">
        Options Indexes FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    ErrorLog "logs/webmail.example.test-error.log"
    CustomLog "logs/webmail.example.test-access.log" common
</VirtualHost>

<VirtualHost *:443>
    DocumentRoot "C:\xampp\htdocs\paprica"
    ServerName webmail.example.test
    ServerAlias www.webmail.example.test
    SSLEngine on
    SSLCertificateFile "C:/xampp/apache/conf/ssl.crt/server.crt"
    SSLCertificateKeyFile "C:/xampp/apache/conf/ssl.key/server.key"
    <Directory "C:\xampp\htdocs\paprica">
        Options Indexes FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    ErrorLog "logs/webmail.example.test-ssl-error.log"
    CustomLog "logs/webmail.example.test-ssl-access.log" common
</VirtualHost>
"@

# Verifica se configurazione già presente
$vhostsContent = Get-Content $vhostsFile -Raw
if ($vhostsContent -match "ServerName webmail.example.test") {
    Write-Host "⚠️  Virtual Host per webmail.example.test già presente!" -ForegroundColor Yellow
    $response = Read-Host "Vuoi sovrascrivere la configurazione esistente? (s/n)"
    if ($response -ne "s") {
        Write-Host "❌ Configurazione annullata" -ForegroundColor Red
        pause
        exit 0
    }
    # Rimuovi configurazione esistente
    $vhostsContent = $vhostsContent -replace "(?s)<VirtualHost \*:80>.*?ServerName webmail\.example\.test.*?</VirtualHost>", ""
    $vhostsContent = $vhostsContent -replace "(?s)<VirtualHost \*:443>.*?ServerName webmail\.example\.test.*?</VirtualHost>", ""
}

# Aggiungi nuova configurazione
Add-Content $vhostsFile $vhostsConfig
Write-Host "✅ Virtual Host configurato!" -ForegroundColor Green

# Configurazione Hosts
Write-Host ""
Write-Host "🖥️  Configurazione Hosts Windows..." -ForegroundColor Yellow

$hostsConfig = @"

127.0.0.1 webmail.example.test
127.0.0.1 www.webmail.example.test
"@

# Verifica se configurazione già presente
$hostsContent = Get-Content $hostsFile -Raw
if ($hostsContent -match "webmail\.example\.test") {
    Write-Host "⚠️  Hosts per webmail.example.test già presenti!" -ForegroundColor Yellow
    $response = Read-Host "Vuoi sovrascrivere la configurazione esistente? (s/n)"
    if ($response -ne "s") {
        Write-Host "⏭️  Configurazione hosts saltata" -ForegroundColor Yellow
    } else {
        # Rimuovi configurazione esistente
        $hostsContent = $hostsContent -replace "127\.0\.0\.1 webmail\.example\.test.*", ""
        $hostsContent = $hostsContent -replace "127\.0\.0\.1 www\.webmail\.example\.test.*", ""
        $hostsContent = $hostsContent.TrimEnd()
        Add-Content $hostsFile $hostsConfig
        Write-Host "✅ Hosts configurati!" -ForegroundColor Green
    }
} else {
    Add-Content $hostsFile $hostsConfig
    Write-Host "✅ Hosts configurati!" -ForegroundColor Green
}

# Verifica configurazione Apache
Write-Host ""
Write-Host "🔍 Verifica configurazione Apache..." -ForegroundColor Yellow

$apacheBin = "C:\xampp\apache\bin\httpd.exe"
if (Test-Path $apacheBin) {
    Write-Host "✅ Apache trovato in: $apacheBin" -ForegroundColor Green
    
    Write-Host ""
    Write-Host "Test configurazione Virtual Hosts..." -ForegroundColor Cyan
    & $apacheBin -S | Select-String "webmail.example.test" -Context 2
    
    if ($LASTEXITCODE -eq 0) {
        Write-Host "✅ Configurazione Apache valida!" -ForegroundColor Green
    } else {
        Write-Host "⚠️  Possibile errore nella configurazione Apache" -ForegroundColor Yellow
    }
} else {
    Write-Host "❌ Apache non trovato in: $apacheBin" -ForegroundColor Red
}

# Verifica DNS
Write-Host ""
Write-Host "🔍 Verifica DNS..." -ForegroundColor Yellow

$pingResult = ping -n 1 webmail.example.test 2>&1
if ($pingResult -match "127\.0\.0\.1") {
    Write-Host "✅ DNS configurato correttamente!" -ForegroundColor Green
} else {
    Write-Host "⚠️  DNS non configurato o cache DNS non aggiornata" -ForegroundColor Yellow
    Write-Host "   Esegui: ipconfig /flushdns" -ForegroundColor Cyan
}

# Istruzioni riavvio
Write-Host ""
Write-Host "======================================" -ForegroundColor Green
Write-Host "✅ Configurazione completata!" -ForegroundColor Green
Write-Host ""
Write-Host "📋 Prossimi passi:" -ForegroundColor Yellow
Write-Host "1. Apri XAMPP Control Panel" -ForegroundColor White
Write-Host "2. Clicca su STOP vicino ad Apache" -ForegroundColor White
Write-Host "3. Clicca su START vicino ad Apache" -ForegroundColor White
Write-Host ""
Write-Host "🌐 Testa l'accesso:" -ForegroundColor Yellow
Write-Host "   HTTP:  http://webmail.example.test" -ForegroundColor Cyan
Write-Host "   HTTPS: https://webmail.example.test" -ForegroundColor Cyan
Write-Host ""
Write-Host "⚠️  Nota: Per HTTPS vedrai un avviso di sicurezza (normale per certificati self-signed)" -ForegroundColor Yellow
Write-Host ""

pause
