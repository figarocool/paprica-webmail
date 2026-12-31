# 🚀 Avvio Rapido - XAMPP Configuration

## ⚡ Metodo Veloce (Automatizzato)

Esegui il PowerShell script come **AMMINISTRATORE**:

```powershell
# Tasto destro su setup-xampp.ps1 → Esegui come amministratore
C:\xampp\htdocs\paprica\setup-xampp.ps1
```

Lo script farà:
- ✅ Backup dei file di configurazione
- ✅ Configurazione Virtual Hosts Apache
- ✅ Configurazione file hosts Windows
- ✅ Verifica configurazione
- ✅ Istruzioni per riavviare Apache

---

## 📋 Metodo Manuale

### 1. Configura Virtual Hosts

Apri: `C:\xampp\apache\conf\extra\httpd-vhosts.conf`

Aggiungi alla fine il contenuto di: `xampp-config-vhosts.txt`

### 2. Configura Hosts

Apri Notepad come **Amministratore**
Apri: `C:\Windows\System32\drivers\etc\hosts`

Aggiungi alla fine il contenuto di: `xampp-config-hosts.txt`

### 3. Riavvia Apache

Apri XAMPP Control Panel:
- **Stop** Apache
- **Start** Apache

---

## 🌐 Testa l'Accesso

### HTTP
```
http://webmail.example.test
```

### HTTPS
```
https://webmail.example.test
```

**Nota:** Per HTTPS clicca su "Avanzato" → "Continua verso il sito (non sicuro)"

---

## 🔍 Verifica

### Virtual Hosts
```cmd
cd C:\xampp\apache\bin
httpd.exe -S
```

### DNS
```cmd
ping webmail.example.test
```

---

## 📁 File Creati

- `setup-xampp.ps1` - Script di configurazione automatico
- `xampp-config-vhosts.txt` - Configurazione Virtual Hosts
- `xampp-config-hosts.txt` - Configurazione Hosts
- `GUIDA_XAMPP_SETUP.md` - Guida completa
- `.htaccess` - Configurazione sicurezza Apache
- `logs/` - Directory per log PHP

---

## ✅ Checklist

- [ ] Esegui setup-xampp.ps1 come amministratore
- [ ] Riavvia Apache da XAMPP Control Panel
- [ ] Testa http://webmail.example.test
- [ ] Testa https://webmail.example.test
- [ ] Accetta certificato SSL self-signed
- [ ] Verifica login funzionante

---

**Buon test! 🎉**
