#!/usr/bin/env python3
"""
IMAP Sync Tool for Paprica Email Archive
Multi-threaded IMAP downloader compatible with PHP webmail
Uses same encryption (libsodium secretbox) and SQLite database
"""

import sqlite3
import imaplib
import ssl
import email
import email.policy
import argparse
import base64
import os
import sys
import json
import hashlib
import secrets
import threading
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List, Tuple


def read_bool_env(name: str, default: bool = False) -> bool:
    raw = (os.getenv(name, '') or '').strip().lower()
    if raw in ('1', 'true', 'yes', 'y', 'on'):
        return True
    if raw in ('0', 'false', 'no', 'n', 'off'):
        return False
    return default


# Try to import nacl for encryption (compatible with PHP sodium)
try:
    import nacl.secret
    import nacl.utils
    import nacl.public
    NACL_AVAILABLE = True
except ImportError:
    print("Error: PyNaCl library required. Install with: pip install pynacl")
    sys.exit(1)


class CryptoManager:
    """Compatible with PHP CryptoManager using libsodium secretbox"""
    
    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise ValueError("Master key must be 32 bytes")
        self.master_key = master_key
        self.box = nacl.secret.SecretBox(master_key)
    
    def encrypt(self, data: str) -> str:
        """Encrypt string, return base64 encoded result"""
        if isinstance(data, str):
            data = data.encode('utf-8')
        nonce = nacl.utils.random(nacl.secret.SecretBox.NONCE_SIZE)
        encrypted = self.box.encrypt(data, nonce)
        # encrypted includes nonce + ciphertext
        return base64.b64encode(encrypted).decode('ascii')
    
    def decrypt(self, encrypted: str) -> str:
        """Decrypt base64 encoded encrypted string"""
        data = base64.b64decode(encrypted)
        decrypted = self.box.decrypt(data)
        return decrypted.decode('utf-8')
    
    def encrypt_file(self, source_data: bytes, dest_path: str):
        """Encrypt data and save to file"""
        nonce = nacl.utils.random(nacl.secret.SecretBox.NONCE_SIZE)
        encrypted = self.box.encrypt(source_data, nonce)
        with open(dest_path, 'wb') as f:
            f.write(base64.b64encode(encrypted))


class PublicKeyBoxCrypto:
    def __init__(self, recipient_public_key_b64: str):
        raw_public = base64.b64decode(recipient_public_key_b64, validate=True)
        if len(raw_public) != nacl.public.PublicKey.SIZE:
            raise ValueError("Recipient public key must be 32 bytes")
        self.recipient_public = nacl.public.PublicKey(raw_public)

    def _encrypt_bytes(self, plain: bytes) -> str:
        ephemeral_private = nacl.public.PrivateKey.generate()
        nonce = nacl.utils.random(nacl.public.Box.NONCE_SIZE)
        box = nacl.public.Box(ephemeral_private, self.recipient_public)
        encrypted = box.encrypt(plain, nonce)
        payload = bytes(ephemeral_private.public_key) + nonce + bytes(encrypted.ciphertext)
        return 'box1:' + base64.b64encode(payload).decode('ascii')

    def encrypt_text(self, value: str) -> str:
        return self._encrypt_bytes((value or '').encode('utf-8'))

    def encrypt_attachment_bytes_for_upload(self, payload: bytes) -> str:
        encrypted_text = self._encrypt_bytes(payload or b'')
        return base64.b64encode(encrypted_text.encode('utf-8')).decode('ascii')


class BlindUploadClient:
    def __init__(self, endpoint_url: str, token: str):
        self.endpoint_url = endpoint_url
        self.token = token

    def upload_message(self, payload: Dict) -> Dict:
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        request = urllib.request.Request(
            self.endpoint_url,
            data=body,
            method='POST',
            headers={
                'Content-Type': 'application/json; charset=utf-8',
                'Accept': 'application/json',
                'Authorization': f'Bearer {self.token}'
            }
        )
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                data = response.read().decode('utf-8', errors='replace')
                parsed = json.loads(data) if data else {}
                return parsed if isinstance(parsed, dict) else {}
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode('utf-8', errors='replace')
            parsed = {}
            try:
                parsed = json.loads(error_body) if error_body else {}
            except Exception:
                parsed = {}
            message = str(parsed.get('error') or f'HTTP {exc.code}')
            raise RuntimeError(message) from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f'Errore rete: {exc.reason}') from exc


def extract_email(address: str) -> str:
    import re
    match = re.search(r'<([^>]+)>', address or '')
    if match:
        return match.group(1)
    match = re.search(r'([\w.-]+@[\w.-]+\.\w+)', address or '')
    if match:
        return match.group(1)
    return address or ''


def extract_name(address: str) -> str:
    import re
    match = re.search(r'^"?([^"<]+)"?\s*<', address or '')
    if match:
        return match.group(1).strip()
    return address or ''


def normalize_content_id(content_id: str) -> Optional[str]:
    value = (content_id or '').strip()
    if not value:
        return None
    value = value.strip('<>"\' \t\r\n')
    return value if value else None


def is_attachment_part(part) -> bool:
    if part.is_multipart():
        return False
    disposition = (part.get_content_disposition() or '').strip().lower()
    filename = (part.get_filename() or '').strip()
    content_id = normalize_content_id(part.get('Content-ID', ''))
    mime_type = (part.get_content_type() or '').strip().lower()
    if disposition == 'attachment':
        return True
    if disposition == 'inline' and (filename != '' or content_id is not None):
        return True
    if filename != '':
        return True
    if content_id is not None:
        return True
    if disposition == 'inline' and mime_type.startswith('image/'):
        return True
    return False


def extract_body(msg) -> Tuple[str, str]:
    body_plain = ''
    body_html = ''
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = part.get_content_disposition()
            if content_disposition == 'attachment':
                continue
            if content_type == 'text/plain' and not body_plain:
                try:
                    body_plain = part.get_content()
                except Exception:
                    pass
            elif content_type == 'text/html' and not body_html:
                try:
                    body_html = part.get_content()
                except Exception:
                    pass
    else:
        content_type = msg.get_content_type()
        try:
            content = msg.get_content()
            if content_type == 'text/html':
                body_html = content
            else:
                body_plain = content
        except Exception:
            pass
    return body_plain, body_html


def parse_folders(folders_data: List) -> List[Dict]:
    folders = []
    for folder_line in folders_data:
        if not folder_line:
            continue
        parts = folder_line.decode('utf-8', errors='replace').split(' "/" ')
        if len(parts) == 2:
            path = parts[1].strip('"')
            name = path.split('/')[-1] if '/' in path else path
            folders.append({'name': name, 'path': path})
    return folders


def load_master_wrapping_key_b64() -> str:
    encoded_master = (os.getenv('PAPRICA_MASTER_KEY_B64', '') or '').strip()
    if encoded_master:
        return encoded_master

    candidates = [
        Path('data/master_wrapping_key.b64'),
        Path(__file__).resolve().parent / 'data' / 'master_wrapping_key.b64'
    ]
    for key_path in candidates:
        if key_path.is_file():
            value = key_path.read_text(encoding='utf-8').strip()
            if value:
                os.environ['PAPRICA_MASTER_KEY_B64'] = value
                return value
    raise RuntimeError('Missing PAPRICA_MASTER_KEY_B64 and data/master_wrapping_key.b64')


def unwrap_user_key(stored_value: str) -> bytes:
    if isinstance(stored_value, bytes):
        stored_value = stored_value.decode('utf-8')

    if stored_value.startswith('v2:'):
        encoded_master = load_master_wrapping_key_b64()

        master_key = base64.b64decode(encoded_master, validate=True)
        if len(master_key) != nacl.secret.SecretBox.KEY_SIZE:
            raise RuntimeError('Invalid PAPRICA_MASTER_KEY_B64 length')

        payload = base64.b64decode(stored_value[3:], validate=True)
        if len(payload) <= nacl.secret.SecretBox.NONCE_SIZE:
            raise RuntimeError('Invalid wrapped key payload')

        box = nacl.secret.SecretBox(master_key)
        user_key = box.decrypt(payload)
        if len(user_key) != nacl.secret.SecretBox.KEY_SIZE:
            raise RuntimeError('Invalid unwrapped user key length')
        return user_key

    legacy = base64.b64decode(stored_value, validate=True)
    if len(legacy) != nacl.secret.SecretBox.KEY_SIZE:
        raise RuntimeError('Invalid legacy user key length')
    return legacy


class Database:
    """SQLite database access compatible with PHP Database class"""
    
    def __init__(self, db_path: str, crypto: CryptoManager):
        self.db_path = db_path
        self.crypto = crypto
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
    
    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """Get user and encryption key"""
        cursor = self.conn.execute(
            'SELECT id, username, encryption_key FROM users WHERE username = ?',
            (username,)
        )
        row = cursor.fetchone()
        if row:
            return {
                'id': row['id'],
                'username': row['username'],
                'encryption_key': unwrap_user_key(row['encryption_key'])
            }
        return None

    def verify_cron_sync_token(self, token: str) -> Optional[Dict]:
        token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
        cursor = self.conn.execute(
            '''SELECT t.user_id, u.username, u.encryption_key
               FROM cron_sync_tokens t
               JOIN users u ON t.user_id = u.id
               WHERE t.token_hash = ?
                 AND t.expires_at > datetime('now')
                 AND t.is_revoked = 0''',
            (token_hash,)
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {
            'id': row['user_id'],
            'username': row['username'],
            'encryption_key': unwrap_user_key(row['encryption_key'])
        }
    
    def get_mailboxes(self, user_id: int) -> List[Dict]:
        """Get all mailboxes for user"""
        cursor = self.conn.execute(
            '''SELECT id, name, type, host, port, username, use_ssl, delete_from_server,
                      local_delete_only, language_filter_enabled, language_filter_locale, 
                      language_filter_threshold, last_sync
               FROM mailboxes WHERE user_id = ?''',
            (user_id,)
        )
        return [dict(row) for row in cursor.fetchall()]
    
    def get_mailbox_password(self, mailbox_id: int) -> str:
        """Get decrypted mailbox password"""
        cursor = self.conn.execute(
            'SELECT password FROM mailboxes WHERE id = ?',
            (mailbox_id,)
        )
        row = cursor.fetchone()
        if not row:
            raise ValueError('Mailbox not found')
        return self.crypto.decrypt(row['password'])
    
    def find_folder_by_path(self, mailbox_id: int, path: str) -> Optional[Dict]:
        """Find folder by path"""
        cursor = self.conn.execute(
            'SELECT id, name, path FROM folders WHERE mailbox_id = ? AND path = ?',
            (mailbox_id, path)
        )
        row = cursor.fetchone()
        return dict(row) if row else None
    
    def add_folder(self, mailbox_id: int, name: str, path: str) -> int:
        """Create new folder"""
        cursor = self.conn.execute(
            '''INSERT INTO folders (mailbox_id, name, path, sort_order)
               VALUES (?, ?, ?, 
                       COALESCE((SELECT MAX(sort_order) + 1 FROM folders WHERE mailbox_id = ?), 0))''',
            (mailbox_id, name, path, mailbox_id)
        )
        self.conn.commit()
        return cursor.lastrowid
    
    def get_existing_uids(self, folder_id: int) -> set:
        """Get set of existing UIDs for folder"""
        cursor = self.conn.execute(
            'SELECT uid FROM messages WHERE folder_id = ?',
            (folder_id,)
        )
        return {row['uid'] for row in cursor.fetchall()}
    
    def add_message(self, folder_id: int, uid: str, subject: str, sender: str, 
                    sender_email: str, recipient: str, cc: str, bcc: str,
                    body_plain: str, body_html: str, sent_date: str, size: int,
                    has_attachments: bool) -> Optional[int]:
        """Add message to database with encrypted fields. Returns None if duplicate."""
        received_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        try:
            cursor = self.conn.execute(
                '''INSERT INTO messages (folder_id, uid, subject, sender, sender_email, 
                                         recipient, cc, bcc, body_plain, body_html, 
                                         sent_date, received_date, size, has_attachments)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                (folder_id, uid,
                 self.crypto.encrypt(subject),
                 self.crypto.encrypt(sender),
                 self.crypto.encrypt(sender_email),
                 self.crypto.encrypt(recipient),
                 self.crypto.encrypt(cc),
                 self.crypto.encrypt(bcc),
                 self.crypto.encrypt(body_plain),
                 self.crypto.encrypt(body_html),
                 sent_date,
                 received_date,
                 size,
                 1 if has_attachments else 0)
            )
            self.conn.commit()
            return cursor.lastrowid
        except sqlite3.IntegrityError:
            # Message already exists, skip
            return None
    
    def add_attachment(
        self,
        message_id: int,
        filename: str,
        mime_type: str,
        size: int,
        file_path: str,
        content_id: Optional[str] = None,
        content_disposition: Optional[str] = None
    ):
        """Add attachment record"""
        try:
            self.conn.execute(
                '''INSERT INTO attachments (message_id, filename, mime_type, content_id, content_disposition, size, file_path)
                   VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (
                    message_id,
                    self.crypto.encrypt(filename),
                    mime_type,
                    content_id,
                    content_disposition,
                    size,
                    file_path
                )
            )
        except sqlite3.OperationalError:
            self.conn.execute(
                '''INSERT INTO attachments (message_id, filename, mime_type, size, file_path)
                   VALUES (?, ?, ?, ?, ?)''',
                (message_id, self.crypto.encrypt(filename), mime_type, size, file_path)
            )
        self.conn.execute(
            'UPDATE messages SET has_attachments = 1 WHERE id = ?',
            (message_id,)
        )
        self.conn.commit()
    
    def update_folder_sync_data(self, folder_id: int):
        """Update folder message count and last sync"""
        self.conn.execute(
            '''UPDATE folders 
               SET message_count = (SELECT COUNT(*) FROM messages WHERE folder_id = ?),
                   last_sync = ?
               WHERE id = ?''',
            (folder_id, datetime.now().strftime('%Y-%m-%d %H:%M:%S'), folder_id)
        )
        self.conn.commit()


class IMAPSync:
    """IMAP synchronizer - single threaded per connection (IMAP limitation)"""
    
    def __init__(self, db: Database, crypto: CryptoManager, attachments_dir: str):
        self.db = db
        self.crypto = crypto
        self.attachments_dir = Path(attachments_dir)
        self.attachments_dir.mkdir(parents=True, exist_ok=True)
        self.stats = {
            'messages_synced': 0,
            'attachments_saved': 0,
            'errors': 0
        }
        self.stats_lock = threading.Lock()
        self.mailbox_config = None
        self.mailbox_password = None
    
    def sync_mailbox(self, mailbox: Dict, max_workers: int = 1):
        """Sync entire mailbox - IMAP doesn't support multi-threading on same connection"""
        print(f"\n📧 Syncing mailbox: {mailbox['name']} ({mailbox['username']})")
        
        self.mailbox_config = mailbox
        self.mailbox_password = self.db.get_mailbox_password(mailbox['id'])
        
        # Connect to IMAP
        try:
            server = self._connect()
            print(f"✅ Connected to {mailbox['host']}")
            
            # Get folders
            _, folders_data = server.list()
            folders = self._parse_folders(folders_data)
            
            # Sync each folder
            for folder_info in folders:
                self._sync_folder(server, mailbox['id'], folder_info)
            
            server.logout()
            print(f"\n📊 Stats: {self.stats['messages_synced']} messages, "
                  f"{self.stats['attachments_saved']} attachments")
            
        except Exception as e:
            print(f"❌ Error syncing mailbox: {e}")
            self.stats['errors'] += 1
    
    def _connect(self) -> imaplib.IMAP4:
        """Create new IMAP connection"""
        if self.mailbox_config['use_ssl']:
            server = imaplib.IMAP4_SSL(self.mailbox_config['host'], self.mailbox_config['port'])
        else:
            server = imaplib.IMAP4(self.mailbox_config['host'], self.mailbox_config['port'])
            server.starttls()
        
        server.login(self.mailbox_config['username'], self.mailbox_password)
        return server
    
    def _parse_folders(self, folders_data: List) -> List[Dict]:
        """Parse IMAP folder list"""
        folders = []
        for folder_line in folders_data:
            if not folder_line:
                continue
            # Parse: (\HasNoChildren) "/" "INBOX"
            parts = folder_line.decode('utf-8').split(' "/" ')
            if len(parts) == 2:
                path = parts[1].strip('"')
                name = path.split('/')[-1] if '/' in path else path
                folders.append({'name': name, 'path': path})
        return folders
    
    def _sync_folder(self, server: imaplib.IMAP4, mailbox_id: int, folder_info: Dict):
        """Sync single folder"""
        folder_path = folder_info['path']
        print(f"\n📁 Folder: {folder_info['name']}")
        
        # Get or create folder in DB
        folder = self.db.find_folder_by_path(mailbox_id, folder_path)
        if folder:
            folder_id = folder['id']
        else:
            folder_id = self.db.add_folder(mailbox_id, folder_info['name'], folder_path)
            print(f"  Created folder in DB: {folder_id}")
        
        # Select folder
        try:
            server.select(folder_path)
        except:
            # Try with quotes
            server.select(f'"{folder_path}"')
        
        # Get existing UIDs
        existing_uids = self.db.get_existing_uids(folder_id)
        print(f"  Existing messages: {len(existing_uids)}")
        
        # Search all messages
        _, search_data = server.search(None, 'ALL')
        all_uids = search_data[0].split()
        
        # Filter out existing
        new_uids = [uid for uid in all_uids if uid.decode() not in existing_uids]
        print(f"  New messages to download: {len(new_uids)}")
        
        if not new_uids:
            print("  ✅ Up to date")
            return
        
        # Download messages sequentially (IMAP doesn't support concurrent access)
        total = len(new_uids)
        for i, uid in enumerate(new_uids, 1):
            try:
                self._download_message(server, folder_id, uid)
                if i % 10 == 0:
                    print(f"  📥 {i}/{total} messages...", end='\r')
            except Exception as e:
                print(f"  ❌ Error downloading {uid.decode()}: {e}")
                with self.stats_lock:
                    self.stats['errors'] += 1
        
        print(f"  📥 Downloaded {total} messages    ")
        
        # Update folder stats
        self.db.update_folder_sync_data(folder_id)
        print(f"  ✅ Folder synced")
    
    def _download_message(self, server: imaplib.IMAP4, folder_id: int, uid: bytes):
        """Download single message"""
        try:
            # Fetch full message
            _, msg_data = server.uid('fetch', uid, '(RFC822)')
            if not msg_data or not msg_data[0]:
                return
            
            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email, policy=email.policy.default)
            
            # Extract headers
            subject = msg.get('Subject', '')
            sender = msg.get('From', '')
            recipient = msg.get('To', '')
            cc = msg.get('Cc', '')
            bcc = msg.get('Bcc', '')
            
            # Parse sender
            sender_email = self._extract_email(sender)
            sender_name = self._extract_name(sender)
            
            # Parse date
            date_str = msg.get('Date', '')
            try:
                parsed_date = email.utils.parsedate_to_datetime(date_str)
                sent_date = parsed_date.strftime('%Y-%m-%d %H:%M:%S')
            except:
                sent_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            # Extract body
            body_plain, body_html = self._extract_body(msg)
            
            # Check for attachments
            has_attachments = False
            attachments = []
            
            for part in msg.walk():
                if self._is_attachment_part(part):
                    has_attachments = True
                    filename = part.get_filename() or 'attachment.bin'
                    mime_type = part.get_content_type()
                    data = part.get_payload(decode=True)
                    disposition = (part.get_content_disposition() or '').strip().lower()
                    content_id = self._normalize_content_id(part.get('Content-ID', ''))
                    size = len(data) if data else 0
                    attachments.append({
                        'filename': filename,
                        'mime_type': mime_type,
                        'content_id': content_id,
                        'content_disposition': disposition if disposition else None,
                        'data': data,
                        'size': size
                    })
            
            # Save to database
            message_id = self.db.add_message(
                folder_id, uid.decode(),
                subject, sender_name, sender_email,
                recipient, cc, bcc,
                body_plain, body_html,
                sent_date, len(raw_email),
                has_attachments
            )
            
            # Skip attachments if message was duplicate
            if message_id is None:
                return
            
            # Save attachments
            for att in attachments:
                # Generate random filename like PHP
                safe_name = secrets.token_hex(16) + '.enc'
                file_path = self.attachments_dir / safe_name
                
                # Encrypt and save
                if att['data']:
                    self.crypto.encrypt_file(att['data'], str(file_path))
                    
                    # Add to database
                    self.db.add_attachment(
                        message_id, att['filename'],
                        att['mime_type'], att['size'], safe_name,
                        att.get('content_id'),
                        att.get('content_disposition')
                    )
                    
                    with self.stats_lock:
                        self.stats['attachments_saved'] += 1
            
            with self.stats_lock:
                self.stats['messages_synced'] += 1
            
            # Progress indicator
            if self.stats['messages_synced'] % 10 == 0:
                print(f"  📥 Downloaded {self.stats['messages_synced']} messages...", end='\r')
                
        except Exception as e:
            print(f"  ❌ Error: {e}")
            raise
    
    def _extract_email(self, address: str) -> str:
        """Extract email from 'Name <email@domain.com>'"""
        import re
        match = re.search(r'<([^>]+)>', address)
        if match:
            return match.group(1)
        match = re.search(r'([\w.-]+@[\w.-]+\.\w+)', address)
        if match:
            return match.group(1)
        return address
    
    def _extract_name(self, address: str) -> str:
        """Extract name from 'Name <email@domain.com>'"""
        import re
        match = re.search(r'^"?([^"<]+)"?\s*<', address)
        if match:
            return match.group(1).strip()
        return address

    def _normalize_content_id(self, content_id: str) -> Optional[str]:
        value = (content_id or '').strip()
        if not value:
            return None
        value = value.strip('<>"\' \t\r\n')
        return value if value else None

    def _is_attachment_part(self, part) -> bool:
        if part.is_multipart():
            return False
        disposition = (part.get_content_disposition() or '').strip().lower()
        filename = (part.get_filename() or '').strip()
        content_id = self._normalize_content_id(part.get('Content-ID', ''))
        mime_type = (part.get_content_type() or '').strip().lower()
        if disposition == 'attachment':
            return True
        if disposition == 'inline' and (filename != '' or content_id is not None):
            return True
        if filename != '':
            return True
        if content_id is not None:
            return True
        if disposition == 'inline' and mime_type.startswith('image/'):
            return True
        return False
    
    def _extract_body(self, msg) -> Tuple[str, str]:
        """Extract plain and HTML body from message"""
        body_plain = ''
        body_html = ''
        
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = part.get_content_disposition()
                
                if content_disposition == 'attachment':
                    continue
                
                if content_type == 'text/plain' and not body_plain:
                    try:
                        body_plain = part.get_content()
                    except:
                        pass
                
                elif content_type == 'text/html' and not body_html:
                    try:
                        body_html = part.get_content()
                    except:
                        pass
        else:
            content_type = msg.get_content_type()
            try:
                content = msg.get_content()
                if content_type == 'text/html':
                    body_html = content
                else:
                    body_plain = content
            except:
                pass
        
        return body_plain, body_html


def get_encryption_key_from_session(db_path: str) -> Optional[bytes]:
    """Try to get encryption key from PHP session file"""
    import glob
    import re
    
    # Look for PHP session files
    session_files = glob.glob('data/sessions/sess_*')
    if not session_files:
        # Try temp directory
        session_files = glob.glob('/tmp/sess_*') + glob.glob(os.environ.get('TEMP', '') + '/sess_*')
    
    for session_file in session_files:
        try:
            with open(session_file, 'rb') as f:
                content = f.read()
                # Look for crypto_manager or encryption_key in session
                if b'crypto_manager' in content or b'encryption_key' in content:
                    # Try to extract key - this is a simplified approach
                    # In reality, PHP sessions are serialized differently
                    pass
        except:
            pass
    
    return None


def run_external_blind_sync(args):
    if not args.blind_upload_url:
        raise RuntimeError('Manca --blind-upload-url')
    if not args.api_token:
        raise RuntimeError('Manca --api-token')
    if not args.mailbox_id or args.mailbox_id <= 0:
        raise RuntimeError('Manca --mailbox-id valido')
    if not args.imap_host or not args.imap_username or not args.imap_password:
        raise RuntimeError('Mancano credenziali IMAP (--imap-host, --imap-username, --imap-password)')
    if not args.recipient_public_key_b64:
        raise RuntimeError('Manca --recipient-public-key-b64')

    print("🔒 Modalità blind upload esterna (cifratura con chiave pubblica)")
    crypto = PublicKeyBoxCrypto(args.recipient_public_key_b64.strip())
    uploader = BlindUploadClient(args.blind_upload_url.strip(), args.api_token.strip())
    mailbox_id = int(args.mailbox_id)

    if args.imap_ssl:
        server = imaplib.IMAP4_SSL(args.imap_host, int(args.imap_port))
    else:
        server = imaplib.IMAP4(args.imap_host, int(args.imap_port))
        server.starttls()
    server.login(args.imap_username, args.imap_password)

    stats = {'uploaded': 0, 'duplicates': 0, 'errors': 0}
    try:
        _, folders_data = server.list()
        folders = parse_folders(folders_data or [])
        if args.imap_folder:
            wanted = args.imap_folder.strip()
            folders = [f for f in folders if f['path'] == wanted]
            if not folders:
                print(f"⚠️ Cartella {wanted} non trovata")
                return

        for folder in folders:
            folder_path = folder['path']
            print(f"\n📁 Folder: {folder_path}")
            try:
                server.select(folder_path)
            except Exception:
                server.select(f'"{folder_path}"')
            _, search_data = server.search(None, 'ALL')
            all_uids = search_data[0].split() if search_data and search_data[0] else []
            if args.max_messages and args.max_messages > 0:
                all_uids = all_uids[-int(args.max_messages):]
            print(f"  📥 Da inviare: {len(all_uids)}")

            for uid in all_uids:
                try:
                    _, msg_data = server.uid('fetch', uid, '(RFC822)')
                    if not msg_data or not msg_data[0]:
                        continue
                    raw_email = msg_data[0][1]
                    msg = email.message_from_bytes(raw_email, policy=email.policy.default)

                    subject = msg.get('Subject', '')
                    sender = msg.get('From', '')
                    recipient = msg.get('To', '')
                    cc = msg.get('Cc', '')
                    bcc = msg.get('Bcc', '')
                    sender_email = extract_email(sender)
                    sender_name = extract_name(sender)
                    date_str = msg.get('Date', '')
                    try:
                        parsed_date = email.utils.parsedate_to_datetime(date_str)
                        sent_date = parsed_date.strftime('%Y-%m-%d %H:%M:%S')
                    except Exception:
                        sent_date = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                    body_plain, body_html = extract_body(msg)

                    attachments_payload = []
                    for part in msg.walk():
                        if not is_attachment_part(part):
                            continue
                        data = part.get_payload(decode=True) or b''
                        filename = part.get_filename() or 'attachment.bin'
                        attachments_payload.append({
                            'filename_encrypted': crypto.encrypt_text(filename),
                            'mime_type': part.get_content_type(),
                            'size': len(data),
                            'file_cipher_b64': crypto.encrypt_attachment_bytes_for_upload(data),
                            'content_id': normalize_content_id(part.get('Content-ID', '')),
                            'content_disposition': (part.get_content_disposition() or '').strip().lower() or None
                        })

                    payload = {
                        'mailbox_id': mailbox_id,
                        'folder_path': folder_path,
                        'folder_name': folder['name'],
                        'uid': uid.decode(),
                        'subject_encrypted': crypto.encrypt_text(subject),
                        'sender_encrypted': crypto.encrypt_text(sender_name),
                        'sender_email_encrypted': crypto.encrypt_text(sender_email),
                        'recipient_encrypted': crypto.encrypt_text(recipient),
                        'cc_encrypted': crypto.encrypt_text(cc),
                        'bcc_encrypted': crypto.encrypt_text(bcc),
                        'body_plain_encrypted': crypto.encrypt_text(body_plain),
                        'body_html_encrypted': crypto.encrypt_text(body_html),
                        'sent_date': sent_date,
                        'size': len(raw_email),
                        'has_attachments': len(attachments_payload) > 0,
                        'attachments': attachments_payload
                    }

                    result = uploader.upload_message(payload)
                    if result.get('duplicate'):
                        stats['duplicates'] += 1
                    else:
                        stats['uploaded'] += 1
                except Exception as exc:
                    stats['errors'] += 1
                    print(f"  ❌ UID {uid.decode()}: {exc}")
    finally:
        server.logout()

    print("\n📊 Blind upload completato")
    print(f"   Nuovi: {stats['uploaded']}")
    print(f"   Duplicati: {stats['duplicates']}")
    print(f"   Errori: {stats['errors']}")


def main():
    """Main entry point - auto-sync all mailboxes without user input"""
    print("=" * 60)
    print("Paprica IMAP Sync Tool - Python Edition")
    parser = argparse.ArgumentParser(description='Paprica IMAP sync')
    parser.add_argument('--token', default=(os.getenv('MAILARCHIVE_SYNC_TOKEN', '') or os.getenv('MAILARCHIVE_CRON_TOKEN', '')).strip(), help='Token API (consigliato, evita password)')
    parser.add_argument('--allow-password-auth', action='store_true', default=os.getenv('MAILARCHIVE_ALLOW_PASSWORD_AUTH', '').strip().lower() in ('1', 'true', 'yes', 'on'), help='Abilita fallback con password utente')
    parser.add_argument('--blind-upload-url', default=(os.getenv('PAPRICA_BLIND_UPLOAD_URL', '') or '').strip(), help='Endpoint HTTPS di blind-upload.php')
    parser.add_argument('--api-token', default=(os.getenv('PAPRICA_API_TOKEN', '') or '').strip(), help='Token API per blind-upload')
    parser.add_argument('--mailbox-id', type=int, default=int((os.getenv('PAPRICA_MAILBOX_ID', '0') or '0')), help='ID mailbox target già configurata su Paprica')
    parser.add_argument('--imap-host', default=(os.getenv('PAPRICA_IMAP_HOST', '') or '').strip(), help='Host IMAP esterno')
    parser.add_argument('--imap-port', type=int, default=int((os.getenv('PAPRICA_IMAP_PORT', '993') or '993')), help='Porta IMAP')
    parser.add_argument('--imap-username', default=(os.getenv('PAPRICA_IMAP_USERNAME', '') or '').strip(), help='Username IMAP')
    parser.add_argument('--imap-password', default=(os.getenv('PAPRICA_IMAP_PASSWORD', '') or '').strip(), help='Password IMAP')
    parser.add_argument('--imap-ssl', action='store_true', default=os.getenv('PAPRICA_IMAP_SSL', '1').strip().lower() in ('1', 'true', 'yes', 'on'), help='Usa IMAP SSL')
    parser.add_argument('--imap-folder', default=(os.getenv('PAPRICA_IMAP_FOLDER', '') or '').strip(), help='Limita sync a una cartella IMAP')
    parser.add_argument('--max-messages', type=int, default=int((os.getenv('PAPRICA_MAX_MESSAGES', '0') or '0')), help='Limita gli ultimi N messaggi per cartella')
    parser.add_argument('--recipient-public-key-b64', default=(os.getenv('PAPRICA_RECIPIENT_PUBLIC_KEY_B64', '') or '').strip(), help='Chiave pubblica X25519 (base64) usata per cifrare')
    args = parser.parse_args()

    print("Auto-sync all configured mailboxes")
    print("=" * 60)

    if args.blind_upload_url:
        run_external_blind_sync(args)
        return

    if read_bool_env('PAPRICA_BLIND_STORAGE_ENABLED', True):
        print("❌ Modalità blind storage attiva: sync server-side disabilitato")
        print("   Per riabilitare temporaneamente: PAPRICA_BLIND_STORAGE_ENABLED=0")
        sys.exit(4)
    
    # Configuration
    DB_PATH = 'data/mailarchive.db'
    ATTACHMENTS_DIR = 'data/attachments'
    
    # Check if database exists
    if not os.path.exists(DB_PATH):
        print(f"❌ Database not found: {DB_PATH}")
        print("Make sure to run this from the paprica directory")
        sys.exit(1)
    
    print(f"\n📂 Opening database: {DB_PATH}")
    
    if args.token:
        token_db = Database(DB_PATH, CryptoManager(b'\x00' * 32))
        user = token_db.verify_cron_sync_token(args.token)
        token_db.conn.close()
        if not user:
            print("❌ Token non valido o scaduto")
            sys.exit(1)

        user_id = user['id']
        username = user['username']
        encryption_key = user['encryption_key']
        print(f"🔐 Token valido per utente: {username}")
        crypto = CryptoManager(encryption_key)
        db = Database(DB_PATH, crypto)
        mailboxes = db.get_mailboxes(user_id)
        if not mailboxes:
            print(f"⚠️  No mailboxes found for {username}")
            sys.exit(0)
        print(f"📬 Found {len(mailboxes)} mailbox(es)")
        sync = IMAPSync(db, crypto, ATTACHMENTS_DIR)
        for mailbox in mailboxes:
            if mailbox['type'] != 'imap':
                print(f"⏭️  Skipping {mailbox['name']} (not IMAP)")
                continue
            sync.sync_mailbox(mailbox, max_workers=5)
        print(f"\n📊 Stats for {username}:")
        print(f"   Messages: {sync.stats['messages_synced']}")
        print(f"   Attachments: {sync.stats['attachments_saved']}")
        if sync.stats['errors'] > 0:
            print(f"   Errors: {sync.stats['errors']}")
        print("\n" + "=" * 60)
        print("✅ All sync completed!")
        print("=" * 60)
        return

    if not args.allow_password_auth:
        print("❌ Modalità rigorosa attiva: passa --token oppure imposta MAILARCHIVE_SYNC_TOKEN/MAILARCHIVE_CRON_TOKEN")
        print("   Per fallback manuale con password usa --allow-password-auth")
        sys.exit(2)

    temp_conn = sqlite3.connect(DB_PATH)
    temp_conn.row_factory = sqlite3.Row
    cursor = temp_conn.execute('SELECT id, username, encryption_key FROM users')
    users = cursor.fetchall()
    temp_conn.close()

    if not users:
        print("❌ No users found in database")
        sys.exit(1)

    print(f"👤 Found {len(users)} user(s)")

    for user_row in users:
        user_id = user_row['id']
        username = user_row['username']
        
        print(f"\n{'='*60}")
        print(f"👤 User: {username}")
        print(f"{'='*60}")
        
        # Get password for this user
        password = input(f"🔒 Password for {username}: ")
        
        # Verify password and get encryption key
        temp_conn = sqlite3.connect(DB_PATH)
        temp_conn.row_factory = sqlite3.Row
        
        cursor = temp_conn.execute(
            'SELECT password_hash, encryption_key FROM users WHERE id = ?',
            (user_id,)
        )
        auth_row = cursor.fetchone()
        temp_conn.close()
        
        if not auth_row:
            print(f"❌ User data not found")
            continue
        
        # Verify password
        try:
            import argon2
            ph = argon2.PasswordHasher()
            ph.verify(auth_row['password_hash'], password)
        except Exception as e:
            print(f"❌ Invalid password for {username}")
            continue
        
        # Get encryption key
        encryption_key = unwrap_user_key(auth_row['encryption_key'])
        
        # Initialize crypto
        crypto = CryptoManager(encryption_key)
        
        # Connect to database with crypto
        db = Database(DB_PATH, crypto)
        
        # Get mailboxes for this user
        mailboxes = db.get_mailboxes(user_id)
        if not mailboxes:
            print(f"⚠️  No mailboxes found for {username}")
            continue
        
        print(f"📬 Found {len(mailboxes)} mailbox(es)")
        
        # Sync each mailbox
        sync = IMAPSync(db, crypto, ATTACHMENTS_DIR)
        
        for mailbox in mailboxes:
            if mailbox['type'] != 'imap':
                print(f"⏭️  Skipping {mailbox['name']} (not IMAP)")
                continue
            
            sync.sync_mailbox(mailbox, max_workers=5)
        
        print(f"\n📊 Stats for {username}:")
        print(f"   Messages: {sync.stats['messages_synced']}")
        print(f"   Attachments: {sync.stats['attachments_saved']}")
        if sync.stats['errors'] > 0:
            print(f"   Errors: {sync.stats['errors']}")
    
    print("\n" + "=" * 60)
    print("✅ All sync completed!")
    print("=" * 60)


if __name__ == '__main__':
    main()
