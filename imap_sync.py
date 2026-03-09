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
import base64
import os
import sys
import json
import hashlib
import secrets
import threading
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List, Tuple

# Try to import nacl for encryption (compatible with PHP sodium)
try:
    import nacl.secret
    import nacl.utils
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
                'encryption_key': base64.b64decode(row['encryption_key'])
            }
        return None
    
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


def main():
    """Main entry point - auto-sync all mailboxes without user input"""
    print("=" * 60)
    print("Paprica IMAP Sync Tool - Python Edition")
    print("Auto-sync all configured mailboxes")
    print("=" * 60)
    
    # Configuration
    DB_PATH = 'data/mailarchive.db'
    ATTACHMENTS_DIR = 'data/attachments'
    
    # Check if database exists
    if not os.path.exists(DB_PATH):
        print(f"❌ Database not found: {DB_PATH}")
        print("Make sure to run this from the paprica directory")
        sys.exit(1)
    
    print(f"\n📂 Opening database: {DB_PATH}")
    
    # Connect to database to get users
    temp_conn = sqlite3.connect(DB_PATH)
    temp_conn.row_factory = sqlite3.Row
    
    # Get all users
    cursor = temp_conn.execute('SELECT id, username, encryption_key FROM users')
    users = cursor.fetchall()
    temp_conn.close()
    
    if not users:
        print("❌ No users found in database")
        sys.exit(1)
    
    print(f"👤 Found {len(users)} user(s)")
    
    # For each user, we need to get their encryption key
    # Since we can't decrypt without the password, we'll need to ask for it
    # OR use a stored key if available
    
    # For now, ask once per user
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
        encryption_key = base64.b64decode(auth_row['encryption_key'])
        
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
