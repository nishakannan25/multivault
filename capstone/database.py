import sqlite3
import os

class DatabaseManager:
    def __init__(self, db_path="secure_vault.db"):
        self.db_path = db_path
        self._init_db()
        
    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            # Module 3: Users/Auth with expanded fields
            c.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    dob TEXT NOT NULL,
                    email TEXT NOT NULL,
                    mobile TEXT NOT NULL,
                    argon2_hash TEXT NOT NULL,
                    totp_secret TEXT NOT NULL,
                    master_salt BLOB NOT NULL
                )
            ''')
            # Module 1: Messages
            c.execute('''
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    mac BLOB NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            ''')
            # Module 2: Credentials
            c.execute('''
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    website TEXT NOT NULL,
                    login_username TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    mac BLOB NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            ''')
            # Module 2: Credential Shares
            c.execute('''
                CREATE TABLE IF NOT EXISTS shares (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    cred_id INTEGER NOT NULL,
                    share_idx INTEGER NOT NULL,
                    share_data BLOB NOT NULL,
                    location TEXT NOT NULL,
                    FOREIGN KEY(cred_id) REFERENCES credentials(id)
                )
            ''')
            conn.commit()

    # --- User Operations ---
    def create_user(self, username, dob, email, mobile, argon2_hash, totp_secret, master_salt):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            try:
                c.execute(
                    'INSERT INTO users (username, dob, email, mobile, argon2_hash, totp_secret, master_salt) VALUES (?, ?, ?, ?, ?, ?, ?)',
                    (username, dob, email, mobile, argon2_hash, totp_secret, master_salt)
                )
                conn.commit()
                return c.lastrowid
            except sqlite3.IntegrityError:
                return None

    def get_user_by_login(self, username, dob):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT * FROM users WHERE username = ? AND dob = ?', (username, dob))
            row = c.fetchone()
            return dict(row) if row else None

    # --- Message Operations (Module 1) ---
    def store_message(self, user_id, title, nonce, ciphertext, mac):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            c.execute(
                'INSERT INTO messages (user_id, title, nonce, ciphertext, mac) VALUES (?, ?, ?, ?, ?)',
                (user_id, title, nonce, ciphertext, mac)
            )
            return c.lastrowid

    def get_messages(self, user_id):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT id, title FROM messages WHERE user_id = ?', (user_id,))
            return [dict(row) for row in c.fetchall()]

    def get_message(self, msg_id, user_id):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT * FROM messages WHERE id = ? AND user_id = ?', (msg_id, user_id))
            row = c.fetchone()
            return dict(row) if row else None

    # --- Credential Operations (Module 2) ---
    def store_credential(self, user_id, website, login_username, nonce, ciphertext, mac, shares):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            c.execute(
                'INSERT INTO credentials (user_id, website, login_username, nonce, ciphertext, mac) VALUES (?, ?, ?, ?, ?, ?)',
                (user_id, website, login_username, nonce, ciphertext, mac)
            )
            cred_id = c.lastrowid
            
            locations = ["AWS_Node", "Azure_Node", "Local_Vault"]
            for i, (idx, share_data) in enumerate(shares):
                c.execute(
                    'INSERT INTO shares (cred_id, share_idx, share_data, location) VALUES (?, ?, ?, ?)',
                    (cred_id, idx, share_data, locations[i % len(locations)])
                )
            return cred_id

    def get_credentials(self, user_id):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT id, website, login_username FROM credentials WHERE user_id = ?', (user_id,))
            return [dict(row) for row in c.fetchall()]

    def get_credential(self, cred_id, user_id):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT * FROM credentials WHERE id = ? AND user_id = ?', (cred_id, user_id))
            row = c.fetchone()
            return dict(row) if row else None
            
    def get_shares(self, cred_id, limit=2):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            c.execute('SELECT share_idx, share_data FROM shares WHERE cred_id = ? LIMIT ?', (cred_id, limit))
            return c.fetchall()
