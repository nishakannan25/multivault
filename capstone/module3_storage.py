import sqlite3

class VaultStorageModule:
    """
    Module 3: Secure Vault Storage
    Handles the database interactions for storing and retrieving ciphertext and key shares.
    """
    
    def __init__(self, db_path="capstone_vault.db"):
        self.db_path = db_path
        self.init_db()
        
    def init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            c.execute('''
                CREATE TABLE IF NOT EXISTS credentials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    website TEXT NOT NULL,
                    username TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    mac BLOB NOT NULL,
                    salt BLOB NOT NULL
                )
            ''')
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
            
    def store_encrypted_credential(self, website, username, nonce, ciphertext, mac, salt, shares):
        with sqlite3.connect(self.db_path) as conn:
            c = conn.cursor()
            c.execute('''
                INSERT INTO credentials (website, username, nonce, ciphertext, mac, salt)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (website, username, nonce, ciphertext, mac, salt))
            
            cred_id = c.lastrowid
            locations = ["AWS_Storage", "Azure_Vault", "Local_Secure_Enclave"]
            for i, (idx, share_data) in enumerate(shares):
                c.execute('''
                    INSERT INTO shares (cred_id, share_idx, share_data, location)
                    VALUES (?, ?, ?, ?)
                ''', (cred_id, idx, share_data, locations[i % len(locations)]))
            conn.commit()
            return cred_id

    def get_credential_record(self, fetch_id):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT * FROM credentials WHERE id = ?', (fetch_id,))
            record = c.fetchone()
            return dict(record) if record else None
            
    def get_shares_for_credential(self, cred_id, limit=2):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT share_idx, share_data FROM shares WHERE cred_id = ? LIMIT ?', (cred_id, limit))
            rows = c.fetchall()
            return [(row['share_idx'], row['share_data']) for row in rows]
            
    def get_all_credentials_metadata(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            c = conn.cursor()
            c.execute('SELECT id, website, username FROM credentials')
            return [dict(row) for row in c.fetchall()]
