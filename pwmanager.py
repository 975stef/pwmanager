import os
import sqlite3
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DB_FILE = "pwmanager.db"
ITERATIONS = 200000


def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            website TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            password BLOB NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value BLOB NOT NULL
        )
    """)
    conn.commit()
    return conn


def get_salt(conn):
    c = conn.cursor()
    c.execute("SELECT value FROM meta WHERE key = 'salt'")
    row = c.fetchone()
    if row is not None:
        return row[0]
    salt = os.urandom(16)
    c.execute("INSERT INTO meta (key, value) VALUES ('salt', ?)", (salt,))
    conn.commit()
    return salt


def derive_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(master_password.encode())


def encrypt(key, plaintext):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
    return nonce + ciphertext


def decrypt(key, blob):
    aesgcm = AESGCM(key)
    nonce = blob[:12]
    ciphertext = blob[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode()


if __name__ == "__main__":
    conn = init_db()
    salt = get_salt(conn)
    key = derive_key("parolamea", salt)

    blob = encrypt(key, "Pass123")
    c = conn.cursor()
    c.execute(
        "INSERT OR REPLACE INTO entries VALUES (?, ?, ?, ?, ?)",
        ("gmail.com", "stefan", blob, "2026-12-12", "2026-12-12"),
    )
    conn.commit()

    c.execute("SELECT username, password FROM entries WHERE website = 'gmail.com'")
    user, stored = c.fetchone()
    print("in baza de date:", stored.hex())
    print("decriptat      :", user, decrypt(key, stored))
