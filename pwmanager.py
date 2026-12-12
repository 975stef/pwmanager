import os
import sys
import sqlite3
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

DB_FILE = "pwmanager.db"
ITERATIONS = 200000
CANARY_TEXT = "pwmanager-canary"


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
    return kdf.derive(master_password.encode("utf-8"))


def encrypt(key, plaintext):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return nonce + ciphertext


def decrypt(key, blob):
    aesgcm = AESGCM(key)
    nonce = blob[:12]
    ciphertext = blob[12:]
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def check_master_password(conn, key):
    c = conn.cursor()
    c.execute("SELECT value FROM meta WHERE key = 'canary'")
    row = c.fetchone()
    if row is None:
        c.execute(
            "INSERT INTO meta (key, value) VALUES ('canary', ?)",
            (encrypt(key, CANARY_TEXT),),
        )
        conn.commit()
        return True
    try:
        return decrypt(key, row[0]) == CANARY_TEXT
    except InvalidTag:
        return False


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def cmd_add(conn, key, website, username, password):
    c = conn.cursor()
    blob = encrypt(key, password)
    timestamp = now()
    c.execute("SELECT created_at FROM entries WHERE website = ?", (website,))
    row = c.fetchone()
    if row is None:
        c.execute(
            "INSERT INTO entries VALUES (?, ?, ?, ?, ?)",
            (website, username, blob, timestamp, timestamp),
        )
        print("Adaugat:", website)
    else:
        c.execute(
            "UPDATE entries SET username = ?, password = ?, updated_at = ? WHERE website = ?",
            (username, blob, timestamp, website),
        )
        print("Actualizat:", website)
    conn.commit()


def cmd_get(conn, key, website):
    c = conn.cursor()
    c.execute("SELECT username, password FROM entries WHERE website = ?", (website,))
    row = c.fetchone()
    if row is None:
        print("Nu exista nicio intrare pentru", website)
        return
    username, blob = row
    print(username, decrypt(key, blob))


def cmd_remove(conn, website):
    c = conn.cursor()
    c.execute("DELETE FROM entries WHERE website = ?", (website,))
    conn.commit()
    if c.rowcount == 0:
        print("Nu exista nicio intrare pentru", website)
    else:
        print("Sters:", website)


def cmd_list(conn):
    c = conn.cursor()
    c.execute("SELECT website, username FROM entries ORDER BY website")
    rows = c.fetchall()
    if not rows:
        print("Vaultul este gol.")
        return
    for website, username in rows:
        print(website, username)


def main():
    args = sys.argv[1:]
    if len(args) < 2:
        print("Utilizare: python3 pwmanager.py <master_password> -add|-get|-remove|-list [...]")
        return

    master_password = args[0]
    command = args[1]
    rest = args[2:]

    conn = init_db()
    salt = get_salt(conn)
    key = derive_key(master_password, salt)

    if not check_master_password(conn, key):
        print("Master password incorect. Operatiunea a fost oprita.")
        return

    if command == "-add" and len(rest) == 3:
        cmd_add(conn, key, rest[0], rest[1], rest[2])
    elif command == "-get" and len(rest) == 1:
        cmd_get(conn, key, rest[0])
    elif command == "-remove" and len(rest) == 1:
        cmd_remove(conn, rest[0])
    elif command == "-list" and len(rest) == 0:
        cmd_list(conn)
    else:
        print("Comanda invalida.")


if __name__ == "__main__":
    main()

