# src/crypto/rsa.py
import os
import base64
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

BASE_DIR = os.path.dirname(os.path.dirname(__file__))
KEYS_DIR = os.path.join(BASE_DIR, "crypto", "keys")
PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private.pem")
PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public.pem")


def generate_keys(key_size: int = 2048):
    if not os.path.exists(KEYS_DIR):
        os.makedirs(KEYS_DIR)

    if os.path.exists(PRIVATE_KEY_PATH) and os.path.exists(PUBLIC_KEY_PATH):
        print("[INFO] RSA keys already exist.")
        return

    print(f"[INFO] Generating RSA keypair ({key_size} bits)...")
    key = RSA.generate(key_size)
    with open(PRIVATE_KEY_PATH, "wb") as f:
        f.write(key.export_key())
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(key.publickey().export_key())
    print("[INFO] Keys saved to:", KEYS_DIR)


def load_private_key():
    if not os.path.exists(PRIVATE_KEY_PATH):
        raise FileNotFoundError("Private key not found. Call generate_keys() first.")
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return RSA.import_key(f.read())


def load_public_key():
    if not os.path.exists(PUBLIC_KEY_PATH):
        raise FileNotFoundError("Public key not found. Call generate_keys() first.")
    with open(PUBLIC_KEY_PATH, "rb") as f:
        return RSA.import_key(f.read())


def get_public_pem() -> str:
    """Return server public key in PEM (text)."""
    with open(PUBLIC_KEY_PATH, "rb") as f:
        return f.read().decode("utf-8")


def decrypt_base64(encrypted_b64: str) -> str:
    print("=== DECRYPT START ===")

    try:
        print("Encrypted base64 length:", len(encrypted_b64))
        print("Encrypted base64 preview:", encrypted_b64[:60], "...")

        private_key = load_private_key()
        print("Private key loaded")
        print("Private key size (bits):", private_key.size_in_bits())

        cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
        print("OAEP cipher initialized (SHA256)")

        ciphertext = base64.b64decode(encrypted_b64)
        print("Base64 decoded OK")
        print("Ciphertext length (bytes):", len(ciphertext))

        # 🔴 КРИТИЧНА ПЕРЕВІРКА РОЗМІРУ
        expected_len = private_key.size_in_bytes()
        print("Expected ciphertext length:", expected_len)

        if len(ciphertext) != expected_len:
            print("❌ ERROR: Ciphertext length mismatch!")
            print("→ Probably wrong key or broken base64")
            raise ValueError("Invalid ciphertext length")

        plaintext = cipher.decrypt(ciphertext)
        print("✅ RSA decryption OK")
        print("Plaintext bytes:", len(plaintext))

        try:
            decoded = plaintext.decode("utf-8")
            print("UTF-8 decode OK")
            print("PLAINTEXT:", decoded)
            print("=== DECRYPT END ===")
            return decoded
        except UnicodeDecodeError:
            print("❌ ERROR: UTF-8 decode failed")
            raise

    except ValueError as e:
        print("❌ VALUE ERROR:", str(e))
        print("→ Most likely:")
        print("  - wrong RSA key")
        print("  - OAEP hash mismatch (SHA1 vs SHA256)")
        print("  - corrupted ciphertext")
        raise

    except Exception as e:
        print("❌ UNEXPECTED ERROR:", type(e).__name__, str(e))
        raise


def encrypt_base64_for_client(message: str, client_pubkey_pem: str) -> str:
    """Encrypt message (utf-8) with client's public key (PEM) and return base64 string."""
    if isinstance(client_pubkey_pem, bytes):
        client_key = RSA.import_key(client_pubkey_pem)
    else: client_key = RSA.import_key(client_pubkey_pem.encode("utf-8"))

    cipher = PKCS1_OAEP.new(client_key, hashAlgo=SHA256)
    ciphertext = cipher.encrypt(message.encode("utf-8"))
    return base64.b64encode(ciphertext).decode("utf-8")
