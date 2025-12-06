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
    """Decrypt base64 ciphertext using server private key and OAEP+SHA256.
    Returns decoded plaintext string.
    """
    private_key = load_private_key()
    cipher = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    ciphertext = base64.b64decode(encrypted_b64)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext.decode("utf-8")


def encrypt_base64_for_client(message: str, client_pubkey_pem: str) -> str:
    """Encrypt message (utf-8) with client's public key (PEM) and return base64 string."""
    if isinstance(client_pubkey_pem, bytes):
        client_key = RSA.import_key(client_pubkey_pem)
    else: client_key = RSA.import_key(client_pubkey_pem.encode("utf-8"))

    cipher = PKCS1_OAEP.new(client_key, hashAlgo=SHA256)
    ciphertext = cipher.encrypt(message.encode("utf-8"))
    return base64.b64encode(ciphertext).decode("utf-8")
