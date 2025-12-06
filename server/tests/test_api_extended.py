import base64
import json
import os
import unittest

from src.app import create_app
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

class ExtendedCryptoTests(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

        self.client_key = RSA.generate(2048)
        self.client_pub_pem = self.client_key.publickey().export_key().decode()
        self.client_id = "client-x"

        self.client.post("/register_pubkey", json={
            "clientId": self.client_id,
            "publicKey": self.client_pub_pem
        })

        resp = self.client.get("/pubkey")
        self.server_pub = RSA.import_key(resp.get_json()["public_key"])

    # PUBLIC KEY ENDPOINT TESTS

    def test_pubkey_valid_format(self):
        resp = self.client.get("/pubkey")
        self.assertIn("BEGIN PUBLIC KEY", resp.get_json()["public_key"])

    # REGISTER PUBKEY ERROR CASES

    def test_register_missing_fields(self):
        resp = self.client.post("/register_pubkey", json={})
        self.assertEqual(resp.status_code, 400)

    def test_register_invalid_pem(self):
        resp = self.client.post("/register_pubkey", json={
            "clientId": "bad",
            "publicKey": "NOT_A_PEM"
        })
        self.assertEqual(resp.status_code, 400)

    # LOGIN ERROR CASES

    def test_login_unregistered_client(self):
        encrypted = base64.b64encode(b"aaa").decode()
        resp = self.client.post("/login", json={
            "clientId": "ghost",
            "data": encrypted
        })
        self.assertEqual(resp.status_code, 400)

    def test_login_invalid_base64(self):
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": "!!!!NOT BASE64!!!!"
        })
        self.assertEqual(resp.status_code, 400)

    def test_login_wrong_cipher(self):
        # encrypt using WRONG key (new random RSA)
        wrong_key = RSA.generate(2048)
        cipher = PKCS1_OAEP.new(wrong_key.publickey(), hashAlgo=SHA256)
        broken = cipher.encrypt(b"admin:12345")
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": base64.b64encode(broken).decode()
        })
        self.assertEqual(resp.status_code, 400)

    def test_login_wrong_plaintext_format(self):
        # encrypt plaintext WITHOUT colon "login:pass"
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        ct = cipher.encrypt("notformatted".encode())
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": base64.b64encode(ct).decode()
        })
        self.assertEqual(resp.status_code, 400)

    def test_login_invalid_password(self):
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        ct = cipher.encrypt("admin:WRONG".encode())
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": base64.b64encode(ct).decode()
        })

        resp_data = resp.get_json()["data"]
        cipher2 = PKCS1_OAEP.new(self.client_key, hashAlgo=SHA256)
        plain = cipher2.decrypt(base64.b64decode(resp_data)).decode()
        self.assertEqual(plain, "ERROR")

    # TAMPERING + ATTACK SIMULATIONS

    def test_tampered_ciphertext(self):
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        ct = bytearray(cipher.encrypt(b"admin:12345"))
        ct[10] ^= 0x01  # flip a random bit
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": base64.b64encode(ct).decode()
        })
        self.assertEqual(resp.status_code, 400)

    def test_replay_attack(self):
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        ct = cipher.encrypt(b"admin:12345")
        ct_b64 = base64.b64encode(ct).decode()

        r1 = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": ct_b64
        })
        r2 = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": ct_b64
        })

        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)

    # WEIRD PAYLOADS

    def test_unicode_login(self):
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        ct = cipher.encrypt("користувач:пароль".encode())
        resp = self.client.post("/login", json={
            "clientId": self.client_id,
            "data": base64.b64encode(ct).decode()
        })
        ciphertext_resp = resp.get_json()["data"]
        cipher2 = PKCS1_OAEP.new(self.client_key, hashAlgo=SHA256)
        plain = cipher2.decrypt(base64.b64decode(ciphertext_resp)).decode()
        self.assertEqual(plain, "ERROR")

    def test_big_payload_rejected(self):
        cipher = PKCS1_OAEP.new(self.server_pub, hashAlgo=SHA256)
        too_big = "A" * 500     # OAEP RSA 2048 allows ~190 bytes
        with self.assertRaises(ValueError):
            cipher.encrypt(too_big.encode())

