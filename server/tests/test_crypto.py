# tests/test_crypto.py
import os
import base64
import json
import unittest
from src.app import create_app
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

class CryptoApiTestCase(unittest.TestCase):

    def setUp(self):
        self.app = create_app()
        self.client = self.app.test_client()

    def test_get_pubkey(self):
        resp = self.client.get("/pubkey")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("public_key", data)
        self.assertTrue(data["public_key"].strip().startswith("-----BEGIN"))

    def test_register_and_login_roundtrip(self):
        key = RSA.generate(2048)
        client_pub_pem = key.publickey().export_key().decode("utf-8")
        client_priv = key 

        client_id = "test-client-1"
        resp = self.client.post("/register_pubkey", json={
            "clientId": client_id,
            "publicKey": client_pub_pem
        })
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get("/pubkey")
        server_pub_pem = resp.get_json()["public_key"]
        server_pub = RSA.import_key(server_pub_pem)

        message = "admin:12345"
        cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
        ciphertext = cipher.encrypt(message.encode("utf-8"))
        ciphertext_b64 = base64.b64encode(ciphertext).decode("utf-8")

        resp = self.client.post("/login", json={
            "clientId": client_id,
            "data": ciphertext_b64
        })
        self.assertEqual(resp.status_code, 200)
        resp_data = resp.get_json()
        self.assertIn("data", resp_data)

        server_response_b64 = resp_data["data"]
        cipher2 = PKCS1_OAEP.new(client_priv, hashAlgo=SHA256)
        decrypted = cipher2.decrypt(base64.b64decode(server_response_b64)).decode("utf-8")
        self.assertEqual(decrypted, "OK")

