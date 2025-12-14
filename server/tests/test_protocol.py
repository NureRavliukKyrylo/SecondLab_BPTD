import time
import pytest
import base64
import requests
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

BASE_URL = "http://127.0.0.1:5000"


def get_server_pub():
    r = requests.get(f"{BASE_URL}/pubkey")
    return RSA.import_key(r.json()["public_key"])


def register(client_id, pubkey):
    return requests.post(
        f"{BASE_URL}/register_pubkey",
        json={"clientId": client_id, "publicKey": pubkey},
    )


def login(client_id, payload):
    return requests.post(
        f"{BASE_URL}/login",
        json={"clientId": client_id, "data": payload},
    )


def test_double_registration():
    key = RSA.generate(2048)
    pub = key.publickey().export_key().decode()

    r1 = register("dup-client", pub)
    r2 = register("dup-client", pub)

    assert r1.status_code == 200
    assert r2.status_code == 200


def test_wrong_server_key():
    fake_server = RSA.generate(2048)
    cipher = PKCS1_OAEP.new(fake_server.publickey(), hashAlgo=SHA256)
    payload = base64.b64encode(cipher.encrypt(b"admin:12345")).decode()

    r = login("test-client", payload)
    assert r.status_code == 400


def test_tampered_ciphertext():
    server_pub = get_server_pub()
    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
    ct = bytearray(cipher.encrypt(b"admin:12345"))
    ct[5] ^= 0xFF
    payload = base64.b64encode(ct).decode()

    r = login("test-client", payload)
    assert r.status_code == 400


def test_invalid_plaintext_format():
    server_pub = get_server_pub()
    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
    payload = base64.b64encode(cipher.encrypt(b"admin12345")).decode()

    r = login("test-client", payload)
    assert r.status_code == 400


def test_encrypted_response_only():
    server_pub = get_server_pub()
    client = RSA.generate(2048)
    register("enc-test", client.publickey().export_key().decode())

    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
    payload = base64.b64encode(cipher.encrypt(b"admin:12345")).decode()

    r = login("enc-test", payload)
    data = r.json()["data"]

    assert isinstance(data, str)
    assert "OK" not in data
    assert "ERROR" not in data


def test_multiple_logins_stability():
    server_pub = get_server_pub()
    client = RSA.generate(2048)
    register("stable-client", client.publickey().export_key().decode())

    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)

    for _ in range(3):
        payload = base64.b64encode(cipher.encrypt(b"admin:12345")).decode()
        r = login("stable-client", payload)
        assert r.status_code == 200


def test_response_time():
    server_pub = get_server_pub()
    client = RSA.generate(2048)
    register("timing-client", client.publickey().export_key().decode())

    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
    payload = base64.b64encode(cipher.encrypt(b"admin:12345")).decode()

    start = time.time()
    r = login("timing-client", payload)
    duration = time.time() - start

    assert r.status_code == 200
    assert duration < 1.0
