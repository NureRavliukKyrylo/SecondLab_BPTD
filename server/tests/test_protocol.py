import base64
import pytest
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from src.app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def generate_client_keys():
    key = RSA.generate(2048)
    return (
        key,
        key.publickey().export_key().decode()
    )


def encrypt_for_server(server_pub, text):
    cipher = PKCS1_OAEP.new(server_pub, hashAlgo=SHA256)
    return base64.b64encode(cipher.encrypt(text.encode())).decode()


def decrypt_from_server(client_priv, data):
    cipher = PKCS1_OAEP.new(client_priv, hashAlgo=SHA256)
    return cipher.decrypt(base64.b64decode(data)).decode()


def get_server_public_key(client):
    resp = client.get("/pubkey")
    assert resp.status_code == 200
    return RSA.import_key(resp.get_json()["public_key"])


def test_handshake_pubkey(client):
    resp = client.get("/pubkey")
    assert resp.status_code == 200
    assert "BEGIN PUBLIC KEY" in resp.get_json()["public_key"]


def test_login_success(client):
    client_priv, client_pub = generate_client_keys()
    server_pub = get_server_public_key(client)

    payload = {
        "email": encrypt_for_server(server_pub, "admin"),
        "password": encrypt_for_server(server_pub, "12345"),
        "clientPublicKey": client_pub
    }

    resp = client.post("/login", json=payload)
    assert resp.status_code == 200

    decrypted = decrypt_from_server(client_priv, resp.get_json()["encrypted"])
    assert decrypted == "OK"


def test_login_wrong_password(client):
    client_priv, client_pub = generate_client_keys()
    server_pub = get_server_public_key(client)

    payload = {
        "email": encrypt_for_server(server_pub, "admin"),
        "password": encrypt_for_server(server_pub, "wrong"),
        "clientPublicKey": client_pub
    }

    resp = client.post("/login", json=payload)
    decrypted = decrypt_from_server(client_priv, resp.get_json()["encrypted"])
    assert decrypted == "ERROR"


def test_login_missing_fields(client):
    resp = client.post("/login", json={})
    assert resp.status_code == 400


def test_login_invalid_public_key(client):
    server_pub = get_server_public_key(client)

    payload = {
        "email": encrypt_for_server(server_pub, "admin"),
        "password": encrypt_for_server(server_pub, "12345"),
        "clientPublicKey": "INVALID_KEY"
    }

    resp = client.post("/login", json=payload)
    assert resp.status_code == 400


def test_login_invalid_ciphertext(client):
    client_priv, client_pub = generate_client_keys()

    payload = {
        "email": "NOT_BASE64",
        "password": "NOT_BASE64",
        "clientPublicKey": client_pub
    }

    resp = client.post("/login", json=payload)
    assert resp.status_code == 400


def test_login_tampered_cipher(client):
    client_priv, client_pub = generate_client_keys()
    server_pub = get_server_public_key(client)

    ct = encrypt_for_server(server_pub, "admin")
    tampered = ct[:-4] + "AAAA"

    payload = {
        "email": tampered,
        "password": encrypt_for_server(server_pub, "12345"),
        "clientPublicKey": client_pub
    }

    resp = client.post("/login", json=payload)
    assert resp.status_code == 400


def test_replay_attack(client):
    client_priv, client_pub = generate_client_keys()
    server_pub = get_server_public_key(client)

    payload = {
        "email": encrypt_for_server(server_pub, "admin"),
        "password": encrypt_for_server(server_pub, "12345"),
        "clientPublicKey": client_pub
    }

    r1 = client.post("/login", json=payload)
    r2 = client.post("/login", json=payload)

    assert r1.status_code == 200
    assert r2.status_code == 200


def test_unicode_credentials(client):
    client_priv, client_pub = generate_client_keys()
    server_pub = get_server_public_key(client)

    payload = {
        "email": encrypt_for_server(server_pub, "користувач"),
        "password": encrypt_for_server(server_pub, "пароль"),
        "clientPublicKey": client_pub
    }

    resp = client.post("/login", json=payload)
    decrypted = decrypt_from_server(client_priv, resp.get_json()["encrypted"])
    assert decrypted == "ERROR"
