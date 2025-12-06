# src/routes/__init__.py
from flask import Blueprint, request, jsonify
from ..crypto.rsa import generate_keys, get_public_pem, decrypt_base64, encrypt_base64_for_client
from ..utils import client_keys
from ..auth import auth_service

bp = Blueprint("api_routes", __name__)

generate_keys()


@bp.route("/pubkey", methods=["GET"])
def get_pubkey():
    """Return server public key (PEM) so clients can encrypt requests."""
    pub_pem = get_public_pem()
    return jsonify({"public_key": pub_pem}), 200


@bp.route("/register_pubkey", methods=["POST"])
def register_pubkey():
    """
    Expects JSON:
    {
      "clientId": "client1",
      "publicKey": "BEGIN PUBLIC KEY"
    }
    """
    data = request.get_json(force=True)
    client_id = data.get("clientId")
    public_key = data.get("publicKey")

    if not client_id or not public_key:
        return jsonify({"error": "clientId and publicKey required"}), 400

    if "BEGIN PUBLIC KEY" not in public_key:
        return jsonify({"error": "publicKey must be PEM formatted"}), 400

    client_keys.store_key(client_id, public_key)
    print(f"[INFO] Registered public key for clientId={client_id}")
    return jsonify({"message": "Public key registered successfully."}), 200


@bp.route("/login", methods=["POST"])
def login():
    """
    Expects JSON:
    {
      "clientId": "client1",
      "data": "<base64_ciphertext_encrypted_with_server_pubkey>"
    }
    After decrypt: expected payload format: "login:password"
    """
    data = request.get_json(force=True)
    client_id = data.get("clientId")
    encrypted_b64 = data.get("data")

    if not client_id or not encrypted_b64:
        return jsonify({"error": "clientId and data required"}), 400

    client_pub = client_keys.get_key(client_id)
    if not client_pub:
        return jsonify({"error": "client public key not registered"}), 400

    try:
        plaintext = decrypt_base64(encrypted_b64)
    except Exception as e:
        print("[ERROR] Failed to decrypt incoming data:", e)
        return jsonify({"error": "decryption_failed"}), 400

    # parse login/password
    if ":" in plaintext:
        login_name, password = plaintext.split(":", 1)
    else:
        return jsonify({"error": "invalid_payload_format"}), 400

    ok = auth_service.check_credentials(login_name, password)
    response_text = "OK" if ok else "ERROR"

    try:
        encrypted_response = encrypt_base64_for_client(response_text, client_pub)
    except Exception as e:
        print("[ERROR] Failed to encrypt response for client:", e)
        return jsonify({"data": base64.b64encode(b"ERROR").decode()}), 200

    print(f"[INFO] login attempt clientId={client_id} user={login_name} result={response_text}")
    return jsonify({"data": encrypted_response}), 200
