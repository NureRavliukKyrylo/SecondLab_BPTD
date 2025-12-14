from flask import Blueprint, request, jsonify
from ..crypto.rsa import generate_keys, get_public_pem, decrypt_base64, encrypt_base64_for_client
from ..utils.client_key_store import (
    register_client_key,
    get_client_key,
    ClientNotRegisteredError,
    InvalidClientPublicKeyError,
)
from ..auth import auth_service

bp = Blueprint("api_routes", __name__)

generate_keys()


@bp.route("/pubkey", methods=["GET"])
def get_pubkey():
    pub_pem = get_public_pem()
    return jsonify({"public_key": pub_pem}), 200


@bp.route("/register_pubkey", methods=["POST"])
def register_pubkey():
    data = request.get_json(force=True)
    client_id = data.get("clientId")
    public_key = data.get("publicKey")

    try:
        register_client_key(client_id, public_key)
    except InvalidClientPublicKeyError:
        return jsonify({"error": "publicKey invalid"}), 400
    except ValueError:
        return jsonify({"error": "clientId and publicKey required"}), 400

    print(f"[INFO] Registered public key for clientId={client_id}")
    return jsonify({"message": "Public key registered successfully."}), 200


@bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)
    client_id = data.get("clientId")
    encrypted_b64 = data.get("data")

    if not client_id or not encrypted_b64:
        return jsonify({"error": "clientId and data required"}), 400

    try:
        client_pub = get_client_key(client_id)
    except ClientNotRegisteredError:
        return jsonify({"error": "client public key not registered"}), 400

    try:
        plaintext = decrypt_base64(encrypted_b64)
    except Exception:
        return jsonify({"error": "decryption_failed"}), 400

    if ":" not in plaintext:
        return jsonify({"error": "invalid_payload_format"}), 400

    login_name, password = plaintext.split(":", 1)
    ok = auth_service.check_credentials(login_name, password)
    response_text = "OK" if ok else "ERROR"

    try:
        encrypted_response = encrypt_base64_for_client(response_text, client_pub)
    except Exception:
        return jsonify({"data": "ERROR"}), 200

    print(f"[INFO] login attempt clientId={client_id} user={login_name} result={response_text}")
    return jsonify({"data": encrypted_response}), 200
