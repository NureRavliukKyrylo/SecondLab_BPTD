# src/routes/__init__.py
from flask import Blueprint, request, jsonify
from ..crypto.rsa import generate_keys, get_public_pem, decrypt_base64, encrypt_base64_for_client
from ..utils import client_keys
from ..auth import auth_service

bp = Blueprint("api_routes", __name__)

generate_keys()


@bp.route("/pubkey", methods=["GET"])
def get_pubkey():
    pub_pem = get_public_pem()
    return jsonify({"publicKey": pub_pem}), 200


@bp.route("/login", methods=["POST"])
def login():
    data = request.get_json(force=True)

    encrypted_email = data.get("email")
    encrypted_password = data.get("password")
    client_public_key = data.get("clientPublicKey")

    if not encrypted_email or not encrypted_password or not client_public_key:
        return jsonify({"error": "email, password and clientPublicKey required"}), 400

    if "BEGIN PUBLIC KEY" not in client_public_key:
        return jsonify({"error": "clientPublicKey invalid"}), 400

    try:
        email = decrypt_base64(encrypted_email)
        password = decrypt_base64(encrypted_password)
    except Exception:
        return jsonify({"error": "decryption_failed"}), 400

    ok = auth_service.check_credentials(email, password)
    response_text = "Successful login to the system" if ok else "Either email or password is incorrect"

    try:
        encrypted_response = encrypt_base64_for_client(response_text, client_public_key)
    except Exception:
        return jsonify({"error": "encryption_failed"}), 500

    return jsonify({"encrypted": encrypted_response}), 200
