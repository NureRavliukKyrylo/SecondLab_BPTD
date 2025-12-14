import json
import os
from Crypto.PublicKey import RSA

STORE_PATH = os.path.join(os.path.dirname(__file__), "client_keys.json")
_client_keys = {}


class ClientNotRegisteredError(Exception):
    pass


class InvalidClientPublicKeyError(Exception):
    pass


def register_client_key(client_id: str, pubkey_pem: str, persist: bool = False) -> None:
    if not client_id or not isinstance(client_id, str):
        raise ValueError("client_id_required")

    if not pubkey_pem or not isinstance(pubkey_pem, str):
        raise InvalidClientPublicKeyError("public_key_required")

    if "BEGIN PUBLIC KEY" not in pubkey_pem or "END PUBLIC KEY" not in pubkey_pem:
        raise InvalidClientPublicKeyError("public_key_not_pem")

    try:
        key = RSA.import_key(pubkey_pem.encode("utf-8"))
    except Exception:
        raise InvalidClientPublicKeyError("public_key_import_failed")

    if key.has_private():
        raise InvalidClientPublicKeyError("private_key_not_allowed")

    _client_keys[client_id] = pubkey_pem

    if persist:
        _persist()


def get_client_key(client_id: str) -> str:
    if not client_id or not isinstance(client_id, str):
        raise ValueError("client_id_required")

    key = _client_keys.get(client_id)
    if not key:
        raise ClientNotRegisteredError("client_not_registered")
    return key


def load_from_disk() -> None:
    if os.path.exists(STORE_PATH):
        with open(STORE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                _client_keys.update({str(k): str(v) for k, v in data.items()})


def _persist() -> None:
    with open(STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(_client_keys, f, indent=2)
