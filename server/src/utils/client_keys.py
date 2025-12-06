# src/utils/client_keys.py

import json
import os
from typing import Optional

STORE_PATH = os.path.join(os.path.dirname(__file__), "client_keys.json")

_client_keys = {}  # dict: client_id -> public_pem (string)

def store_key(client_id: str, public_pem: str, persist: bool = False) -> None:
    _client_keys[client_id] = public_pem
    if persist:
        _persist()

def get_key(client_id: str) -> Optional[str]:
    return _client_keys.get(client_id)

def _persist():
    with open(STORE_PATH, "w", encoding="utf-8") as f:
        json.dump(_client_keys, f, indent=2)

def load_from_disk():
    if os.path.exists(STORE_PATH):
        with open(STORE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            _client_keys.update(data)
