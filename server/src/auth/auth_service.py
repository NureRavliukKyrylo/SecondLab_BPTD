# src/auth/auth_service.py
users = {
    "admin": "12345",
    "test": "testpass"
}

def check_credentials(login: str, password: str) -> bool:
    return users.get(login) == password
