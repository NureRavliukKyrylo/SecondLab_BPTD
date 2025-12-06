# src/config.py
from dotenv import load_dotenv
import os

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'default_secret_key')
    DEBUG = os.getenv('DEBUG', 'True') == 'True'
    TESTING = os.getenv('TESTING', 'False') == 'True'
    RSA_KEY_SIZE = int(os.getenv('RSA_KEY_SIZE', '2048'))
    KEYS_DIR = os.getenv('KEYS_DIR', 'src/crypto/keys/')
