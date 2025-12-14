from flask import Flask
from flask_cors import CORS
from src.routes import bp as api_routes
from src.config import Config
from src.utils.client_key_store import load_from_disk

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    CORS(app)
    load_from_disk()
    app.register_blueprint(api_routes, url_prefix="/")
    return app

if __name__ == "__main__":
    app = create_app()
    from src.crypto.rsa import generate_keys
    generate_keys(app.config.get("RSA_KEY_SIZE", 2048))
    app.run(debug=app.config.get("DEBUG", True), host="0.0.0.0", port=5000)
