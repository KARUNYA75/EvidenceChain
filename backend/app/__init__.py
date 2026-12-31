from __future__ import annotations

from flask import Flask, jsonify
from flask_cors import CORS
from werkzeug.exceptions import RequestEntityTooLarge

from .config import Config
from .db import register_db


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    dirs = Config.ensure_dirs(app.config.get("DATA_DIR"))
    app.config["DATA_DIR"] = dirs["data"]
    app.config["UPLOADS_DIR"] = dirs["uploads"]
    app.config["TIMESTAMPS_DIR"] = dirs["timestamps"]
    app.config["KEYS_DIR"] = dirs["keys"]
    app.config["DB_PATH"] = app.config.get("DB_PATH") if test_config and "DB_PATH" in test_config else dirs["db"]

    CORS(
        app,
        resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}},
        expose_headers=["Content-Disposition", "X-Bundle-SHA256", "X-Report-ID"],
    )

    register_db(app)

    from .routes.dashboard import bp as dashboard_bp
    from .routes.evidence import bp as evidence_bp
    from .routes.exports import bp as exports_bp
    from .routes.keys import bp as keys_bp
    from .routes.tampering import bp as tampering_bp
    from .routes.verifier import bp as verifier_bp

    app.register_blueprint(dashboard_bp, url_prefix="/api")
    app.register_blueprint(evidence_bp, url_prefix="/api")
    app.register_blueprint(keys_bp, url_prefix="/api")
    app.register_blueprint(tampering_bp, url_prefix="/api")
    app.register_blueprint(verifier_bp, url_prefix="/api")
    app.register_blueprint(exports_bp, url_prefix="/api")

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err):
        limit_mb = app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024)
        return (
            jsonify({"error": f"Uploaded file exceeds the {limit_mb:.0f} MB server limit."}),
            413,
        )

    @app.errorhandler(404)
    def handle_not_found(_err):
        return jsonify({"error": "Endpoint or resource not found."}), 404

    @app.errorhandler(500)
    def handle_server_error(err):
        return jsonify({"error": f"Internal server error: {err}"}), 500

    return app
