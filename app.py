import os
import re
import hmac
from flask import Flask, request, jsonify

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.config["DEBUG"] = False


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"

    response.headers["Cross-Origin-Resource-Policy"] = (
        "same-origin"
    )

    return response


@app.route("/")
def home():
    return jsonify({
        "project": "Secure Web DevSecOps",
        "status": "running",
        "security": "enabled"
    })


@app.route("/health")
def health():
    return jsonify({"status": "healthy"})


@app.route("/api/search")
def search():
    query = request.args.get("q", "")

    if not re.fullmatch(r"[a-zA-Z0-9 ]{1,100}", query):
        app.logger.warning("Invalid input rejected")

        return jsonify({
            "error": "Invalid input"
        }), 400

    return jsonify({
        "query": query,
        "status": "accepted"
    })


@app.route("/api/protected")
def protected():
    expected = os.environ.get("API_TOKEN", "")
    supplied = request.headers.get("Authorization", "")

    if not expected:
        return jsonify({
            "error": "Service unavailable"
        }), 503

    valid = hmac.compare_digest(
        supplied.encode("utf-8"),
        ("Bearer " + expected).encode("utf-8")
    )

    if not valid:
        app.logger.warning("Unauthorized access rejected")

        response = jsonify({
            "error": "Unauthorized"
        })

        response.headers["WWW-Authenticate"] = "Bearer"
        return response, 401

    return jsonify({
        "status": "authorized",
        "message": "Protected resource accessed"
    })


@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(413)
def too_large(error):
    return jsonify({"error": "Request too large"}), 413


@app.errorhandler(500)
def internal_error(error):
    return jsonify({"error": "Internal server error"}), 500
