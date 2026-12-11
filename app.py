from flask import Flask, request, jsonify
import re

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; frame-ancestors 'none'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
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
        return jsonify({
            "error": "Invalid input"
        }), 400

    return jsonify({
        "query": query,
        "status": "accepted"
    })


@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(500)
def internal_error(error):
    return jsonify({"error": "Internal server error"}), 500
