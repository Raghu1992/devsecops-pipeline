import os
from flask import Flask, jsonify

app = Flask(__name__)

VERSION = os.environ.get("APP_VERSION", "1.0.0")


@app.route("/")
def index():
    return jsonify({"message": "DevSecOps Pipeline Demo", "version": VERSION})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": VERSION})


if __name__ == "__main__":
    # gunicorn is used in production (see Dockerfile CMD)
    app.run(host="0.0.0.0", port=8080)
