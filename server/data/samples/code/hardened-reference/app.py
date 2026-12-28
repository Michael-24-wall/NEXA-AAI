"""Hardened reference sample (synthetic) used to show expected clean patterns.
Not a production application; demonstrates defensive coding practices.
"""
import os
import re
import subprocess
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, request
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

ALLOWED_FETCH_HOSTS = {"api.example.com"}
HOSTNAME_RE = re.compile(r"^[a-z0-9.-]+$", re.IGNORECASE)


def get_user(user_id):
    cursor = db.cursor()
    cursor.execute("SELECT id, username FROM users WHERE id = ?", (user_id,))
    return cursor.fetchone()


def load_settings(raw):
    return yaml.safe_load(raw)


def run_dig(host):
    if not HOSTNAME_RE.match(host):
        raise ValueError("invalid hostname")
    result = subprocess.run(
        ["dig", "+short", host],
        capture_output=True,
        text=True,
        shell=False,
        timeout=5,
    )
    return result.stdout


def fetch_remote(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_FETCH_HOSTS:
        raise ValueError("destination not allowed")
    return requests.get(url, timeout=5)


def hash_password(password):
    return generate_password_hash(password, method="scrypt")


def verify_password(stored_hash, candidate):
    return check_password_hash(stored_hash, candidate)


@app.route("/run")
def route_run():
    host = request.args.get("host", "")
    if not HOSTNAME_RE.match(host):
        return "invalid host", 400
    return run_dig(host)


@app.route("/settings", methods=["POST"])
def route_settings():
    return str(load_settings(request.data))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
