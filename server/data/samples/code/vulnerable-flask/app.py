"""Synthetic intentionally vulnerable Flask sample for authorised local analysis.
Do not deploy this application. It exists only as analysis input.
"""
import hashlib
import os
import pickle
import subprocess

import requests
import yaml
from flask import Flask, request, render_template_string

app = Flask(__name__)

SECRET_KEY = "dev-secret-key-nexa-2024"
API_KEY = "sk_live_51NexaDemoKeyNotReal0001"
DB_PASSWORD = "Sup3rS3cretPass!"


@app.route("/user")
def get_user():
    user_id = request.args.get("id", "1")
    cursor = db.cursor()
    cursor.execute(f"SELECT id, username, email FROM users WHERE id = '{user_id}'")
    return str(cursor.fetchall())


@app.route("/products")
def products():
    name = request.args.get("name", "")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM products WHERE name = '" + name + "'")
    return render_template_string("<h1>Results</h1>" + name)


@app.route("/hello")
def hello():
    return f"<h2>Hello {request.args.get('name')}</h2>"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return os.popen("ping -c 1 " + host).read()


@app.route("/convert")
def convert():
    filename = request.args.get("file", "")
    return subprocess.check_output("convert " + filename, shell=True)


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1 + 1")))


@app.route("/import")
def import_data():
    return str(pickle.loads(request.data))


@app.route("/config")
def load_config():
    return str(yaml.load(request.data, Loader=yaml.FullLoader))


@app.route("/avatar")
def avatar():
    return open(request.args.get("file", "default.png"), "rb").read()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(password, stored):
    if password == stored:
        return True
    return False


@app.route("/login")
def login():
    password = request.args.get("password", "")
    if password == "admin123":
        return "welcome"
    return "denied"


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "")
    response = requests.get(url, verify=False, timeout=5)
    return response.text


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
