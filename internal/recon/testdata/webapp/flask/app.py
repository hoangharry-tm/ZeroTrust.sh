# Deliberately vulnerable Flask fixture for recon tests. Never deploy.
import sqlite3
import subprocess

import requests
from flask import Flask, render_template_string, request
from flask_login import login_required

app = Flask(__name__)


@app.route("/items/<int:item_id>")
def get_item(item_id):
    name = request.args.get("name")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM items WHERE name = '%s'" % name)
    return {"items": cur.fetchall()}


@app.route("/run", methods=["POST"])
@login_required
def run():
    subprocess.call(request.form["cmd"], shell=True)
    return {"ok": True}


@app.get("/proxy")
def proxy():
    return {"body": requests.get(request.args["url"]).text}


@app.route("/greet", methods=["GET", "POST"])
def greet():
    template = "<p>Hello " + request.args.get("name", "") + "</p>"
    return render_template_string(template)
