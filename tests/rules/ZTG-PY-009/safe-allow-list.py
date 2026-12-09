import os
from flask import Flask, abort, request, send_file

app = Flask(__name__)
ALLOWED_FILES = {"terms.txt", "privacy.txt"}


@app.get("/docs")
def docs():
    name = request.args["name"]
    if name not in ALLOWED_FILES:
        abort(404)
    return send_file(os.path.join("files", name))
