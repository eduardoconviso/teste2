# TEST FIXTURE — intentionally vulnerable code for AST PR-scan testing only.

import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # command injection: unsanitized user input into shell
    os.system("ping -c 1 " + host)
    return "ok"


@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    # SQL injection: string-formatted query
    query = "SELECT * FROM users WHERE id = '%s'" % uid
    return str(conn.execute(query).fetchall())


if __name__ == "__main__":
    app.run(debug=True)
