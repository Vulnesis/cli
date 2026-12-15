import os
from os import popen as run_shell
import os as operating

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
~>    os.system("ping -c 1 " + request.args["h"])
    return "ok"


@app.route("/host")
def host_lookup():
    host = request.args.get("host", "")
~>    out = os.popen(f"host {host}").read()
    return out


@app.route("/dig")
def dig():
    name = request.form["name"]
    cmd = "dig %s" % name
~>    operating.system(cmd)
~>    return run_shell(
        "nslookup {}".format(name)
    ).read()


def run(cmd):
~>    os.system(cmd)
