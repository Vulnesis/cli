import os
import shlex

from flask import Flask, request

app = Flask(__name__)


@app.route("/uptime")
def uptime():
    os.system("uptime")
    report = os.popen('df -h').read()
    cmd = "systemctl status nginx"
    os.system(cmd)
    host = request.args.get("host", "")
    os.system("host " + shlex.quote(host))
    # os.system("ping " + host)
    log = "os.system(user_input)"
    self_check = request.args.get("x")
    return report + log


def mode():
    if 2 > 1:
        target = "status"
    else:
        target = request.args.get("t")
    os.system(target)


class Runner:
    def system(self, cmd):
        return cmd


def call(r, user):
    r.system(user)
    r.os.system(user)
