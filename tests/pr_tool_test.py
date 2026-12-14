#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Local test of scripts/trinium-pr.py against a stand-in for GitHub's API. No network.

The script is loaded with its API address pointed at a loopback server. Checked: open asks
the owner for a review and prints the approval link; merge is refused without an approval
of the latest commit and when the approval is for an older commit; an approved head is
merged pinned to that commit; a decision on a second page of reviews counts; a redirect is
not followed, so the token goes nowhere else; a route on another host is refused before any
request is made.
"""

import contextlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import threading
import urllib.parse

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "lab-token-not-real"
STATE = {"head": "a" * 40, "reviews": [], "merged": None, "seen_elsewhere": [], "requested": None}


class Elsewhere(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        STATE["seen_elsewhere"].append(self.headers.get("Authorization"))
        self.send_response(200)
        self.end_headers()


class Api(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")

    def do_GET(self):
        assert self.headers["Authorization"] == "Bearer " + TOKEN
        if self.path == "/repos/owner/project":
            self.reply(200, {"default_branch": "main"})
        elif self.path == "/repos/owner/project/pulls/7":
            self.reply(200, {"head": {"sha": STATE["head"]}, "title": "A change", "state": "open", "merged": False})
        elif self.path.startswith("/repos/owner/project/pulls/7/reviews"):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            page, per = int(query.get("page", ["1"])[0]), int(query.get("per_page", ["30"])[0])
            self.reply(200, STATE["reviews"][(page - 1) * per:page * per])
        elif self.path == "/repos/owner/project/pulls/8":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/steal" % STATE["elsewhere"])
            self.end_headers()
        else:
            self.reply(404, {"message": "Not Found"})

    def do_POST(self):
        data = self.body()
        if self.path == "/repos/owner/project/pulls":
            assert data["head"] == "work" and data["base"] == "main"
            self.reply(201, {"number": 7})
        elif self.path == "/repos/owner/project/pulls/7/requested_reviewers":
            STATE["requested"] = data["reviewers"]
            self.reply(201, {})
        else:
            self.reply(404, {"message": "Not Found"})

    def do_PUT(self):
        STATE["merged"] = self.body()
        self.reply(200, {"merged": True, "sha": "c" * 40})


def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main():
    api, elsewhere = serve(Api), serve(Elsewhere)
    STATE["elsewhere"] = elsewhere.server_address[1]
    os.environ.update({"GH_TOKEN": TOKEN, "GH_REPO": "owner/project"})
    os.environ.pop("TRINIUM_REVIEWER", None)
    spec = importlib.util.spec_from_file_location("trinium_pr", ROOT / "scripts/trinium-pr.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    tool.API_BASE = "http://127.0.0.1:%d" % api.server_address[1]
    assert tool.REVIEWER == "owner"

    def run(name, *args):
        out = io.StringIO()
        code = 0
        with contextlib.redirect_stdout(out):
            try:
                tool.COMMANDS[name](list(args))
            except SystemExit as stop:
                code = stop.code
        assert TOKEN not in out.getvalue()
        return code, out.getvalue()

    code, text = run("open", "work", "A change")
    assert code == 0 and STATE["requested"] == ["owner"], text
    assert "http://" not in text and "https://github.com/owner/project/pull/7/files" in text, text
    code, text = run("open", "main", "A change")
    assert code == 1 and "default branch" in text, text
    print("PASS open asks the owner for a review and prints the approval link; the default branch is refused")

    code, text = run("merge", "7")
    assert code == 1 and "not approved" in text and STATE["merged"] is None, text
    STATE["reviews"] = [{"user": {"login": "someone-else"}, "state": "APPROVED", "commit_id": STATE["head"]},
                        {"user": {"login": "Owner"}, "state": "APPROVED", "commit_id": "b" * 40}]
    code, text = run("merge", "7")
    assert code == 1 and STATE["merged"] is None, text
    code, text = run("status", "7")
    assert code == 0 and "NOT approved" in text, text
    STATE["reviews"].append({"user": {"login": "owner"}, "state": "APPROVED", "commit_id": STATE["head"]})
    STATE["reviews"].append({"user": {"login": "owner"}, "state": "DISMISSED", "commit_id": STATE["head"]})
    code, text = run("merge", "7")
    assert code == 1 and STATE["merged"] is None, text
    print("PASS merge is refused without the owner's approval of the latest commit, also after a dismissal")

    STATE["reviews"].append({"user": {"login": "owner"}, "state": "APPROVED", "commit_id": STATE["head"]})
    code, text = run("merge", "7")
    assert code == 0 and STATE["merged"] == {"sha": STATE["head"], "merge_method": "merge"}, (text, STATE["merged"])
    print("PASS an approved latest commit is merged, pinned to that commit")

    # 101 reviews: the owner's approval is on the first page, a later "changes requested" on the second.
    STATE["merged"] = None
    STATE["reviews"] = ([{"user": {"login": "owner"}, "state": "APPROVED", "commit_id": STATE["head"]}]
                        + [{"user": {"login": "someone-else"}, "state": "COMMENTED", "commit_id": STATE["head"]}] * 99
                        + [{"user": {"login": "owner"}, "state": "CHANGES_REQUESTED", "commit_id": STATE["head"]}])
    code, text = run("merge", "7")
    assert code == 1 and "not approved" in text and STATE["merged"] is None, text
    STATE["reviews"].append({"user": {"login": "owner"}, "state": "APPROVED", "commit_id": STATE["head"]})
    code, text = run("merge", "7")
    assert code == 0 and STATE["merged"] == {"sha": STATE["head"], "merge_method": "merge"}, (text, STATE["merged"])
    print("PASS the owner's last decision counts when it is on a second page of reviews")

    code, text = run("status", "8")
    assert code == 1 and "cannot read pull request 8" in text and STATE["seen_elsewhere"] == [], (text, STATE)
    print("PASS a redirect is not followed and the token is not sent to another address")

    # A route on another host: triniumctl exec sets GH_HOST and a three-part GH_REPO.
    for extra in ({"GH_REPO": "git.example/owner/project", "GH_HOST": "git.example"},
                  {"GH_REPO": "git.example/owner/project"}, {"GH_HOST": "git.example"}):
        os.environ.update({"GH_TOKEN": TOKEN, "GH_REPO": "owner/project"})
        os.environ.pop("GH_HOST", None)
        os.environ.update(extra)
        out, code = io.StringIO(), 0
        with contextlib.redirect_stdout(out):
            try:
                spec.loader.exec_module(importlib.util.module_from_spec(spec))
            except SystemExit as stop:
                code = stop.code
        assert code == 1 and "only for repositories on github.com" in out.getvalue(), (extra, out.getvalue())
        assert TOKEN not in out.getvalue()
    print("PASS a route on another host is refused before any request is made")


if __name__ == "__main__":
    main()
