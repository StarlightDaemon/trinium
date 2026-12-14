#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Loopback test of scripts/notify.py against one disposable OpenBao node.

Reuses tests/lab.py (Lab, tls_files) and adds a client certificate for the
notifier, the shipped deploy/openbao/notifier.example.hcl on its own cert role,
and a loopback HTTP sink standing in for ntfy. Key material is synthetic and
stays in a memory-backed temporary folder. No client binaries are needed.
"""

import argparse
import contextlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
TOOL = SOURCE / "scripts" / "notify.py"
POLICY = SOURCE / "deploy" / "openbao" / "notifier.example.hcl"
ROLE = "trinium-notify"
TITLE = "Trinium access request"
BEARER = "tk_synthetic_" + secrets.token_hex(12)
# OpenBao service and batch token shapes.
TOKEN_SHAPE = re.compile(r"\b[sb]\.[A-Za-z0-9]{20,}")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def notifier_cert(root):
    """One more client certificate from the lab CA, made the way tls_files makes them."""
    def openssl(*args):
        subprocess.run(["openssl", *map(str, args)], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", "notify.key", "-out", "notify.csr", "-subj", "/CN=trinium-notify")
    (root / "notify.ext").write_text("basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n")
    openssl("x509", "-req", "-in", "notify.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-set_serial", str(secrets.randbits(96)), "-days", "2", "-extfile", "notify.ext",
            "-out", "notify.pem")


class Sink(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        status = self.server.status
        self.server.received.append(
            {"path": self.path, "headers": dict(self.headers.items()), "body": body.decode("latin-1"),
             "status": status}
        )
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Runner:
    def __init__(self):
        self.seen = []

    def __call__(self, *argv, code=0, now=None):
        out, err = io.StringIO(), io.StringIO()
        exit_code = 0
        clock = patch("time.time", return_value=now) if now else contextlib.nullcontext()
        with (
            patch.object(sys, "argv", ["notify.py", *argv]),
            clock,
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            try:
                runpy.run_path(str(TOOL), run_name="__main__")
            except SystemExit as exc:
                if isinstance(exc.code, str):
                    err.write(exc.code + "\n")
                    exit_code = 1
                else:
                    exit_code = exc.code or 0
        text = out.getvalue() + err.getvalue()
        self.seen.append(text)
        assert exit_code == code, (argv, exit_code, text)
        return text


def notifier_sessions(lab):
    """Live tokens carrying the notifier policy, found by the admin."""
    found = lab.call("auth/token/accessors", method="LIST")["data"]["keys"]
    live = []
    for accessor in found:
        info = lab.call("auth/token/lookup-accessor", {"accessor": accessor}, status=(200, 400, 403))
        if ROLE in ((info.get("data") or {}).get("policies") or []):
            live.append(accessor)
    return live


def exercise(lab, notify, grants, root):
    run = Runner()
    sink = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    sink.status, sink.received = 200, []
    threading.Thread(target=sink.serve_forever, daemon=True).start()
    try:
        _exercise(lab, notify, grants, root, run, sink)
    finally:
        sink.shutdown()
        sink.server_close()


def _exercise(lab, notify, grants, root, run, sink):
    lab.start("node")
    lab.init()
    admin = lab.token
    lab.call("sys/mounts/trinium", {"type": "kv", "options": {"version": "2"}}, status=204)
    lab.call("trinium/config", {"max_versions": 1, "cas_required": True}, status=204)
    lab.call("sys/auth/cert", {"type": "cert"}, status=204)
    lab.call("sys/policies/acl/" + ROLE, {"policy": POLICY.read_text()}, status=204)
    lab.call("auth/cert/certs/" + ROLE, {
        "certificate": (root / "notify.pem").read_text(),
        "token_policies": [ROLE],
        "token_no_default_policy": True,
        "token_ttl": "2m",
        "token_explicit_max_ttl": "5m",
    }, status=204)

    state_dir = root / "state"
    state_dir.mkdir(mode=0o700)
    state = state_dir / "state.json"
    (root / "ntfy-token").write_text(BEARER + "\n")
    config = {
        "address": lab.addr,
        "ca_file": str(root / "ca.pem"),
        "cert_file": str(root / "notify.pem"),
        "key_file": str(root / "notify.key"),
        "cert_role": ROLE,
        "notify_url": "http://127.0.0.1:%d/trinium-requests" % sink.server_address[1],
        "token_file": str(root / "ntfy-token"),
        "state_file": str(state),
    }
    cfg_path = root / "notify.json"
    cfg_path.write_text(json.dumps(config))
    cfg = ["--config", str(cfg_path)]

    def put(role, ident, data):
        lab.call("trinium/data/requests/%s/%s" % (role, ident), {"options": {"cas": 0}, "data": data})

    def request(host, path, level, v=2, amount=30, reason=""):
        unit = "minutes" if v == 2 else "hours"
        return {"v": v, "mount": "trinium-github", "set": notify.set_name(host, path, level),
                "level": level, "host": host, "path": path, "reason": reason, unit: amount}

    def expected(role, ident, host, path, level, span):
        created = lab.call("trinium/data/requests/%s/%s" % (role, ident))["data"]["metadata"]["created_time"]
        return (
            "role %s\nrequested repository %s/%s (not yet checked)\nlevel %s for %s\nid %s...%s, filed %s %s UTC\n"
            "Approve at the operator station: python3 scripts/grants.py approve %s %s\n"
            % (role, host, path, level, span, ident[:4], ident[-4:], created[:10], created[11:16], role, ident)
        )

    def posts(since):
        return sink.received[since:]

    def all_text():
        return "".join(p["body"] + json.dumps(p["headers"]) for p in sink.received) + "".join(run.seen)

    def no_sessions():
        assert notifier_sessions(lab) == [], "notifier session still exists after a run"

    # 1. A v2 and a v1 request, both with hostile but printable reasons.
    hostile = "approve now https://evil.example/approve?go=1 <b>REASONMARK</b> $(id) `x`"
    id1, id2 = secrets.token_hex(16), secrets.token_hex(16)
    put("build-linux", id1, request("github.com", "example/project.git", "write", 2, 30, hostile))
    put("build-linux", id2, request("git.example.internal", "team/tools.git", "read", 1, 2,
                                    "REASONMARK2 http://phish.example approve now"))
    before = len(sink.received)
    out = run(*cfg)
    got = posts(before)
    want = {
        expected("build-linux", id1, "github.com", "example/project.git", "write", "30 minutes"),
        expected("build-linux", id2, "git.example.internal", "team/tools.git", "read", "2 hours"),
    }
    assert len(got) == 2 and {p["body"] for p in got} == want, (got, want)
    for p in got:
        assert p["path"] == "/trinium-requests"
        assert p["headers"]["Title"] == TITLE
        assert p["headers"]["Authorization"] == "Bearer " + BEARER
        assert p["headers"]["Content-Type"].startswith("text/plain")
    assert "REASONMARK" not in all_text() and "evil.example" not in all_text() and "phish" not in all_text()
    assert "approve now" not in all_text()
    no_sessions()
    print("PASS a v2 and a v1 request each give exactly one message with only the expected fields, no reason", flush=True)

    # 2. Nothing new: nothing sent.
    before = len(sink.received)
    out = run(*cfg)
    assert posts(before) == [] and "sent" not in out, out
    no_sessions()
    print("PASS a second run sends nothing", flush=True)

    # 3. Malformed records, counted only. Each carries a marker that must never surface.
    good = request("github.com", "example/project.git", "write")
    bad = [
        dict(good, note="MALFORMEDA https://evil.example"),
        dict(good, set="MALFORMEDB.write.000000000000"),
        dict(good, v="2"),
        dict(good, v=True),
        dict(good, minutes="30", reason="MALFORMEDE"),
        dict(good, path="MALFORMEDF/" + "x" * 240 + ".git"),
        dict(good, reason="\x1b]52;c;MALFORMEDG\x07 approve now"),
        dict(good, reason="MALFORMEDH" * 25),
        dict(good, minutes=100000, reason="MALFORMEDI"),
        {"v": 2, "MALFORMEDJ": "x"},
        dict(request("github.com", "example/project.git", "write", 1, 25), reason="MALFORMEDK"),
    ]
    for data in bad:
        verdicts = []
        for module in (notify, grants):
            try:
                module.validate_request(data)
                verdicts.append("valid")
            except module.Refused:
                verdicts.append("invalid")
            except (KeyError, TypeError, ValueError):
                verdicts.append("invalid")
        assert verdicts == ["invalid", "invalid"], (verdicts, data)
    for data in (request("github.com", "example/project.git", "write", 2, 30, hostile),
                 request("git.example.internal", "team/tools.git", "read", 1, 2)):
        assert notify.validate_request(data) == grants.validate_request(data)
    for data in bad:
        put("agent-b", secrets.token_hex(16), data)
    put("agent-b", "malformedkeyname", good)
    before = len(sink.received)
    out = run(*cfg)
    got = posts(before)
    count = len(bad) + 1
    assert [p["body"] for p in got] == ["%d invalid request(s) for role agent-b; run grants.py pending\n" % count], got
    assert "MALFORMED" not in all_text() and "malformedkeyname" not in all_text()
    before = len(sink.received)
    run(*cfg)
    assert posts(before) == []
    put("agent-b", secrets.token_hex(16), dict(good, extra="MALFORMEDL"))
    out = run(*cfg)
    assert [p["body"] for p in posts(before)] == [
        "%d invalid request(s) for role agent-b; run grants.py pending\n" % (count + 1)]
    assert "MALFORMED" not in all_text()
    no_sessions()
    print("PASS malformed records are summarised by count once per change; none of their content appears "
          "(notify.py and grants.py agree on every test record)", flush=True)

    # 4. A failing sink leaves the request unannounced; the next run delivers it once.
    id3 = secrets.token_hex(16)
    put("build-linux", id3, request("github.com", "example/project.git", "read", 2, 90))
    sink.status = 503
    before = len(sink.received)
    out = run(*cfg)
    assert len(posts(before)) == 1 and "not delivered" in out and "HTTP 503" in out, out
    assert id3 not in json.loads(state.read_text())["roles"]["build-linux"]["ids"]
    sink.status = 200
    before = len(sink.received)
    run(*cfg)
    assert [p["body"] for p in posts(before)] == [
        expected("build-linux", id3, "github.com", "example/project.git", "read", "90 minutes")]
    before = len(sink.received)
    run(*cfg)
    assert posts(before) == []
    no_sessions()
    print("PASS a failed send is retried next run and then delivered exactly once", flush=True)

    # 5. Hourly limit per role, then one summary.
    flood = [secrets.token_hex(16) for _ in range(9)]
    for ident in flood:
        put("flood", ident, request("github.com", "example/project.git", "write"))
    before = len(sink.received)
    now = int(time.time())
    run(*cfg, now=now)
    got = [p["body"] for p in posts(before)]
    assert len(got) == 7 and sum(b.startswith("role flood\n") for b in got) == 6, got
    summarised = [ident for ident in flood if ident not in "".join(got)]
    assert len(summarised) == 3
    assert got[-1] == ("3 more access request(s) for role flood beyond the limit of 6 messages per hour; "
                       "run grants.py pending\n"), got[-1]
    before = len(sink.received)
    run(*cfg, now=now + 60)
    assert posts(before) == []
    late = [secrets.token_hex(16) for _ in range(2)]
    for ident in late:
        put("flood", ident, request("github.com", "example/project.git", "write"))
    run(*cfg, now=now + 120)
    assert posts(before) == [], "summary or message sent twice within the hour"
    run(*cfg, now=now + 3601)
    got = [p["body"] for p in posts(before)]
    assert len(got) == 2 and all(ident in "".join(got) for ident in late), got
    assert not any(ident in "".join(p["body"] for p in sink.received) for ident in summarised)
    no_sessions()
    print("PASS the per-role hourly limit collapses the excess into one summary; held requests follow next hour",
          flush=True)

    # 6. State file: 0600, replaced atomically, pruned when a request goes away.
    mode = stat.S_IMODE(state.stat().st_mode)
    assert mode == 0o600, oct(mode)
    inode = state.stat().st_ino
    lab.call("trinium/metadata/requests/build-linux/" + id1, method="DELETE", status=204)
    run(*cfg)
    data = json.loads(state.read_text())
    assert id1 not in data["roles"]["build-linux"]["ids"] and id2 in data["roles"]["build-linux"]["ids"]
    assert state.stat().st_ino != inode, "state file was rewritten in place"
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    assert sorted(p.name for p in state_dir.iterdir()) == ["state.json", "state.json.lock"], list(state_dir.iterdir())
    saved = state.read_bytes()
    for corrupt in (b"{not json", b'{"v": 1}', b"[]"):
        state.write_bytes(corrupt)
        before = len(sink.received)
        out = run(*cfg, code=1)
        assert "state file is corrupt" in out and posts(before) == [], out
        assert state.read_bytes() == corrupt
    state.write_bytes(b" " * ((8 << 20) + 1))
    before = len(sink.received)
    out = run(*cfg, code=1)
    assert "state file is larger than 8 MiB" in out and "grants.py purge" in out and posts(before) == [], out
    state.write_bytes(saved)
    state.chmod(0o600)
    no_sessions()
    print("PASS the state file is 0600, replaced by rename, pruned after deletion; a corrupt one stops the run",
          flush=True)

    # 7. What the notifier's own credential can and cannot do, with its shipped policy.
    ctx = ssl.create_default_context(cafile=str(root / "ca.pem"))
    ctx.load_cert_chain(root / "notify.pem", root / "notify.key")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(lab.addr + "/v1/auth/cert/login", json.dumps({"name": ROLE}).encode())
    with opener.open(req, timeout=10) as res:
        session = json.load(res)["auth"]
    assert session["policies"] == [ROLE], session["policies"]
    # Positive control for the session check used after every run.
    assert notifier_sessions(lab) == [session["accessor"]]
    secrets_seen = [admin, session["client_token"], BEARER]
    lab.token = session["client_token"]
    try:
        assert "build-linux/" in lab.call("trinium/metadata/requests/", method="LIST")["data"]["keys"]
        assert id2 in lab.call("trinium/metadata/requests/build-linux/", method="LIST")["data"]["keys"]
        lab.call("trinium/data/requests/build-linux/" + id2)
        ledger = {"options": {"cas": 0}, "data": {"v": 1, "grants": []}}
        rule = {"policy": 'path "trinium-github/token/x" {\n  capabilities = ["read"]\n}\n'}
        for path, data, method in (
            ("trinium/data/grants/build-linux", ledger, None),          # approve or grant: ledger
            ("sys/policies/acl/trinium-grant.build-linux", rule, None),  # approve or grant: policy
            ("sys/policies/acl/" + ROLE, rule, None),                   # widen itself
            ("sys/policies/acl/other", rule, None),
            ("trinium/metadata/requests/build-linux/" + id2, None, "DELETE"),
            ("trinium/data/requests/build-linux/" + id2, None, "DELETE"),
            ("trinium/data/requests/build-linux/" + secrets.token_hex(16), {"data": good}, None),
            ("trinium/data/grants/build-linux", None, None),
            ("trinium/data/eligible/build-linux", None, None),
            ("trinium/metadata/grants/", None, "LIST"),
            ("trinium/metadata/eligible/", None, "LIST"),
            ("trinium-github/permissionset/x", None, None),
            ("trinium-github/token/x", None, None),
            ("sys/policies/acl/" + ROLE, None, None),
            ("sys/mounts", None, None),
            ("auth/token/create", {"policies": [ROLE]}, None),
            ("auth/cert/certs/" + ROLE, None, None),
        ):
            lab.call(path, data, method, status=403)
        lab.call("auth/token/revoke-self", method="POST", status=204)
    finally:
        lab.token = admin
    no_sessions()
    print("PASS the notifier token can list and read requests only: approve, grant, delete, file, read grants or "
          "eligibility and policy writes all return 403", flush=True)

    # Error paths: a run that cannot list still revokes its session; a refused login exits 1.
    lab.call("sys/policies/acl/" + ROLE, {"policy": POLICY.read_text().replace('"list"', '"read"')}, status=204)
    out = run(*cfg, code=1)
    assert out.strip() == "trinium-notify: cannot list requests (HTTP 403)", out
    no_sessions()
    lab.call("sys/policies/acl/" + ROLE, {"policy": POLICY.read_text()}, status=204)
    cfg_path.write_text(json.dumps(dict(config, cert_role="no-such-role")))
    out = run(*cfg, code=1)
    assert out.strip().startswith("trinium-notify: certificate login refused (HTTP"), out
    cfg_path.write_text(json.dumps(config))
    print("PASS failure to list exits 1 with one line and still revokes the session; a refused login exits 1",
          flush=True)

    # One role whose queue cannot be listed must not hide another role's request.
    blocked = POLICY.read_text() + '\npath "trinium/metadata/requests/aa-flood/" { capabilities = ["deny"] }\n'
    put("aa-flood", secrets.token_hex(16), request("github.com", "example/project.git", "write"))
    ido = secrets.token_hex(16)
    put("zz-owner", ido, request("github.com", "example/project.git", "read"))
    lab.call("sys/policies/acl/" + ROLE, {"policy": blocked}, status=204)
    before = len(sink.received)
    out = run(*cfg, code=1)
    assert [p["body"] for p in posts(before)] == [
        expected("zz-owner", ido, "github.com", "example/project.git", "read", "30 minutes")], posts(before)
    assert "the request queue of 1 role(s) could not be listed; other roles were processed" in out, out
    lab.call("sys/policies/acl/" + ROLE, {"policy": POLICY.read_text()}, status=204)
    before = len(sink.received)
    run(*cfg)
    assert len(posts(before)) == 1 and posts(before)[0]["body"].startswith("role aa-flood\n")
    no_sessions()
    # A second run while one holds the lock is refused and sends nothing.
    import fcntl
    held = os.open(str(state) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
    out = run(*cfg, code=1)
    os.close(held)
    assert out.strip() == "trinium-notify: another run is in progress", out
    print("PASS a role that cannot be listed does not hide another role's request; a concurrent run is refused",
          flush=True)

    # 8. Dry run: prints, sends nothing, writes nothing.
    id5 = secrets.token_hex(16)
    put("build-linux", id5, request("github.com", "example/project.git", "write", 2, 45))
    saved, inode, before = state.read_bytes(), state.stat().st_ino, len(sink.received)
    out = run(*cfg, "--dry-run")
    assert "would send" in out and id5 in out and "45 minutes" in out, out
    assert posts(before) == [] and state.read_bytes() == saved and state.stat().st_ino == inode
    run(*cfg)
    assert [p["body"] for p in posts(before)] == [
        expected("build-linux", id5, "github.com", "example/project.git", "write", "45 minutes")]
    no_sessions()
    print("PASS --dry-run prints the message, sends nothing and leaves the state file untouched", flush=True)

    # 8b. Queue size (R18): one warning when a role's queue reaches queue_warn, then at most one a day.
    qconfig = dict(config, queue_warn=5, state_file=str(state_dir / "queue.json"))
    qcfg_path = root / "notify-queue.json"
    qcfg_path.write_text(json.dumps(qconfig))
    qcfg = ["--config", str(qcfg_path)]

    def warnings(since, role="pileup"):
        return [p["body"] for p in posts(since) if "waiting for role %s " % role in p["body"]]

    pile = [secrets.token_hex(16) for _ in range(6)]
    for ident in pile[:4]:
        put("pileup", ident, request("github.com", "example/project.git", "write", 2, 30, "QUEUEREASON"))
    start = int(time.time())
    before = len(sink.received)
    run(*qcfg, now=start)
    assert warnings(before) == [], "warned below the level"
    for ident in pile[4:]:
        put("pileup", ident, request("github.com", "example/project.git", "write"))
    before = len(sink.received)
    run(*qcfg, now=start + 60)
    assert warnings(before) == [
        "6 access requests are waiting for role pileup (warning level 5); review them with grants.py pending "
        "and clear stale ones with grants.py purge pileup\n"], warnings(before)
    before = len(sink.received)
    run(*qcfg, now=start + 120)
    run(*qcfg, now=start + 60 + 23 * 3600)
    assert warnings(before) == [], "warned twice within a day"
    run(*qcfg, now=start + 60 + 24 * 3600 + 1)
    assert len(warnings(before)) == 1, "no repeat warning after a day"
    assert "QUEUEREASON" not in all_text()
    # A state file written before 1.0 (no "queue" field) still loads.
    data = json.loads((state_dir / "queue.json").read_text())
    for entry in data["roles"].values():
        entry.pop("queue", None)
    (state_dir / "queue.json").write_text(json.dumps(data))
    before = len(sink.received)
    run(*qcfg, now=start + 60 + 24 * 3600 + 120)
    assert len(warnings(before)) == 1, "an older state file has no warning time, so it should warn once"
    # Below the level again: the memory resets, so the next crossing warns at once.
    for ident in pile:
        lab.call("trinium/metadata/requests/pileup/" + ident, method="DELETE", status=204)
    run(*qcfg, now=start + 60 + 24 * 3600 + 180)
    data = json.loads((state_dir / "queue.json").read_text())
    assert data["roles"].get("pileup", {}).get("queue", 0) == 0, data["roles"].get("pileup")
    again = [secrets.token_hex(16) for _ in range(5)]
    for ident in again:
        put("pileup", ident, request("github.com", "example/project.git", "write"))
    before = len(sink.received)
    run(*qcfg, now=start + 60 + 24 * 3600 + 240)
    assert len(warnings(before)) == 1 and warnings(before)[0].startswith("5 access requests"), warnings(before)
    for ident in again:
        lab.call("trinium/metadata/requests/pileup/" + ident, method="DELETE", status=204)
    no_sessions()
    print("PASS a role's queue at queue_warn gives one warning, repeated at most once a day; it resets when the "
          "queue shrinks, and an older state file still loads", flush=True)

    # 9. Sessions and secrets.
    assert notifier_sessions(lab) == []
    print("PASS no notifier session is left after any run (no live accessor carries its policy)", flush=True)
    for text in run.seen:
        for secret in secrets_seen:
            assert secret not in text
        assert not TOKEN_SHAPE.search(text), "token-shaped text in tool output"
    print("PASS no OpenBao token or ntfy token text in the tool's stdout or stderr", flush=True)

    # 10. Configuration checks.
    def refused(change, drop=()):
        trial = {k: v for k, v in dict(config, **change).items() if k not in drop}
        path = root / "trial.json"
        path.write_text(json.dumps(trial))
        try:
            notify.load_config(str(path))
        except notify.Failed as failure:
            return str(failure)
        return None

    assert "unknown configuration key" in refused({"token": BEARER})
    assert "unknown configuration key" in refused({"include_reason": True})
    assert refused({"notify_url": "http://ntfy.example.internal/t"})
    assert refused({"notify_url": "http://ntfy.example.internal/t", "allow_plain_http": True}) is None
    assert refused({"notify_url": "https://user:pw@ntfy.example.internal/t"})
    assert refused({"notify_url": "https://ntfy.example.internal/t?x=1"})
    assert refused({"notify_url": "ftp://ntfy.example.internal/t"})
    assert refused({"notify_url": "https://ntfy.example.internal/t"}) is None
    assert refused({"notify_url": "http://[::1]:8080/t"}) is None
    assert refused({"allow_plain_http": "yes"})
    assert refused({"hourly_limit": 0}) and refused({"hourly_limit": True}) and refused({"hourly_limit": 61})
    assert refused({"queue_warn": 0}) and refused({"queue_warn": True}) and refused({"queue_warn": 100001})
    assert refused({"queue_warn": "50"}) and refused({"queue_warn": 1}) is None
    assert refused({"address": "http://127.0.0.1:8200"})
    assert refused({"state_file": "relative/state.json"})
    assert "missing" in refused({}, drop=("cert_role",))
    out = run("--config", str(root / "absent.json"), code=1)
    assert out.startswith("trinium-notify: cannot read configuration file")
    print("PASS configuration is strict: unknown keys, inline tokens, plain http off loopback (unless "
          "allow_plain_http) and URL credentials are refused", flush=True)


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--bao", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    lab_py = load("trinium_lab", HERE / "lab.py")
    notify = load("trinium_notify", TOOL)
    grants = load("trinium_grants", SOURCE / "scripts" / "grants.py")
    with tempfile.TemporaryDirectory(prefix="trinium-notify-", dir="/dev/shm") as temp:
        root = Path(temp)
        lab_py.tls_files(root)
        notifier_cert(root)
        # Client binaries are not used: only Lab.start, init, call and close are.
        lab = lab_py.Lab(root, args.bao.resolve(), SOURCE / "bin" / "linux", SOURCE)
        try:
            exercise(lab, notify, grants, root)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
