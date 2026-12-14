#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Acceptance gate 8 harness: an isolated OpenBao node that mints real GitHub App tokens.

This starts a disposable, non-development OpenBao 2.7.3 node on loopback with
synthetic TLS and a synthetic machine identity, registers the digest-pinned token
plugin and mounts it at trinium-github. The plugin talks to the real GitHub API.
Everything else reuses tests/lab.py.

Secrets: the GitHub App private key is never read by this script; the operator
loads it with `gate8.py bao write ... prv_key=@file`, which makes the OpenBao
CLI read the file. Operator tokens and the root token live only in the memory of
the `serve` process and are handed to child processes through their environment
(never arguments, files or logs). Minted GitHub tokens are used only inside
`token-check` and are never printed.

Subcommands: serve, status, bao, grants, client, short-window, token-check,
audit-check, down.
"""

import argparse
import contextlib
import datetime as dt
import hashlib
import importlib.util
import json
import os
import runpy
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
# Tools live outside the repository, so that no binary or key file can be committed by
# mistake. Layout: bao, openbao-plugin-secrets-github_linux_amd64, client/ (an unpacked
# client package), deployment/ (an unpacked deployment package).
TOOLS = Path(os.environ.get("TRINIUM_GATE_TOOLS") or SOURCE.parent / "trinium-gate-tools").resolve()
ROOT = Path("/dev/shm/trinium-gate8")
SOCK = ROOT / "control.sock"
STATE = ROOT / "state.json"
BAO = TOOLS / "bao"
BIN = TOOLS / "client"
DEPLOY = TOOLS / "deployment"
PLUGIN = TOOLS / "openbao-plugin-secrets-github_linux_amd64"
PLUGIN_DIGEST = "89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213"
PLUGIN_NAME = "openbao-plugin-secrets-github"
MOUNT = "trinium-github"
ROLE = "gate8"
# Later gates reuse this harness and change these two (and the constants above).
ROUTE_EXTRA = {}
EXTRA_PATH = ""


def lab_module():
    spec = importlib.util.spec_from_file_location("trinium_lab", HERE / "lab.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%H:%M:%SZ")


def say(text):
    print(f"[{now()}] {text}", flush=True)


def state():
    try:
        return json.loads(STATE.read_text())
    except FileNotFoundError:
        raise SystemExit("the gate node is not running (start it with the serve subcommand)")


def child_env():
    return {
        "HOME": str(ROOT),
        "XDG_CONFIG_HOME": str(ROOT / "config"),
        "PATH": f"{BIN}:/usr/bin:/bin" + (":" + EXTRA_PATH if EXTRA_PATH else ""),
        "GIT_CONFIG_NOSYSTEM": "1",
        "CREDENTIALS_DIRECTORY": str(ROOT / "runtime"),
        "LC_ALL": "C",
        "GIT_TERMINAL_PROMPT": "0",
    }


def ask(op, **kw):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30)
        try:
            s.connect(str(SOCK))
        except OSError:
            raise SystemExit("the gate node is not running (start it with the serve subcommand)")
        s.sendall(json.dumps({"op": op, **kw}).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    reply = json.loads(data)
    if "error" in reply:
        raise SystemExit(reply["error"])
    return reply


# ---------------------------------------------------------------- serve


def serve(a):
    lab_py = lab_module()
    lab = log = None
    if ROOT.exists():
        raise SystemExit(f"{ROOT} exists; run the down subcommand first, or remove it if no node is running")
    # The plugin binary must be the reviewed one; refuse otherwise, before anything is created.
    try:
        digest = hashlib.sha256(PLUGIN.read_bytes()).hexdigest()
    except OSError:
        raise SystemExit(f"token plugin not found at {PLUGIN} (see TRINIUM_GATE_TOOLS)")
    if digest != PLUGIN_DIGEST:
        raise SystemExit("plugin digest mismatch; run scripts/verify-plugin.sh")
    os.umask(0o077)
    ROOT.mkdir(mode=0o700)
    lab_py.tls_files(ROOT)
    lab = lab_py.Lab(ROOT, BAO, BIN, DEPLOY)
    lab.env["PATH"] = f"{BIN}:/usr/bin:/bin"
    log = open(ROOT / "bao.log", "wb")
    try:
        lab.start("node", output=log)
        lab.init()
        root_token = lab.token
        lab.call("sys/mounts/trinium", {"type": "kv", "options": {"version": "2"}}, status=204)
        lab.call("trinium/config", {"max_versions": 1, "cas_required": True}, status=204)
        lab.call("sys/auth/cert", {"type": "cert"}, status=204)

        # Plugin: copy under its release name, register by digest, mount (SERVER.md steps 2-4).
        target = lab.plugins / PLUGIN.name
        target.write_bytes(PLUGIN.read_bytes())
        target.chmod(0o700)
        lab.call(
            "sys/plugins/catalog/secret/" + PLUGIN_NAME,
            {"sha256": digest, "command": PLUGIN.name},
            status=(200, 204),
        )
        try:
            # 2.7.3 files a self-versioning plugin under its version; an unversioned read is a 404.
            info = lab.call("sys/plugins/catalog/secret/" + PLUGIN_NAME + "?version=v0.1.7")["data"]
            assert info["sha256"] == PLUGIN_DIGEST, info
            say("catalog read-back matches the pinned digest")
        except AssertionError as exc:
            say("catalog read-back failed (recorded, not fatal): " + str(exc)[:120])
        lab.call("sys/mounts/" + MOUNT, {"type": PLUGIN_NAME}, status=(200, 204))

        # Client profile with one app route.
        repo_path = f"{a.owner}/{a.repo}.git"
        config = {
            "address": lab.addr,
            "role": ROLE,
            "auth": "cert",
            "protection": "systemd-runtime",
            "routes": [
                {
                    "provider": "github",
                    "host": "github.com",
                    "path": repo_path,
                    "username": "x-access-token",
                    "type": "app",
                    "access": ["write", "read"],
                    "standing": ["read"],
                }
            ],
        }
        config["routes"][0].update(ROUTE_EXTRA)
        (lab.profile / "config.json").write_text(json.dumps(config))
        (lab.profile / "ca.pem").write_bytes((ROOT / "ca.pem").read_bytes())
        lab.use_identity("client")
        env = child_env()

        def run(*argv):
            return subprocess.run(argv, env=env, cwd=ROOT, capture_output=True, check=True, timeout=30).stdout

        catalog = json.loads(run("triniumctl", "routes"))
        sets = catalog["routes"][0]["sets"]
        policy = run("triniumctl", "policy").decode()
        assert sets["read"] in policy and sets["write"] not in policy and "*" not in policy
        lab.call(f"sys/policies/acl/{ROLE}", {"policy": policy}, status=204)
        lab.call(
            f"auth/cert/certs/{ROLE}",
            {
                "certificate": (ROOT / "client.pem").read_text(),
                "token_policies": [ROLE, f"trinium-grant.{ROLE}"],
                "token_no_default_policy": True,
                "token_ttl": a.session_ttl,
                "token_explicit_max_ttl": a.session_ttl,
            },
            status=204,
        )
        operators = {}
        for name in ("provisioner", "approver", "revoker"):
            text = (DEPLOY / f"deploy/openbao/{name}.example.hcl").read_text()
            lab.call("sys/policies/acl/" + name, {"policy": text}, status=204)
        for name, pols in {
            "provisioner": ["provisioner"],
            "approver": ["approver"],
            "revoker": ["approver", "revoker"],
        }.items():
            operators[name] = lab.call(
                "auth/token/create", {"policies": pols, "no_default_policy": True, "ttl": "12h"}
            )["auth"]["client_token"]

        # Working checkout with the managed block appended to its local config (CLIENT.md).
        managed = run("triniumctl", "git-config").decode()
        (ROOT / "managed.gitconfig").write_text(managed)
        work = ROOT / "work"
        work.mkdir()
        for cmd in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "config", "user.name", "Trinium Gate8 Test"],
            ["git", "config", "user.email", "gate8@example.invalid"],
            ["git", "remote", "add", "origin", f"https://github.com/{repo_path}"],
        ):
            subprocess.run(cmd, cwd=work, env=env, check=True)
        with open(work / ".git/config", "a") as f:
            f.write("\n" + managed)
        (work / "README.md").write_text("Trinium gate 8 test repository. Disposable.\n")
        subprocess.run(["git", "add", "README.md"], cwd=work, env=env, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "gate 8 test commit"], cwd=work, env=env, check=True)

        STATE.write_text(
            json.dumps(
                {
                    "addr": lab.addr,
                    "owner": a.owner,
                    "repo": a.repo,
                    "app_id": a.app_id,
                    "installation": a.installation,
                    "sets": sets,
                    "session_ttl": a.session_ttl,
                    "bao_pid": lab.server.pid,
                    "started": now(),
                }
            )
        )
        say("node ready; control socket " + str(SOCK))
        stop = threading.Event()

        def handle(conn):
            with conn:
                try:
                    req = json.loads(conn.makefile().readline())
                    op = req["op"]
                    if op == "token":
                        reply = {"token": operators[req["who"]]}
                    elif op == "root":
                        reply = {"token": root_token}
                    elif op == "down":
                        reply = {"ok": True}
                        stop.set()
                    else:
                        reply = {"error": "unknown op"}
                except Exception as exc:  # noqa: BLE001
                    reply = {"error": type(exc).__name__}
                conn.sendall(json.dumps(reply).encode() + b"\n")

        srv = socket.socket(socket.AF_UNIX)
        srv.bind(str(SOCK))
        srv.listen(8)
        srv.settimeout(0.5)
        while not stop.is_set():
            if lab.server.poll() is not None:
                say("OpenBao exited unexpectedly")
                break
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            threading.Thread(target=handle, args=(conn,), daemon=True).start()
    finally:
        say("stopping node")
        if lab:
            lab.close()
        if log:
            log.close()
        # Everything here is temporary.
        shutil.rmtree(ROOT, ignore_errors=True)
        say("node stopped and temporary state removed")


# ---------------------------------------------------------------- client-side commands


def status(_a):
    s = state()
    print(json.dumps({k: v for k, v in s.items()}, indent=2))
    pid = s["bao_pid"]
    print("openbao process alive:", Path(f"/proc/{pid}").exists())
    print("work checkout:", ROOT / "work")


def bao_cli(a):
    s = state()
    token = ask("root")["token"]
    env = {
        "HOME": str(ROOT),
        "PATH": "/usr/bin:/bin",
        "BAO_ADDR": s["addr"],
        "BAO_CACERT": str(ROOT / "ca.pem"),
        "BAO_TOKEN": token,
        "LC_ALL": "C",
    }
    r = subprocess.run([str(BAO), *a.args], env=env, cwd=Path.cwd())
    sys.exit(r.returncode)


def operate(argv, answer=None):
    who = "approver"
    if argv and argv[0] == "define":
        who = "provisioner"
    elif argv and argv[0] == "revoke" and "--now" in argv:
        who = "revoker"
    token = ask("token", who=who)["token"]
    tool = DEPLOY / "scripts/grants.py"
    ctx = [
        patch.dict(os.environ, child_env(), clear=True),
        patch.object(sys, "argv", ["grants.py", *argv]),
        patch("getpass.getpass", return_value=token),
    ]
    if answer is not None:
        ctx.append(patch("builtins.input", side_effect=lambda *_: answer))
    with contextlib.ExitStack() as stack:
        for c in ctx:
            stack.enter_context(c)
        runpy.run_path(str(tool), run_name="__main__")


def grants(a):
    try:
        operate(a.args)
    except SystemExit as exc:
        if exc.code not in (0, None):
            print(exc.code, file=sys.stderr)
            sys.exit(1)


def client(a):
    state()
    work = ROOT / "work"
    r = subprocess.run(a.args, env=child_env(), cwd=work)
    sys.exit(r.returncode)


def short_window(a):
    s = state()
    module = runpy.run_path(str(DEPLOY / "scripts/grants.py"), run_name="trinium_gate8_import")
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=a.seconds)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    text = module["render"]([{"mount": MOUNT, "set": s["sets"]["write"], "expires": expires}])
    token = ask("root")["token"]
    body = json.dumps({"policy": text}).encode()
    ctx = __import__("ssl").create_default_context(cafile=str(ROOT / "ca.pem"))
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)
    )
    req = urllib.request.Request(
        s["addr"] + f"/v1/sys/policies/acl/trinium-grant.{ROLE}",
        body,
        {"X-Vault-Token": token, "Content-Type": "application/json"},
        method="PUT",
    )
    opener.open(req, timeout=15).close()
    say(f"write window now ends at {expires} (server clock, UTC)")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never carry the token to another address."""

    def redirect_request(self, *_args, **_kw):
        return None


GITHUB = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def github(path, token):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "trinium-gate8-harness",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with GITHUB.open(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def mint(level):
    s = state()
    protocol = (
        f"protocol=https\nhost=github.com\npath={s['owner']}/{s['repo']}.git\nusername=x-access-token\n\n"
    ).encode()
    env = child_env()
    if level:
        env["TRINIUM_LEVEL"] = level
    r = subprocess.run(
        ["git-credential-trinium", "get"], input=protocol, env=env, capture_output=True, timeout=30
    )
    fields = dict(line.split("=", 1) for line in r.stdout.decode().split() if "=" in line)
    token = fields.get("password")
    if r.returncode != 0 or not token:
        raise SystemExit("helper returned no token (exit %s)" % r.returncode)
    return token


def token_check(a):
    """Mint one token inside this process, never print it, and watch GitHub."""
    s = state()
    token = mint(a.level)
    started = time.monotonic()
    code, body = github("/installation/repositories", token)
    names = sorted(r["name"] for r in body.get("repositories", []))
    say(f"token minted at level {a.level or 'first granted'}; GitHub API with it: HTTP {code}; repositories visible: {names}")
    if code != 200 or names != [s["repo"]]:
        raise SystemExit("FAIL: token is not accepted or sees other repositories")
    if a.other:
        code2, _ = github(f"/repos/{s['owner']}/{a.other}", token)
        say(f"same token reading second repository '{a.other}': HTTP {code2} (expect 404)")
        if code2 != 404:
            raise SystemExit("FAIL: token is not refused on the second repository")
    if a.revoke_now:
        operate(["revoke", ROLE, "--set", s["sets"][a.level or "read"], "--now"], answer="yes")
        limit = 60
    else:
        limit = int(parse_ttl(s["session_ttl"]) + 120)
        say(f"waiting for the session to expire (up to {limit}s); polling every 5 s, statuses only")
    while time.monotonic() - started < limit:
        time.sleep(5)
        code, _ = github("/installation/repositories", token)
        say(f"elapsed {int(time.monotonic() - started)}s: HTTP {code}")
        if code in (401, 403):
            say("RESULT: GitHub rejects the token (revoked)")
            return
    raise SystemExit("FAIL: token still accepted at the end of the wait")


def parse_ttl(text):
    unit = {"s": 1, "m": 60, "h": 3600}[text[-1]]
    return int(text[:-1]) * unit


def audit_check(_a):
    state()
    bad = []
    patterns = [b"ghs_", b"BEGIN RSA PRIVATE KEY", b"BEGIN PRIVATE KEY"]
    files = [ROOT / "audit.log", ROOT / "bao.log", ROOT / "managed.gitconfig"]
    files += list((ROOT / "config" / "trinium").iterdir()) + [ROOT / "work/.git/config"]
    for f in files:
        data = f.read_bytes() if f.exists() else b""
        for p in patterns:
            if p in data:
                bad.append((f.name, p.decode()))
    mints = (ROOT / "audit.log").read_bytes().count(b"trinium-github/token/")
    print("audit entries naming token paths:", mints)
    print("token or key material found in audit, server log, profile or checkout config:", bad or "none")


def down(_a):
    ask("down")
    for _ in range(40):
        if not ROOT.exists():
            print("node stopped; temporary state removed")
            return
        time.sleep(0.25)
    raise SystemExit("node did not stop within 10 s")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("serve", help="start the node and stay in the foreground")
    p.add_argument("--owner", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--app-id", required=True)
    p.add_argument("--installation", required=True)
    p.add_argument("--session-ttl", default="120s", help="machine session lifetime (token lifetime)")
    p.set_defaults(fn=serve)
    sub.add_parser("status").set_defaults(fn=status)
    for name, fn in (("bao", bao_cli), ("grants", grants), ("client", client)):
        q = sub.add_parser(name)
        q.add_argument("args", nargs=argparse.REMAINDER)
        q.set_defaults(fn=fn)
    p = sub.add_parser("short-window")
    p.add_argument("seconds", type=int)
    p.set_defaults(fn=short_window)
    p = sub.add_parser("token-check")
    p.add_argument("--level", choices=["read", "write"])
    p.add_argument("--other", help="name of a second repository the token must not read")
    p.add_argument("--revoke-now", action="store_true")
    p.set_defaults(fn=token_check)
    sub.add_parser("audit-check").set_defaults(fn=audit_check)
    sub.add_parser("down").set_defaults(fn=down)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
