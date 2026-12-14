#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Loopback test of scripts/bootstrap.py against one disposable OpenBao node.

Reuses tests/lab.py (Lab, tls_files). Key material is synthetic and stays in a
memory-backed temporary folder. With --plugin PATH the digest-pinned token engine
is registered and mounted; without it the plugin steps are skipped.
"""

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent
TOOL = SOURCE / "scripts" / "bootstrap.py"
POLICIES = SOURCE / "deploy" / "openbao"
AMD64 = "89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213"


def load_lab():
    spec = importlib.util.spec_from_file_location("trinium_lab", HERE / "lab.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Runner:
    """Runs bootstrap.py in-process with the admin token supplied to getpass."""

    def __init__(self, lab):
        self.lab, self.seen = lab, []

    def __call__(self, *argv, answers=(), code=0):
        prompts = []

        def answer(prompt):
            prompts.append(prompt)
            if len(prompts) > len(answers):
                raise AssertionError("unexpected confirmation prompt: " + prompt)
            return answers[len(prompts) - 1]

        out, err = io.StringIO(), io.StringIO()
        exit_code = 0
        with (
            patch.dict(os.environ, self.lab.env, clear=True),
            patch.object(sys, "argv", ["bootstrap.py", *argv]),
            patch("getpass.getpass", return_value=self.lab.token),
            patch("builtins.input", side_effect=answer),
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
        return text, prompts


def server_state(lab):
    """A snapshot of everything bootstrap manages, read independently of the tool."""
    mounts = lab.call("sys/mounts")["data"]
    auths = lab.call("sys/auth")["data"]
    state = {
        "mounts": {k: (v["type"], v["uuid"]) for k, v in mounts.items()},
        "auth": {k: (v["type"], v["uuid"]) for k, v in auths.items()},
        "audit": sorted(lab.call("sys/audit")["data"]),
        "policies": {},
    }
    if "trinium/" in mounts:
        cfg = lab.call("trinium/config")["data"]
        state["kv"] = (cfg["max_versions"], cfg["cas_required"])
    for duty in ("provisioner", "approver", "revoker"):
        got = lab.call("sys/policies/acl/trinium-" + duty, status=(200, 404))
        state["policies"][duty] = (got.get("data") or {}).get("policy")
    state["catalog"] = sorted(
        (e["name"], e.get("version"), e.get("sha256"))
        for e in lab.call("sys/plugins/catalog")["data"].get("detailed", [])
        if not e.get("builtin")
    )
    return state


def wait_unsealed(lab):
    for _ in range(100):
        if not lab.call("sys/seal-status", token=False)["sealed"]:
            return
        time.sleep(0.1)
    raise AssertionError("node did not unseal after restart")


def exercise(lab_py, lab, plugin):
    run = Runner(lab)
    if plugin:
        assert hashlib.sha256(plugin.read_bytes()).hexdigest() == AMD64, "plugin digest mismatch"
        target = lab.plugins / plugin.name
        shutil.copyfile(plugin, target)
        target.chmod(0o700)
        flags = ["--arch", "amd64", "--plugin-file", plugin.name]
    else:
        flags = ["--skip-plugin"]

    # A first start without the audit stanza: the tool must not guess an audit path,
    # and the server's refusal of API-created audit devices must stop the run early.
    shipped = lab.deployment
    bare = lab.root / "bare-deployment"
    (bare / "deploy/openbao").mkdir(parents=True)
    hcl = (shipped / "deploy/openbao/server.hcl").read_text()
    (bare / "deploy/openbao/server.hcl").write_text(hcl[: hcl.index('audit "file"')])
    lab.deployment = bare
    lab.start("node")
    lab.init()
    admin = lab.token
    text, _ = run("check", *flags, code=1)
    assert "missing   audit device" in text, text
    text, prompts = run("apply", *flags, code=1)
    assert "give --audit-path" in text and not prompts
    text, prompts = run("apply", *flags, "--audit-path", str(lab.root / "api-audit.log"),
                        answers=("yes",), code=1)
    assert "refused to enable an audit device" in text and len(prompts) == 1, text
    assert "trinium/" not in lab.call("sys/mounts")["data"]
    print("PASS without an audit device apply needs --audit-path; a server refusal stops before other changes", flush=True)
    lab.stop()
    lab.deployment = shipped
    lab.start("node")
    wait_unsealed(lab)

    text, _ = run("check", *flags, code=1)
    assert "present   audit device" in text
    for label in (
        "missing   KV v2 mount trinium/",
        "missing   KV settings",
        "missing   auth method cert/",
        "missing   operator policy trinium-provisioner",
        "missing   operator policy trinium-approver",
        "missing   operator policy trinium-revoker",
    ):
        assert label in text, (label, text)
    if plugin:
        assert "missing   plugin catalog entry" in text and "missing   plugin mount" in text
    else:
        assert "plugin" not in text.replace("(plugin catalog entry and mount not checked: --skip-plugin)", "")
    assert "Not ready" in text
    print("PASS check fails on an empty server and lists what is missing", flush=True)

    before = server_state(lab)
    text, prompts = run("apply", *flags, answers=("no",), code=1)
    assert "not confirmed" in text and len(prompts) == 1
    assert server_state(lab) == before
    text, prompts = run("apply", *flags, answers=("yes",))
    assert len(prompts) == 1 and "Ready for Trinium." in text
    plan = text[text.index("Planned changes"):text.index("Ready for Trinium.")]
    steps = ["1. Mount a KV", "Set trinium/", "certificate auth"]
    steps += ["Register", "Mount the plugin"] if plugin else []
    steps += ["policy trinium-provisioner", "policy trinium-approver", "policy trinium-revoker"]
    order = [plan.index(s) for s in steps]
    assert order == sorted(order), plan
    if plugin:
        assert "bao write trinium-github/config app_id=<app-id>" in text
    else:
        assert "trinium-github/config" not in text
    after = server_state(lab)
    assert after["mounts"]["trinium/"][0] == "kv" and after["kv"] == (1, True)
    assert lab.call("sys/mounts")["data"]["trinium/"]["options"]["version"] == "2"
    assert after["auth"]["cert/"][0] == "cert"
    for duty in ("provisioner", "approver", "revoker"):
        assert after["policies"][duty] == (POLICIES / (duty + ".example.hcl")).read_text()
    if plugin:
        assert after["catalog"] == [("openbao-plugin-secrets-github", "v0.1.7", AMD64)]
        mount = lab.call("sys/mounts")["data"]["trinium-github/"]
        assert mount["type"] == "openbao-plugin-secrets-github" and mount["running_sha256"] == AMD64
        print("PASS apply registered the plugin by digest and mounted it at trinium-github/", flush=True)
    print("PASS apply asks once, then brings the server to ready in SERVER.md order", flush=True)

    text, _ = run("check", *flags)
    assert "Ready for Trinium." in text and "missing" not in text and "conflict" not in text
    print("PASS check passes after apply", flush=True)

    text, prompts = run("apply", *flags)
    assert "Nothing to change." in text and not prompts
    assert server_state(lab) == after
    print("PASS a second apply changes nothing and asks nothing", flush=True)

    altered = after["policies"]["approver"] + 'path "sys/*" {\n  capabilities = ["read"]\n}\n'
    lab.call("sys/policies/acl/trinium-approver", {"policy": altered}, status=204)
    text, _ = run("check", *flags, code=1)
    assert "conflict  operator policy trinium-approver" in text
    text, prompts = run("apply", *flags, answers=("yes",), code=1)
    assert "conflicting server objects" in text and "--replace-policies" in text and not prompts
    assert lab.call("sys/policies/acl/trinium-approver")["data"]["policy"] == altered
    text, prompts = run("apply", *flags, "--replace-policies", answers=("yes",))
    assert "Replace differing operator policy trinium-approver" in text and len(prompts) == 1
    assert server_state(lab) == after
    run("check", *flags)
    print("PASS an altered operator policy is a conflict left alone; --replace-policies restores it", flush=True)

    out = lab.root / "approver.token"
    text, _ = run("operator-token", "approver", "--out", str(out), "--ttl", "2h")
    assert "accessor " in text and "expires " in text
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    token = out.read_text().strip()
    assert token and token not in "".join(run.seen)
    # The token has no default policy, so it cannot look itself up; the admin does.
    me = lab.call("auth/token/lookup", {"token": token})["data"]
    assert me["policies"] == ["trinium-approver"], me["policies"]
    lab.token = token
    try:
        # It works, and only within the approver policy.
        lab.call("sys/policies/acl/trinium-grant.nobody", status=404)
        lab.call("sys/mounts", status=403)
        lab.call("auth/token/lookup-self", status=403)
    finally:
        lab.token = admin
    assert 0 < me["ttl"] <= 2 * 3600 and not me["renewable"]
    assert me["accessor"] in text
    saved = out.read_bytes()
    text, _ = run("operator-token", "approver", "--out", str(out), code=1)
    assert "refusing to overwrite" in text and out.read_bytes() == saved
    run("operator-token", "approver", "--out", str(lab.root / "x"), "--ttl", "25h", code=2)
    run("operator-token", "approver", "--out", str(lab.root / "x"), "--ttl", "10m", code=2)
    assert not (lab.root / "x").exists()
    revoker = lab.root / "revoker.token"
    run("operator-token", "revoker", "--out", str(revoker))
    them = lab.call("auth/token/lookup", {"token": revoker.read_text().strip()})["data"]
    assert sorted(them["policies"]) == ["trinium-approver", "trinium-revoker"]
    assert 7 * 3600 < them["ttl"] <= 8 * 3600
    print("PASS operator-token writes a new 0600 file, refuses to overwrite, and carries only its policies", flush=True)

    # Machine onboarding: standing policy and certificate login from the station's profile.
    cert = lab.root / "client.pem"
    text, prompts = run("machine", "--certificate", str(cert), answers=("no",), code=1)
    assert "not confirmed" in text and len(prompts) == 1
    lab.call("auth/cert/certs/machine", status=404)
    run("machine", "--certificate", str(lab.root / "client.key"), code=1)
    # A CA certificate would let every certificate it signed log in as this role.
    text, prompts = run("machine", "--certificate", str(lab.root / "ca.pem"), code=1)
    assert "CA or self-signed" in text and not prompts
    padded = lab.root / "padded.pem"
    padded.write_text(cert.read_text() + "extra\n")
    run("machine", "--certificate", str(padded), code=1)
    lab.call("auth/cert/certs/machine", status=404)
    text, _ = run("machine", "--certificate", str(cert), answers=("yes",))
    assert "session policies: machine; lifetime 45 s" in text and "Written and read back" in text
    assert "subject: " in text and "issuer: " in text and "SHA-256: " in text
    role = lab.call("auth/cert/certs/machine")["data"]
    assert role["token_policies"] == ["machine"] and role["token_no_default_policy"] and role["token_ttl"] == 45
    text, _ = run("machine", "--certificate", str(cert), code=1)
    assert "already exists" in text
    # A profile with a short-lived token route gets the window policy and a longer session.
    profile = lab.profile / "config.json"
    config = json.loads(profile.read_text())
    config["routes"].append({"provider": "github", "host": "github.com", "path": "example/project.git",
                             "username": "x-access-token", "type": "app",
                             "access": ["write", "read"], "standing": ["read"], "fetch": ["read"]})
    profile.write_text(json.dumps(config))
    text, _ = run("machine", "--certificate", str(cert), "--replace", "--session", "10m", answers=("yes",))
    assert "trinium-github/token/example.project.git.read.05fd132a159b" in text and "write" not in text.split("login:")[0]
    role = lab.call("auth/cert/certs/machine")["data"]
    assert sorted(role["token_policies"]) == ["machine", "trinium-grant.machine"] and role["token_ttl"] == 600
    stored = lab.call("sys/policies/acl/machine")["data"]["policy"]
    assert stored == lab.run("triniumctl", "policy").stdout.decode()
    run("machine", "--certificate", str(cert), "--replace", "--session", "2h", code=2)
    # A role named after a built-in policy is refused before anything is asked or written.
    before = lab.call("sys/policies/acl/default")["data"]["policy"]
    profile.write_text(json.dumps({**config, "role": "default"}))
    text, prompts = run("machine", "--certificate", str(cert), "--replace", code=1)
    assert "cannot be used for a machine role" in text and not prompts
    assert lab.call("sys/policies/acl/default")["data"]["policy"] == before
    profile.write_text(json.dumps(config))
    lab.use_identity("client")
    report = lab.run("triniumctl", "doctor").stdout.decode()
    assert "ok   login" in report and "read: granted" in report and "write: not granted" in report, report
    print("PASS machine writes the profile's policy and certificate login; doctor then passes from the client", flush=True)

    secrets_seen = [admin, token, revoker.read_text().strip()]
    for text in run.seen:
        for secret in secrets_seen:
            assert secret not in text
    print("PASS no admin or operator token text in the tool's stdout or stderr", flush=True)

    # Recovery keys alone: refused on the normal listener, accepted on the server-only admin
    # listener, where admin-session.py makes a root token, runs a job with it and revokes it.
    lab.call("sys/generate-root/attempt", status=405, token=False)
    helper = str(lab.deployment / "scripts/admin-session.py")
    # The helper hands the token only to a script named bootstrap.py or grants.py.
    (lab.root / "probe").mkdir()
    probe = lab.root / "probe" / "grants.py"
    other = lab.root / "probe" / "credential.py"
    seen = lab.root / "probe.out"
    probe.write_text(
        "import getpass, hashlib, sys\n"
        "token = getpass.getpass('token: ')\n"
        "open(sys.argv[1], 'w').write(hashlib.sha256(token.encode()).hexdigest())\n"
        "if len(sys.argv) > 2:\n"
        "    getpass.getpass('second: ')\n"
    )
    other.write_text(probe.read_text())
    env = {"PATH": os.environ["PATH"], "TRINIUM_ADMIN_NAME": "127.0.0.1",
           "TRINIUM_ADMIN_PORT": str(lab.admin_port), "TRINIUM_ADMIN_CA": str(lab.root / "ca.pem")}

    def session(keys, *jobs):
        return subprocess.run([sys.executable, "-I", helper, *jobs], env=env, input=keys.encode(),
                              capture_output=True, timeout=60, start_new_session=True)

    r = session("not-a-key\n", str(probe), str(seen))
    text = r.stdout.decode() + r.stderr.decode()
    assert r.returncode != 0 and "refused that key" in text and not seen.exists(), text
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=lab.ssl))
    with opener.open("https://127.0.0.1:%d/v1/sys/generate-root/attempt" % lab.admin_port, timeout=15) as resp:
        assert json.loads(resp.read())["started"] is False
    r = session(lab.recovery[0] + "\n", str(probe), str(seen))
    text = r.stdout.decode() + r.stderr.decode()
    assert r.returncode == 0 and "1 of 1 job(s) finished" in text, text
    assert "temporary root token revoked (lookup now refused)" in text, text
    digest = seen.read_text()
    assert len(digest) == 64 and digest != hashlib.sha256(admin.encode()).hexdigest()
    assert lab.recovery[0] not in text and admin not in text
    r = session(lab.recovery[0] + "\n", "app-config", "1", str(probe))
    assert r.returncode != 0 and b"before any key was asked for" in r.stderr, r.stderr
    seen.unlink()
    r = session(lab.recovery[0] + "\n", str(other), str(seen))
    assert r.returncode != 0 and b"is not bootstrap.py or grants.py" in r.stderr and not seen.exists(), r.stderr
    r = session(lab.recovery[0] + "\n", str(probe), str(seen), "again")
    text = r.stdout.decode() + r.stderr.decode()
    assert r.returncode != 0 and "asked for a second hidden input" in text, text
    assert "temporary root token revoked (lookup now refused)" in text, text
    r = subprocess.run([sys.executable, "-I", helper, "--help"], env={"PATH": os.environ["PATH"],
                       "TRINIUM_SERVER_HCL": str(lab.root / "absent.hcl")}, capture_output=True, timeout=60)
    assert b"Run Trinium admin jobs" in r.stderr and b"TRINIUM_ADMIN_NAME" not in r.stderr, r.stderr
    print("PASS recovery keys make a root token only on the admin listener; admin-session.py uses and revokes it,"
          " gives it to bootstrap.py or grants.py only, and only once", flush=True)


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--bao", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=SOURCE / "bin/linux")
    parser.add_argument("--deployment", type=Path, default=SOURCE,
                        help="folder whose deploy/openbao/server.hcl the node runs")
    parser.add_argument("--plugin", type=Path,
                        help="digest-verified token engine binary; plugin steps are skipped without it")
    args = parser.parse_args()
    os.umask(0o077)
    lab_py = load_lab()
    with tempfile.TemporaryDirectory(prefix="trinium-boot-", dir="/dev/shm") as temp:
        root = Path(temp)
        lab_py.tls_files(root)
        lab = lab_py.Lab(root, args.bao.resolve(), args.bin.resolve(), args.deployment.resolve())
        # A minimal client profile so the tool finds the address and CA the way grants.py does.
        config = {
            "address": lab.addr,
            "role": "machine",
            "auth": "cert",
            "protection": "systemd-runtime",
            "routes": [{"provider": "fixture", "host": "127.0.0.1:9", "path": "namespace/project.git",
                        "username": "fixture-user"}],
        }
        (lab.profile / "config.json").write_text(json.dumps(config))
        (lab.profile / "ca.pem").write_bytes((root / "ca.pem").read_bytes())
        try:
            exercise(lab_py, lab, args.plugin and args.plugin.resolve())
            if not args.plugin:
                print("SKIP plugin catalog and mount steps (no --plugin given)", flush=True)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
