#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Linux loopback lab. All key material is synthetic and confined to memory-backed files."""

import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import http.client
import http.server
import io
import json
import runpy
import sys
import zlib
from unittest.mock import patch
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request

SOURCE = Path(__file__).resolve().parents[1]
OBJECT = b"blob 15\0Trinium fixture"
REF = hashlib.sha1(OBJECT, usedforsecurity=False).hexdigest()


class GitEndpoint(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        for user, password in self.server.credentials.items():
            # A user may have one password or a set of currently valid tokens.
            accepted = password if isinstance(password, set) else {password}
            supplied = self.headers.get("Authorization")
            match = [
                p for p in accepted if supplied == "Basic " + base64.b64encode(f"{user}:{p}".encode()).decode()
            ]
            if match:
                self.server.used = match[0]
                break
        else:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.send_header("WWW-Authenticate", 'Basic realm="fixture"')
            self.end_headers()
            return
        if self.path.startswith("/namespace/project.git/info/refs"):
            tag = "fixture" if user in ("fixture-user", "x-access-token") else user
            body = f"{REF}\trefs/tags/{tag}\n".encode()
        elif self.path == "/namespace/project.git/HEAD":
            body = b"ref: refs/tags/fixture\n"
        elif self.path == "/namespace/project.git/objects/" + REF[:2] + "/" + REF[2:]:
            body = zlib.compress(OBJECT)
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def fresh_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def tls_files(root):
    def openssl(*args):
        subprocess.run(
            ["openssl", *map(str, args)],
            cwd=root,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    openssl(
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-subj",
        "/CN=Trinium test CA",
        "-days",
        "2",
    )
    for name in ["server", "client", "renewed", "foreign", "expired"]:
        cn = "localhost" if name == "server" else name
        openssl(
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            name + ".key",
            "-out",
            name + ".csr",
            "-subj",
            "/CN=" + cn,
        )
        ext = root / "extensions"
        ext.write_text(
            "basicConstraints=CA:FALSE\n"
            + (
                "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n"
                if name == "server"
                else "extendedKeyUsage=clientAuth\n"
            )
        )
        openssl(
            "x509",
            "-req",
            "-in",
            name + ".csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            str(secrets.randbits(96)),
            "-days",
            "0" if name == "expired" else "2",
            "-extfile",
            ext,
            "-out",
            name + ".pem",
        )


class Lab:
    def __init__(self, root, bao, binaries, deployment):
        self.root, self.bao, self.bin = root, bao, binaries
        self.deployment = deployment
        self.profile = root / "config" / "trinium"
        self.profile.mkdir(parents=True)
        self.runtime = root / "runtime"
        self.runtime.mkdir()
        self.plugins = root / "plugins"
        self.plugins.mkdir()
        self.identity = self.runtime / "trinium-identity"
        self.env = {
            "HOME": str(root),
            "XDG_CONFIG_HOME": str(self.profile.parent),
            "PATH": str(binaries) + ":/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "CREDENTIALS_DIRECTORY": str(self.runtime),
            "LC_ALL": "C",
            "GIT_TERMINAL_PROMPT": "0",
        }
        self.addr = "https://127.0.0.1:" + str(fresh_port())
        self.ssl = ssl.create_default_context(cafile=str(root / "ca.pem"))
        self.api = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.ssl)
        )
        self.token = None
        self.seals = {}
        for name in ("generation-1", "generation-2", "wrong"):
            fd = os.memfd_create("synthetic-lab-" + name)
            os.write(fd, secrets.token_bytes(32))
            self.seals[name] = fd
        self.server = None

    def call(self, path, data=None, method=None, status=200, token=True, raw=False):
        headers = {"Content-Type": "application/json"}
        if token and self.token:
            headers["X-Vault-Token"] = self.token
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        req = urllib.request.Request(self.addr + "/v1/" + path, data, headers, method=method)
        try:
            resp = self.api.open(req, timeout=60 if path == "sys/init" else 15)
        except urllib.error.HTTPError as exc:
            resp = exc
        with resp:
            body = resp.read()
            if resp.status not in (status if isinstance(status, tuple) else (status,)):
                raise AssertionError(
                    f"{method or ('POST' if data else 'GET')} {path}: expected {status}, got {resp.status}"
                )
        return body if raw else (json.loads(body) if body else {})

    def start(
        self,
        name,
        *,
        missing=False,
        generation="generation-1",
        previous=None,
        wrong=False,
        output=subprocess.DEVNULL,
    ):
        storage = self.root / name
        storage.mkdir(exist_ok=True)
        # Exercise the shipped template, substituting only lab addresses and paths.
        hcl = (self.deployment / "deploy/openbao/server.hcl").read_text()
        port = self.addr.rsplit(":", 1)[1]
        cluster = str(fresh_port())
        self.admin_port = fresh_port()
        current = self.seals["wrong" if wrong else generation]
        inherited = [] if missing else [current]
        key_id = f'current_key_id = "{generation}"'
        if previous:
            inherited.append(self.seals[previous])
            key_id += f'\n  previous_key_id = "{previous}"'
            key_id += f'\n  previous_key = "file:///proc/self/fd/{self.seals[previous]}"'
        changes = {
            'current_key_id = "generation-1"': key_id,
            "/var/log/openbao/audit.jsonl": str(self.root / "audit.log"),
            "bao.example.internal:8200": "127.0.0.1:" + port,
            "bao.example.internal:8201": "127.0.0.1:" + cluster,
            "192.0.2.10:8200": "127.0.0.1:" + port,
            "192.0.2.10:8201": "127.0.0.1:" + cluster,
            "127.0.0.1:8210": "127.0.0.1:" + str(self.admin_port),
            "/var/lib/openbao": str(storage),
            "/usr/local/lib/trinium/plugins": str(self.plugins),
            "/etc/trinium/server.pem": str(self.root / "server.pem"),
            "/etc/trinium/client-ca.pem": str(self.root / "ca.pem"),
            "/run/credentials/trinium-openbao.service/tls-key": str(self.root / "server.key"),
            "/run/credentials/trinium-openbao.service/seal-key": str(self.root / "absent")
            if missing
            else "/proc/self/fd/" + str(current),
        }
        for old, new in changes.items():
            hcl = hcl.replace(old, new)
        conf = self.root / "server.hcl"
        conf.write_text(hcl)
        self.server = subprocess.Popen(
            [self.bao, "server", "-config=" + str(conf)],
            env=self.env,
            pass_fds=inherited,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        for _ in range(150):
            if self.server.poll() is not None:
                if missing or wrong:
                    return
                raise AssertionError("OpenBao startup failed")
            try:
                health = self.call("sys/seal-status", token=False)
                if missing or wrong:
                    assert health["sealed"]
                return
            except (urllib.error.URLError, ConnectionError) as exc:
                last = str(exc)
                time.sleep(0.08)
        raise AssertionError("OpenBao startup timed out: " + last)

    def stop(self):
        if self.server and self.server.poll() is None:
            self.server.send_signal(signal.SIGTERM)
            try:
                self.server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.server.kill()
                self.server.wait()

    def init(self):
        made = self.call("sys/init", {"recovery_shares": 1, "recovery_threshold": 1}, "PUT")
        self.token = made["root_token"]
        self.recovery = made.get("recovery_keys_base64") or made.get("recovery_keys") or []
        for _ in range(100):
            if not self.call("sys/seal-status")["sealed"]:
                return
            time.sleep(0.1)
        raise AssertionError("lab unseal timed out")

    def run(self, *args, data=b"", ok=True):
        result = subprocess.run(
            args, input=data, env=self.env, cwd=self.root, capture_output=True, timeout=20
        )
        categories = (
            "credential context refused",
            "identity or trust",
            "OpenBao request failed",
            "no access is currently granted",
            "record invalid",
            "invalid Trinium",
            "told us to quit",
            "bad config",
            "not a git repository",
            "repository not found",
            "unable to access",
            "terminal prompts disabled",
            "not found",
            "certificate verification failed",
            "unsupported",
            "certificate",
            "CAfile",
            "GnuTLS",
            "TLS",
            "HTTP/",
            "The requested URL returned error",
            "Failed to connect",
            "SSL",
            "403",
            "401",
            "404",
            "501",
            "redirect",
            "recv error",
            "protocol",
            "unable to get local issuer",
            "timed out",
        )
        # ok=None leaves the judgement to the caller.
        assert ok is None or (result.returncode == 0) == ok, (
            args[0],
            args[1],
            result.returncode,
            [c for c in categories if c.encode() in result.stderr],
        )
        return result

    def use_identity(self, name):
        (self.profile / "client.pem").write_bytes((self.root / (name + ".pem")).read_bytes())
        if self.identity.exists():
            self.identity.chmod(0o600)
        self.identity.write_bytes((self.root / (name + ".key")).read_bytes())
        self.identity.chmod(0o400)

    def configure_cert(self, name):
        self.call(
            "auth/cert/certs/machine",
            {
                "certificate": (self.root / (name + ".pem")).read_text(),
                "token_policies": ["machine"],
                "token_no_default_policy": True,
                "token_ttl": "45s",
                "token_explicit_max_ttl": "45s",
            },
            status=204,
        )

    def close(self):
        self.stop()
        for fd in self.seals.values():
            os.close(fd)


def exercise(lab, git_server):
    host = "127.0.0.1:" + str(git_server.server_port)
    repo = "namespace/project.git"
    route = {"provider": "fixture", "host": host, "path": repo, "username": "fixture-user"}
    config = {
        "address": lab.addr,
        "role": "machine",
        "auth": "cert",
        "protection": "systemd-runtime",
        "routes": [route],
    }

    def save_config():
        (lab.profile / "config.json").write_text(json.dumps(config))

    save_config()
    (lab.profile / "ca.pem").write_bytes((lab.root / "ca.pem").read_bytes())
    lab.use_identity("client")
    protocol = f"protocol=https\nhost={host}\npath={repo}\nusername=fixture-user\n\n".encode()

    def helper(data=protocol):
        return lab.run("git-credential-trinium", "get", data=data)

    def denied(data=protocol):
        r = helper(data)
        assert r.stdout == b"quit=true\n\n"
        assert git_server.credentials["fixture-user"].encode() not in r.stderr

    def wait_read(value):
        for _ in range(80):
            if b"password=" + value.encode() + b"\n" in helper().stdout:
                return
            time.sleep(0.15)
        raise AssertionError("expected fixture unavailable")

    def git(ok=True, username=None):
        return lab.run(
            "git",
            "-c",
            "include.path=" + str(lab.root / "managed.inc"),
            "-c",
            "http.sslCAInfo=" + str(lab.root / "ca.pem"),
            "ls-remote",
            "https://" + (username + "@" if username else "") + host + "/" + repo,
            ok=ok,
        )

    lab.start("original")
    lab.init()
    assert "trinium/" in lab.call("sys/audit")["data"]
    lab.call("sys/mounts/trinium", {"type": "kv", "options": {"version": "2"}}, status=204)
    lab.call("trinium/config", {"max_versions": 1, "cas_required": True}, status=204)
    lab.call("sys/auth/cert", {"type": "cert"}, status=204)
    policy = lab.run("triniumctl", "policy").stdout.decode()
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=204)
    lab.configure_cert("client")
    key = "/".join(["trinium/data/git", "fixture", host, repo, "fixture-user/pat"])

    def register(version, value, expiry=""):
        return lab.call(
            key,
            {
                "options": {"cas": version},
                "data": {"username": "fixture-user", "password": value, "expires_at": expiry},
            },
        )["data"]["version"]

    first = git_server.credentials["fixture-user"]
    other_key = key.replace(repo, "other/private.git")
    lab.call(
        other_key,
        {
            "options": {"cas": 0},
            "data": {"username": "fixture-user", "password": secrets.token_hex(24)},
        },
    )
    op_policy = policy.replace('["read"]', '["create","update","read"]')
    lab.call("sys/policies/acl/registrar", {"policy": op_policy}, status=204)
    registrar = lab.call(
        "auth/token/create", {"policies": ["registrar"], "no_default_policy": True, "ttl": "5m"}
    )["auth"]["client_token"]

    def administer(argv, answers):
        with (
            patch.dict(
                os.environ,
                {**lab.env, "SSLKEYLOGFILE": str(lab.root / "registrar-keylog")},
                clear=True,
            ),
            patch.object(sys, "argv", ["credential.py"] + argv),
            patch("getpass.getpass", side_effect=answers),
            contextlib.redirect_stdout(io.StringIO()) as result,
        ):
            runpy.run_path(str(lab.deployment / "scripts/credential.py"), run_name="__main__")
        assert first not in result.getvalue() and registrar not in result.getvalue()
        return result.getvalue()

    def registrar_refused(reason):
        try:
            administer(["expiry", "--route", "0"], [registrar])
        except SystemExit as exc:
            assert reason in str(exc)
        else:
            raise AssertionError("registrar unexpectedly completed request")

    for invalid in ("2027-1-01T00:00:00Z", "2027-02-29T00:00:00Z", ""):
        with contextlib.redirect_stderr(io.StringIO()) as usage:
            try:
                administer(["put", "--route", "0", "--cas", "0", "--expires", invalid], [])
            except SystemExit as exc:
                assert exc.code == 2 and "YYYY-MM-DD" in usage.getvalue()
            else:
                raise AssertionError("registrar accepted malformed expiration")
    assert "version 1" in administer(["put", "--route", "0", "--cas", "0"], [registrar, first])
    assert "unknown" in administer(["expiry"], [registrar])
    assert not (lab.root / "registrar-keylog").exists()
    print("PASS scoped registrar, versioned registration and expiration report", flush=True)
    try:
        administer(["put", "--route", "0", "--cas", "0"], [registrar, first])
    except SystemExit as exc:
        assert "HTTP 400" in str(exc)
    else:
        raise AssertionError("stale CAS write accepted")
    (lab.root / "managed.inc").write_bytes(lab.run("triniumctl", "git-config").stdout)
    direct = helper()
    assert first.encode() in direct.stdout, direct.stderr.decode()[:90]
    assert REF.encode() in git().stdout
    print(
        "PASS certificate login, literal policy, KV read and authenticated Linux Git ls-remote",
        flush=True,
    )
    # Two account-specific PATs share the same host, port and repository.
    config["routes"].append({**route, "username": "second"})
    save_config()
    full_policy = lab.run("triniumctl", "policy").stdout.decode()
    lab.call("sys/policies/acl/machine", {"policy": full_policy}, status=204)
    lab.call(
        key.replace("/fixture-user/pat", "/second/pat"),
        {
            "options": {"cas": 0},
            "data": {"username": "second", "password": git_server.credentials["second"]},
        },
    )
    (lab.root / "managed.inc").write_bytes(lab.run("triniumctl", "git-config").stdout)
    git(ok=False)
    assert b"refs/tags/second" in git(username="second").stdout
    assert b"refs/tags/fixture" in git(username="fixture-user").stdout
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=204)
    git(ok=False, username="second")
    assert b"refs/tags/fixture" in git(username="fixture-user").stdout
    config["routes"].pop()
    save_config()
    (lab.root / "managed.inc").write_bytes(lab.run("triniumctl", "git-config").stdout)
    print(
        "PASS same-repository accounts require a username; withdrawing one leaves the other working",
        flush=True,
    )
    # Exercise OpenBao authorization even with a caller-controlled local route map.
    config["routes"][0]["path"] = "other/private.git"
    save_config()
    denied(protocol.replace(repo.encode(), b"other/private.git"))
    config["routes"][0]["path"] = repo
    save_config()
    for changed in [
        protocol.replace(b"username=fixture-user", b"username=other"),
        protocol.replace(host.encode(), b"unknown.invalid"),
        protocol.replace(repo.encode(), b"namespace/../project.git"),
        protocol.replace(b"protocol=https", b"protocol=http"),
        protocol.replace(b"path=", b"path=one\npath="),
    ]:
        denied(changed)
    # A missing binary must stop at the independent guard. A preceding global
    # helper that would persist on approve must also be excluded by the reset.
    marker = lab.root / "unexpected-helper"
    chain = [
        "git",
        "-c",
        "credential.helper=!touch unexpected-helper",
        "-c",
        "include.path=" + str(lab.root / "managed.inc"),
        "credential",
    ]
    lab.run(*chain, "approve", data=protocol[:-1] + b"password=" + first.encode() + b"\n\n")
    with patch.dict(lab.env, {"PATH": "/usr/bin:/bin"}):
        refused = lab.run(*chain, "fill", data=protocol, ok=False)
        assert not refused.stdout and b"told us to quit" in refused.stderr
    assert not marker.exists()
    print("PASS missing helper guard and exclusion of inherited store", flush=True)
    for op in ("store", "erase"):
        assert not lab.run(
            "git-credential-trinium",
            op,
            data=protocol[:-1] + b"password=" + first.encode() + b"\n\n",
        ).stdout
    assert lab.call(key)["data"]["metadata"]["version"] == 1
    lab.identity.chmod(0o644)
    denied()
    lab.identity.chmod(0o400)
    lab.use_identity("foreign")
    denied()
    lab.use_identity("expired")
    denied()
    lab.use_identity("client")
    version = register(1, secrets.token_hex(24))
    git(ok=False)
    git_server.credentials["fixture-user"] = lab.call(key)["data"]["data"]["password"]
    assert REF.encode() in git().stdout
    version = register(version, git_server.credentials["fixture-user"], "2001-01-01T00:00:00Z")
    denied()
    for days, bucket in [(3, 7), (10, 14), (25, 30)]:
        when = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        result = administer(
            ["put", "--route", "0", "--cas", str(version), "--expires", when],
            [registrar, git_server.credentials["fixture-user"]],
        )
        version += 1
        assert f"registered version {version}" in result
        assert f"within {bucket} days" in administer(["expiry"], [registrar])
        assert REF.encode() in git().stdout
    print(
        "PASS registrar rejects malformed UTC dates before prompts; accepted dates work in Git",
        flush=True,
    )
    version = register(version, git_server.credentials["fixture-user"])
    print(
        "PASS unauthorized routes, identities, invalid inputs, provider rejection, rotation and expiration",
        flush=True,
    )
    # Obtain an ordinary service token out of band; removal of the role alone
    # must not be mistaken for revocation of that pre-existing token.
    userctx = ssl.create_default_context(cafile=str(lab.root / "ca.pem"))
    userctx.load_cert_chain(lab.root / "client.pem", lab.root / "client.key")
    auth = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=userctx)
    )
    req = urllib.request.Request(lab.addr + "/v1/auth/cert/login", b'{"name":"machine"}')
    with auth.open(req, timeout=5) as res:
        session = json.load(res)["auth"]
    root_token = lab.token
    lab.token = session["client_token"]
    lab.call(other_key, status=403)
    lab.call("trinium/metadata/git", method="LIST", status=403)
    lab.call(key, {"options": {"cas": version}, "data": {}}, status=403)
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=403)
    lab.token = root_token
    lab.call("auth/cert/certs/machine", method="DELETE", status=204)
    denied()
    lab.call("auth/token/revoke-accessor", {"accessor": session["accessor"]}, status=204)
    root_token = lab.token
    lab.token = session["client_token"]
    lab.call(key, status=403)
    lab.token = root_token
    lab.use_identity("renewed")
    csr = lab.run("triniumctl", "csr", "renewed").stdout
    signed = subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-set_serial",
            str(secrets.randbits(96)),
            "-days",
            "2",
            "-extfile",
            "extensions",
        ],
        cwd=lab.root,
        input=csr,
        capture_output=True,
        check=True,
    ).stdout
    (lab.root / "renewed.pem").write_bytes(signed)
    lab.configure_cert("renewed")
    lab.use_identity("client")
    denied()
    lab.use_identity("renewed")
    assert REF.encode() in git().stdout
    print("PASS role withdrawal, existing token revocation and replacement certificate", flush=True)
    lab.call("sys/auth/approle", {"type": "approle"}, status=204)
    lab.call(
        "auth/approle/role/machine",
        {
            "token_policies": "machine",
            "token_no_default_policy": True,
            "token_explicit_max_ttl": "45s",
            "secret_id_ttl": "5m",
        },
        status=204,
    )
    config["role"] = lab.call("auth/approle/role/machine/role-id")["data"]["role_id"]
    sid = lab.call("auth/approle/role/machine/secret-id", {})["data"]
    lab.identity.chmod(0o600)
    lab.identity.write_text(sid["secret_id"])
    config["auth"] = "approle"
    save_config()
    assert REF.encode() in git().stdout
    lab.call(
        "auth/approle/role/machine/secret-id-accessor/destroy",
        {"secret_id_accessor": sid["secret_id_accessor"]},
        status=204,
    )
    denied()
    config.update(role="machine", auth="cert")
    save_config()
    lab.use_identity("renewed")
    print("PASS AppRole fallback and SecretID revocation", flush=True)
    # An unrelated TLS root and a valid TLS endpoint issuing a redirect.
    (lab.profile / "ca.pem").write_bytes((lab.root / "foreign.pem").read_bytes())
    denied()
    registrar_refused("TLS trust")
    (lab.profile / "ca.pem").write_bytes((lab.root / "ca.pem").read_bytes())
    config["address"] = "https://" + host
    save_config()
    git_server.redirect = True
    denied()
    assert git_server.redirect_count == 1 and git_server.follow_count == 0
    registrar_refused("HTTP 302")
    git(ok=False)
    assert git_server.follow_count == 0
    git_server.redirect = False
    config["address"] = lab.addr.replace("127.0.0.1", "localhost")
    save_config()
    denied()
    registrar_refused("TLS trust")
    print(
        "PASS registrar rejects untrusted certificates, wrong hostnames and redirects", flush=True
    )
    config["address"] = lab.addr
    save_config()
    lab.call(
        "sys/policies/acl/backup",
        {"policy": (lab.deployment / "deploy/openbao/backup.hcl").read_text()},
        status=204,
    )
    lab.call(
        "auth/cert/certs/snapshot",
        {
            "certificate": (lab.root / "foreign.pem").read_text(),
            "token_policies": ["backup"],
            "token_no_default_policy": True,
            "token_explicit_max_ttl": "45s",
        },
        status=204,
    )
    (lab.root / "backup.pem").write_bytes((lab.root / "foreign.pem").read_bytes())
    (lab.runtime / "tls-key").write_bytes((lab.root / "foreign.key").read_bytes())
    with patch.dict(
        lab.env,
        {
            "STATE_DIRECTORY": str(lab.root),
            "CONFIGURATION_DIRECTORY": str(lab.root),
            "BAO_ADDR": lab.addr,
            "SSLKEYLOGFILE": str(lab.root / "backup-keylog"),
        },
    ):
        lab.run("sh", str(lab.deployment / "deploy/openbao/backup.sh"))
    assert not (lab.root / "backup-keylog").exists()
    print("PASS registrar and backup TLS sessions leave no requested key log", flush=True)
    (snapfile,) = lab.root.glob("*.snap")
    snapshot = snapfile.read_bytes()
    print("PASS shipped backup script using snapshot-only certificate", flush=True)
    with tarfile.open(fileobj=io.BytesIO(snapshot), mode="r:gz") as snap:
        assert "SHA256SUMS" in snap.getnames()
    prior = git_server.credentials["fixture-user"]
    replacement = secrets.token_hex(24)
    version = register(version, replacement)
    lab.stop()
    denied()
    lab.start("original", missing=True)
    denied()
    lab.stop()
    with tempfile.TemporaryFile(dir=lab.root) as diagnostic:
        lab.start("original", wrong=True, output=diagnostic)
        # A refusal during ordinary Raft startup would be a false positive.
        # Require an actual authenticated decryption failure from this process.
        for _ in range(150):
            if b"message authentication failed" in os.pread(diagnostic.fileno(), 1 << 20, 0):
                break
            time.sleep(0.1)
        else:
            raise AssertionError("wrong-key decryption failure was not observed")
        if lab.server.poll() is None:
            assert lab.call("sys/seal-status", token=False)["sealed"]
        denied()
    lab.stop()
    lab.start("original")
    wait_read(replacement)
    git(ok=False)
    print(
        "PASS wrong bytes with the correct seal ID deny reads; original key recovers the replacement record",
        flush=True,
    )
    lab.stop()
    lab.start("restored")
    lab.init()
    # Destructive force restore is restricted to this freshly initialized fixture.
    lab.call("sys/storage/raft/snapshot-force", snapshot, status=204)
    lab.token = root_token
    wait_read(prior)
    assert REF.encode() in git().stdout
    lab.use_identity("client")
    denied()
    lab.use_identity("renewed")

    print(
        "PASS TLS trust, redirect refusal, outage, missing seal and isolated Raft restore",
        flush=True,
    )
    lab.stop()
    lab.start("restored", generation="generation-2", previous="generation-1")
    wait_read(prior)
    lab.stop()
    lab.start("restored", generation="generation-2")
    wait_read(prior)
    new_snapshot = lab.call("sys/storage/raft/snapshot", raw=True)
    lab.stop()
    lab.start("rotated-restore", generation="generation-2")
    lab.init()
    lab.call("sys/storage/raft/snapshot-force", new_snapshot, status=204)
    lab.token = root_token
    wait_read(prior)
    assert REF.encode() in git().stdout
    print(
        "PASS two-generation seal rotation, restart and fresh snapshot restore with only the new key",
        flush=True,
    )
    audit = (lab.root / "audit.log").read_bytes()
    inline = (
        base64.urlsafe_b64encode(
            json.dumps(
                {"key": "secret_id", "value": sid["secret_id"]}, separators=(",", ":")
            ).encode()
        )
        .decode()
        .rstrip("=")
    )
    for secret in [
        prior,
        first,
        replacement,
        git_server.credentials["second"],
        registrar,
        sid["secret_id"],
        inline,
        root_token,
    ]:
        assert secret.encode() not in audit
        for p in list(lab.profile.iterdir()) + [lab.root / "managed.inc"]:
            assert secret.encode() not in p.read_bytes()
    print("PASS audit and managed client files contain no fixture PAT or token", flush=True)
    # Rotate the running node's sole audit descriptor onto a private FIFO.
    # Prove reads work with its sink open before withdrawing the reader.
    audit_path = lab.root / "audit.log"
    audit_path.rename(lab.root / "audit.saved")
    os.mkfifo(audit_path, 0o600)
    reader = os.open(audit_path, os.O_RDONLY | os.O_NONBLOCK)
    received = threading.Event()
    finish = threading.Event()

    def drain():
        while not finish.is_set():
            if select.select([reader], [], [], 0.05)[0] and os.read(reader, 65536):
                received.set()

    worker = threading.Thread(target=drain)
    worker.start()
    try:
        lab.server.send_signal(signal.SIGHUP)
        for _ in range(30):
            assert prior.encode() in helper().stdout
            if received.wait(0.1):
                break
        else:
            raise AssertionError("audit rotation did not reach fixture sink")
    finally:
        finish.set()
        worker.join()
        os.close(reader)
    denied()
    assert not lab.call("sys/seal-status")["sealed"]
    print("PASS active unsealed server refuses reads after loss of its only audit sink", flush=True)


class Hub(http.server.BaseHTTPRequestHandler):
    """Loopback stand-in for the GitHub API used only with --plugin."""

    def log_message(self, *args):
        pass

    def reply(self, status, value=None):
        body = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/app/installations"):
            self.reply(200, [{"id": 77, "account": {"login": "namespace"}}])
        else:
            self.reply(404, {})

    def outage(self):
        """Stand in for the provider being down: drop the connection, answer 503, or hang first."""
        mode = getattr(self.server, "outage", None)
        if mode is None:
            return False
        self.server.outage_hits += 1
        if mode == 503:
            self.reply(503, {"message": "unavailable"})
            return True
        if mode == "hang":
            time.sleep(self.server.hang)
        self.close_connection = True
        with contextlib.suppress(OSError):
            self.connection.shutdown(socket.SHUT_RDWR)
        return True

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.outage():
            return
        if self.path != "/app/installations/77/access_tokens" or not self.headers.get(
            "Authorization", ""
        ).startswith("Bearer "):
            self.reply(404, {})
            return
        token = "ghs_" + secrets.token_hex(20)
        self.server.asked.append(body)
        asked = body.get("permissions", {})
        level = "read"
        for name, mark in (("write", ("contents", "write")), ("pr", ("pull_requests", "write")),
                           ("ci", ("checks", "read")), ("logs", ("actions", "read")), ("issues", ("issues", "write"))):
            if asked.get(mark[0]) == mark[1]:
                level = name
                break
        self.server.level.setdefault(level, set()).add(token)
        self.server.valid.add(token)
        expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        self.reply(
            201,
            {
                "token": token,
                "expires_at": expires,
                "permissions": body.get("permissions", {}),
                "repositories": [{"name": n} for n in body.get("repositories", [])],
            },
        )

    def do_DELETE(self):
        if self.outage():
            return
        token = self.headers.get("Authorization", "").split(" ")[-1]
        self.server.valid.discard(token)
        self.server.revoked.add(token)
        self.reply(204)


def exercise_health(lab):
    """scripts/health.py against the running server: no credential, one line per check, exit 0, 1 or 2."""
    script = str(lab.deployment / "scripts/health.py")
    folder = lab.root / "health"
    folder.mkdir()
    snapshots = folder / "snapshots"
    snapshots.mkdir()

    def run(**changes):
        # The lab's server certificate lives about a day, so the baseline warns only on the last day.
        config = {"address": lab.addr, "ca_file": str(lab.root / "ca.pem"), "cert_warn_days": 1}
        config.update(changes)
        (folder / "health.json").write_text(json.dumps(config))
        r = subprocess.run(
            [sys.executable, "-I", script, "--config", str(folder / "health.json")],
            env={"PATH": os.environ["PATH"]}, capture_output=True, timeout=30,
        )
        assert r.stderr == b"", r.stderr
        return r.returncode, r.stdout.decode()

    code, out = run()
    assert code == 0 and out.count("\n") == 3 and "ok   server: active and unsealed, version 2." in out, (code, out)
    assert "ok   server certificate: " in out and "ok   clock: " in out, out
    code, out = run(expected_version="0.0.0")
    assert code == 1 and "warn version: server reports 2." in out and "expected 0.0.0" in out, (code, out)
    code, out = run(cert_warn_days=100000)
    assert code == 1 and "warn server certificate: ends in " in out, (code, out)
    code, out = run(backup_dir=str(snapshots))
    assert code == 2 and "FAIL backup: no readable snapshot" in out, (code, out)
    (snapshots / "old.snap").write_bytes(b"x")
    os.utime(snapshots / "old.snap", (time.time() - 30 * 3600,) * 2)
    code, out = run(backup_dir=str(snapshots))
    assert code == 2 and "FAIL backup: newest snapshot is 30.0 hours old (limit 26)" in out, (code, out)
    (snapshots / "new.snap").write_bytes(b"x")
    code, out = run(backup_dir=str(snapshots))
    assert code == 0 and "ok   backup: newest snapshot is 0.0 hours old" in out, (code, out)
    # A wrong CA, a dead address and a bad configuration each fail closed with one line.
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
         "-subj", "/CN=unrelated", "-keyout", str(folder / "other.key"), "-out", str(folder / "other.pem")],
        capture_output=True, check=True,
    )
    code, out = run(ca_file=str(folder / "other.pem"))
    assert (code, out) == (2, "FAIL server: TLS validation failed (wrong CA, wrong name or expired certificate)\n"), (code, out)
    code, out = run(address="https://127.0.0.1:" + str(fresh_port()))
    assert (code, out) == (2, "FAIL server: not reachable within 10 seconds\n"), (code, out)
    for bad in ({"token": "x"}, {"address": "http://127.0.0.1:8200"}, {"cert_warn_days": "14"}):
        code, out = run(**bad)
        assert code == 2 and out.startswith("FAIL configuration: "), (bad, code, out)
    # Last, because nothing after this step needs the server: seal it and require the check to fail on that alone.
    lab.call("sys/seal", method="PUT", status=(200, 204))
    assert lab.call("sys/seal-status", token=False)["sealed"]
    code, out = run()
    assert code == 2 and "FAIL server: sealed (HTTP 503)" in out and "ok   server certificate: " in out, (code, out)
    assert "active and unsealed" not in out, out
    # A new node on fresh storage, never initialized, at the same address.
    lab.stop()
    lab.start("health-uninitialized")
    assert not lab.call("sys/seal-status", token=False)["initialized"]
    code, out = run()
    assert code == 2 and "FAIL server: not initialized (HTTP 501)" in out, (code, out)
    print("PASS health check: active server passes; sealed and uninitialized servers, version, certificate, backup,"
          " TLS and reachability problems are reported", flush=True)


def exercise_app(lab, git_server, plugin=None):
    """Short-lived token routes, access requests and time-boxed grants.

    Without --plugin a KV v1 mount stands in for the token engine, so identity,
    policy, expiry and the operator tool are exercised against the real server
    while the values returned are fixtures. With --plugin the pinned engine
    mints against a loopback stand-in for the provider API.
    """
    host = "127.0.0.1:" + str(git_server.server_port)
    repo = "namespace/project.git"
    mount = "trinium-github"
    route = {
        "provider": "github",
        "host": host,
        "path": repo,
        "username": "x-access-token",
        "type": "app",
        "access": ["write", "read"],
        "standing": ["read"],
    }
    config = {
        "address": lab.addr,
        "role": "machine",
        "auth": "cert",
        "protection": "systemd-runtime",
        "routes": [route],
    }
    (lab.profile / "config.json").write_text(json.dumps(config))
    (lab.profile / "ca.pem").write_bytes((lab.root / "ca.pem").read_bytes())
    lab.use_identity("client")
    protocol = f"protocol=https\nhost={host}\npath={repo}\nusername=x-access-token\n\n".encode()
    future = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    lab.start("app")
    lab.init()
    root_token = lab.token
    lab.call("sys/mounts/trinium", {"type": "kv", "options": {"version": "2"}}, status=204)
    lab.call("trinium/config", {"max_versions": 1, "cas_required": True}, status=204)
    lab.call("sys/auth/cert", {"type": "cert"}, status=204)
    catalog = json.loads(lab.run("triniumctl", "routes").stdout)
    sets = catalog["routes"][0]["sets"]
    assert catalog["grant_policy"] == "trinium-grant.machine" and set(sets) == {"read", "write"}
    hub = None
    if plugin:
        target = lab.plugins / mount
        target.write_bytes(plugin.read_bytes())
        target.chmod(0o700)
        lab.call(
            "sys/plugins/catalog/secret/" + mount,
            {"sha256": hashlib.sha256(plugin.read_bytes()).hexdigest(), "command": mount},
            status=(200, 204),
        )
        lab.call("sys/mounts/" + mount, {"type": mount}, status=204)
        hub = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hub)
        hub.asked, hub.valid, hub.revoked = [], set(), set()
        hub.level = {"read": set(), "write": set()}
        hub.outage, hub.outage_hits, hub.hang = None, 0, 14
        threading.Thread(target=hub.serve_forever, daemon=True).start()
        key = subprocess.run(
            ["openssl", "genrsa", "-traditional", "2048"], capture_output=True, check=True
        ).stdout.decode()
        lab.call(
            mount + "/config",
            {
                "app_id": 4242,
                "prv_key": key,
                "base_url": "http://127.0.0.1:" + str(hub.server_port),
                "exclude_repository_metadata": True,
            },
            status=(200, 204),
        )
        git_server.credentials = {"x-access-token": hub.valid}
        level_tokens = hub.level
    else:
        lab.call("sys/mounts/" + mount, {"type": "kv", "options": {"version": "1"}}, status=204)
        lab.call(mount + "/installations", {"namespace": 77}, status=204)
        level_tokens = {lv: {"ghs_" + secrets.token_hex(20)} for lv in sets}
        for lv, name in sets.items():
            (value,) = level_tokens[lv]
            lab.call(f"{mount}/token/{name}", {"token": value, "expires_at": future}, status=204)
        git_server.credentials = {"x-access-token": set().union(*level_tokens.values())}
    policy = lab.run("triniumctl", "policy").stdout.decode()
    assert sets["read"] in policy and sets["write"] not in policy and "*" not in policy
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=204)
    lab.call(
        "auth/cert/certs/machine",
        {
            "certificate": (lab.root / "client.pem").read_text(),
            "token_policies": ["machine", "trinium-grant.machine"],
            "token_no_default_policy": True,
            "token_ttl": "6s" if plugin else "45s",
            "token_explicit_max_ttl": "6s" if plugin else "45s",
        },
        status=204,
    )
    operators = {}
    for name in ("provisioner", "approver", "revoker"):
        text = (lab.deployment / f"deploy/openbao/{name}.example.hcl").read_text()
        lab.call("sys/policies/acl/" + name, {"policy": text}, status=204)
    for name, policies in {
        "provisioner": ["provisioner"],
        "approver": ["approver"],
        "revoker": ["approver", "revoker"],
    }.items():
        operators[name] = lab.call(
            "auth/token/create", {"policies": policies, "no_default_policy": True, "ttl": "10m"}
        )["auth"]["client_token"]
    tool = str(lab.deployment / "scripts/grants.py")

    def operate(who, *argv, answers=("yes",)):
        with (
            patch.dict(os.environ, lab.env, clear=True),
            patch.object(sys, "argv", ["grants.py", *argv]),
            patch("getpass.getpass", return_value=operators[who]),
            patch("builtins.input", side_effect=list(answers)),
            contextlib.redirect_stdout(io.StringIO()) as result,
        ):
            runpy.run_path(tool, run_name="__main__")
        assert operators[who] not in result.getvalue()
        return result.getvalue()

    def refused(reason, who, *argv, answers=("yes",)):
        try:
            operate(who, *argv, answers=answers)
        except SystemExit as exc:
            assert reason in str(exc), str(exc)
        else:
            raise AssertionError("operator tool unexpectedly completed: " + " ".join(argv))

    def helper(ok_level=None, env=None):
        with patch.dict(lab.env, env or {}):
            r = lab.run("git-credential-trinium", "get", data=protocol)
        if ok_level is None:
            assert r.stdout == b"quit=true\n\n", r.stdout[:40]
            return r
        lines = dict(line.split("=", 1) for line in r.stdout.decode().split())
        assert lines["username"] == "x-access-token" and lines["password"] in level_tokens[ok_level], (
            ok_level,
            r.stderr.decode()[:120],
        )
        return lines["password"]

    def access():
        out = lab.run("triniumctl", "access").stdout.decode().splitlines()
        return {line.split()[2].rstrip(":"): line.endswith(": granted") for line in out}

    def git(ok=True):
        return lab.run(
            "git",
            "-c",
            "include.path=" + str(lab.root / "managed.inc"),
            "-c",
            "http.sslCAInfo=" + str(lab.root / "ca.pem"),
            "ls-remote",
            "https://" + host + "/" + repo,
            ok=ok,
        )

    # The provisioner fixes scope and eligibility. Nothing is granted by it.
    refused("does not belong to the repository owner", "provisioner", "define", "--route", "0", "--level", "read", "--installation", "78")
    refused("not confirmed", "provisioner", "define", "--route", "0", "--level", "read", "--installation", "77", answers=("no",))
    for lv in ("read", "write"):
        assert "Stored and verified" in operate(
            "provisioner", "define", "--route", "0", "--level", lv, "--installation", "77"
        )
        stored = lab.call(f"{mount}/permissionset/{sets[lv]}")["data"]
        assert stored["repositories"] == ["project"] and stored["permissions"]["contents"] == lv
    try:
        operate("approver", "define", "--route", "0", "--level", "read", "--installation", "77")
    except SystemExit as exc:
        assert "HTTP 403" in str(exc)
    else:
        raise AssertionError("approver could define scope")
    print("PASS provisioner defines one-repository permission sets and role eligibility", flush=True)

    (lab.root / "managed.inc").write_bytes(lab.run("triniumctl", "git-config").stdout)
    first = helper("read")
    assert REF.encode() in git().stdout and git_server.used in level_tokens["read"]
    assert access() == {"write": False, "read": True}
    helper(env={"TRINIUM_LEVEL": "write"})
    helper(env={"TRINIUM_LEVEL": "admin"})
    print("PASS standing read access: login, mint path, Git ls-remote and access report", flush=True)

    filed = lab.run("triniumctl", "request", "0", "write", "2", "push", "the", "fix").stdout.decode()
    ident = filed.split()[1]
    assert len(ident) == 32 and f"grants.py approve machine {ident}" in filed
    lab.run("triniumctl", "request", "0", "admin", "2", ok=False)
    lab.run("triniumctl", "request", "0", "write", "25", ok=False)
    assert access() == {"write": False, "read": True}
    # The requester holds create only: no read, list, overwrite or other role.
    userctx = ssl.create_default_context(cafile=str(lab.root / "ca.pem"))
    userctx.load_cert_chain(lab.root / "client.pem", lab.root / "client.key")
    auth = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=userctx)
    )
    req = urllib.request.Request(lab.addr + "/v1/auth/cert/login", b'{"name":"machine"}')
    with auth.open(req, timeout=5) as res:
        lab.token = json.load(res)["auth"]["client_token"]
    record = {"options": {"cas": 0}, "data": {"v": 1}}
    lab.call(f"trinium/data/requests/machine/{ident}", status=403)
    lab.call(f"trinium/data/requests/machine/{ident}", record, status=(400, 403))
    lab.call("trinium/metadata/requests/machine/", method="LIST", status=403)
    lab.call("trinium/data/requests/other/" + "0" * 32, record, status=403)
    lab.call("trinium/data/grants/machine", status=403)
    lab.call("trinium/data/eligible/machine", record, status=403)
    lab.call("sys/policies/acl/trinium-grant.machine", {"policy": policy}, status=403)
    lab.call(f"{mount}/token", status=403)
    lab.call(f"{mount}/token/{sets['write']}", status=403)
    lab.call(f"{mount}/permissionset/{sets['read']}", status=403)
    lab.call(f"{mount}/config", status=403)
    lab.token = root_token
    assert lab.call(f"trinium/data/requests/machine/{ident}")["data"]["data"]["reason"] == "push the fix"
    print("PASS access request is create-only and grants nothing by itself", flush=True)

    listing = operate("approver", "pending")
    assert f"machine {ident}" in listing and "push the fix" in listing and "write on" in listing
    refused("not confirmed", "approver", "approve", "machine", ident, answers=("y",))
    assert access()["write"] is False
    shown = operate("approver", "approve", "machine", ident, "--hours", "1")
    assert "repository project" in shown and "contents=write" in shown and "Granted until" in shown
    assert "No pending requests" in operate("approver", "pending")
    assert access() == {"write": True, "read": True}
    helper("write")
    assert helper("read", env={"TRINIUM_LEVEL": "read"})
    assert REF.encode() in git().stdout and git_server.used in level_tokens["write"]
    assert sets["write"] in operate("approver", "active")
    print("PASS operator approval opens a write window; pinned level still yields read", flush=True)

    # Untrusted request content: unknown set, inconsistent names, extra fields,
    # and a real set this role was never made eligible for.
    other = sets["write"].replace("project", "private")
    good = {"v": 1, "mount": mount, "set": sets["write"], "level": "write", "host": host, "path": repo, "hours": 1, "reason": ""}
    cases = {
        "a" * 32: ({**good, "set": other}, "does not belong"),
        "b" * 32: ({**good, "extra": "x"}, "unexpected fields"),
        "c" * 32: ({**good, "reason": "\u001b[2Jok"}, "invalid reason"),
        "d" * 32: ({**good, "hours": 9999}, "invalid duration"),
        "e" * 32: ({**good, "mount": "sys"}, "invalid mount"),
    }
    # Version 2 records carry minutes; the version decides which unit is allowed.
    two = {k: v for k, v in good.items() if k != "hours"} | {"v": 2, "minutes": 30}
    cases |= {
        "1" * 32: ({**two, "minutes": 4}, "invalid duration"),
        "2" * 32: ({**two, "minutes": 1441}, "invalid duration"),
        "3" * 32: ({**two, "minutes": True}, "invalid duration"),
        "4" * 32: ({**two, "minutes": 30.5}, "invalid duration"),
        "5" * 32: ({**two, "hours": 1}, "unexpected fields"),
        "6" * 32: ({**good, "v": 2}, "unexpected fields"),
        "7" * 32: ({**good, "v": []}, "unexpected fields"),
        "8" * 32: ({**good, "v": {"1": 1}}, "unexpected fields"),
        "9" * 32: ({**good, "v": True}, "unexpected fields"),
        "0" * 32: ({**good, "v": 3}, "unexpected fields"),
    }
    foreign_path = "namespace/private.git"
    foreign = {**good, "path": foreign_path}
    foreign["set"] = foreign_path.replace("/", ".") + ".write." + hashlib.sha256((host + "/" + foreign_path).encode()).hexdigest()[:12]
    lab.call(f"{mount}/permissionset/{foreign['set']}", {"installation_id": 77, "repositories": ["private"], "permissions": {"contents": "write"}}, status=(200, 204))
    cases["f" * 32] = (foreign, "not been made eligible")
    for name, (data, _) in cases.items():
        lab.call("trinium/data/requests/machine/" + name, {"options": {"cas": 0}, "data": data})
    listing = operate("approver", "pending")
    assert listing.count("MALFORMED") == 15 and "\x1b" not in listing, listing
    for name, (_, reason) in cases.items():
        refused(reason, "approver", "approve", "machine", name)
    refused("not been made eligible", "approver", "grant", "machine", "--mount", mount, "--set", foreign["set"], "--hours", "1")
    if not plugin:
        # The engine accepts a set with no repository; the tool must not grant it.
        loose = sets["write"]
        saved = lab.call(f"{mount}/permissionset/{loose}")["data"]
        lab.call(f"{mount}/permissionset/{loose}", {"installation_id": 77}, status=204)
        refused("does not fix an installation, repository and permissions", "approver", "grant", "machine", "--mount", mount, "--set", loose, "--hours", "1")
        lab.call(f"{mount}/permissionset/{loose}", saved, status=204)
    assert "Queue cleared" in operate("approver", "purge", "machine")
    assert "No pending requests" in operate("approver", "pending")
    print("PASS malformed, inconsistent and ineligible requests are refused", flush=True)

    # Window end is enforced by the server: shorten the stanza and wait.
    module = runpy.run_path(tool, run_name="trinium_lab_import")
    soon = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = module["render"]([{"mount": mount, "set": sets["write"], "expires": soon}])
    assert 'expiration = "' + soon in text
    lab.call("sys/policies/acl/trinium-grant.machine", {"policy": text}, status=204)
    helper("write")
    for _ in range(60):
        if not access()["write"]:
            break
        time.sleep(0.25)
    else:
        raise AssertionError("expired stanza still grants access")
    helper("read")
    helper(env={"TRINIUM_LEVEL": "write"})
    print("PASS OpenBao ends the window at the stanza expiration without any client or timer", flush=True)

    assert "Granted until" in operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--hours", "3")
    issued = helper("write")
    # A second, shorter grant must not shorten the open window.
    operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--hours", "1")
    shown = operate("approver", "active", "machine")
    assert "(3h00m" in shown or "(2h5" in shown, shown
    out = operate("approver", "revoke", "machine", "--all")
    assert "Removed 1 grant" in out and "use --now" in out
    out = operate("approver", "revoke", "machine", "--all")
    assert "nothing was removed" in out and "Standing access" in out, out
    assert access()["write"] is False and "No active grants" in operate("approver", "active")
    # Grant history: one write-once record per grant and revocation.
    past = operate("approver", "history").strip().splitlines()
    assert "request " + ident in past[0] and " machine granted %s/token/%s until " % (mount, sets["write"]) in past[0], past
    assert sum("direct grant" in line for line in past) >= 2, past
    assert past[-1].endswith("machine revoked %s/token/%s (issued tokens left to expire)" % (mount, sets["write"])), past
    assert operate("approver", "history", "machine", "--limit", "1").strip().splitlines() == [
        past[-1], "Showing the latest 1 of %d records; use --limit for more." % len(past)]
    assert "No history recorded" in operate("approver", "history", "other")
    keys = lab.call("trinium/metadata/history/machine/", method="LIST")["data"]["keys"]
    assert len(keys) == len(past)
    with patch.object(lab, "token", operators["approver"]):
        # The approver can add records but not change or remove one.
        forged = {"options": {"cas": 1}, "data": {"v": 1, "action": "grant", "role": "machine"}}
        lab.call("trinium/data/history/machine/" + keys[0], forged, status=403)
        lab.call("trinium/metadata/history/machine/" + keys[0], method="DELETE", status=403)
    # Without the history lines in its policy the tool still makes the change and says the record is missing.
    approver_policy = lab.call("sys/policies/acl/approver")["data"]["policy"]
    lab.call("sys/policies/acl/approver", {"policy": approver_policy.replace("trinium/data/history/*", "trinium/data/none/*")}, status=204)
    out = operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--for", "5m")
    assert "Warning: the change was made" in out and "Granted until" in out and access()["write"] is True
    out = operate("approver", "revoke", "machine", "--all")
    assert "Removed 1 grant" in out and "Warning: the change was made" in out
    lab.call("sys/policies/acl/approver", {"policy": approver_policy}, status=204)
    assert len(lab.call("trinium/metadata/history/machine/", method="LIST")["data"]["keys"]) == len(past)
    print("PASS grant history: write-once records of grants and revocations; a missing record never blocks a change", flush=True)
    lab.call("sys/policies/acl/trinium-grant.machine", status=404)
    helper("read")
    if plugin:
        # Session expiry revokes the lease and the engine revokes upstream.
        for _ in range(120):
            if issued in hub.revoked and first in hub.revoked:
                break
            time.sleep(0.25)
        else:
            raise AssertionError("tokens were not revoked upstream after session expiry")
        git_server.credentials["x-access-token"] = hub.valid
        operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--hours", "1")
        live = helper("write")
        try:
            operate("approver", "revoke", "machine", "--all", "--now")
        except SystemExit as exc:
            assert "HTTP 403" in str(exc)
        operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--hours", "1")
        assert "Requested revocation" in operate("revoker", "revoke", "machine", "--all", "--now")
        for _ in range(80):
            if live in hub.revoked:
                break
            time.sleep(0.25)
        else:
            raise AssertionError("revoke --now did not reach the provider")
        assert all(a.get("repositories") in (["project"], ["private"]) and a.get("permissions") for a in hub.asked)
        print("PASS engine mints fixed scope; session expiry and revoke --now revoke upstream", flush=True)
    print("PASS early revocation removes the window and its policy", flush=True)

    # One command defines every level that has default permissions.
    shown = operate("provisioner", "define", "--route", "0", "--installation", "77")
    assert shown.count("Permission set ") == 2 and "Stored and verified" in shown
    refused("--permissions needs --level", "provisioner", "define", "--route", "0", "--installation", "77", "--permissions", "contents=read")

    # Windows in minutes, from the request and from the operator.
    lab.run("triniumctl", "request", "0", "write", "4m", ok=False)
    lab.run("triniumctl", "request", "0", "write", "1441m", ok=False)
    filed = lab.run("triniumctl", "request", "0", "write", "20m", "short", "job").stdout.decode()
    assert "for 20 minute(s)" in filed
    listing = operate("approver", "pending")
    assert "for 20 minute(s): short job" in listing
    shown = operate("approver", "approve", "machine", filed.split()[1], "--for", "10m")
    assert "window: 10 minute(s) from now" in shown
    assert "(0h09m" in operate("approver", "active") or "(0h10m" in operate("approver", "active")
    for bad in ("4m", "25h", "0h", "90"):
        try:
            operate("approver", "grant", "machine", "--mount", mount, "--set", sets["write"], "--for", bad)
        except SystemExit:
            pass
        else:
            raise AssertionError("accepted duration " + bad)
    waited = lab.run("triniumctl", "wait", "0", "write", "1").stdout.decode()
    assert "Granted" in waited
    lab.run("triniumctl", "wait", "0", "admin", "1", ok=False)
    print("PASS one-step definition, minute-length windows and wait", flush=True)

    report = lab.run("triniumctl", "doctor").stdout.decode()
    for line in ("ok   profile", "warn certificate expires on", "ok   identity", "ok   server", "ok   clock", "ok   login", "ok   helper"):
        assert line in report, report
    assert "write: granted" in report and "FAIL" not in report
    for value in set().union(*level_tokens.values()):
        assert value not in report
    print("PASS doctor reports profile, identity, server, clock and access without a token", flush=True)

    # Split route: ordinary operations get fetch levels only, even while a
    # write window is open; the managed push address gets the rest.
    saved = (lab.profile / "config.json").read_text()
    split = json.loads(saved)
    split["routes"][0]["fetch"] = ["read"]
    (lab.profile / "config.json").write_text(json.dumps(split))
    assert lab.run("triniumctl", "policy").stdout.decode() == policy
    managed = lab.run("triniumctl", "git-config").stdout
    assert b"pushInsteadOf = https://" + (host + "/" + repo).encode() in managed
    (lab.root / "managed.inc").write_bytes(managed)
    push_protocol = protocol.replace(b"username=x-access-token", b"username=trinium-push")
    assert push_protocol != protocol
    assert helper("read")
    helper(env={"TRINIUM_LEVEL": "write"})
    answer = lab.run("git-credential-trinium", "get", data=push_protocol).stdout.decode().split()
    answer = dict(line.split("=", 1) for line in answer)
    assert answer["username"] == "x-access-token" and answer["password"] in level_tokens["write"]
    work = lab.root / "pushwork"
    setup = ["git", "-c", "init.defaultBranch=main", "-c", "user.name=lab", "-c", "user.email=lab@example.invalid"]
    lab.run(*setup, "init", "-q", str(work))
    lab.run(*setup, "-C", str(work), "commit", "-q", "--allow-empty", "-m", "fixture")
    lab.run("git", "-C", str(work), "remote", "add", "origin", "https://" + host + "/" + repo)

    def in_work(*argv):
        git_server.used = None
        return lab.run(
            "git", "-C", str(work),
            "-c", "include.path=" + str(lab.root / "managed.inc"),
            "-c", "http.sslCAInfo=" + str(lab.root / "ca.pem"),
            *argv, ok=None,
        )

    assert REF.encode() in in_work("ls-remote", "origin").stdout and git_server.used in level_tokens["read"]
    # The fixture server cannot receive a push; what matters is which token Git presented.
    in_work("push", "origin", "HEAD:refs/heads/fixture")
    assert git_server.used in level_tokens["write"], git_server.used
    operate("approver", "revoke", "machine", "--all")
    denied = lab.run("git-credential-trinium", "get", data=push_protocol)
    assert denied.stdout == b"quit=true\n\n" and b"no access is currently granted" in denied.stderr
    pushed = in_work("push", "origin", "HEAD:refs/heads/fixture")
    assert pushed.returncode != 0 and git_server.used is None
    assert REF.encode() in in_work("ls-remote", "origin").stdout and git_server.used in level_tokens["read"]
    (lab.profile / "config.json").write_text(saved)
    (lab.root / "managed.inc").write_bytes(lab.run("triniumctl", "git-config").stdout)
    print("PASS split route: fetches get read during a write window, pushes get write or a clear refusal", flush=True)

    # API levels: only through exec, one named level, token revoked when the command ends.
    api = json.loads(saved)
    api["routes"][0]["api"] = ["ci", "pr"]
    api["routes"][0]["standing"] = ["read", "ci"]
    (lab.profile / "config.json").write_text(json.dumps(api))
    api_sets = json.loads(lab.run("triniumctl", "routes").stdout)["routes"][0]["sets"]
    assert set(api_sets) == {"write", "read", "ci", "pr"}
    api_policy = lab.run("triniumctl", "policy").stdout.decode()
    assert api_sets["ci"] in api_policy and api_sets["pr"] not in api_policy
    lab.call("sys/policies/acl/machine", {"policy": api_policy}, status=204)
    shown = operate("provisioner", "define", "--route", "0", "--installation", "77")
    assert shown.count("Permission set ") == 4 and "pull_requests=write" in shown and "checks=read" in shown
    stored = lab.call(f"{mount}/permissionset/{api_sets['pr']}")["data"]
    assert stored["permissions"] == {"pull_requests": "write", "metadata": "read"} and stored["repositories"] == ["project"]
    if not plugin:
        for lv in ("ci", "pr"):
            level_tokens[lv] = {"ghs_" + secrets.token_hex(20)}
            (value,) = level_tokens[lv]
            lab.call(f"{mount}/token/{api_sets[lv]}", {"token": value, "expires_at": future}, status=204)
    seen = lab.root / "exec-seen.json"
    child = (
        "import json,os,sys;"
        "json.dump({k: os.environ.get(k) for k in ('GH_TOKEN','GITHUB_TOKEN','GH_HOST','GH_REPO','GH_CONFIG_DIR','TRINIUM_LEVEL')}"
        ", open(sys.argv[1], 'w'));"
        "print('child ran', os.path.isdir(os.environ['GH_CONFIG_DIR']));sys.exit(int(sys.argv[2]))"
    )

    def run_exec(level, code="0", env=None):
        seen.unlink(missing_ok=True)
        with patch.dict(lab.env, env or {}):
            r = lab.run("triniumctl", "exec", "0", level, "--", "python3", "-c", child, str(seen), code, ok=None)
        got = json.loads(seen.read_text()) if seen.exists() else None
        seen.unlink(missing_ok=True)
        return r, got

    revokes = (lab.root / "audit.log").read_bytes().count(b"auth/token/revoke-self")
    r, got = run_exec("ci", env={"GH_TOKEN": "inherited-value", "GH_CONFIG_DIR": "/nonexistent", "TRINIUM_LEVEL": "write"})
    assert r.returncode == 0 and r.stdout == b"child ran True\n", (r.returncode, r.stdout, r.stderr)
    assert got["GH_TOKEN"] in level_tokens["ci"] and got["GITHUB_TOKEN"] == got["GH_TOKEN"]
    assert got["GH_HOST"] == host and got["GH_REPO"] == host + "/namespace/project" and got["TRINIUM_LEVEL"] is None
    assert got["GH_CONFIG_DIR"] != "/nonexistent" and not os.path.exists(got["GH_CONFIG_DIR"])
    assert got["GH_TOKEN"].encode() not in r.stdout + r.stderr
    assert (lab.root / "audit.log").read_bytes().count(b"auth/token/revoke-self") > revokes
    ci_token = got["GH_TOKEN"]
    r, got = run_exec("ci", code="7")
    assert r.returncode == 7 and got is not None
    # An interrupt stops the command, ends the session and reports 130.
    hang = (
        "import json,os,sys,time;"
        "json.dump({'pid': os.getpid(), 'token': os.environ['GH_TOKEN']}, open(sys.argv[1] + '.tmp', 'w'));"
        "os.replace(sys.argv[1] + '.tmp', sys.argv[1]);time.sleep(60)"
    )
    scratch = lab.root / "exec-tmp"
    scratch.mkdir()
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        seen.unlink(missing_ok=True)
        revokes = (lab.root / "audit.log").read_bytes().count(b"auth/token/revoke-self")
        proc = subprocess.Popen(
            ["triniumctl", "exec", "0", "ci", "--", "python3", "-c", hang, str(seen)],
            env={**lab.env, "TMPDIR": str(scratch)}, cwd=lab.root,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            for _ in range(80):
                if seen.exists() or proc.poll() is not None:
                    break
                time.sleep(0.1)
            assert seen.exists() and proc.poll() is None, (signum, proc.poll())
            got = json.loads(seen.read_text())
            began = time.monotonic()
            proc.send_signal(signum)
            out, err = proc.communicate(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        assert proc.returncode == 130 and b"interrupted; the command was stopped" in err, (signum, proc.returncode, err)
        assert time.monotonic() - began < 5 and got["token"].encode() not in out + err
        try:
            os.kill(got["pid"], 0)
            raise AssertionError(f"the command survived signal {signum}")
        except ProcessLookupError:
            pass
        assert (lab.root / "audit.log").read_bytes().count(b"auth/token/revoke-self") > revokes, signum
        assert not list(scratch.iterdir()), (signum, "private folder left behind")
        if plugin:
            for _ in range(8):
                if got["token"] in hub.revoked:
                    break
                time.sleep(0.25)
            else:
                raise AssertionError(f"token not revoked upstream after signal {signum}")
    seen.unlink(missing_ok=True)
    print("PASS exec interrupt: INT, TERM, HUP and QUIT stop the command, end the session and exit 130", flush=True)
    # No window for pr: refused before the command starts, with no fallback to another level.
    r, got = run_exec("pr")
    assert r.returncode == 1 and got is None and b"no access is currently granted" in r.stderr
    for level, reason in (("write", b"not an API level"), ("read", b"not an API level"), ("admin", b"not an API level")):
        r, got = run_exec(level)
        assert r.returncode == 1 and got is None and reason in r.stderr, (level, r.stderr)
    r = lab.run("triniumctl", "exec", "0", "ci", "--", "trinium-no-such-program", ok=None)
    assert r.returncode == 1 and b"command not found" in r.stderr
    r = lab.run("triniumctl", "exec", "0", "ci", "python3", ok=None)
    assert r.returncode == 1 and b"exec requires" in r.stderr
    # Git never receives an API level.
    assert helper("read")
    helper(env={"TRINIUM_LEVEL": "pr"})
    helper(env={"TRINIUM_LEVEL": "ci"})
    report = access()
    assert report == {"write": False, "read": True, "ci": True, "pr": False}, report
    filed = lab.run("triniumctl", "request", "0", "pr", "10m", "open", "the", "pull", "request").stdout.decode()
    shown = operate("approver", "approve", "machine", filed.split()[1])
    assert "pull_requests=write" in shown and "contents" not in shown.split("the server will mint:")[1].splitlines()[0]
    began = time.monotonic()
    r, got = run_exec("pr")
    assert r.returncode == 0 and got["GH_TOKEN"] in level_tokens["pr"] and got["GH_TOKEN"] != ci_token
    pr_token = got["GH_TOKEN"]
    if plugin:
        # The 6 s session has not expired yet, so this revocation is exec's own.
        for _ in range(8):
            if pr_token in hub.revoked:
                break
            time.sleep(0.25)
        else:
            raise AssertionError("exec did not revoke its token upstream when the command ended")
        assert time.monotonic() - began < 5 and ci_token in hub.revoked
        asked = [a for a in hub.asked if a.get("permissions", {}).get("pull_requests") == "write"]
        assert asked and all(a["repositories"] == ["project"] and "contents" not in a["permissions"] for a in asked)
    operate("approver", "revoke", "machine", "--all")
    r, got = run_exec("pr")
    assert r.returncode == 1 and got is None
    (lab.profile / "config.json").write_text(saved)
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=204)
    print("PASS exec: one API level per command, clean environment, status passed on, token ended with the command", flush=True)

    # Request queue limit (OL-011): the quota path needs the trailing /* to cover per-role request paths.
    def file_requests(count):
        runs = [lab.run("triniumctl", "request", "0", "write", "10m", "quota", str(n), ok=None) for n in range(count)]
        return [r.returncode for r in runs], b"".join(r.stderr for r in runs)

    quota = "sys/quotas/rate-limit/trinium-requests"
    lab.call(quota, {"path": "trinium/data/requests", "rate": 3, "interval": "1m"}, status=(200, 204))
    codes, _ = file_requests(5)
    assert codes == [0] * 5, ("a quota on the exact path was expected not to count request paths", codes)
    lab.call(quota, method="DELETE", status=(200, 204))
    lab.call(quota, {"path": "trinium/data/requests/*", "rate": 3, "interval": "1m"}, status=(200, 204))
    assert lab.call(quota)["data"]["path"] == "trinium/data/requests/*"
    codes, errors = file_requests(6)
    assert codes == [0, 0, 0, 1, 1, 1] and errors.count(b"request limit is reached") == 3, (codes, errors)
    # Counted per client address: with the limit used up from 127.0.0.1, a second loopback address is not
    # limited while 127.0.0.1 still is. The probes carry no token, so an unlimited one is refused with 403.
    def probe(source):
        conn = http.client.HTTPSConnection("127.0.0.1", int(lab.addr.rsplit(":", 1)[1]), context=lab.ssl,
                                           timeout=15, source_address=(source, 0))
        try:
            conn.request("POST", "/v1/trinium/data/requests/machine/quota-probe", body=b'{"data":{}}',
                         headers={"Content-Type": "application/json"})
            return conn.getresponse().status
        finally:
            conn.close()

    here, other = probe("127.0.0.1"), probe("127.0.0.2")
    assert here == 429 and other == 403, ("quota was expected to count per client address", here, other)
    # Other paths of the same mount, and Git, are not slowed by it.
    for _ in range(5):
        lab.call("trinium/metadata/requests/machine/", method="LIST")
    assert helper("read")
    lab.call(quota, method="DELETE", status=(200, 204))
    codes, _ = file_requests(1)
    assert codes == [0]
    assert "Queue cleared" in operate("approver", "purge", "machine")
    print("PASS request quota: a rate limit on trinium/data/requests/* refuses excess requests per client address and nothing else", flush=True)

    if plugin:
        # Provider outage (OL-009): Git gets a clean refusal within the client's time limit, and access returns afterwards.
        for mode, limit in (("drop", 5), (503, 5), ("hang", 15)):
            hub.outage, hub.outage_hits = mode, 0
            began = time.monotonic()
            r = subprocess.run(
                ["git-credential-trinium", "get"], input=protocol, env=lab.env, cwd=lab.root, capture_output=True, timeout=60
            )
            took = time.monotonic() - began
            assert r.returncode == 0 and r.stdout == b"quit=true\n\n" and r.stderr == b"trinium: OpenBao request failed\n", (mode, r)
            assert hub.outage_hits >= 1 and took < limit, (mode, hub.outage_hits, took)
            # Whether access is granted does not depend on the provider.
            assert b"read: granted" in lab.run("triniumctl", "access").stdout
        hub.outage = None
        assert helper("read")
        print("PASS provider outage: dropped, 503 and hanging provider give a clean bounded refusal; access returns afterwards", flush=True)

    lab.call("sys/policies/acl/machine", {"policy": policy.replace(sets["read"], "none")}, status=204)
    denied = helper()
    assert b"no access is currently granted" in denied.stderr
    git(ok=False)
    lab.call("sys/policies/acl/machine", {"policy": policy}, status=204)
    lab.call("auth/cert/certs/machine", method="DELETE", status=204)
    assert b"OpenBao request failed" in helper().stderr
    audit = (lab.root / "audit.log").read_bytes()
    every = set().union(*level_tokens.values()) | set(operators.values()) | {root_token}
    for secret in every:
        assert secret.encode() not in audit
        for p in list(lab.profile.iterdir()) + [lab.root / "managed.inc"]:
            assert secret.encode() not in p.read_bytes()
    assert b"trinium-github/token/" in audit
    print("PASS withdrawal denies cleanly; audit and client files hold no token", flush=True)
    if hub:
        hub.shutdown()


def main():
    if not __debug__:
        raise SystemExit("run with Python assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--bao", type=Path, required=True)
    parser.add_argument("--bin", type=Path, default=SOURCE / "bin/linux")
    parser.add_argument(
        "--deployment", type=Path, default=SOURCE, help="extracted deployment package"
    )
    parser.add_argument("--suite", choices=["all", "pat", "app"], default="all")
    parser.add_argument(
        "--plugin", type=Path, help="digest-verified token engine binary; default is a KV stand-in"
    )
    args = parser.parse_args()
    assert Path("/dev/shm").is_dir()
    os.umask(0o077)
    for suite in ("pat", "app"):
        if args.suite not in ("all", suite):
            continue
        with tempfile.TemporaryDirectory(prefix="trinium-", dir="/dev/shm") as temp:
            root = Path(temp)
            tls_files(root)
            lab = Lab(root, args.bao.resolve(), args.bin.resolve(), args.deployment.resolve())

            class Handler(GitEndpoint):
                def do_GET(self):
                    if self.server.redirect:
                        if self.path == "/redirected":
                            self.server.follow_count += 1
                        else:
                            self.server.redirect_count += 1
                        self.send_response(302)
                        self.send_header("Location", "/redirected")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    super().do_GET()

            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as git_server:
                git_server.redirect = False
                git_server.redirect_count = git_server.follow_count = 0
                git_server.used = None
                git_server.credentials = {
                    user: secrets.token_hex(24) for user in ("fixture-user", "second")
                }
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(root / "server.pem", root / "server.key")
                git_server.socket = ctx.wrap_socket(git_server.socket, server_side=True)
                threading.Thread(target=git_server.serve_forever, daemon=True).start()
                try:
                    if suite == "pat":
                        exercise(lab, git_server)
                    else:
                        exercise_app(lab, git_server, args.plugin and args.plugin.resolve())
                        if not args.plugin:
                            exercise_health(lab)
                finally:
                    lab.close()
                    git_server.shutdown()


if __name__ == "__main__":
    main()
