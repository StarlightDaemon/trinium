#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Run Trinium admin jobs with one root token made from two recovery keys.

For a server that has no standing administrator login (for example when the
initial root token is revoked after setup). OpenBao 2.5.3 and later refuse
recovery-key root generation on a normal listener, and the `bao operator
generate-root` command needs a token, so this talks to the server-only admin
listener in server.hcl (127.0.0.1:8210). Run it on the server itself.

  python3 -I admin-session.py JOB [-- JOB ...]

A JOB is one of:
  app-config APP_ID KEY_FILE   load the GitHub App private key into trinium-github/config,
                               check it, then overwrite and delete KEY_FILE
  SCRIPT.py [arguments ...]    run bootstrap.py or grants.py with the token in place of
                               its token prompt; no other script is accepted

Jobs run in the order given; the first one that fails stops the rest.

1. Checks every job's inputs before anything is asked for.
2. Asks for two recovery keys at hidden prompts.
3. Makes a root token with them (one-time pad generated here, decoded here).
4. Runs the jobs.
5. Revokes the token, whatever happened, and proves it no longer works.

The token is never printed, written to disk or put in the environment.
"""

import base64
import getpass
import http.client
import json
import os
import re
import runpy
import secrets
import socket
import ssl
import stat
import string
import sys

SERVER_HCL = os.environ.get("TRINIUM_SERVER_HCL", "/etc/trinium/server.hcl")


def server_name():
    """The name in the server certificate: TRINIUM_ADMIN_NAME, or api_addr in server.hcl."""
    name = os.environ.get("TRINIUM_ADMIN_NAME")
    if name:
        return name
    try:
        with open(SERVER_HCL, encoding="utf-8") as f:
            found = re.search(r'^api_addr\s*=\s*"https://([^":/]+)', f.read(), re.M)
    except OSError:
        found = None
    if not found:
        sys.exit("Stopped: set TRINIUM_ADMIN_NAME to the server's name; no api_addr found in " + SERVER_HCL)
    return found.group(1)


PORT = int(os.environ.get("TRINIUM_ADMIN_PORT", "8210"))
CONNECT = os.environ.get("TRINIUM_ADMIN_CONNECT", "127.0.0.1")
CAFILE = os.environ.get("TRINIUM_ADMIN_CA", "/etc/trinium/ca.pem")
APP_MOUNT = "trinium-github"
# The only scripts that are handed the root token.
SCRIPTS = ("bootstrap.py", "grants.py")
HOST = None
context = None


def configure():
    """Find the server's name and build the TLS context, once the jobs are known to be good."""
    global HOST, context
    HOST = server_name()
    # Built directly, as in grants.py: this connection carries recovery keys and a root
    # token, and an inherited TLS debug setting must not be able to export its session keys.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.hostname_checks_common_name = False
    context.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN
    try:
        context.load_verify_locations(cafile=CAFILE)
    except (OSError, ssl.SSLError) as err:
        sys.exit("Stopped: cannot load the CA certificate %s (%s)" % (CAFILE, err))


class Conn(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection((CONNECT, PORT), 10)
        self.sock = context.wrap_socket(sock, server_hostname=HOST)


def call(method, path, body=None, token=None):
    conn = Conn(HOST, PORT, timeout=30, context=context)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    conn.request(method, "/v1/" + path, json.dumps(body) if body is not None else None, headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        data = json.loads(raw) if raw.strip() else {}
    except ValueError:
        data = {}
    return resp.status, data


def make_root_token():
    status, state = call("GET", "sys/generate-root/attempt")
    if status != 200:
        sys.exit("Stopped: the admin listener refused (HTTP %d); nothing was changed" % status)
    if state.get("started"):
        sys.exit("Stopped: a root generation attempt is already in progress. If it is not yours, "
                 "cancel it with: curl -s -X DELETE --cacert %s --resolve %s:%d:%s https://%s:%d/v1/sys/generate-root/attempt"
                 % (CAFILE, HOST, PORT, CONNECT, HOST, PORT))
    need = int(state.get("required", 2))
    alphabet = string.ascii_letters + string.digits
    otp = "".join(secrets.choice(alphabet) for _ in range(int(state.get("otp_length", 26))))
    status, state = call("PUT", "sys/generate-root/attempt", {"otp": otp})
    if status != 200 or not state.get("nonce"):
        sys.exit("Stopped: could not start root generation (HTTP %d)" % status)
    nonce = state["nonce"]
    try:
        for n in range(1, need + 1):
            key = getpass.getpass("Recovery key %d of %d (hidden): " % (n, need)).strip()
            if not key:
                raise SystemExit("Stopped: empty key")
            status, state = call("PUT", "sys/generate-root/update", {"key": key, "nonce": nonce})
            del key
            if status != 200:
                raise SystemExit("Stopped: the server refused that key (HTTP %d: %s)"
                                 % (status, "; ".join(state.get("errors") or [])))
            print("  key %d accepted (%d of %d)" % (n, state.get("progress"), need))
        if not state.get("complete") or not state.get("encoded_token"):
            raise SystemExit("Stopped: root generation did not complete")
    except BaseException:
        call("DELETE", "sys/generate-root/attempt")
        print("  root generation attempt cancelled", file=sys.stderr)
        raise
    enc = state["encoded_token"]
    enc += "=" * (-len(enc) % 4)
    raw = base64.b64decode(enc)
    token = bytes(a ^ b for a, b in zip(raw, otp.encode())).decode()
    try:
        status, me = call("GET", "auth/token/lookup-self", token=token)
        if status != 200 or me.get("data", {}).get("policies") != ["root"]:
            raise SystemExit("Stopped: the new token did not check out as a root token")
    except BaseException:
        # The token exists and was never shown, so nobody could revoke it by hand.
        try:
            revoke(token)
        except Exception as err:
            print("===== WARNING: the new root token could not be revoked (%s); it was never shown or stored"
                  % type(err).__name__, file=sys.stderr)
        raise
    print("  temporary root token made (not shown)")
    return token


def revoke(token):
    call("POST", "auth/token/revoke-self", {}, token=token)
    status, _ = call("GET", "auth/token/lookup-self", token=token)
    if status == 403:
        print("===== temporary root token revoked (lookup now refused)")
    else:
        print("===== WARNING: token still answers (HTTP %d); revoke it by hand before doing anything else" % status)


# ---------- jobs ----------

def check_key_file(path):
    """Refuse a key file that is not ours, is readable by others, or is not PKCS#1."""
    try:
        st = os.lstat(path)
    except OSError as err:
        sys.exit("Stopped before any key was asked for: cannot read %s (%s)" % (path, err.strerror))
    if not stat.S_ISREG(st.st_mode):
        sys.exit("Stopped before any key was asked for: %s is not a plain file" % path)
    if st.st_uid != os.getuid():
        sys.exit("Stopped before any key was asked for: %s belongs to another account" % path)
    if st.st_mode & 0o077:
        sys.exit("Stopped before any key was asked for: %s can be read by others; run: chmod 600 %s"
                 % (path, path))
    with open(path, "rb") as f:
        head = f.read(64)
    if not head.startswith(b"-----BEGIN RSA PRIVATE KEY-----"):
        sys.exit("Stopped before any key was asked for: %s is not a GitHub App private key "
                 "(expected a file starting with BEGIN RSA PRIVATE KEY)" % path)


def wipe(path):
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        f.write(b"\0" * size)
        f.flush()
        os.fsync(f.fileno())
    os.unlink(path)


def app_config(token, app_id, path):
    with open(path, "r") as f:
        pem = f.read()
    status, data = call("PUT", APP_MOUNT + "/config",
                        {"app_id": int(app_id), "prv_key": pem, "exclude_repository_metadata": True},
                        token=token)
    del pem
    if status not in (200, 204):
        raise SystemExit("Stopped: the server refused the App configuration (HTTP %d: %s)"
                         % (status, "; ".join(data.get("errors") or [])))
    status, data = call("GET", APP_MOUNT + "/config", token=token)
    got = data.get("data") or {}
    if status != 200 or str(got.get("app_id")) != str(int(app_id)) or got.get("prv_key") != "<configured>":
        raise SystemExit("Stopped: the App configuration did not read back as written (HTTP %d)" % status)
    print("  App %s configured on %s; read back: app_id %s, private key <configured>, "
          "exclude_repository_metadata %s"
          % (app_id, APP_MOUNT, got.get("app_id"), got.get("exclude_repository_metadata")))
    wipe(path)
    print("  key file %s overwritten and deleted; the vault now holds the only copy" % path)


def run_script(token, script, args):
    name = os.path.basename(script)
    saved = getpass.getpass
    answers = [token]

    def answer(prompt=""):
        # Each of the two scripts asks once, for its token. A second hidden prompt would be
        # for something else, and must not be answered with a root token.
        if not answers:
            raise SystemExit("Stopped: %s asked for a second hidden input; the token is given once only" % name)
        return answers.pop()

    getpass.getpass = answer
    sys.argv = [script] + args
    try:
        runpy.run_path(script, run_name="__main__")
    except SystemExit as stop:
        if stop.code not in (None, 0):
            print(stop.code if isinstance(stop.code, str) else "%s exited %s" % (name, stop.code))
            raise SystemExit("Stopped: %s did not finish" % name)
    finally:
        getpass.getpass = saved


def parse_jobs(argv):
    jobs, cur = [], []
    for a in argv:
        if a == "--":
            if cur:
                jobs.append(cur)
            cur = []
        else:
            cur.append(a)
    if cur:
        jobs.append(cur)
    out = []
    for job in jobs:
        if job[0] == "app-config":
            if len(job) != 3 or not job[1].isdigit():
                sys.exit("Stopped: app-config needs exactly APP_ID (digits) and KEY_FILE")
            path = os.path.abspath(job[2])
            check_key_file(path)
            out.append(("app-config %s %s" % (job[1], path), lambda t, a=job[1], p=path: app_config(t, a, p)))
        else:
            script = os.path.abspath(job[0])
            if os.path.basename(script) not in SCRIPTS or not os.path.isfile(script):
                sys.exit("Stopped before any key was asked for: %s is not bootstrap.py or grants.py; "
                         "no other script is given the root token" % job[0])
            out.append(("%s %s" % (os.path.basename(script), " ".join(job[1:])),
                        lambda t, s=script, a=job[1:]: run_script(t, s, a)))
    return out


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__)
    jobs = parse_jobs(sys.argv[1:])
    if not jobs:
        sys.exit(__doc__)
    configure()
    print("===== jobs, in order:")
    for n, (label, _) in enumerate(jobs, 1):
        print("  %d. %s" % (n, label))
    print("===== making a temporary root token on the server-only admin listener")
    token = make_root_token()
    done = 0
    try:
        for n, (label, job) in enumerate(jobs, 1):
            print("===== job %d of %d: %s" % (n, len(jobs), label))
            job(token)
            done += 1
    except SystemExit as stop:
        if stop.code not in (None, 0):
            print(stop.code if isinstance(stop.code, str) else "stopped (%s)" % stop.code)
    finally:
        revoke(token)
        del token
    print("===== result: %d of %d job(s) finished%s"
          % (done, len(jobs), "" if done == len(jobs) else "; the rest were NOT run"))
    sys.exit(0 if done == len(jobs) else 1)


if __name__ == "__main__":
    main()
