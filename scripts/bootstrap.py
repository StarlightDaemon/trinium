#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Bootstrap tool: bring an initialized, unsealed OpenBao server to "ready for Trinium".

It never initializes or unseals the server and never handles unseal or recovery
keys; that stays a manual ceremony. It never configures the GitHub App private
key either; after `apply` it prints the manual command for that step.

Subcommands, each safe to re-run:
  check           read-only report of what is present, missing or conflicting
  apply           create whatever check finds missing, in the order of SERVER.md
  operator-token  issue a short-lived token for one operator duty into a new file
  machine         write one machine role's standing policy and certificate login

The admin token is read without echo and is never taken from arguments or the
environment. The server address and CA follow scripts/grants.py: the address from
`triniumctl routes`, the CA from the operator's Trinium configuration directory.
"""

import argparse
import getpass
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import warnings

warnings.simplefilter("error", getpass.GetPassWarning)

KV_MOUNT = "trinium"
APP_MOUNT = "trinium-github"
AUDIT_NAME = "trinium"
PLUGIN_NAME = "openbao-plugin-secrets-github"
PLUGIN_VERSION = "v0.1.7"
# SHA-256 of the v0.1.7 release binaries. amd64 was recorded during source review;
# arm64 comes only from the publisher's checksum list (see scripts/verify-plugin.sh).
DIGESTS = {
    "amd64": "89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213",
    "arm64": "1e4beb23e435fff9a1d35a5e572a86f099980b23e3f8f4c64bf80eae28919b87",
}
DUTIES = ("provisioner", "approver", "revoker")
# Policies each operator token carries. The revoker also approves, as in the lab:
# `grants.py revoke --now` rewrites the ledger before revoking leases.
TOKEN_POLICIES = {
    "provisioner": ["trinium-provisioner"],
    "approver": ["trinium-approver"],
    "revoker": ["trinium-approver", "trinium-revoker"],
}
PLUGIN_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
AUDIT_PATH = re.compile(r"/[A-Za-z0-9._/-]{1,1023}")
ADDRESS = re.compile(r"https://[A-Za-z0-9.-]{1,253}(:[1-9][0-9]{0,4})?")
TTL = re.compile(r"([1-9][0-9]{0,4})([smh])")
MIN_TTL, MAX_TTL = 15 * 60, 24 * 3600
NEXT_STEP = """\
Next manual step (SERVER.md, "Configure the App on the mount"): write the App ID
and private key from a protected file, never as a command argument:

  bao write trinium-github/config app_id=<app-id> \\
    prv_key=@/protected/path/app-private-key.pem \\
    exclude_repository_metadata=true

Then run `bao read trinium-github/config` (it shows <configured> for the key)
and remove the key file from the operator station."""


class Refused(Exception):
    """An operator-facing refusal that is safe to print."""


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Api:
    """Pinned-CA HTTPS client with proxies and redirects disabled.

    Response bodies are never printed: only status codes reach the operator.
    """

    def __init__(self, address, cafile, token):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.hostname_checks_common_name = False
        ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN
        ctx.load_verify_locations(cafile=str(cafile))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), Direct(), urllib.request.HTTPSHandler(context=ctx)
        )
        self.address, self.token = address, token

    def call(self, method, path, data=None, missing_ok=False):
        body = None if data is None else json.dumps(data).encode()
        req = urllib.request.Request(
            self.address + "/v1/" + path,
            data=body,
            method=method,
            headers={"X-Vault-Token": self.token, "Content-Type": "application/json"},
        )
        try:
            with self.opener.open(req, timeout=30) as response:
                status = response.status
                raw = response.read(1 << 20)
        except urllib.error.HTTPError as failure:
            if missing_ok and failure.code == 404:
                return None
            raise
        if status not in (200, 204):
            raise Refused("unexpected HTTP status %d from the server" % status)
        if not raw:
            return {}
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise Refused("unexpected response format from the server")
        return value


class Item:
    """One thing the server needs. state is present, missing or conflict."""

    def __init__(self, label, state, detail="", action=None):
        self.label, self.state, self.detail, self.action = label, state, detail, action

    def line(self):
        return "  %-9s %s%s" % (self.state, self.label, (": " + self.detail) if self.detail else "")


def plain(text):
    """Printable ASCII only, so server or file text cannot drive the operator's terminal."""
    return "".join(c for c in str(text) if " " <= c <= "~")[:200]


def data_of(response):
    data = (response or {}).get("data")
    if not isinstance(data, dict):
        raise Refused("unexpected response format from the server")
    return data


def policy_files(deploy_dir):
    texts = {}
    for duty in DUTIES:
        path = Path(deploy_dir) / (duty + ".example.hcl")
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            raise Refused("cannot read policy file %s" % path) from None
        if not text.strip():
            raise Refused("policy file %s is empty" % path)
        texts["trinium-" + duty] = text
    return texts


def survey(api, args):
    """Read the server and describe each required object. Changes nothing."""
    items = []
    mounts = data_of(api.call("GET", "sys/mounts"))
    auths = data_of(api.call("GET", "sys/auth"))
    audits = data_of(api.call("GET", "sys/audit"))

    # 1. Audit device (Install and initialize, before any other configuration).
    if audits:
        names = ", ".join(
            "%s (%s)" % (plain(k), plain((v or {}).get("type", "?"))) for k, v in sorted(audits.items())
        )
        items.append(Item("audit device", "present", names))
    else:
        items.append(Item("audit device", "missing", "no audit device is enabled", "audit"))

    # 2. KV v2 mount and its settings.
    kv = mounts.get(KV_MOUNT + "/")
    if kv is None:
        items.append(Item("KV v2 mount trinium/", "missing", "", "kv-mount"))
        items.append(Item("KV settings max_versions=1 cas_required=true", "missing",
                          "mount does not exist yet", "kv-config"))
    else:
        version = ((kv.get("options") or {}).get("version"))
        if kv.get("type") != "kv" or version != "2":
            items.append(Item("KV v2 mount trinium/", "conflict",
                              "trinium/ exists but is not a KV version 2 mount"))
        else:
            items.append(Item("KV v2 mount trinium/", "present"))
            cfg = data_of(api.call("GET", KV_MOUNT + "/config"))
            have = (cfg.get("max_versions"), cfg.get("cas_required"))
            label = "KV settings max_versions=1 cas_required=true"
            if have == (1, True):
                items.append(Item(label, "present"))
            elif have == (0, False):
                # The defaults of a freshly mounted engine: never set by anyone.
                items.append(Item(label, "missing", "engine defaults are still in place",
                                  "kv-config"))
            else:
                items.append(Item(label, "conflict", "set to max_versions=%s cas_required=%s"
                                  % have))

    # 3. Certificate auth method at cert/.
    cert = auths.get("cert/")
    if cert is None:
        items.append(Item("auth method cert/", "missing", "", "cert"))
    elif cert.get("type") != "cert":
        items.append(Item("auth method cert/", "conflict", "cert/ holds a different method"))
    else:
        items.append(Item("auth method cert/", "present"))

    # 4. Plugin catalog entry and mount.
    if not args.skip_plugin:
        digest = DIGESTS[args.arch]
        catalog = data_of(api.call("GET", "sys/plugins/catalog"))
        entries = [
            e for e in catalog.get("detailed") or []
            if isinstance(e, dict) and e.get("name") == PLUGIN_NAME and e.get("type") == "secret"
        ]
        label = "plugin catalog entry %s %s" % (PLUGIN_NAME, PLUGIN_VERSION)
        if not entries:
            items.append(Item(label, "missing", "", "register"))
        elif any(e.get("sha256") != digest for e in entries):
            items.append(Item(label, "conflict",
                              "a catalog entry under this name has a different or unknown digest"))
        elif not any(e.get("version") == PLUGIN_VERSION for e in entries):
            items.append(Item(label, "conflict", "registered, but not as version " + PLUGIN_VERSION))
        else:
            entry = data_of(api.call(
                "GET", "sys/plugins/catalog/secret/%s?version=%s" % (PLUGIN_NAME, PLUGIN_VERSION)))
            if entry.get("sha256") != digest:
                items.append(Item(label, "conflict", "stored digest differs"))
            elif args.plugin_file and entry.get("command") != args.plugin_file:
                items.append(Item(label, "conflict",
                                  "registered with a different file name in the plugin directory"))
            else:
                items.append(Item(label, "present", "sha256 " + digest))
        app = mounts.get(APP_MOUNT + "/")
        label = "plugin mount trinium-github/"
        if app is None:
            items.append(Item(label, "missing", "", "plugin-mount"))
        elif app.get("type") != PLUGIN_NAME:
            items.append(Item(label, "conflict", "trinium-github/ holds a different engine"))
        elif app.get("running_sha256") != digest:
            items.append(Item(label, "conflict", "the running plugin's digest is not the pinned one"))
        else:
            items.append(Item(label, "present", "running " + plain(app.get("running_plugin_version"))))

    # 5. Operator policies.
    for name, text in policy_files(args.deploy_dir).items():
        stored = api.call("GET", "sys/policies/acl/" + name, missing_ok=True)
        label = "operator policy " + name
        if stored is None:
            items.append(Item(label, "missing", "", ("policy", name, text)))
        elif data_of(stored).get("policy") != text:
            items.append(Item(label, "conflict", "stored text differs from the deploy file",
                              ("policy", name, text)))
        else:
            items.append(Item(label, "present"))
    return items


def describe_action(action, args):
    kind = action if isinstance(action, str) else action[0]
    if kind == "audit":
        return "Enable a file audit device %s/ writing to %s (mode 0600, raw logging off)" % (
            AUDIT_NAME, args.audit_path)
    if kind == "kv-mount":
        return "Mount a KV version 2 secrets engine at trinium/"
    if kind == "kv-config":
        return "Set trinium/ to keep one version per record and require compare-and-set"
    if kind == "cert":
        return "Enable the certificate auth method at cert/"
    if kind == "register":
        return "Register %s %s in the plugin catalog as file %s with sha256 %s" % (
            PLUGIN_NAME, PLUGIN_VERSION, args.plugin_file, DIGESTS[args.arch])
    if kind == "plugin-mount":
        return "Mount the plugin at trinium-github/"
    return "Write operator policy %s from %s.example.hcl" % (
        action[1], action[1].removeprefix("trinium-"))


def describe_item(item, args):
    text = describe_action(item.action, args)
    if item.state == "conflict":
        text = text.replace("Write operator policy", "Replace differing operator policy")
    return text


def perform(api, action, args):
    kind = action if isinstance(action, str) else action[0]
    if kind == "audit":
        try:
            api.call("PUT", "sys/audit/" + AUDIT_NAME, {
                "type": "file",
                "options": {"file_path": args.audit_path, "mode": "0600", "log_raw": "false"},
            })
        except urllib.error.HTTPError as failure:
            if failure.code == 400:
                raise Refused(
                    "the server refused to enable an audit device through the API (HTTP 400). "
                    "OpenBao 2.7.3 normally accepts audit devices only from its configuration "
                    "file: declare it in server.hcl as the shipped template does, restart, and "
                    "run apply again. Nothing after this step was changed"
                ) from None
            raise
    elif kind == "kv-mount":
        api.call("POST", "sys/mounts/" + KV_MOUNT, {"type": "kv", "options": {"version": "2"}})
    elif kind == "kv-config":
        api.call("POST", KV_MOUNT + "/config", {"max_versions": 1, "cas_required": True})
    elif kind == "cert":
        api.call("POST", "sys/auth/cert", {"type": "cert"})
    elif kind == "register":
        api.call("PUT", "sys/plugins/catalog/secret/" + PLUGIN_NAME, {
            "sha256": DIGESTS[args.arch],
            "command": args.plugin_file,
            "version": PLUGIN_VERSION,
        })
    elif kind == "plugin-mount":
        api.call("POST", "sys/mounts/" + APP_MOUNT, {"type": PLUGIN_NAME})
    else:
        api.call("POST", "sys/policies/acl/" + action[1], {"policy": action[2]})


def report(items):
    for item in items:
        print(item.line())
    missing = sum(i.state == "missing" for i in items)
    conflicts = sum(i.state == "conflict" for i in items)
    return missing, conflicts


def confirm(prompt):
    if input(prompt + " Type yes to continue: ").strip() != "yes":
        raise Refused("not confirmed; nothing was changed")


def cmd_check(api, args):
    print("Server state:")
    missing, conflicts = report(survey(api, args))
    if args.skip_plugin:
        print("  (plugin catalog entry and mount not checked: --skip-plugin)")
    if missing or conflicts:
        print("Not ready: %d missing, %d conflicting." % (missing, conflicts))
        sys.exit(1)
    print("Ready for Trinium.")


def cmd_apply(api, args):
    items = survey(api, args)
    print("Server state:")
    report(items)
    blocking = [
        i for i in items
        if i.state == "conflict" and not (args.replace_policies and isinstance(i.action, tuple))
    ]
    if blocking:
        print("These objects exist with different content and were left alone:")
        for item in blocking:
            print(item.line())
        hint = ""
        if any(isinstance(i.action, tuple) for i in blocking):
            hint = " (--replace-policies overwrites differing operator policies)"
        raise Refused("conflicting server objects; nothing was changed" + hint)
    todo = [i for i in items if i.state in ("missing", "conflict")]
    actions = [i.action for i in todo]
    if "audit" in actions and not args.audit_path:
        raise Refused("no audit device is enabled; give --audit-path for the audit log file")
    if "register" in actions and not args.plugin_file:
        raise Refused("the plugin is not registered; give --plugin-file, the binary's file name "
                      "inside the server's plugin directory")
    if not actions:
        print("Nothing to change.")
    else:
        print("Planned changes, in this order:")
        for number, item in enumerate(todo, 1):
            print("  %d. %s" % (number, describe_item(item, args)))
        confirm("Make these %d change(s)?" % len(todo))
        for number, item in enumerate(todo, 1):
            perform(api, item.action, args)
            print("  done %d. %s" % (number, describe_item(item, args)))
        after = survey(api, args)
        bad = [i for i in after if i.state != "present"]
        if bad:
            print("After the changes the server still reports:")
            for item in bad:
                print(item.line())
            raise Refused("server is not ready after apply")
        print("Ready for Trinium.")
    if not args.skip_plugin:
        print()
        print(NEXT_STEP)


def cmd_operator_token(api, args):
    policies = TOKEN_POLICIES[args.name]
    for name in policies:
        if api.call("GET", "sys/policies/acl/" + name, missing_ok=True) is None:
            raise Refused("policy %s does not exist; run apply first" % name)
    out = Path(args.out)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(out, flags, 0o600)
    except FileExistsError:
        raise Refused("%s already exists; refusing to overwrite it" % out) from None
    accessor = None
    try:
        os.fchmod(fd, 0o600)
        auth = api.call("POST", "auth/token/create", {
            "policies": policies,
            "no_default_policy": True,
            "ttl": "%ds" % args.ttl,
            "explicit_max_ttl": "%ds" % args.ttl,
            "renewable": False,
            "display_name": "trinium-" + args.name,
        }).get("auth") or {}
        token, accessor = auth.get("client_token"), auth.get("accessor")
        if not isinstance(token, str) or not token or not isinstance(accessor, str):
            raise Refused("unexpected response format from the server")
        if sorted(auth.get("policies") or []) != sorted(policies):
            raise Refused("the issued token does not carry exactly the expected policies")
        os.write(fd, (token + "\n").encode())
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            out.unlink()
        except OSError:
            print("Could not remove %s; remove it by hand" % out)
        if accessor:
            try:
                api.call("POST", "auth/token/revoke-accessor", {"accessor": accessor})
            except (urllib.error.URLError, OSError, ValueError, Refused):
                print("Could not revoke the half-issued token; revoke accessor %s" % plain(accessor))
        raise
    os.close(fd)
    looked = data_of(api.call("POST", "auth/token/lookup-accessor", {"accessor": accessor}))
    print("accessor %s" % plain(accessor))
    print("expires %s" % plain(looked.get("expire_time")))
    print("policies %s" % ",".join(policies))
    print("Token written to %s (mode 0600). Hand it over through a protected channel and" % out)
    print("delete the file once it has been read.")


ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]{64,8192}-----END CERTIFICATE-----\n?"
)


def cmd_machine(api, args):
    """Give one machine role its standing policy and certificate login.

    The role name and policy come from the reviewed profile on this station,
    exactly as `triniumctl policy` prints them. Windows stay with grants.py.
    """
    catalog = json.loads(subprocess.check_output(["triniumctl", "routes"], timeout=10))
    role = catalog.get("role")
    reserved = ("default", "root", "response-wrapping", "control-group")
    if not isinstance(role, str) or not ROLE.fullmatch(role) or role.startswith("trinium-") or role in reserved:
        raise Refused("the profile's role name cannot be used for a machine role")
    if catalog.get("auth") != "cert":
        raise Refused("this profile does not use certificate login; machine handles certificate roles only")
    policy = subprocess.check_output(["triniumctl", "policy"], timeout=10).decode("ascii")
    if not policy or "*" in policy or len(policy) > 65536:
        raise Refused("the profile's policy is empty or contains a wildcard")
    app = any(r.get("type") == "app" for r in catalog["routes"])
    policies = [role, "trinium-grant." + role] if app else [role]
    session = args.session or (900 if app else 45)
    try:
        pem = Path(args.certificate).read_text(encoding="ascii")
    except (OSError, ValueError):
        raise Refused("cannot read the certificate file") from None
    if not CERTIFICATE.fullmatch(pem):
        raise Refused("the file must hold exactly one PEM certificate and nothing else")
    leaf = leaf_facts(pem)
    stored = api.call("GET", "sys/policies/acl/" + role, missing_ok=True)
    old = data_of(stored).get("policy") if stored is not None else None
    login = api.call("GET", "auth/cert/certs/" + role, missing_ok=True)
    if (old is not None and old != policy or login is not None) and not args.replace:
        raise Refused("role %s already exists with other settings; review it, then use --replace" % role)
    print("Machine role %s" % role)
    print("  standing policy: %d path rule(s) from this station's profile" % policy.count("path "))
    for line in policy.splitlines():
        if line.startswith("path "):
            print("    " + line.split('"')[1])
    print("  login: the certificate in %s" % plain(args.certificate))
    for line in leaf:
        print("    " + line)
    print("  session policies: %s; lifetime %d s; no default policy" % (", ".join(policies), session))
    if old is not None or login is not None:
        print("  this replaces the role's existing policy and certificate login")
    confirm("Write this machine role?")
    api.call("POST", "sys/policies/acl/" + role, {"policy": policy})
    api.call("POST", "auth/cert/certs/" + role, {
        "certificate": pem,
        "token_policies": policies,
        "token_no_default_policy": True,
        "token_ttl": "%ds" % session,
        "token_explicit_max_ttl": "%ds" % session,
    })
    back = data_of(api.call("GET", "auth/cert/certs/" + role))
    kept = data_of(api.call("GET", "sys/policies/acl/" + role)).get("policy")
    same = (
        sorted(back.get("token_policies") or []) == sorted(policies)
        and back.get("token_no_default_policy") is True
        and back.get("token_ttl") == session
        and back.get("token_explicit_max_ttl") == session
        and "".join(str(back.get("certificate")).split()) == "".join(pem.split())
        and kept == policy
    )
    if not same:
        raise Refused(
            "the stored policy or login does not match what was written; both were left in "
            "place, so inspect or remove role %s before it is used" % role
        )
    print("Written and read back. Next, for each short-lived token route:")
    print("  python3 scripts/grants.py define --route N --installation ID")
    print("Then check from the machine with: triniumctl doctor")


def leaf_facts(pem):
    """Refuse anything but an end-entity certificate, and describe it for confirmation.

    A CA certificate here would let every certificate that CA signed log in as this role.
    """
    def ask(*fields):
        done = subprocess.run(
            ["openssl", "x509", "-noout", "-nameopt", "RFC2253", *fields],
            input=pem.encode(), capture_output=True, timeout=10,
        )
        if done.returncode != 0:
            raise Refused("the certificate cannot be parsed")
        return done.stdout.decode("ascii", "replace")

    names = dict(
        line.split("=", 1) for line in ask("-subject", "-issuer").splitlines() if "=" in line
    )
    subject, issuer = names.get("subject", "").strip(), names.get("issuer", "").strip()
    usage = ask("-ext", "basicConstraints,keyUsage")
    if "CA:TRUE" in usage.replace(" ", "") or "Certificate Sign" in usage or not subject or subject == issuer:
        raise Refused("that is a CA or self-signed certificate; register the machine's own leaf certificate")
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "trinium"
    try:
        if "".join((base / "ca.pem").read_text().split()) == "".join(pem.split()):
            raise Refused("that is this station's trust anchor, not a machine certificate")
    except OSError:
        pass
    finger = ask("-fingerprint", "-sha256").strip().split("=", 1)[-1]
    return ["subject: " + plain(subject), "issuer: " + plain(issuer), "SHA-256: " + plain(finger)]


def session_ttl(value):
    match = TTL.fullmatch(value)
    seconds = int(match.group(1)) * {"s": 1, "m": 60, "h": 3600}[match.group(2)] if match else 0
    if not 30 <= seconds <= 3600:
        raise argparse.ArgumentTypeError("session lifetime must be between 30s and 1h")
    return seconds


def ttl(value):
    match = TTL.fullmatch(value)
    if not match:
        raise argparse.ArgumentTypeError("use a number followed by s, m or h, for example 8h")
    seconds = int(match.group(1)) * {"s": 1, "m": 60, "h": 3600}[match.group(2)]
    if not MIN_TTL <= seconds <= MAX_TTL:
        raise argparse.ArgumentTypeError("ttl must be between 15m and 24h")
    return seconds


def connection(args):
    """Address and CA, by the same convention as scripts/grants.py unless overridden."""
    address = args.address
    if not address:
        catalog = json.loads(subprocess.check_output(["triniumctl", "routes"], timeout=10))
        address = catalog["address"]
    if not isinstance(address, str) or not ADDRESS.fullmatch(address):
        raise Refused("server address must be an https:// origin")
    cafile = args.ca_file
    if not cafile:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "trinium"
        cafile = base / "ca.pem"
    return address, cafile


def main():
    default_deploy = Path(__file__).resolve().parents[1] / "deploy" / "openbao"
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--address", help="https:// origin; default from `triniumctl routes`")
    common.add_argument("--ca-file", help="CA bundle; default ca.pem in the Trinium config folder")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (("check", "report what is present and missing (read-only)"),
                       ("apply", "create what check finds missing")):
        p = sub.add_parser(name, parents=[common], help=text)
        p.add_argument("--arch", choices=sorted(DIGESTS), help="plugin binary architecture")
        p.add_argument("--plugin-file", help="plugin file name inside the server's plugin directory")
        p.add_argument("--skip-plugin", action="store_true",
                       help="leave out the plugin (stored-PAT-only servers)")
        p.add_argument("--deploy-dir", default=default_deploy,
                       help="folder holding the operator policy .hcl files")
        if name == "apply":
            p.add_argument("--audit-path", help="audit log file, required if no audit device exists")
            p.add_argument("--replace-policies", action="store_true",
                           help="overwrite operator policies whose stored text differs")
    p = sub.add_parser("operator-token", parents=[common], help="issue one operator token")
    p.add_argument("name", choices=DUTIES)
    p.add_argument("--out", required=True, help="new file to write the token to (mode 0600)")
    p.add_argument("--ttl", type=ttl, default=ttl("8h"), help="lifetime, 15m to 24h (default 8h)")
    p = sub.add_parser("machine", parents=[common],
                       help="write one machine role's standing policy and certificate login")
    p.add_argument("--certificate", required=True, help="the machine's signed certificate (PEM)")
    p.add_argument("--session", type=session_ttl,
                   help="session and token lifetime, 30s to 1h (default 15m with token routes, else 45s)")
    p.add_argument("--replace", action="store_true", help="overwrite an existing role of that name")
    args = parser.parse_args()
    if args.command in ("check", "apply"):
        if args.skip_plugin and (args.arch or args.plugin_file):
            parser.error("--skip-plugin cannot be combined with --arch or --plugin-file")
        if not args.skip_plugin and not args.arch:
            parser.error("--arch amd64|arm64 is required unless --skip-plugin is given")
        if args.plugin_file and not PLUGIN_FILE.fullmatch(args.plugin_file):
            parser.error("--plugin-file must be a bare file name")
    if getattr(args, "audit_path", None) and not AUDIT_PATH.fullmatch(args.audit_path):
        parser.error("--audit-path must be an absolute path of letters, digits and ._/-")
    address, cafile = connection(args)
    api = Api(address, cafile, getpass.getpass("Bootstrap admin token: "))
    {"check": cmd_check, "apply": cmd_apply, "operator-token": cmd_operator_token,
     "machine": cmd_machine}[args.command](
        api, args)


if __name__ == "__main__":
    try:
        main()
    except Refused as refusal:
        sys.exit("Refused: " + str(refusal))
    except urllib.error.HTTPError as failure:
        sys.exit("OpenBao refused request (HTTP %d); check the admin token's scope and the "
                 "server state, then run check" % failure.code)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
        getpass.GetPassWarning,
    ):
        sys.exit("Operation failed; check terminal, profile, TLS trust and server state")
