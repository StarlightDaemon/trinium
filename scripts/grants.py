#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Operator tool for short-lived token access: permission sets, requests and time-boxed grants.

Requires a trusted installation of triniumctl and the operator's public profile.
Request records are written by clients and are treated as untrusted input.
"""

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import warnings

warnings.simplefilter("error", getpass.GetPassWarning)

ATOM = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
# Roles are lower case because OpenBao lower-cases policy names.
ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
MOUNT = re.compile("trinium-" + ATOM)
LEVEL = re.compile(r"[a-z][a-z0-9]{0,15}")
HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[1-9][0-9]{0,4})?")
REPO = re.compile(ATOM + "(/" + ATOM + ")+")
SETNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,255}")
IDENT = re.compile(r"[0-9a-f]{32}")
PERMISSION = re.compile(r"[a-z][a-z_]{0,63}")
STAMP = "%Y-%m-%dT%H:%M:%SZ"
COMMON = {"v", "mount", "set", "level", "host", "path", "reason"}
# Version 1 clients ask in whole hours, version 2 clients in minutes.
SPAN = {1: "hours", 2: "minutes"}
MIN_MINUTES, MAX_MINUTES = 5, 24 * 60
GIT_DEFAULTS = {
    "read": {"contents": "read", "metadata": "read"},
    "write": {"contents": "write", "metadata": "read"},
}
API_DEFAULTS = {
    # API levels, used through `triniumctl exec`. None can change workflows or set
    # a check result, and only `merge` can push or merge. Logs are separate: they
    # may hold secrets.
    "ci": {"checks": "read", "statuses": "read", "pull_requests": "read", "metadata": "read"},
    "logs": {"actions": "read", "metadata": "read"},
    "pr": {"pull_requests": "write", "metadata": "read"},
    "issues": {"issues": "write", "metadata": "read"},
    # Merging a pull request needs contents=write, which is also enough to push.
    # Give it only where the default branch is protected by a rule GitHub enforces
    # (required review, no bypass, approval of the latest push), so the reviewer's
    # approval on GitHub stays the gate. See APPROVALS.md.
    "merge": {"contents": "write", "pull_requests": "write", "metadata": "read"},
}
SHOWN = 50


class Refused(Exception):
    """An operator-facing refusal that is safe to print."""


def set_name(host, path, level):
    """Must equal Route.SetName in the Go client. See the shared test vector."""
    digest = hashlib.sha256((host + "/" + path).encode()).hexdigest()[:12]
    return path.replace("/", ".") + "." + level + "." + digest


assert set_name("github.com", "example/project.git", "read") == (
    "example.project.git.read.05fd132a159b"
)


def checked(pattern, value, what):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused("invalid " + what)
    return value


def plain(text):
    """Printable ASCII only, so stored text cannot drive the operator's terminal."""
    return "".join(c for c in str(text) if " " <= c <= "~")[:200]


def validate_request(data):
    """Return the request's fields only if every one is well formed and consistent."""
    if not isinstance(data, dict) or type(data.get("v")) is not int or data["v"] not in SPAN:
        raise Refused("request has unexpected fields")
    unit = SPAN[data["v"]]
    if set(data) != COMMON | {unit}:
        raise Refused("request has unexpected fields")
    checked(MOUNT, data["mount"], "mount")
    checked(LEVEL, data["level"], "level")
    checked(HOST, data["host"], "host")
    checked(REPO, data["path"], "repository path")
    checked(SETNAME, data["set"], "permission set")
    if len(data["path"]) > 200:
        raise Refused("invalid repository path")
    if data["set"] != set_name(data["host"], data["path"], data["level"]):
        raise Refused("permission set does not belong to the named repository and level")
    amount, reason = data[unit], data["reason"]
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise Refused("invalid duration")
    minutes = amount * 60 if unit == "hours" else amount
    if not (1 if unit == "hours" else MIN_MINUTES) <= amount or not minutes <= MAX_MINUTES:
        raise Refused("invalid duration")
    if not isinstance(reason, str) or len(reason) > 200 or plain(reason) != reason:
        raise Refused("invalid reason text")
    return dict(data, minutes=minutes)


def span(minutes):
    if minutes % 60 == 0:
        return "%d hour(s)" % (minutes // 60)
    return "%d minute(s)" % minutes


def grant_policy(role):
    return "trinium-grant." + role


def live(grants, now):
    return [g for g in grants if dt.datetime.strptime(g["expires"], STAMP) > now]


def render(grants):
    """Policy text for validated, unexpired grants. Every value matched a strict pattern."""
    parts = []
    for g in sorted(grants, key=lambda g: (g["mount"], g["set"])):
        checked(MOUNT, g["mount"], "mount")
        checked(SETNAME, g["set"], "permission set")
        dt.datetime.strptime(g["expires"], STAMP)
        parts.append(
            'path "%s/token/%s" {\n  capabilities = ["read"]\n  expiration = "%s"\n}\n'
            % (g["mount"], g["set"], g["expires"])
        )
    return "".join(parts)


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Api:
    def __init__(self, address, cafile, token):
        # Construct the client context directly so inherited TLS debug settings
        # cannot export the operator's session keys.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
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
            with self.opener.open(req, timeout=20) as response:
                raw = response.read(1 << 20)
        except urllib.error.HTTPError as failure:
            if missing_ok and failure.code == 404:
                return None
            raise
        return json.loads(raw) if raw else {}

    def keys(self, path):
        found = self.call("LIST", path, missing_ok=True)
        return [] if found is None else list(found["data"]["keys"])


def server_now(api):
    """Windows are measured on the server's clock, which also enforces them."""
    stamp = int(api.call("GET", "sys/health")["server_time_utc"])
    return dt.datetime.fromtimestamp(stamp, dt.timezone.utc).replace(tzinfo=None)


def read_record(api, kind, role, field):
    """A versioned operator record: grants (the ledger) or eligible (what a role may be given)."""
    record = api.call("GET", "trinium/data/%s/%s" % (kind, role), missing_ok=True)
    if record is None or record["data"]["data"] is None:
        version = 0 if record is None else int(record["data"]["metadata"]["version"])
        return [], version
    data = record["data"]["data"]
    if data.get("v") != 1 or not isinstance(data.get(field), list):
        raise Refused("stored %s record for this role is not in the expected format" % kind)
    return data[field], int(record["data"]["metadata"]["version"])


def read_ledger(api, role):
    return read_record(api, "grants", role, "grants")


def eligible(api, role, mount, name):
    """The operator-written entry allowing this role to be given this set, or a refusal.

    Requests are client input, so the repository shown for confirmation comes from here.
    """
    for entry in read_record(api, "eligible", role, "sets")[0]:
        if (entry.get("mount"), entry.get("set")) == (mount, name):
            checked(HOST, entry.get("host"), "eligibility record")
            checked(REPO, entry.get("path"), "eligibility record")
            checked(LEVEL, entry.get("level"), "eligibility record")
            return entry
    raise Refused("this role has not been made eligible for that repository and level")


def write_grants(api, role, grants, version):
    """Record the ledger first, then make the policy match it."""
    grants = live(grants, server_now(api))
    text = render(grants)
    api.call(
        "POST",
        "trinium/data/grants/" + role,
        {"options": {"cas": version}, "data": {"v": 1, "grants": grants}},
    )
    name = "sys/policies/acl/" + grant_policy(role)
    if text:
        api.call("POST", name, {"policy": text})
    else:
        api.call("DELETE", name, missing_ok=True)
    return grants


def stored_set(api, mount, name):
    """The scope the server will actually mint. Refuse anything not fully constrained."""
    record = api.call("GET", mount + "/permissionset/" + name, missing_ok=True)
    data = (record or {}).get("data") or {}
    repositories, permissions = data.get("repositories"), data.get("permissions")
    if not data.get("installation_id") or not repositories or not permissions:
        raise Refused(
            "permission set is missing or does not fix an installation, repository and permissions"
        )
    if len(repositories) != 1:
        raise Refused("permission set covers more than one repository")
    return data


def describe(data):
    permissions = ", ".join(
        plain(k) + "=" + plain(v) for k, v in sorted(data["permissions"].items())
    )
    return "installation %s, repository %s, permissions %s" % (
        plain(data["installation_id"]),
        plain(data["repositories"][0]),
        permissions,
    )


def add_grant(api, role, mount, name, minutes, request=""):
    grants, version = read_ledger(api, role)
    now = server_now(api)
    entry = {
        "mount": mount,
        "set": name,
        "expires": (now + dt.timedelta(minutes=minutes)).strftime(STAMP),
        "approved": now.strftime(STAMP),
        "request": request,
    }
    kept = [g for g in grants if (g["mount"], g["set"]) != (mount, name)]
    # A second grant never shortens an open window; revoke does that.
    for g in live(grants, now):
        if (g["mount"], g["set"]) == (mount, name) and g["expires"] > entry["expires"]:
            entry["expires"] = g["expires"]
    write_grants(api, role, kept + [entry], version)
    return entry


HISTORY_KEY = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}")


def record_history(api, role, action, entries, now=False):
    """Append one write-once record per changed grant. A failure here never undoes or blocks the change."""
    try:
        at = server_now(api)
        for g in entries:
            body = {"v": 1, "action": action, "role": role, "at": at.strftime(STAMP), "mount": g["mount"], "set": g["set"]}
            if action == "grant":
                body.update(expires=g["expires"], request=g.get("request", ""))
            else:
                body["tokens_revoked"] = bool(now)
            # The server's clock gives the second; this machine's clock only orders records within it.
            key = "%s-%016x" % (at.strftime("%Y%m%dT%H%M%SZ"), time.time_ns())
            api.call("POST", "trinium/data/history/%s/%s" % (role, key), {"options": {"cas": 0}, "data": body})
    except (urllib.error.URLError, OSError, KeyError, ValueError):
        print("Warning: the change was made, but it could not be added to the history.")
        print("  Check that this token's policy allows trinium/data/history (see the approver policy example).")


def confirm(prompt):
    if input(prompt + " Type yes to continue: ").strip() != "yes":
        raise Refused("not confirmed; nothing was changed")


def defaults(route, level):
    """A level in the route's api list gets API defaults only; a Git level never does."""
    api = route.get("api") or []
    return API_DEFAULTS if isinstance(api, list) and level in api else GIT_DEFAULTS


def cmd_define(api, args, catalog):
    routes = catalog["routes"]
    if not 0 <= args.route < len(routes) or routes[args.route].get("type") != "app":
        raise Refused("route index is not an app route in this profile")
    route = routes[args.route]
    role = checked(ROLE, args.role or catalog["role"], "role")
    if args.level:
        wanted = [checked(LEVEL, args.level, "level")]
    elif args.permissions:
        raise Refused("--permissions needs --level")
    else:
        wanted = [lv for lv in route["sets"] if lv in defaults(route, lv)]
        skipped = sorted(set(route["sets"]) - set(wanted))
        if skipped:
            print("Not defined here (no default permissions): " + ", ".join(plain(s) for s in skipped))
    if not wanted:
        raise Refused("no level of this route has default permissions; use --level and --permissions")
    # The installation must belong to the account that owns the repository.
    owner = route["path"].split("/", 1)[0]
    installed = api.call("GET", route["mount"] + "/installations")["data"]
    owners = [k for k, v in installed.items() if isinstance(v, int) and v == args.installation]
    if [o.lower() for o in owners] != [owner.lower()]:
        raise Refused("that installation ID does not belong to the repository owner " + owner)
    repository = route["path"].rsplit("/", 1)[1].removesuffix(".git")
    plans = []
    for level in wanted:
        if level not in route["sets"]:
            raise Refused("level is not configured for this route")
        name = route["sets"][level]
        if name != set_name(route["host"], route["path"], level):
            raise Refused("client and operator tools disagree on the permission set name")
        if args.permissions:
            permissions = {}
            for pair in args.permissions.split(","):
                key, _, value = pair.partition("=")
                checked(PERMISSION, key, "permission name")
                if value not in ("read", "write") or key in permissions:
                    raise Refused("permissions must be distinct name=read or name=write pairs")
                permissions[key] = value
        elif level in defaults(route, level):
            permissions = defaults(route, level)[level]
        else:
            raise Refused("this level has no default; supply --permissions")
        scope = {
            "installation_id": args.installation,
            "repositories": [repository],
            "permissions": permissions,
        }
        plans.append((level, name, scope))
        print("Permission set %s on %s" % (name, route["mount"]))
        print("  repository: %s/%s" % (route["host"], route["path"]))
        print("  " + describe(scope))
        print("  role %s becomes eligible for it at level %s" % (role, level))
    confirm("Write %d permission set(s)?" % len(plans))
    for done, (level, name, scope) in enumerate(plans):
        if done:
            print("Level %s is defined; continuing." % plans[done - 1][0], flush=True)
        path = route["mount"] + "/permissionset/" + name
        api.call("POST", path, scope)
        # The engine replaces the whole set on write and accepts missing constraints.
        back = stored_set(api, route["mount"], name)
        same = (
            int(back["installation_id"]) == args.installation
            and list(back["repositories"]) == [repository]
            and dict(back["permissions"]) == scope["permissions"]
        )
        if not same:
            api.call("DELETE", path)
            raise Refused("stored permission set did not match and was removed")
        sets, version = read_record(api, "eligible", role, "sets")
        entry = {
            "mount": route["mount"],
            "set": name,
            "host": route["host"],
            "path": route["path"],
            "level": level,
        }
        sets = [e for e in sets if (e.get("mount"), e.get("set")) != (entry["mount"], name)]
        api.call(
            "POST",
            "trinium/data/eligible/" + role,
            {"options": {"cas": version}, "data": {"v": 1, "sets": sets + [entry]}},
        )
    print("Stored and verified. Standing access still needs the role's policy; windows need a grant.")


def cmd_pending(api, args, catalog):
    roles = [r.rstrip("/") for r in api.keys("trinium/metadata/requests/")]
    shown = 0
    for role in sorted(roles):
        if not ROLE.fullmatch(role):
            continue
        ids = [i for i in api.keys("trinium/metadata/requests/" + role + "/") if IDENT.fullmatch(i)]
        for ident in sorted(ids)[:SHOWN]:
            record = api.call("GET", "trinium/data/requests/%s/%s" % (role, ident), missing_ok=True)
            if record is None:
                continue
            created = plain(record["data"]["metadata"]["created_time"])[:19]
            try:
                r = validate_request(record["data"]["data"])
                detail = "%s on %s/%s for %s: %s" % (
                    r["level"],
                    r["host"],
                    r["path"],
                    span(r["minutes"]),
                    r["reason"] or "(no reason given)",
                )
            except Refused as problem:
                detail = "MALFORMED (%s); deny it" % problem
            except (KeyError, TypeError, ValueError):
                # One hostile record must not hide the rest of the queue.
                detail = "MALFORMED (unreadable); deny it"
            print("%s %s %sZ %s" % (role, ident, created, detail))
            shown += 1
        if len(ids) > SHOWN:
            print("%s has %d more request(s); use purge to clear the queue" % (role, len(ids) - SHOWN))
    if not shown:
        print("No pending requests.")


def cmd_approve(api, args, catalog):
    role, ident = checked(ROLE, args.role, "role"), checked(IDENT, args.id, "request ID")
    record = api.call("GET", "trinium/data/requests/%s/%s" % (role, ident), missing_ok=True)
    if record is None or record["data"]["data"] is None:
        raise Refused("no such request")
    request = validate_request(record["data"]["data"])
    minutes = args.span or request["minutes"]
    allowed = eligible(api, role, request["mount"], request["set"])
    scope = stored_set(api, request["mount"], request["set"])
    print("Role %s asks for %s access" % (role, allowed["level"]))
    print("  repository: %s/%s" % (allowed["host"], allowed["path"]))
    print("  stated reason (written by the requester): %s" % (request["reason"] or "(none)"))
    print("  the server will mint: " + describe(scope))
    print("  window: %s from now" % span(minutes))
    confirm("Approve?")
    entry = add_grant(api, role, request["mount"], request["set"], minutes, ident)
    api.call("DELETE", "trinium/metadata/requests/%s/%s" % (role, ident), missing_ok=True)
    record_history(api, role, "grant", [entry])
    print("Granted until %s." % entry["expires"])


def cmd_deny(api, args, catalog):
    role, ident = checked(ROLE, args.role, "role"), checked(IDENT, args.id, "request ID")
    api.call("DELETE", "trinium/metadata/requests/%s/%s" % (role, ident), missing_ok=True)
    print("Request removed. Nothing was granted.")


def cmd_purge(api, args, catalog):
    role = checked(ROLE, args.role, "role")
    ids = api.keys("trinium/metadata/requests/" + role + "/")
    confirm("Remove %d pending request(s) for %s?" % (len(ids), role))
    for ident in ids:
        # Key names are client-chosen; only well-formed ones are addressed.
        if SETNAME.fullmatch(ident):
            api.call("DELETE", "trinium/metadata/requests/%s/%s" % (role, ident), missing_ok=True)
    print("Queue cleared. Nothing was granted.")


def cmd_grant(api, args, catalog):
    role = checked(ROLE, args.role, "role")
    mount, name = checked(MOUNT, args.mount, "mount"), checked(SETNAME, args.set, "permission set")
    allowed = eligible(api, role, mount, name)
    scope = stored_set(api, mount, name)
    print("Role %s, %s access" % (role, allowed["level"]))
    print("  repository: %s/%s" % (allowed["host"], allowed["path"]))
    print("  the server will mint: " + describe(scope))
    print("  window: %s from now" % span(args.span))
    confirm("Grant?")
    entry = add_grant(api, role, mount, name, args.span)
    record_history(api, role, "grant", [entry])
    print("Granted until %s." % entry["expires"])


def cmd_active(api, args, catalog):
    if args.role:
        roles = [checked(ROLE, args.role, "role")]
    else:
        roles = [r for r in api.keys("trinium/metadata/grants/") if ROLE.fullmatch(r)]
    now = server_now(api)
    shown = 0
    for role in sorted(roles):
        for g in live(read_ledger(api, role)[0], now):
            left = dt.datetime.strptime(g["expires"], STAMP) - now
            minutes = int(left.total_seconds() // 60)
            print(
                "%s %s/token/%s until %s (%dh%02dm left)"
                % (role, plain(g["mount"]), plain(g["set"]), g["expires"], minutes // 60, minutes % 60)
            )
            shown += 1
    if not shown:
        print("No active grants.")


def cmd_revoke(api, args, catalog):
    role = checked(ROLE, args.role, "role")
    grants, version = read_ledger(api, role)
    if args.all:
        gone, kept = grants, []
        targets = {(g["mount"], g["set"]) for g in grants}
    else:
        target = (checked(MOUNT, args.mount, "mount"), checked(SETNAME, args.set, "permission set"))
        gone = [g for g in grants if (g["mount"], g["set"]) == target]
        kept = [g for g in grants if (g["mount"], g["set"]) != target]
        # A named set can be revoked even after its window left the ledger.
        targets = {target}
    write_grants(api, role, kept, version)
    if gone:
        print("Removed %d grant(s) for %s. New tokens under them are refused from now." % (len(gone), role))
    else:
        print("No open window matched for %s; nothing was removed." % role)
    print("Standing access is not a grant and is unchanged.")
    if args.now:
        for mount, name in sorted(targets):
            prefix = "%s/token/%s" % (checked(MOUNT, mount, "mount"), checked(SETNAME, name, "set"))
            api.call("PUT", "sys/leases/revoke-prefix/" + prefix)
            print("Requested revocation of every outstanding token under " + prefix)
        print("This also ended tokens other roles minted from the same set; they can mint again.")
    elif gone:
        print("Tokens already issued stay valid until their session ends; use --now to end them.")
    if gone or args.now:
        record_history(api, role, "revoke", [{"mount": m, "set": n} for m, n in sorted(targets)], args.now)


def cmd_history(api, args, catalog):
    if args.role:
        roles = [checked(ROLE, args.role, "role")]
    else:
        roles = [r.rstrip("/") for r in api.keys("trinium/metadata/history/")]
        roles = [r for r in roles if ROLE.fullmatch(r)]
    found = []
    for role in roles:
        for key in api.keys("trinium/metadata/history/%s/" % role):
            # The key starts with the server time of the change, so the names sort by time.
            if HISTORY_KEY.fullmatch(key):
                found.append((key, role))
    found.sort()
    for key, role in found[-args.limit:]:
        record = api.call("GET", "trinium/data/history/%s/%s" % (role, key), missing_ok=True)
        data = record and record["data"]["data"]
        if not isinstance(data, dict) or data.get("v") != 1 or data.get("role") != role:
            print("%s %s (record not in the expected format)" % (key[:16], role))
            continue
        where = "%s/token/%s" % (plain(data.get("mount")), plain(data.get("set")))
        if data.get("action") == "grant":
            source = "request " + plain(data["request"]) if data.get("request") else "direct grant"
            print("%s %s granted %s until %s (%s)" % (plain(data.get("at")), role, where, plain(data.get("expires")), source))
        elif data.get("action") == "revoke":
            how = "issued tokens revoked too" if data.get("tokens_revoked") else "issued tokens left to expire"
            print("%s %s revoked %s (%s)" % (plain(data.get("at")), role, where, how))
        else:
            print("%s %s (unknown action)" % (plain(data.get("at")), role))
    if not found:
        print("No history recorded.")
    elif len(found) > args.limit:
        print("Showing the latest %d of %d records; use --limit for more." % (args.limit, len(found)))


def hours(value):
    """Whole hours, kept for existing habits; the result is minutes."""
    if not re.fullmatch(r"[1-9][0-9]?", value) or int(value) * 60 > MAX_MINUTES:
        raise argparse.ArgumentTypeError("hours must be between 1 and 24")
    return int(value) * 60


def duration(value):
    """30m or 2h, as minutes."""
    found = re.fullmatch(r"([1-9][0-9]{0,3})([mh])", value)
    minutes = int(found.group(1)) * (60 if found.group(2) == "h" else 1) if found else 0
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        raise argparse.ArgumentTypeError("give a duration from 5m to 24h, such as 30m or 2h")
    return minutes


def add_span(parser, required):
    group = parser.add_mutually_exclusive_group(required=required)
    group.add_argument("--for", dest="span", type=duration, metavar="DURATION", help="such as 30m or 2h")
    group.add_argument("--hours", dest="span", type=hours, help="whole hours")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("define", help="write the permission set for a profile route and level")
    p.add_argument("--route", type=int, required=True, help="zero-based profile route index")
    p.add_argument("--level", help="one level; without it, every level of the route that has default permissions")
    p.add_argument("--installation", type=int, required=True, help="GitHub App installation ID")
    p.add_argument("--permissions", help="name=read|write pairs, comma separated")
    p.add_argument("--role", help="role made eligible for the set; defaults to the profile's role")
    sub.add_parser("pending", help="list access requests")
    p = sub.add_parser("approve", help="approve one request for a time window")
    p.add_argument("role")
    p.add_argument("id")
    add_span(p, False)
    p = sub.add_parser("deny", help="remove one request")
    p.add_argument("role")
    p.add_argument("id")
    p = sub.add_parser("purge", help="remove every pending request for a role")
    p.add_argument("role")
    p = sub.add_parser("grant", help="grant a window without a request")
    p.add_argument("role")
    p.add_argument("--mount", required=True)
    p.add_argument("--set", required=True)
    add_span(p, True)
    p = sub.add_parser("active", help="show current grants")
    p.add_argument("role", nargs="?")
    p = sub.add_parser("revoke", help="end grants early")
    p.add_argument("role")
    which = p.add_mutually_exclusive_group(required=True)
    which.add_argument("--set")
    which.add_argument("--all", action="store_true")
    p.add_argument("--mount", default="trinium-github", help="mount of --set")
    p.add_argument("--now", action="store_true", help="also revoke tokens already issued")
    p = sub.add_parser("history", help="list recorded grants and revocations, oldest first")
    p.add_argument("role", nargs="?")
    p.add_argument("--limit", type=int, default=50, choices=range(1, 1001), metavar="1-1000", help="latest records to show")
    args = parser.parse_args()
    if args.command == "define" and args.installation < 1:
        parser.error("installation ID must be positive")
    catalog = json.loads(subprocess.check_output(["triniumctl", "routes"], timeout=10))
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "trinium"
    api = Api(catalog["address"], base / "ca.pem", getpass.getpass("Short-lived operator token: "))
    globals()["cmd_" + args.command](api, args, catalog)


if __name__ == "__main__":
    try:
        main()
    except Refused as refusal:
        sys.exit("Refused: " + str(refusal))
    except urllib.error.HTTPError as failure:
        sys.exit(
            f"OpenBao refused request (HTTP {failure.code}); check token scope, or retry if another change was in progress"
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.SubprocessError,
        getpass.GetPassWarning,
    ):
        sys.exit("Operation failed; check terminal, profile, TLS trust and record format")
