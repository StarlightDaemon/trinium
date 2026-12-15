#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Request notifier: announce new Trinium access requests, then exit.

Meant to run once a minute from a systemd timer on a small host. It logs in
with its own client certificate, whose policy can only list and read pending
requests, and sends one plain HTTP POST per new request to one configured URL
(a self-hosted ntfy topic, for example). It never approves anything and the
message never carries an approval link.

A message holds only values that passed a strict pattern: role, repository
host and path, level, duration, a shortened request ID, the server's filing
time and the exact `grants.py approve` command. The requester's free-text
reason is never sent. Malformed requests are only counted, per role.

Configuration is a JSON object (default /etc/trinium/notify.json), unknown
keys refused:

  address           OpenBao origin, https://host[:port]
  ca_file           CA that signed the OpenBao server certificate
  cert_file         client certificate for auth/cert/login
  key_file          its private key (a systemd credential in production)
  cert_role         name of the certificate role to log in as
  notify_url        where each message is POSTed
  notify_ca_file    optional CA for notify_url; the system trust store otherwise
  token_file        optional file holding an ntfy access token, sent as
                    "Authorization: Bearer"; the token is never given inline
  state_file        where announced IDs and send times are kept
  hourly_limit      optional messages per role per hour, 1 to 60, default 6
  queue_warn        optional, 1 to 100000, default 50: when a role has this
                    many requests waiting, send one warning naming the count,
                    then at most one more per day while it stays that high.
                    This warning is not counted against hourly_limit.
                    The request limit slows filing but does not cap the queue,
                    and grants.py pending shows only 50 per role.
  allow_plain_http  optional, default false. notify_url must be https unless
                    its host is loopback or this is true. Plain http sends role
                    and repository names, and the access token from token_file
                    if one is set, unencrypted across the network: anyone on the
                    path can read them, reuse the token to read or publish on the
                    topic, and forge, alter or suppress notifications.

Exit status is 0 when the run completed, even if a message could not be
delivered (it is retried next run), and 1 when the configuration or state file
is unusable, login fails, or requests cannot be listed or read.
"""

import argparse
import datetime as dt
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# --- Request validation: copied from scripts/grants.py so this file can be
# installed alone on the notifier host. tests/notify_lab.py checks that both
# give the same verdict on every test record.
ATOM = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
MOUNT = re.compile("trinium-" + ATOM)
LEVEL = re.compile(r"[a-z][a-z0-9]{0,15}")
HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[1-9][0-9]{0,4})?")
REPO = re.compile(ATOM + "(/" + ATOM + ")+")
SETNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,255}")
IDENT = re.compile(r"[0-9a-f]{32}")
COMMON = {"v", "mount", "set", "level", "host", "path", "reason"}
SPAN = {1: "hours", 2: "minutes"}
MIN_MINUTES, MAX_MINUTES = 5, 24 * 60

# --- Notifier-specific patterns.
ADDRESS = re.compile(r"https://[A-Za-z0-9.-]{1,253}(:[1-9][0-9]{0,4})?")
FILE = re.compile(r"/[A-Za-z0-9._/-]{1,1023}")
URL_PATH = re.compile(r"(/[A-Za-z0-9._~-]*)*")
URL_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")
BEARER = re.compile(r"[\x21-\x7e]{1,1024}")
CREATED = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2})(:[0-9]{2}(\.[0-9]{1,9})?)?Z")
TITLE = "Trinium access request"
HOUR = 3600
DAY = 24 * HOUR
STATE_LIMIT = 8 << 20
REQUIRED = {"address", "ca_file", "cert_file", "key_file", "cert_role", "notify_url", "state_file"}
OPTIONAL = {"notify_ca_file", "token_file", "hourly_limit", "allow_plain_http", "queue_warn"}
MARKS = {"sent", "summarised", "invalid"}


class Refused(Exception):
    """A request record that is not well formed. Never printed."""


LIMIT = 32 << 20  # a listing of several hundred thousand request IDs


class Failed(Exception):
    """A run-level failure. The text is fixed by this file and safe for the journal."""


def set_name(host, path, level):
    """Must equal Route.SetName in the Go client and set_name in grants.py."""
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
    return "".join(c for c in str(text) if " " <= c <= "~")[:200]


def validate_request(data):
    """Same rules as grants.py validate_request."""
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


# --- Configuration.


def load_config(path):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(1 << 16)
        cfg = json.loads(raw)
    except (OSError, ValueError):
        raise Failed("cannot read configuration file %s as JSON" % plain(path)) from None
    if not isinstance(cfg, dict):
        raise Failed("configuration must be a JSON object")
    unknown = sorted(set(cfg) - REQUIRED - OPTIONAL)
    if unknown:
        raise Failed("unknown configuration key(s): " + ", ".join(plain(k)[:40] for k in unknown))
    missing = sorted(REQUIRED - set(cfg))
    if missing:
        raise Failed("missing configuration key(s): " + ", ".join(missing))

    def need(key, pattern):
        value = cfg[key]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise Failed("configuration key %s is not valid" % key)
        return value

    out = {"address": need("address", ADDRESS), "cert_role": need("cert_role", ROLE)}
    for key in ("ca_file", "cert_file", "key_file", "state_file"):
        out[key] = need(key, FILE)
    for key in ("notify_ca_file", "token_file"):
        out[key] = need(key, FILE) if key in cfg else None
    plain_http = cfg.get("allow_plain_http", False)
    if not isinstance(plain_http, bool):
        raise Failed("configuration key allow_plain_http must be true or false")
    limit = cfg.get("hourly_limit", 6)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 60:
        raise Failed("configuration key hourly_limit must be a whole number from 1 to 60")
    out["hourly_limit"] = limit
    warn = cfg.get("queue_warn", 50)
    if isinstance(warn, bool) or not isinstance(warn, int) or not 1 <= warn <= 100000:
        raise Failed("configuration key queue_warn must be a whole number from 1 to 100000")
    out["queue_warn"] = warn
    out["notify_url"] = check_url(cfg["notify_url"], plain_http)
    return out


def loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url, plain_http):
    bad = Failed("configuration key notify_url is not a valid https URL (see allow_plain_http)")
    if not isinstance(url, str) or len(url) > 2048 or not url.isascii():
        raise bad
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise bad from None
    host = parts.hostname or ""
    if parts.scheme not in ("https", "http") or parts.username is not None or parts.password is not None:
        raise bad
    if parts.query or parts.fragment or "#" in url or "?" in url:
        raise bad
    if not URL_PATH.fullmatch(parts.path):
        raise bad
    if host.startswith("[") or ":" in host:
        # urlsplit strips brackets; an IPv6 literal is accepted only as loopback.
        if not loopback(host.strip("[]")):
            raise bad
    elif not URL_HOST.fullmatch(host):
        raise bad
    if port == 0:
        raise bad
    if parts.scheme == "http" and not (loopback(host.strip("[]")) or plain_http):
        raise bad
    return url


# --- State file.


def empty_state():
    return {"v": 1, "roles": {}}


def load_state(path):
    """Missing means a first run. Anything unreadable stops the run.

    Starting again from nothing would announce every pending request once more
    and silently hide whatever damaged the file; the operator decides instead.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return empty_state()
    except OSError:
        raise Failed("state file cannot be opened; " + STATE_HINT) from None
    try:
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(STATE_LIMIT + 1)
    except OSError:
        raise Failed("state file cannot be read; " + STATE_HINT) from None
    if len(raw) > STATE_LIMIT:
        raise Failed("state file is larger than %d MiB, which a long unpurged flood of requests causes; "
                     "empty the queue with grants.py purge <role>, then remove the state file (every pending "
                     "request is then announced once more)" % (STATE_LIMIT >> 20))
    try:
        state = json.loads(raw)
        check_state(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        raise Failed("state file is corrupt or not in the expected format; " + STATE_HINT) from None
    return state


STATE_HINT = "inspect it, or remove it to start over (every pending request is then announced once more)"


def check_state(state):
    if not isinstance(state, dict) or set(state) != {"v", "roles"} or state["v"] != 1:
        raise ValueError
    if not isinstance(state["roles"], dict):
        raise ValueError
    for role, entry in state["roles"].items():
        if not ROLE.fullmatch(role) or not isinstance(entry, dict):
            raise ValueError
        # "queue" (time of the last queue-size warning) was added in 1.0; older state files lack it.
        if set(entry) - {"queue"} != {"ids", "sent", "overflow", "invalid"}:
            raise ValueError
        if not isinstance(entry["ids"], dict):
            raise ValueError
        for ident, mark in entry["ids"].items():
            if not IDENT.fullmatch(ident) or mark not in MARKS:
                raise ValueError
        stamps = entry["sent"]
        if not isinstance(stamps, list) or len(stamps) > 1000:
            raise ValueError
        for value in stamps + [entry["overflow"], entry["invalid"], entry.get("queue", 0)]:
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError


def take_lock(path):
    """One run at a time, and only as the account that owns the state."""
    try:
        owner = os.stat(path, follow_symlinks=False).st_uid
    except FileNotFoundError:
        owner = os.geteuid()
    except OSError:
        raise Failed("state file cannot be opened; " + STATE_HINT) from None
    if owner != os.geteuid():
        raise Failed("the state file belongs to another account; run as the notifier's account or use --dry-run")
    try:
        fd = os.open(path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise Failed("cannot create the lock file beside the state file") from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise Failed("another run is in progress") from None
    return fd


def save_state(path, state):
    """Write to a new 0600 file in the same folder, flush it, then rename over the old one."""
    target = Path(path)
    temp = target.with_name(".%s.%d.tmp" % (target.name, os.getpid()))
    data = json.dumps(state, sort_keys=True, separators=(",", ":")).encode()
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
        finally:
            if temp.exists():
                temp.unlink()
        folder = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
    except OSError:
        raise Failed("cannot write the state file atomically; check its folder and permissions") from None


def role_state(state, role):
    entry = state["roles"].setdefault(role, {"ids": {}, "sent": [], "overflow": 0, "invalid": 0})
    entry.setdefault("queue", 0)
    return entry


# --- HTTP.


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def client_context(cafile=None, cert=None, key=None):
    # Built directly, not with create_default_context, so an inherited
    # SSLKEYLOGFILE cannot export session keys.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name = False
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN
    if cafile:
        ctx.load_verify_locations(cafile=cafile)
    else:
        ctx.load_default_certs()
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def opener(ctx):
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), Direct(), urllib.request.HTTPSHandler(context=ctx)
    )


class Api:
    """OpenBao client: pinned CA, client certificate, no proxies, no redirects.

    Response bodies are never printed.
    """

    def __init__(self, cfg):
        try:
            ctx = client_context(cfg["ca_file"], cfg["cert_file"], cfg["key_file"])
        except (OSError, ssl.SSLError):
            raise Failed("cannot load the OpenBao CA or the client certificate and key") from None
        self.opener = opener(ctx)
        self.address, self.token = cfg["address"], None

    def call(self, method, path, data=None, missing_ok=False):
        body = None if data is None else json.dumps(data).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["X-Vault-Token"] = self.token
        req = urllib.request.Request(self.address + "/v1/" + path, data=body, method=method, headers=headers)
        try:
            with self.opener.open(req, timeout=20) as response:
                status = response.status
                raw = response.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise ValueError("reply too large")
        except urllib.error.HTTPError as failure:
            failure.close()
            if missing_ok and failure.code == 404:
                return None
            raise
        if status not in (200, 204):
            raise urllib.error.HTTPError(self.address, status, "unexpected status", None, None)
        if not raw:
            return {}
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("unexpected response")
        return value

    def login(self, role):
        try:
            reply = self.call("POST", "auth/cert/login", {"name": role})
            token = reply["auth"]["client_token"]
        except urllib.error.HTTPError as failure:
            raise Failed("certificate login refused (HTTP %d)" % failure.code) from None
        except (OSError, ValueError, KeyError, TypeError):
            raise Failed("certificate login failed; check address, CA, certificate and key") from None
        if not isinstance(token, str) or not token:
            raise Failed("certificate login returned no session")
        self.token = token

    def revoke(self):
        if not self.token:
            return True
        try:
            self.call("POST", "auth/token/revoke-self")
            return True
        except (OSError, ValueError):
            return False
        finally:
            self.token = None

    def keys(self, path):
        found = self.call("LIST", path, missing_ok=True)
        if found is None:
            return []
        keys = found["data"]["keys"]
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
            raise ValueError("unexpected listing")
        return keys


class Sender:
    def __init__(self, cfg):
        self.url = cfg["notify_url"]
        self.bearer = None
        if cfg["token_file"]:
            try:
                with open(cfg["token_file"], "rb") as handle:
                    raw = handle.read(4097)
                text = raw.decode("ascii").strip()
            except (OSError, UnicodeDecodeError):
                raise Failed("cannot read token_file as ASCII text") from None
            if len(raw) > 4096 or not BEARER.fullmatch(text):
                raise Failed("token_file must hold one token of printable characters without spaces")
            self.bearer = text
        try:
            self.opener = opener(client_context(cfg["notify_ca_file"]))
        except (OSError, ssl.SSLError):
            raise Failed("cannot load the trust store for notify_url") from None

    def send(self, text):
        """True when the target answered 2xx. Never raises for delivery problems."""
        headers = {"Title": TITLE, "Content-Type": "text/plain; charset=us-ascii"}
        if self.bearer:
            headers["Authorization"] = "Bearer " + self.bearer
        req = urllib.request.Request(self.url, data=text.encode("ascii"), method="POST", headers=headers)
        try:
            with self.opener.open(req, timeout=10) as response:
                response.read(4096)
                return 200 <= response.status < 300, "HTTP %d" % response.status
        except urllib.error.HTTPError as failure:
            failure.close()
            return False, "HTTP %d" % failure.code
        except (OSError, ValueError, http.client.HTTPException) as failure:
            return False, type(failure).__name__


# --- Messages. Every value placed in a message passes a pattern here, again.


def duration(minutes):
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not 1 <= minutes <= MAX_MINUTES:
        raise Refused("invalid duration")
    if minutes % 60 == 0:
        hours = minutes // 60
        return "%d hour%s" % (hours, "" if hours == 1 else "s")
    return "%d minutes" % minutes


def filed(created):
    found = CREATED.fullmatch(created) if isinstance(created, str) else None
    return "%s %s UTC" % (found.group(1), found.group(2)) if found else "at an unknown time"


def short(ident):
    checked(IDENT, ident, "request ID")
    return ident[:4] + "..." + ident[-4:]


def request_message(role, ident, request, created):
    checked(ROLE, role, "role")
    checked(IDENT, ident, "request ID")
    host = checked(HOST, request["host"], "host")
    path = checked(REPO, request["path"], "repository path")
    level = checked(LEVEL, request["level"], "level")
    return (
        "role %s\n"
        "requested repository %s/%s (not yet checked)\n"
        "level %s for %s\n"
        "id %s, filed %s\n"
        "Approve at the operator station: python3 scripts/grants.py approve %s %s\n"
    ) % (role, host, path, level, duration(request["minutes"]), short(ident), filed(created), role, ident)


def invalid_message(role, count):
    checked(ROLE, role, "role")
    return "%d invalid request(s) for role %s; run grants.py pending\n" % (int(count), role)


def overflow_message(role, held, invalid, limit):
    checked(ROLE, role, "role")
    parts = []
    if held:
        parts.append("%d more access request(s) for role %s beyond the limit of %d messages per hour"
                     % (int(held), role, int(limit)))
    if invalid:
        parts.append("%d invalid request(s) for role %s" % (int(invalid), role))
    return "; ".join(parts) + "; run grants.py pending\n"


def queue_message(role, waiting, level):
    checked(ROLE, role, "role")
    return ("%d access requests are waiting for role %s (warning level %d); review them with grants.py pending "
            "and clear stale ones with grants.py purge %s\n" % (int(waiting), role, int(level), role))


# --- The run.


def snapshot(api, state):
    """What is on the server now: per role, valid new requests and the invalid count."""
    try:
        roles = [k for k in api.keys("trinium/metadata/requests/")]
    except urllib.error.HTTPError as failure:
        raise Failed("cannot list requests (HTTP %d)" % failure.code) from None
    except (OSError, ValueError, KeyError, TypeError):
        raise Failed("cannot list requests") from None
    found, unreadable, unlisted = {}, 0, 0
    for key in roles:
        role = key[:-1] if key.endswith("/") else None
        if role is None or not ROLE.fullmatch(role):
            continue
        try:
            keys = api.keys("trinium/metadata/requests/" + role + "/")
        except (urllib.error.HTTPError, OSError, ValueError, KeyError, TypeError):
            # One role's queue must not stop the others from being announced.
            found[role] = None
            unlisted += 1
            continue
        known = state["roles"].get(role, {}).get("ids", {})
        entry = {"present": {}, "new": [], "badnames": 0}
        for ident in keys:
            if not IDENT.fullmatch(ident):
                # Client-chosen key names; counted, never read or shown.
                entry["badnames"] += 1
                continue
            if ident in known:
                entry["present"][ident] = known[ident]
                continue
            try:
                record = api.call("GET", "trinium/data/requests/%s/%s" % (role, ident), missing_ok=True)
            except (urllib.error.HTTPError, OSError, ValueError):
                unreadable += 1
                entry["present"][ident] = None
                continue
            if record is None or not isinstance(record.get("data"), dict) or record["data"].get("data") is None:
                continue  # removed since the listing
            try:
                request = validate_request(record["data"]["data"])
                created = (record["data"].get("metadata") or {}).get("created_time")
                message = request_message(role, ident, request, created)
            except (Refused, KeyError, TypeError, ValueError, AttributeError):
                entry["present"][ident] = "invalid"
                continue
            entry["present"][ident] = None
            entry["new"].append((filed(created), ident, message))
        entry["new"].sort()
        found[role] = entry
    return found, unreadable, unlisted


def process(cfg, state, found, sender, now, dry_run, log):
    """Send what is due and update state in memory. Returns (sent, failed)."""
    limit = cfg["hourly_limit"]
    sent = failed = 0
    commit = (lambda: None) if dry_run else (lambda: save_state(cfg["state_file"], state))

    def deliver(text, label):
        nonlocal sent, failed
        if dry_run:
            log("would send (%s):\n%s" % (label, text.rstrip("\n")))
            sent += 1
            return True
        ok, why = sender.send(text)
        if ok:
            log("sent " + label)
            sent += 1
        else:
            log("not delivered, will retry next run: %s (%s)" % (label, why))
            failed += 1
        return ok

    for role in sorted(set(found) | set(state["roles"])):
        if role in found and found[role] is None:
            continue  # could not be listed this run; its state is kept as it is
        entry = found.get(role, {"present": {}, "new": [], "badnames": 0})
        rs = role_state(state, role)
        # Prune: only IDs the server still lists are kept.
        rs["ids"] = {i: m for i, m in rs["ids"].items() if i in entry["present"]}
        for ident, mark in entry["present"].items():
            if mark == "invalid":
                rs["ids"][ident] = "invalid"
        rs["sent"] = [t for t in rs["sent"] if now - HOUR < t <= now]
        if rs["overflow"] <= now - HOUR:
            rs["overflow"] = 0
        invalid = entry["badnames"] + sum(1 for m in rs["ids"].values() if m == "invalid")
        if invalid == 0:
            rs["invalid"] = 0
        held = []
        for _, ident, text in entry["new"]:
            if len(rs["sent"]) >= limit:
                held.append(ident)
                continue
            if deliver(text, "request %s for role %s" % (short(ident), role)):
                rs["sent"].append(now)
                rs["ids"][ident] = "sent"
                commit()
        invalid_due = invalid and invalid != rs["invalid"]
        if invalid_due and len(rs["sent"]) < limit and not held:
            if deliver(invalid_message(role, invalid), "invalid count for role %s" % role):
                rs["sent"].append(now)
                rs["invalid"] = invalid
                commit()
        elif (held or invalid_due) and not rs["overflow"]:
            text = overflow_message(role, len(held), invalid if invalid_due else 0, limit)
            if deliver(text, "hourly summary for role %s" % role):
                rs["overflow"] = now
                for ident in held:
                    rs["ids"][ident] = "summarised"
                if invalid_due:
                    rs["invalid"] = invalid
                commit()
        # Queue size: the rate limit slows filing but does not cap the queue (R18).
        waiting = len(entry["present"]) + entry["badnames"]
        if waiting < cfg["queue_warn"]:
            rs["queue"] = 0
        elif rs["queue"] <= now - DAY:
            if deliver(queue_message(role, waiting, cfg["queue_warn"]), "queue size for role %s" % role):
                rs["queue"] = now
                commit()
        if not rs["ids"] and not rs["sent"] and not rs["overflow"] and not rs["invalid"] and not rs["queue"]:
            del state["roles"][role]
    return sent, failed


def run(cfg, dry_run, log):
    lock = None if dry_run else take_lock(cfg["state_file"])
    try:
        state = load_state(cfg["state_file"])
        sender = Sender(cfg)
        api = Api(cfg)
        api.login(cfg["cert_role"])
        try:
            found, unreadable, unlisted = snapshot(api, state)
            sent, failed = process(cfg, state, found, sender, int(time.time()), dry_run, log)
            if not dry_run:
                save_state(cfg["state_file"], state)
        finally:
            if not api.revoke():
                log("could not revoke the session; it ends at its TTL")
    finally:
        if lock is not None:
            os.close(lock)
    if unlisted:
        raise Failed("the request queue of %d role(s) could not be listed; other roles were processed; "
                     "run grants.py pending" % unlisted)
    if unreadable:
        raise Failed("%d request record(s) could not be read; they are retried next run" % unreadable)
    if failed or sent:
        log("%d message(s) %s, %d not delivered" % (sent, "would be sent" if dry_run else "sent", failed))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/trinium/notify.json", help="JSON configuration file")
    parser.add_argument("--dry-run", action="store_true",
                        help="print what would be sent; send nothing and leave the state file unchanged")
    args = parser.parse_args(argv)

    def log(line):
        print(line, flush=True)

    try:
        cfg = load_config(args.config)
        run(cfg, args.dry_run, log)
    except Failed as failure:
        sys.exit("trinium-notify: " + str(failure))
    except Exception as failure:  # noqa: BLE001 - nothing else may reach the journal
        sys.exit("trinium-notify: unexpected failure (%s)" % type(failure).__name__)


if __name__ == "__main__":
    main()
