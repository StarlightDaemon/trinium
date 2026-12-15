#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Health check: probe the Trinium OpenBao server once, print one line per check, then exit.

Meant for a timer or cron job on a host other than the server, so an outage of
the server host is noticed. It holds no credential: it reads only the public
health endpoint over validated TLS and, optionally, looks at the age of the
newest snapshot in a local folder. It changes nothing.

Configuration is a JSON object (default /etc/trinium/health.json), unknown
keys refused:

  address               OpenBao origin, https://host[:port]
  ca_file               CA that signed the OpenBao server certificate
  cert_warn_days        optional, default 14: warn when the server certificate
                        ends within this many days
  max_clock_skew        optional seconds, default 30: warn when this host's and
                        the server's clocks differ by more. Access windows are
                        measured on the server's clock.
  expected_version      optional: warn when the server reports another version,
                        which shows an upgrade nobody recorded
  backup_dir            optional folder of *.snap snapshots to check
  backup_max_age_hours  optional, default 26: fail when the newest snapshot is
                        older, or there is none

Exit status: 0 every check passed, 1 warnings only, 2 at least one failure or
the configuration is unusable. Each line starts with ok, warn or FAIL.
"""

import argparse
import http.client
import json
from pathlib import Path
import re
import socket
import ssl
import sys
import time

ADDRESS = re.compile(r"https://([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\])(:[0-9]{1,5})?")
KEYS = {
    "address": str,
    "ca_file": str,
    "cert_warn_days": int,
    "max_clock_skew": int,
    "expected_version": str,
    "backup_dir": str,
    "backup_max_age_hours": int,
}
# What the health endpoint's status codes mean on a single-node server.
STATES = {429: "standby, not active", 472: "recovery replication secondary", 473: "performance standby",
          501: "not initialized", 503: "sealed"}


class Unusable(Exception):
    pass


def plain(text):
    """Printable ASCII only, so a server answer cannot drive the terminal or a log viewer."""
    return "".join(c for c in str(text) if " " <= c <= "~")[:120]


def load(path):
    try:
        config = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        raise Unusable("configuration file cannot be read as JSON")
    if not isinstance(config, dict) or set(config) - set(KEYS):
        raise Unusable("configuration has unknown keys")
    for key, kind in KEYS.items():
        if key in config and (type(config[key]) is not kind or config[key] in ("", 0) or (kind is int and config[key] < 0)):
            raise Unusable("configuration value %s is not usable" % key)
    if "address" not in config or "ca_file" not in config or not ADDRESS.fullmatch(config["address"]):
        raise Unusable("configuration needs address (https://host[:port]) and ca_file")
    return config


def probe(config):
    """One validated TLS connection: the certificate's end time and the health answer."""
    host = config["address"][len("https://"):]
    context = ssl.create_default_context(cafile=config["ca_file"])
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    connection = http.client.HTTPSConnection(host, timeout=10, context=context)
    try:
        connection.request("GET", "/v1/sys/health", headers={"Accept": "application/json"})
        ends = ssl.cert_time_to_seconds(connection.sock.getpeercert()["notAfter"])
        response = connection.getresponse()
        body = response.read(65536)
        return ends, response.status, body
    finally:
        connection.close()


def check(config, now=None):
    """Return (state, text) pairs; state is ok, warn or FAIL."""
    now = time.time() if now is None else now
    lines = []
    try:
        ends, status, body = probe(config)
    except ssl.SSLError:
        return [("FAIL", "server: TLS validation failed (wrong CA, wrong name or expired certificate)")]
    except (OSError, socket.timeout, http.client.HTTPException, KeyError, ValueError):
        return [("FAIL", "server: not reachable within 10 seconds")]
    try:
        health = json.loads(body)
        if not isinstance(health, dict):
            raise ValueError
    except ValueError:
        return [("FAIL", "server: health answer is not JSON (HTTP %d)" % status)]
    if status == 200 and health.get("initialized") is True and health.get("sealed") is False:
        lines.append(("ok", "server: active and unsealed, version %s" % plain(health.get("version"))))
    else:
        lines.append(("FAIL", "server: %s (HTTP %d)" % (STATES.get(status, "unexpected state"), status)))
    days = int((ends - now) // 86400)
    if days < 0:
        lines.append(("FAIL", "server certificate: ended"))
    elif days < config.get("cert_warn_days", 14):
        lines.append(("warn", "server certificate: ends in %d day(s)" % days))
    else:
        lines.append(("ok", "server certificate: %d days left" % days))
    stamp = health.get("server_time_utc")
    if isinstance(stamp, int):
        skew = abs(stamp - now)
        limit = config.get("max_clock_skew", 30)
        lines.append(("ok" if skew <= limit else "warn", "clock: %d s apart from the server (limit %d)" % (skew, limit)))
    else:
        lines.append(("warn", "clock: the server gave no time"))
    if "expected_version" in config and health.get("version") != config["expected_version"]:
        lines.append(("warn", "version: server reports %s, expected %s"
                      % (plain(health.get("version")), plain(config["expected_version"]))))
    if "backup_dir" in config:
        limit = config.get("backup_max_age_hours", 26)
        try:
            newest = max((p.stat().st_mtime for p in Path(config["backup_dir"]).glob("*.snap") if p.is_file()), default=None)
        except OSError:
            newest = None
        if newest is None:
            lines.append(("FAIL", "backup: no readable snapshot in the backup folder"))
        else:
            age = (now - newest) / 3600
            state = "ok" if age <= limit else "FAIL"
            lines.append((state, "backup: newest snapshot is %.1f hours old (limit %d)" % (age, limit)))
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/trinium/health.json")
    args = parser.parse_args()
    try:
        lines = check(load(args.config))
    except Unusable as reason:
        print("FAIL configuration: %s" % reason)
        return 2
    for state, text in lines:
        print("%-4s %s" % (state, text))
    states = {state for state, _ in lines}
    return 2 if "FAIL" in states else 1 if "warn" in states else 0


if __name__ == "__main__":
    sys.exit(main())
