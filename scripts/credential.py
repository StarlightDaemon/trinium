#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Interactive registrar utility. Requires a trusted installation of triniumctl."""

import argparse
import datetime as dt
import getpass
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
import warnings

warnings.simplefilter("error", getpass.GetPassWarning)


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def utc_expiration(value):
    try:
        parsed = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        if parsed.isoformat(timespec="seconds") + "Z" == value:
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("use a UTC date in YYYY-MM-DDTHH:MM:SSZ format")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["put", "expiry"])
    parser.add_argument("--route", type=int, help="zero-based profile route index")
    parser.add_argument("--cas", type=int, help="expected current version, zero for a new record")
    parser.add_argument(
        "--expires",
        type=utc_expiration,
        help="operator-supplied UTC expiration, e.g. 2027-01-01T00:00:00Z",
    )
    args = parser.parse_args()
    if args.operation == "put" and (args.cas is None or args.cas < 0 or args.route is None):
        parser.error("put requires --route and a nonnegative --cas")
    catalog = json.loads(subprocess.check_output(["triniumctl", "routes"], timeout=10))
    routes = catalog["routes"]
    if args.route is not None and not 0 <= args.route < len(routes):
        parser.error("route index outside profile")
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "trinium"
    # Construct the client context directly so inherited TLS debug settings
    # cannot export the registrar's session keys.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name = False
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cafile=str(base / "ca.pem"))
    api = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), Direct(), urllib.request.HTTPSHandler(context=ctx)
    )
    token = getpass.getpass("Short-lived registrar token: ")
    if args.route is not None and routes[args.route].get("type") == "app":
        parser.error("route mints short-lived tokens and has no stored credential")
    for index, route in enumerate(routes):
        # App routes have no stored credential to register or report on.
        if (args.route is not None and index != args.route) or route.get("type") == "app":
            continue
        path = route["key"]
        req = urllib.request.Request(
            catalog["address"] + "/v1/trinium/data/" + path,
            headers={"X-Vault-Token": token, "Content-Type": "application/json"},
        )
        if args.operation == "put":
            pat = getpass.getpass("New provider credential: ")
            if (
                not pat.isascii()
                or not pat
                or len(pat) > 8192
                or any(not 33 <= ord(c) <= 126 for c in pat)
            ):
                raise ValueError("invalid credential format")
            req.data = json.dumps(
                {
                    "options": {"cas": args.cas},
                    "data": {
                        "username": route["username"],
                        "password": pat,
                        "expires_at": args.expires or "",
                    },
                }
            ).encode()
        with api.open(req, timeout=12) as response:
            record = json.loads(response.read(65537))["data"]
        if args.operation == "put":
            print(path, "registered version", int(record["version"]))
        else:
            expiry = record["data"].get("expires_at")
            state = "unknown"
            if expiry:
                delta = dt.datetime.fromisoformat(expiry) - dt.datetime.now(dt.timezone.utc)
                days = delta.total_seconds() / 86400
                state = next(
                    (
                        label
                        for limit, label in [
                            (0, "expired"),
                            (7, "within 7 days"),
                            (14, "within 14 days"),
                            (30, "within 30 days"),
                        ]
                        if days <= limit
                    ),
                    "over 30 days",
                )
            print(
                path, "version", int(record["metadata"]["version"]), "operator expiration:", state
            )


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as failure:
        sys.exit(f"OpenBao refused request (HTTP {failure.code}); check scope and CAS version")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        getpass.GetPassWarning,
    ):
        sys.exit("Registrar operation failed; check terminal, profile, TLS trust and record format")
