#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Fill the server firewall's GitHub API address sets, then exit.

The host firewall (deploy/openbao/nftables.example.conf) allows outbound HTTPS
only to the addresses in the sets github_api4 and github_api6 of table
inet trinium. Firewalls cannot match a host name, so this script:

  1. resolves api.github.com through the system resolver and loads those
     addresses, so the next step can reach GitHub;
  2. reads GitHub's published list of API address ranges
     (https://api.github.com/meta, key "api") and replaces both sets with
     those ranges plus the resolved addresses, in one atomic nft transaction.

Only public (global) networks are accepted, none wider than /16 for IPv4 or
/24 for IPv6; one bad entry refuses the whole list. Resolved addresses must be
public too, and after step 2 only those inside the published ranges are kept,
so a wrong DNS answer cannot widen the allowlist for longer than step 1.

If step 2 fails, the sets keep the resolved addresses and the script exits 1.
Run as root (nft needs CAP_NET_ADMIN); the trinium-egress timer runs it daily.

  --meta-file FILE  read the list from a file instead of fetching it (tests)
  --no-resolve      skip step 1 (tests)
  --print           print the nft commands instead of applying them
"""

import argparse
import ipaddress
import json
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

META = "https://api.github.com/meta"
HOST = "api.github.com"
TABLE = "inet trinium"
MAX_BYTES = 1 << 20
MAX_RANGES = 2000
MIN_PREFIX = {4: 16, 6: 24}


class Failed(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def acceptable(net):
    return net.is_global and not net.is_multicast and net.prefixlen >= MIN_PREFIX[net.version]


def resolve(host=HOST):
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        raise Failed("cannot resolve %s" % host) from None
    nets = {ipaddress.ip_network(info[4][0].split("%")[0]) for info in infos}
    good = [n for n in nets if acceptable(n)]
    if not good:
        raise Failed("%s did not resolve to a public address" % host)
    return good


def keep_resolved(resolved, published):
    """Resolved addresses stay only if GitHub's own list covers them."""
    return [r for r in resolved if any(r.version == p.version and r.subnet_of(p) for p in published)]


def fetch():
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context()), NoRedirect)
    req = urllib.request.Request(META, headers={"Accept": "application/vnd.github+json", "User-Agent": "trinium-egress"})
    try:
        with opener.open(req, timeout=20) as response:
            body = response.read(MAX_BYTES + 1)
    except (urllib.error.URLError, OSError):
        raise Failed("cannot fetch %s" % META) from None
    if len(body) > MAX_BYTES:
        raise Failed("the GitHub address list is unexpectedly large")
    return body


def ranges(body):
    """The "api" ranges, checked: only well-formed networks, a sane count, at least one IPv4 range."""
    try:
        data = json.loads(body)
        items = data["api"]
        if not isinstance(items, list) or not 0 < len(items) <= MAX_RANGES:
            raise ValueError
        nets = [ipaddress.ip_network(item, strict=False) for item in items if isinstance(item, str)]
        if len(nets) != len(items):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise Failed("the GitHub address list is not in the expected form") from None
    if not any(n.version == 4 for n in nets):
        raise Failed("the GitHub address list has no IPv4 range")
    if not all(acceptable(n) for n in nets):
        raise Failed("the GitHub address list has a private, reserved or too wide range")
    return nets


def commands(nets):
    """One nft transaction that replaces both sets. Overlaps are merged first, as nft refuses them."""
    lines = []
    for version, name in ((4, "github_api4"), (6, "github_api6")):
        merged = list(ipaddress.collapse_addresses(n for n in nets if n.version == version))
        lines.append("flush set %s %s" % (TABLE, name))
        if merged:
            lines.append("add element %s %s { %s }" % (TABLE, name, ", ".join(n.with_prefixlen for n in merged)))
    return "\n".join(lines) + "\n"


def apply(text):
    r = subprocess.run(["nft", "-f", "-"], input=text.encode(), capture_output=True)
    if r.returncode != 0:
        raise Failed("nft refused the update: " + r.stderr.decode(errors="replace").strip()[:300])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--meta-file")
    parser.add_argument("--no-resolve", action="store_true")
    parser.add_argument("--print", action="store_true", dest="show")
    args = parser.parse_args(argv)
    out = print if args.show else apply
    try:
        resolved = [] if args.no_resolve else resolve()
        if resolved:
            out(commands(resolved))
        if args.meta_file:
            with open(args.meta_file, "rb") as handle:
                body = handle.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise Failed("the GitHub address list is unexpectedly large")
        else:
            body = fetch()
        nets = ranges(body)
        out(commands(nets + keep_resolved(resolved, nets)))
    except Failed as failure:
        sys.exit("trinium-egress: " + str(failure))
    if not args.show:
        print("trinium-egress: loaded %d GitHub API range(s)" % len(nets))


if __name__ == "__main__":
    main()
