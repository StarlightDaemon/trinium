#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Local test of scripts/github-egress.py and deploy/openbao/nftables.example.conf. No network, no root.

The script's output for a sample GitHub list is appended to the example ruleset and the
whole file is syntax-checked with `nft -c` (skipped with a note if nft is not installed).
Hostile or malformed lists must be refused with exit status 1 and no nft command printed.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/github-egress.py"
RULES = ROOT / "deploy/openbao/nftables.example.conf"


def run(meta):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        f.write(meta if isinstance(meta, str) else json.dumps(meta))
    try:
        return subprocess.run([sys.executable, "-I", str(SCRIPT), "--print", "--no-resolve", "--meta-file", f.name],
                              capture_output=True, text=True, timeout=30)
    finally:
        Path(f.name).unlink()


def main():
    sample = {"api": ["140.82.112.0/20", "140.82.112.0/24", "192.30.252.0/22", "143.55.64.0/20",
                      "2a0a:a440::/29", "2606:50c0::/32"], "git": ["10.0.0.0/8"]}
    r = run(sample)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "flush set inet trinium github_api4" in out and "flush set inet trinium github_api6" in out, out
    assert "140.82.112.0/20" in out and "140.82.112.0/24" not in out, "overlapping ranges were not merged"
    assert "10.0.0.0/8" not in out, "a range from another key was loaded"
    assert "2606:50c0::/32" in out
    print("PASS sample list: both sets replaced, overlaps merged, only the api key used")

    if shutil.which("nft"):
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(RULES.read_text() + "\n" + out)
        try:
            # nft -c still needs CAP_NET_ADMIN; a private user and network namespace gives it without root
            # and without touching this host's firewall.
            prefix = [] if os.geteuid() == 0 else ["unshare", "-rn"]
            c = subprocess.run([*prefix, "nft", "-c", "-f", f.name], capture_output=True, text=True, timeout=30)
        finally:
            Path(f.name).unlink()
        assert c.returncode == 0, c.stderr
        with tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False) as f:
            f.write(RULES.read_text() + "\nadd element inet trinium github_api4 { nonsense }\n")
        try:
            c = subprocess.run([*prefix, "nft", "-c", "-f", f.name], capture_output=True, text=True, timeout=30)
        finally:
            Path(f.name).unlink()
        assert c.returncode != 0, "nft -c accepted a broken file, so the check proves nothing"
        print("PASS nft -c accepts the example ruleset followed by the set update, and rejects a broken one")
    else:
        print("note: nft is not installed; the ruleset syntax check was skipped")

    for bad in ({}, {"api": []}, {"api": "140.82.112.0/20"}, {"api": ["not-a-network"]}, {"api": ["2606:50c0::/32"]},
                {"api": [1, 2]}, {"api": ["140.82.112.0/20; drop table inet trinium"]}, "[1,", "x" * ((1 << 20) + 1),
                {"api": ["0.0.0.0/0", "::/0"]}, {"api": ["140.82.112.0/20", "0.0.0.0/0"]}, {"api": ["8.0.0.0/8"]},
                {"api": ["140.82.112.0/20", "10.0.0.0/8"]}, {"api": ["140.82.112.0/20", "192.168.1.0/24"]},
                {"api": ["140.82.112.0/20", "127.0.0.1/32"]}, {"api": ["140.82.112.0/20", "2000::/16"]},
                {"api": ["140.82.112.0/20", "fd00::/48"]}):
        r = run(bad)
        assert r.returncode == 1 and r.stderr.startswith("trinium-egress: ") and r.stdout == "", (bad, r)
    print("PASS malformed, too wide, private, IPv6-only and oversized lists are refused and print no nft command")

    import importlib.util
    spec = importlib.util.spec_from_file_location("egress", SCRIPT)
    egress = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(egress)
    ip = egress.ipaddress.ip_network
    published = [ip("140.82.112.0/20"), ip("2606:50c0::/32")]
    kept = egress.keep_resolved([ip("140.82.113.3/32"), ip("203.0.113.9/32"), ip("2606:50c0::1/128")], published)
    assert kept == [ip("140.82.113.3/32"), ip("2606:50c0::1/128")], kept
    assert not egress.acceptable(ip("10.1.2.3/32")) and not egress.acceptable(ip("0.0.0.0/0"))
    assert egress.acceptable(ip("140.82.113.3/32"))
    print("PASS resolved addresses outside GitHub's published ranges are dropped; private ones are never accepted")

    # The DNS step, with the system resolver replaced by fixed answers.
    def answers(*addresses):
        return lambda *args, **kwargs: [(None, None, None, "", (a, 443)) for a in addresses]

    real = egress.socket.getaddrinfo
    try:
        egress.socket.getaddrinfo = answers("140.82.113.3", "10.0.0.5", "fe80::1%eth0", "2606:50c0::1")
        got = sorted(str(n) for n in egress.resolve())
        assert got == ["140.82.113.3/32", "2606:50c0::1/128"], got
        egress.socket.getaddrinfo = answers("10.0.0.5", "192.168.1.1", "127.0.0.1")
        try:
            egress.resolve()
            raise AssertionError("a resolver answering only private addresses was accepted")
        except egress.Failed:
            pass

        def broken(*args, **kwargs):
            raise OSError("no resolver")
        egress.socket.getaddrinfo = broken
        try:
            egress.resolve()
            raise AssertionError("a resolver failure was not reported")
        except egress.Failed:
            pass
    finally:
        egress.socket.getaddrinfo = real
    print("PASS the DNS step keeps only public answers and fails cleanly when nothing usable comes back")

    # The apply path (no --print), with a stand-in nft that records what it is given.
    with tempfile.TemporaryDirectory(prefix="trinium-egress-") as temp:
        t = Path(temp)
        (t / "meta.json").write_text(json.dumps(sample))
        log = t / "nft.log"
        fake = t / "nft"
        fake.write_text('#!/bin/sh\n[ "$1 $2 $3" = "-f - " ] || [ "$1 $2" = "-f -" ] || exit 9\ncat >> "%s"\n'
                        'if [ -n "$NFT_FAIL" ]; then echo "Error: simulated" >&2; exit 1; fi\n' % log)
        fake.chmod(0o755)
        env = {"PATH": "%s:/usr/bin:/bin" % t}
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "--no-resolve", "--meta-file", str(t / "meta.json")],
                           capture_output=True, text=True, env=env, timeout=30)
        assert r.returncode == 0 and "loaded 6 GitHub API range(s)" in r.stdout, r.stdout + r.stderr
        sent = log.read_text()
        assert sent == egress.commands([ip(x) for x in sample["api"]]), sent
        log.unlink()
        r = subprocess.run([sys.executable, "-I", str(SCRIPT), "--no-resolve", "--meta-file", str(t / "meta.json")],
                           capture_output=True, text=True, env=dict(env, NFT_FAIL="1"), timeout=30)
        assert r.returncode == 1 and r.stderr.startswith("trinium-egress: nft refused the update: Error: simulated"), r.stderr
    print("PASS the apply path sends exactly the expected transaction to nft in one call, and reports an nft refusal")


if __name__ == "__main__":
    main()
