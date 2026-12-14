#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Dry run of the pilot server's moving parts, using the files exactly as provision.py installs them.

1. provision.py install into a trial root (with a pull key);
2. the installed github-egress.py loads a sample GitHub list through a stand-in nft;
3. the installed backup.sh takes a snapshot from a stand-in OpenBao (curl replaced) into the
   installed state folder;
4. snapshot-pull.py copies it off "the host" from that folder;
5. health.py's backup check, with its server probe replaced, accepts the pulled copy.

No network, no root, nothing outside a temporary folder.
"""

import gzip
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    with tempfile.TemporaryDirectory(prefix="trinium-flow-") as temp:
        t = Path(temp)
        stage, bin_ = t / "stage", t / "bin"
        bin_.mkdir()
        (t / "pull.pub").write_text("ssh-ed25519 " + "A" * 68 + " snapshot-pull@backup.example\n")
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/provision.py"), "install", "--package", str(ROOT),
                            "--address", "192.168.50.10", "--name", "trinium.home.arpa", "--root", str(stage),
                            "--pull-key", str(t / "pull.pub")], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        lib = stage / "usr/local/lib/trinium"
        print("PASS 1. provision.py laid out the server under a trial root")

        (t / "meta.json").write_text(json.dumps({"api": ["140.82.112.0/20", "2606:50c0::/32"]}))
        (bin_ / "nft").write_text('#!/bin/sh\ncat >> "%s"\n' % (t / "nft.log"))
        (bin_ / "nft").chmod(0o755)
        r = subprocess.run([sys.executable, "-I", str(lib / "github-egress.py"), "--no-resolve", "--meta-file",
                            str(t / "meta.json")], capture_output=True, text=True, timeout=30,
                           env={"PATH": "%s:/usr/bin:/bin" % bin_})
        assert r.returncode == 0, r.stderr
        sent = (t / "nft.log").read_text()
        assert "add element inet trinium github_api4 { 140.82.112.0/20 }" in sent, sent
        ruleset = (stage / "etc/trinium/nftables.example.conf").read_text()
        assert "set github_api4" in ruleset and "set github_api6" in ruleset
        print("PASS 2. the installed loader fills the sets that the installed ruleset defines")

        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            info = tarfile.TarInfo("SHA256SUMS")
            info.size = 2
            tar.addfile(info, io.BytesIO(b"x\n"))
        (t / "snap.gz").write_bytes(gzip.compress(raw.getvalue()))
        (bin_ / "curl").write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && { cp "%s" "$2"; shift; }; '
                                   'shift; done\nprintf 200\n' % (t / "snap.gz"))
        (bin_ / "curl").chmod(0o755)
        state = stage / "var/lib/trinium-backups"
        state.mkdir(parents=True)
        unit = (stage / "etc/systemd/system/trinium-backup.service").read_text()
        assert "StateDirectory=trinium-backups" in unit and "/usr/local/lib/trinium/backup.sh" in unit
        assert "EnvironmentFile=/etc/trinium/backup.conf" in unit
        conf = dict(line.split("=", 1) for line in (stage / "etc/trinium/backup.conf").read_text().split())
        assert conf == {"BAO_ADDR": "https://trinium.home.arpa:8200"}, conf
        r = subprocess.run(["sh", str(lib / "backup.sh")], capture_output=True, text=True, timeout=30, env={
            "PATH": "%s:/usr/bin:/bin" % bin_, "STATE_DIRECTORY": str(state),
            "CONFIGURATION_DIRECTORY": str(stage / "etc/trinium"), "CREDENTIALS_DIRECTORY": str(t), **conf})
        assert r.returncode == 0, r.stderr
        (snap,) = state.glob("*.snap")
        print("PASS 3. the installed backup.sh wrote %s into the folder its unit uses" % snap.name)

        pull = load(ROOT / "scripts/snapshot-pull.py", "snapshot_pull")
        serve = (stage / "var/lib/trinium-pull/.ssh/authorized_keys").read_text()
        assert pull.SERVE in serve and pull.FOLDER == "/var/lib/trinium-backups"
        dest = t / "offhost"
        r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/snapshot-pull.py"), "--source", str(state),
                            "--dest", str(dest)], capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and (dest / snap.name).exists(), r.stdout + r.stderr
        print("PASS 4. the pull copies it off the host; the key's forced command names the same folder")

        health = load(ROOT / "scripts/health.py", "health")
        now = time.time()
        body = json.dumps({"initialized": True, "sealed": False, "version": "2.7.3", "server_time_utc": int(now)})
        health.probe = lambda config: (now + 200 * 86400, 200, body.encode())
        example = json.loads((ROOT / "deploy/openbao/health.example.json").read_text())
        assert example["backup_dir"] == "/var/lib/trinium-snapshots"
        config = dict(example, backup_dir=str(dest))
        lines = dict((text.split(":")[0], state_) for state_, text in health.check(config, now))
        assert lines.get("backup") == "ok" and lines.get("server") == "ok", lines
        print("PASS 5. the health check's backup line is ok for the pulled copy, at the folder its example names")


if __name__ == "__main__":
    main()
