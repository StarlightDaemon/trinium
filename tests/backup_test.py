#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Local test of snapshot pruning in deploy/openbao/backup.sh and of scripts/snapshot-pull.py.

backup.sh runs against a stand-in curl that writes a valid snapshot archive; the pull runs
against a local folder instead of SSH. No network, no root, no OpenBao.
"""

import datetime as dt
import gzip
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / "deploy/openbao/backup.sh"
PULL = ROOT / "scripts/snapshot-pull.py"


def snapshot_bytes():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("SHA256SUMS")
        info.size = 3
        tar.addfile(info, io.BytesIO(b"x\n\n"[:3]))
    return gzip.compress(raw.getvalue())


def main():
    with tempfile.TemporaryDirectory(prefix="trinium-backup-test-") as temp:
        t = Path(temp)
        state, conf, creds, bin_ = t / "state", t / "conf", t / "creds", t / "bin"
        for d in (state, conf, creds, bin_):
            d.mkdir()
        (t / "snap.gz").write_bytes(snapshot_bytes())
        # Stand-in curl: writes the archive to the -o path and prints the status code.
        (t / "garbage").write_bytes(b"this is not a snapshot")
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w") as tar:
            info = tarfile.TarInfo("other")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        (t / "nosums.gz").write_bytes(gzip.compress(raw.getvalue()))
        # Stand-in curl: records its arguments, then answers as FAKE_MODE says.
        (bin_ / "curl").write_text("""#!/bin/sh
printf '%%s\\n' "$@" > "%s"
out=""
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
case "${FAKE_MODE:-ok}" in
  ok) cp "%s" "$out"; printf 200;;
  error) printf 500; exit 22;;
  garbage) cp "%s" "$out"; printf 200;;
  nosums) cp "%s" "$out"; printf 200;;
esac
""" % (t / "curl.args", t / "snap.gz", t / "garbage", t / "nosums.gz"))
        (bin_ / "curl").chmod(0o755)
        base = dt.datetime(2026, 11, 1)
        for i in range(15):
            (state / ((base + dt.timedelta(days=i)).strftime("%Y%m%dT%H%M%SZ") + ".snap")).write_bytes(b"old")
        (state / "notes.txt").write_text("not a snapshot")
        env = {"PATH": "%s:/usr/bin:/bin" % bin_, "STATE_DIRECTORY": str(state), "CONFIGURATION_DIRECTORY": str(conf),
               "CREDENTIALS_DIRECTORY": str(creds), "BAO_ADDR": "https://bao.example.internal:8200"}
        r = subprocess.run(["sh", str(BACKUP)], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        snaps = sorted(p.name for p in state.glob("*.snap"))
        assert len(snaps) == 14, snaps
        newest = state / snaps[-1]
        assert newest.read_bytes() != b"old" and stat.S_IMODE(newest.stat().st_mode) == 0o640, oct(newest.stat().st_mode)
        assert (state / "notes.txt").exists() and not list(state.glob(".pending*"))
        assert snaps[0] == (base + dt.timedelta(days=2)).strftime("%Y%m%dT%H%M%SZ") + ".snap", snaps[0]
        before = sorted(p.name for p in state.glob("*.snap"))
        for bad in ("0", "abc", "-1", ""):
            r = subprocess.run(["sh", str(BACKUP)], env=dict(env, BACKUP_KEEP=bad), capture_output=True)
            assert r.returncode != 0, bad
        assert sorted(p.name for p in state.glob("*.snap")) == before, "a bad BACKUP_KEEP still published a snapshot"
        # A wrong clock: the new snapshot's name sorts oldest, yet it is kept.
        fake_date = bin_ / "date"
        fake_date.write_text("#!/bin/sh\nprintf 20000101T000000Z\n")
        fake_date.chmod(0o755)
        r = subprocess.run(["sh", str(BACKUP)], env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert (state / "20000101T000000Z.snap").exists(), "the snapshot just made was pruned"
        fake_date.unlink()
        argsent = (t / "curl.args").read_text().split("\n")
        assert "https://bao.example.internal:8200/v1/sys/storage/raft/snapshot" in argsent, argsent
        assert "=https" in argsent and "--noproxy" in argsent and str(creds / "tls-key") in argsent, argsent
        assert str(conf / "ca.pem") in argsent and str(conf / "backup.pem") in argsent, argsent
        count = len(list(state.glob("*.snap")))
        for mode in ("error", "garbage", "nosums"):
            r = subprocess.run(["sh", str(BACKUP)], env=dict(env, FAKE_MODE=mode), capture_output=True, text=True)
            assert r.returncode != 0, mode
            assert len(list(state.glob("*.snap"))) == count, "a failed backup (%s) published a snapshot" % mode
            assert not list(state.glob(".pending*")), "a failed backup (%s) left a temporary file" % mode
        r = subprocess.run(["sh", str(BACKUP)], env=dict(env, BAO_ADDR="http://bao.example.internal:8200"), capture_output=True)
        assert r.returncode != 0 and len(list(state.glob("*.snap"))) == count, "a plain-http address was accepted"
        print("PASS backup.sh asks the right address over https only with the backup certificate, and a server error, "
              "a non-snapshot answer, an archive without SHA256SUMS or an http address publish nothing and leave nothing")
        print("PASS backup.sh publishes a 0640 snapshot, keeps the newest 14 and never the one it just made, leaves other "
              "files alone, refuses a bad BACKUP_KEEP before doing anything")

        src, dest = t / "src", t / "dest"
        src.mkdir()
        good = snapshot_bytes()
        now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)

        def name(when):
            return when.strftime("%Y%m%dT%H%M%SZ") + ".snap"

        for i in range(1, 101):  # one a day for 100 days, the newest yesterday
            (src / name(now - dt.timedelta(days=i))).write_bytes(good)
        (src / name(now - dt.timedelta(hours=12))).write_bytes(b"not a snapshot")  # newest, but garbage
        (src / "evil.snap").write_bytes(good)
        (src / "notes.txt").write_text("x")
        os.symlink("/etc/passwd", src / name(now - dt.timedelta(hours=1)))

        def pull_run(*extra):
            return subprocess.run([sys.executable, "-I", str(PULL), "--source", str(src), "--dest", str(dest), *extra],
                                  capture_output=True, text=True)

        r = pull_run()
        assert r.returncode == 0, r.stdout + r.stderr
        got = sorted(p.name for p in dest.glob("*.snap"))
        assert "evil.snap" not in got and name(now - dt.timedelta(hours=1)) not in got
        assert name(now - dt.timedelta(hours=12)) not in got and "1 refused" in r.stdout, r.stdout
        assert got == sorted(name(now - dt.timedelta(days=i)) for i in range(1, 14)), got
        assert all(stat.S_IMODE((dest / n).stat().st_mode) == 0o640 for n in got)
        assert stat.S_IMODE(dest.stat().st_mode) == 0o750
        print("PASS first pull: the newest 14 candidates are checked, a non-snapshot, a link and bad names are refused")

        (dest / "keep-me.txt").write_text("untouched")
        r = pull_run()
        assert r.returncode == 0 and "0 new" in r.stdout and (dest / "keep-me.txt").exists(), r.stdout
        before = set(got)
        # Attack from a compromised server: far-future copies, backdated copies, and a burst of new ones.
        for year in range(2090, 2100):
            (src / name(dt.datetime(year, 1, 1))).write_bytes(good)
        (src / name(now + dt.timedelta(days=2))).write_bytes(good)
        backdated = [name(now - dt.timedelta(days=200 + i)) for i in range(10)]
        for n in backdated:
            (src / n).write_bytes(good)
        burst = [name(now - dt.timedelta(minutes=m)) for m in (50, 40, 30, 20, 10)]
        for n in burst:
            (src / n).write_bytes(good)
        r = pull_run()
        assert r.returncode == 0, r.stderr
        after = {p.name for p in dest.glob("*.snap")}
        assert after - before == set(sorted(burst)[-3:]), sorted(after - before)
        assert not any(n.startswith(("209", str(now.year + 1))) for n in after) or all(
            dt.datetime.strptime(n[:16], "%Y%m%dT%H%M%S") <= now + dt.timedelta(days=1) for n in after)
        assert not set(backdated) & after
        assert len(before - after) <= 3, "more history was pushed out than new copies were added"
        print("PASS future-dated and backdated copies are refused and at most 3 new ones are taken per run")

        spec = importlib.util.spec_from_file_location("pull", PULL)
        pull = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pull)
        start = dt.datetime(2026, 9, 1, 3, 15)
        names = [name(start + dt.timedelta(days=i)) for i in range(100)]
        keep = pull.to_keep(names, 14, 8)
        assert set(sorted(names)[-14:]) <= keep and 14 < len(keep) <= 22
        weeks = {pull.stamp(n).isocalendar()[:2] for n in keep}
        assert len(weeks) == 8 or len(weeks) == len({pull.stamp(n).isocalendar()[:2] for n in sorted(names)[-14:]}) + len(keep) - 14
        print("PASS retention keeps the newest 14 and the newest of each of the 8 most recent weeks")

        r = pull_run("--max-bytes", "1000")
        assert r.returncode == 1 and r.stderr.startswith("snapshot-pull: ") and "larger than" in r.stderr, r.stderr
        r = subprocess.run([sys.executable, "-I", str(PULL), "--source", str(t / "missing"), "--dest", str(t / "d2")],
                           capture_output=True, text=True)
        assert r.returncode == 1 and r.stderr.startswith("snapshot-pull: ") and "Traceback" not in r.stderr, r
        print("PASS an oversized answer or a missing source fails with one line")

if __name__ == "__main__":
    main()
