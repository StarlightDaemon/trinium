#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Copy Trinium snapshots off the server and keep a bounded history, then exit.

Runs on the off-host machine that keeps the copies, from a daily
timer, as the account trinium-pull. It connects over SSH to the server's
trinium-pull account, whose key is restricted on the server to one forced
command (SERVE below) that streams the current snapshots as a tar archive, so
this side can only read snapshots. Only ssh and tar are needed on either side.
A snapshot cannot be opened without the seal key, so the copies may sit with
ordinary backups.

  --source       trinium-pull@trinium.home.arpa, or an absolute local folder
                 (tests: the same tar command is then run locally)
  --dest         local folder for the copies (mode 0750, so the health check's
                 account can be given read access through the folder's group)
  --ssh-key      private key for the pull account
  --known-hosts  file holding the server's SSH host key (checked strictly)
  --ssh-port     the server's SSH port, default 22
  --daily        newest snapshots to keep, default 14
  --weekly       also keep the newest snapshot of each of this many most recent
                 ISO weeks, default 8
  --max-bytes    most the server's answer may be, default 4 GiB

The server is not trusted to decide what is kept. A snapshot from it is
accepted only if it is a regular file named like 20260101T031500Z.snap, at most
1 day in the future, newer than every copy already held, and a gzip archive
holding SHA256SUMS (the check backup.sh makes); at most 3 are accepted per run,
the newest ones (up to --daily on the first run, when nothing is held yet). So a compromised server can add recent copies but can neither
backdate copies to push out the weekly history nor wipe it with future dates.
An existing copy is never overwritten and other files are never touched. Point
health.py's backup_dir at --dest so a missed pull is noticed.
Exit 0 on success, 1 on failure (one line).
"""

import argparse
import datetime as dt
import gzip
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

NAME = re.compile(r"(\d{8}T\d{6}Z)\.snap")
FOLDER = "/var/lib/trinium-backups"
# The server-side forced command, for the pull key's line in authorized_keys:
#   restrict,command="<SERVE>" ssh-ed25519 AAAA... snapshot-pull
SERVE = "cd %s && exec tar -cf - -- [0-9]*T*Z.snap" % FOLDER
MAX_MEMBER = 2 << 30
MAX_NEW = 3
FUTURE = dt.timedelta(days=1)
DEADLINE = 1800


class Failed(Exception):
    pass


def stamp(name):
    m = NAME.fullmatch(name)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1), "%Y%m%dT%H%M%SZ")
    except ValueError:
        return None


def to_keep(names, daily, weekly):
    """Names to keep: the newest `daily`, plus the newest of each of the `weekly` most recent ISO weeks."""
    dated = sorted(((stamp(n), n) for n in names if stamp(n)), reverse=True)
    keep = {n for _, n in dated[:daily]}
    weeks = []
    for when, name in dated:
        week = when.isocalendar()[:2]
        if week not in weeks:
            weeks.append(week)
            if len(weeks) > weekly:
                break
            keep.add(name)
    return keep


def fetch(source, key, known_hosts, out, limit, port=22):
    """Run the forced command (over SSH, or locally for a folder) and copy at most `limit` bytes of its answer to `out`."""
    if source.startswith("/"):
        argv = ["sh", "-c", SERVE.replace(FOLDER, "'" + source.replace("'", "") + "'", 1)]
    else:
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}@[A-Za-z0-9.-]{1,253}", source):
            raise Failed("--source must be user@host or an absolute folder")
        argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"]
        if known_hosts:
            argv += ["-o", "UserKnownHostsFile=" + known_hosts, "-o", "GlobalKnownHostsFile=/dev/null"]
        if key:
            argv += ["-i", key]
        argv += ["-p", str(port), source]
    deadline = time.monotonic() + DEADLINE
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        raise Failed("cannot start the copy command") from None
    total = 0
    try:
        while chunk := proc.stdout.read(1 << 20):
            total += len(chunk)
            if total > limit:
                raise Failed("the server's answer is larger than the limit of %d bytes" % limit)
            if time.monotonic() > deadline:
                raise Failed("the copy took longer than %d seconds" % DEADLINE)
            out.write(chunk)
        proc.wait(timeout=max(1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise Failed("the copy took longer than %d seconds" % DEADLINE) from None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    if proc.returncode != 0:
        raise Failed("fetching snapshots failed with status %d" % proc.returncode)


def valid_snapshot(path):
    """The same check backup.sh makes before publishing: a gzip tar that holds SHA256SUMS."""
    try:
        with gzip.open(path) as raw, tarfile.open(fileobj=raw, mode="r|") as tar:
            return any(m.name == "SHA256SUMS" for m in tar)
    except (OSError, EOFError, tarfile.TarError):
        return False


def unpack(archive, dest, held, now, first_limit):
    """Accept at most MAX_NEW (first_limit when nothing is held) of the newest acceptable members.
    Returns (added, refused count)."""
    newest_held = max((stamp(n) for n in held), default=None)
    with tarfile.open(fileobj=archive, mode="r:") as tar:
        candidates = []
        for member in tar.getmembers():
            when = stamp(member.name)
            if (member.isreg() and when and 0 < member.size <= MAX_MEMBER and when <= now + FUTURE
                    and (newest_held is None or when > newest_held) and not (dest / member.name).exists()):
                candidates.append((when, member))
        candidates.sort(key=lambda c: c[0], reverse=True)
        added, refused = [], 0
        for _, member in candidates[:MAX_NEW if held else first_limit]:
            fd, temp = tempfile.mkstemp(prefix=".pull.", dir=dest)
            try:
                with os.fdopen(fd, "wb") as handle, tar.extractfile(member) as data:
                    while chunk := data.read(1 << 20):
                        handle.write(chunk)
                os.chmod(temp, 0o640)
                if not valid_snapshot(temp):
                    refused += 1
                    continue
                try:
                    os.link(temp, dest / member.name)
                    added.append(member.name)
                except FileExistsError:
                    pass
            finally:
                os.unlink(temp)
    return added, refused


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", required=True)
    parser.add_argument("--dest", required=True, type=Path)
    parser.add_argument("--ssh-key")
    parser.add_argument("--known-hosts")
    parser.add_argument("--ssh-port", type=int, default=22, choices=range(1, 65536), metavar="1-65535")
    parser.add_argument("--daily", type=int, default=14, choices=range(1, 366), metavar="1-365")
    parser.add_argument("--weekly", type=int, default=8, choices=range(0, 105), metavar="0-104")
    parser.add_argument("--max-bytes", type=int, default=4 << 30)
    args = parser.parse_args(argv)
    os.umask(0o027)
    try:
        if args.dest.is_symlink():
            raise Failed("the destination must not be a symbolic link")
        args.dest.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chmod(args.dest, 0o750)
        held = [p.name for p in args.dest.iterdir() if p.is_file() and not p.is_symlink() and stamp(p.name)]
        now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        with tempfile.TemporaryFile(dir=args.dest) as archive:
            fetch(args.source, args.ssh_key, args.known_hosts, archive, args.max_bytes, args.ssh_port)
            archive.seek(0)
            try:
                added, refused = unpack(archive, args.dest, held, now, args.daily)
            except tarfile.TarError:
                raise Failed("the server's answer was not a readable archive") from None
        present = held + added
        if not present:
            raise Failed("no usable snapshot was found on the server")
        keep = to_keep(present, args.daily, args.weekly)
        removed = 0
        for name in present:
            if name not in keep:
                (args.dest / name).unlink()
                removed += 1
    except Failed as failure:
        sys.exit("snapshot-pull: " + str(failure))
    except OSError as failure:
        sys.exit("snapshot-pull: file error (%s)" % type(failure).__name__)
    print("snapshot-pull: %d new, %d refused, %d kept, %d removed, newest %s"
          % (len(added), refused, len(keep), removed, max(keep)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
