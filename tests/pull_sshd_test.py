#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""The snapshot pull account's forced command, under a real OpenSSH server.

Starts an unprivileged sshd of this OS account on a random loopback port, with
its own host key and an authorized_keys line built exactly as
scripts/provision.py builds it (restrict plus the forced command), pointed at a
temporary snapshot folder. Then checks that scripts/snapshot-pull.py copies the
snapshots, and that the key can do nothing else: another command, the sftp
subsystem, a terminal and port forwarding all fail or still only yield the
snapshot stream. Nothing outside the temporary folder is touched; the system's
own sshd is not used. Skipped (exit 0, with a note) if sshd is not installed.

The test sshd runs with StrictModes off, because its files live under /tmp;
everything else is as on the server.
"""

import gzip
import importlib.util
import io
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SSHD = "/usr/sbin/sshd"


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def snapshot_bytes():
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        info = tarfile.TarInfo("SHA256SUMS")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"x\n"))
    return gzip.compress(raw.getvalue())


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    if not (os.path.exists(SSHD) and shutil.which("ssh") and shutil.which("ssh-keygen")):
        print("note: OpenSSH server or client not installed; the forced-command test was skipped")
        return
    provision, pull = load("provision"), load("snapshot-pull")
    user = os.environ.get("USER") or subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="trinium-sshd-") as temp:
        t = Path(temp)
        snaps, dest = t / "snapshots", t / "dest"
        snaps.mkdir()
        good = snapshot_bytes()
        for name in ("20261210T031500Z.snap", "20261211T031500Z.snap"):
            (snaps / name).write_bytes(good)
        for name in ("host", "client"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(t / name)], check=True)
        # The same line provision.py writes, with the test folder in place of /var/lib/trinium-backups.
        serve = provision.SERVE.replace(pull.FOLDER, str(snaps))
        assert serve != provision.SERVE
        (t / "authorized_keys").write_text('restrict,command="%s" %s' % (serve, (t / "client.pub").read_text()))
        port = free_port()
        (t / "known_hosts").write_text("[127.0.0.1]:%d %s" % (port, (t / "host.pub").read_text()))
        (t / "sshd_config").write_text("\n".join([
            "Port %d" % port, "ListenAddress 127.0.0.1", "HostKey %s" % (t / "host"), "PidFile %s" % (t / "sshd.pid"),
            "AuthorizedKeysFile %s" % (t / "authorized_keys"), "PasswordAuthentication no",
            "KbdInteractiveAuthentication no", "UsePAM no", "StrictModes no", "AllowTcpForwarding yes",
            "AllowAgentForwarding yes", "PermitTTY yes", "Subsystem sftp internal-sftp", "PermitUserEnvironment no",
            "AllowUsers %s" % user, "LogLevel ERROR", ""]))
        server = subprocess.Popen([SSHD, "-D", "-e", "-f", str(t / "sshd_config")],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                    break
                except OSError:
                    if server.poll() is not None:
                        raise SystemExit("test sshd did not start: " + server.stderr.read().decode()[:300])
                    time.sleep(0.05)
            ssh = ["ssh", "-p", str(port), "-i", str(t / "client"), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                   "-o", "UserKnownHostsFile=%s" % (t / "known_hosts"), "-o", "GlobalKnownHostsFile=/dev/null",
                   "-o", "StrictHostKeyChecking=yes", "-F", "/dev/null"]
            target = "%s@127.0.0.1" % user

            r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/snapshot-pull.py"), "--source", target,
                                "--dest", str(dest), "--ssh-key", str(t / "client"),
                                "--known-hosts", str(t / "known_hosts"), "--ssh-port", str(port)],
                               capture_output=True, text=True, timeout=60)
            assert r.returncode == 0, r.stdout + r.stderr
            assert sorted(p.name for p in dest.glob("*.snap")) == ["20261210T031500Z.snap", "20261211T031500Z.snap"]
            print("PASS snapshot-pull copies the snapshots through the restricted key over real SSH")

            def names_in(data):
                try:
                    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
                        return sorted(tar.getnames())
                except tarfile.TarError:
                    return None

            r = subprocess.run([*ssh, target, "cat /etc/passwd; id"], capture_output=True, timeout=30)
            assert names_in(r.stdout) == ["20261210T031500Z.snap", "20261211T031500Z.snap"], r.stdout[:200]
            assert b"root:" not in r.stdout and b"uid=" not in r.stdout
            r = subprocess.run([*ssh, "-s", target, "sftp"], input=b"", capture_output=True, timeout=30)
            assert b"root:" not in r.stdout and (names_in(r.stdout) is not None or r.returncode != 0)
            print("PASS another command or the sftp subsystem only ever yields the snapshot stream")

            r = subprocess.run([*ssh, "-tt", target], capture_output=True, timeout=30)
            assert b"PTY allocation request failed" in r.stderr, r.stderr[:300]
            print("PASS no terminal is given")

            fwd = free_port()
            tunnel = subprocess.Popen([*ssh, "-N", "-L", "127.0.0.1:%d:127.0.0.1:%d" % (fwd, port), target],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            try:
                got = None
                for _ in range(50):
                    try:
                        with socket.create_connection(("127.0.0.1", fwd), timeout=2) as c:
                            c.settimeout(3)
                            try:
                                got = c.recv(64)
                            except (socket.timeout, ConnectionResetError):
                                got = b""
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                assert got is not None, "the local end of the forward never opened"
                assert not got.startswith(b"SSH-"), "port forwarding reached the server through the restricted key"
            finally:
                tunnel.terminate()
                tunnel.wait(timeout=10)
            print("PASS port forwarding through the key is refused")
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
