#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Prepare the Trinium server VM: checks, then file layout. Never handles a secret.

Run on the server VM as root, from an extracted, digest-checked deployment
package (docs/operators/PILOT-VM.md, steps 3.1, 3.3 and 3.6).

  preflight  Read-only checks: UEFI Secure Boot on, a TPM 2.0 present, no swap,
             systemd new enough for TPM-bound credentials, clock synchronised,
             OpenBao installed at the pinned version. One line per check
             (ok, warn or FAIL); exit 0, 1 (warnings) or 2 (a failure).

  install    --package DIR --address IPV4 --name DNS-NAME [--pull-key FILE] [--root DIR] [--dry-run]
             Creates the service accounts and directories and installs, from
             the package: server.hcl with this VM's address and name, the
             server, backup and firewall-update units, backup.sh,
             github-egress.py, and the firewall and backup examples under
             /etc/trinium for review; with --pull-key, the snapshot pull
             account's key, limited to one read-only command. Writes a file
             only if it is missing or already identical; a different existing
             file stops the run before anything is written. Enables and starts
             nothing.
             With --root, everything goes under that folder instead of /, and
             the account commands are printed instead of run (for testing).

Not done here, by design: the seal key and TLS key ceremony, bao operator init,
the GitHub App key, opening the firewall. Those are the operator's steps.
"""

import argparse
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

BAO_VERSION = "2.7.3"
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
# (name, check command, create commands). trinium-pull may only run SERVE, through its key's
# forced command; it needs a real shell for that, and a "*" password so key login is allowed.
ACCOUNTS = (
    ("trinium-snapshots", ["getent", "group", "trinium-snapshots"], [["groupadd", "--system", "trinium-snapshots"]]),
    ("openbao", ["id", "-u", "openbao"],
     [["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "openbao"]]),
    ("trinium-backup", ["id", "-u", "trinium-backup"],
     [["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin", "trinium-backup"]]),
    ("trinium-pull", ["id", "-u", "trinium-pull"],
     [["useradd", "--system", "--create-home", "--home-dir", "/var/lib/trinium-pull", "--shell", "/bin/sh",
       "--gid", "trinium-snapshots", "trinium-pull"], ["usermod", "--password", "*", "trinium-pull"]]),
)
# Must equal SERVE in scripts/snapshot-pull.py (tests/provision_test.py checks it).
SERVE = "cd /var/lib/trinium-backups && exec tar -cf - -- [0-9]*T*Z.snap"
PULL_KEY = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]{40,800}={0,2}( [A-Za-z0-9@._-]{1,64})?")
DIRS = {  # path: mode, owned by root
    "etc/trinium": 0o755,
    "etc/credstore.encrypted": 0o700,
    "usr/local/lib/trinium": 0o755,
    "usr/local/lib/trinium/plugins": 0o755,
    "usr/local/share/doc/trinium": 0o755,
}
# package path -> (installed path, mode)
FILES = {
    "deploy/openbao/trinium-openbao.service": ("etc/systemd/system/trinium-openbao.service", 0o644),
    "deploy/openbao/trinium-backup.service": ("etc/systemd/system/trinium-backup.service", 0o644),
    "deploy/openbao/trinium-backup.timer": ("etc/systemd/system/trinium-backup.timer", 0o644),
    "deploy/openbao/trinium-egress.service": ("etc/systemd/system/trinium-egress.service", 0o644),
    "deploy/openbao/trinium-egress.timer": ("etc/systemd/system/trinium-egress.timer", 0o644),
    "deploy/openbao/nftables-trinium-egress.conf": ("etc/systemd/system/nftables.service.d/trinium-egress.conf", 0o644),
    "deploy/openbao/backup.sh": ("usr/local/lib/trinium/backup.sh", 0o755),
    "scripts/github-egress.py": ("usr/local/lib/trinium/github-egress.py", 0o755),
    "deploy/openbao/nftables.example.conf": ("etc/trinium/nftables.example.conf", 0o644),
    "deploy/openbao/backup.hcl": ("etc/trinium/backup.example.hcl", 0o644),
    "docs/operators/PILOT-VM.md": ("usr/local/share/doc/trinium/PILOT-VM.md", 0o644),
    "docs/operators/SERVER.md": ("usr/local/share/doc/trinium/SERVER.md", 0o644),
}
TEMPLATE_NAME, TEMPLATE_ADDRESS = "bao.example.internal", "192.0.2.10"


class Stop(Exception):
    pass


# ---------------------------------------------------------------- preflight


def read(path):
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def command(*argv):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r


def preflight(_args):
    lines = []
    efi = Path("/sys/firmware/efi")
    if not efi.is_dir():
        lines.append(("FAIL", "firmware: not booted with UEFI; the VM needs OVMF (UEFI) firmware"))
    else:
        var = next(iter(Path("/sys/firmware/efi/efivars").glob("SecureBoot-*")), None)
        data = read(var) if var else None
        if data is not None and len(data) >= 5 and data[4] == 1:
            lines.append(("ok", "firmware: UEFI with Secure Boot on"))
        else:
            lines.append(("FAIL", "firmware: Secure Boot is off; enable pre-enrolled keys on the EFI disk"))
    if Path("/dev/tpmrm0").exists():
        r = command("systemd-analyze", "has-tpm2")
        if r is not None and r.returncode == 0:
            lines.append(("ok", "TPM: TPM 2.0 present and usable by systemd"))
        else:
            lines.append(("FAIL", "TPM: device present but systemd reports incomplete TPM 2.0 support"))
    else:
        lines.append(("FAIL", "TPM: no TPM 2.0 device; add TPM State v2.0 to the VM"))
    swaps = (read("/proc/swaps") or b"").decode().strip().splitlines()[1:]
    lines.append(("ok", "swap: none") if not swaps else ("FAIL", "swap: %d swap device(s) active; remove swap" % len(swaps)))
    r = command("systemctl", "--version")
    version = int(re.match(r"systemd (\d+)", r.stdout).group(1)) if r and re.match(r"systemd (\d+)", r.stdout) else 0
    lines.append(("ok", "systemd: %d" % version) if version >= 252 else ("FAIL", "systemd: %s, need 252 or later" % (version or "unknown")))
    r = command("timedatectl", "show", "-p", "NTPSynchronized", "--value")
    synced = r is not None and r.stdout.strip() == "yes"
    lines.append(("ok", "clock: synchronised") if synced else ("warn", "clock: not reported as synchronised; access windows use the server clock"))
    r = command("/usr/local/bin/bao", "version")
    if r is None or r.returncode != 0:
        lines.append(("warn", "OpenBao: /usr/local/bin/bao not installed yet (install it after scripts/verify-server.sh)"))
    elif ("v" + BAO_VERSION) in r.stdout:
        lines.append(("ok", "OpenBao: " + BAO_VERSION))
    else:
        lines.append(("FAIL", "OpenBao: installed version is not the pinned " + BAO_VERSION))
    for state, text in lines:
        print("%-4s %s" % (state, text))
    states = {s for s, _ in lines}
    return 2 if "FAIL" in states else 1 if "warn" in states else 0


# ---------------------------------------------------------------- install


def server_hcl(package, address, name):
    text = (package / "deploy/openbao/server.hcl").read_text()
    if text.count(TEMPLATE_NAME) != 2 or text.count(TEMPLATE_ADDRESS) != 2:
        raise Stop("server.hcl in the package does not have the expected placeholders")
    return text.replace(TEMPLATE_NAME, name).replace(TEMPLATE_ADDRESS, address).encode()


def plan(package, address, name):
    wanted = {
        "etc/trinium/server.hcl": (server_hcl(package, address, name), 0o644),
        # Read by trinium-backup.service (EnvironmentFile); not secret.
        "etc/trinium/backup.conf": (("BAO_ADDR=https://%s:8200\n" % name).encode(), 0o644),
    }
    for source, (target, mode) in FILES.items():
        path = package / source
        if not path.is_file() or path.is_symlink():
            raise Stop("missing from the package: " + source)
        wanted[target] = (path.read_bytes(), mode)
    return wanted


def install(args):
    package = Path(args.package).resolve()
    root = Path(args.root).resolve() if args.root else Path("/")
    try:
        address = ipaddress.IPv4Address(args.address)
    except ValueError:
        raise Stop("--address must be the VM's IPv4 address") from None
    if not address.is_private or address.is_loopback or address.is_unspecified or address.is_link_local:
        raise Stop("--address must be the VM's own private address")
    if not NAME.fullmatch(args.name):
        raise Stop("--name must be a lower-case DNS name with at least one dot")
    if not args.root and not args.dry_run and os.geteuid() != 0:
        raise Stop("run as root, or use --dry-run or --root")
    wanted = plan(package, str(address), args.name)
    if args.pull_key:
        try:
            line = Path(args.pull_key).read_text().strip()
        except OSError:
            raise Stop("--pull-key cannot be read") from None
        if "\n" in line or not PULL_KEY.fullmatch(line):
            raise Stop("--pull-key must hold one ssh-ed25519 or ecdsa-sha2-nistp256 public key")
        wanted["var/lib/trinium-pull/.ssh/authorized_keys"] = (
            ('restrict,command="%s" %s\n' % (SERVE, line)).encode(), 0o644)
    # No symbolic link anywhere below the root on the way to a file or folder we write.
    for rel in list(DIRS) + list(wanted):
        path = root
        for part in Path(rel).parts:
            path = path / part
            if path.is_symlink():
                raise Stop("refusing to follow a symbolic link: /" + str(path.relative_to(root)))
    # Check everything first, write afterwards: a conflict leaves the system untouched.
    conflicts = []
    for target, (data, _mode) in wanted.items():
        path = root / target
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != data)):
            conflicts.append(target)
    if args.dry_run:
        # Report only: nothing is created, written or changed.
        for name, check, creates in ACCOUNTS:
            exists = not args.root and subprocess.run(check, capture_output=True).returncode == 0
            print("%-9s %s" % ("exists" if exists else "create", name))
        for target, (data, _mode) in sorted(wanted.items()):
            path = root / target
            state = "CONFLICT" if target in conflicts else "same" if path.exists() else "write"
            print("%-9s /%s" % (state, target))
        print("dry run: %d to write, %d already in place, %d conflict(s); nothing was changed"
              % (sum(1 for t in wanted if not (root / t).exists() and t not in conflicts),
                 sum(1 for t in wanted if (root / t).exists() and t not in conflicts), len(conflicts)))
        return 2 if conflicts else 0
    if conflicts:
        raise Stop("these files exist with different contents; compare and move them aside first: /" + ", /".join(conflicts))
    for name, check, creates in ACCOUNTS:
        if args.root:
            for argv in creates:
                print("would run: " + " ".join(argv))
        elif subprocess.run(check, capture_output=True).returncode != 0:
            for argv in creates:
                subprocess.run(argv, check=True)
            print("created " + name)
    for rel, mode in DIRS.items():
        path = root / rel
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, mode)
    written = unchanged = 0
    for target, (data, mode) in sorted(wanted.items()):
        path = root / target
        if path.exists():
            unchanged += 1
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            # A unique temporary name in the same folder, so a crashed earlier run cannot block this one.
            fd, temp = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".new", dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.chmod(temp, mode)
                os.replace(temp, path)
            finally:
                if os.path.exists(temp):
                    os.unlink(temp)
            written += 1
        os.chmod(path, mode)
    if args.pull_key:
        # Owned by root, so the pull account cannot change its own key or its forced command.
        ssh = root / "var/lib/trinium-pull/.ssh"
        os.chmod(ssh, 0o755)
        os.chmod(ssh / "authorized_keys", 0o644)
        if not args.root:
            subprocess.run(["chown", "root:root", str(ssh), str(ssh / "authorized_keys")], check=True)
    print("installed %d file(s), %d already in place" % (written, unchanged))
    print("next: the operator's key ceremony (seal-key and server TLS key into /etc/credstore.encrypted), then "
          "bao operator validate-config -config=/etc/trinium/server.hcl and systemctl enable --now trinium-openbao")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0],
                                     formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight").set_defaults(fn=preflight)
    p = sub.add_parser("install")
    p.add_argument("--package", required=True, help="extracted, digest-checked deployment package")
    p.add_argument("--address", required=True, help="the VM's private IPv4 address")
    p.add_argument("--name", required=True, help="the VM's DNS name, as in the server certificate")
    p.add_argument("--root", help="install under this folder instead of / (trial layout)")
    p.add_argument("--pull-key", help="public key of the off-host snapshot pull; written with a forced read-only command")
    p.add_argument("--dry-run", action="store_true", help="report what would be done; change nothing (no root needed)")
    p.set_defaults(fn=install)
    args = parser.parse_args(argv)
    try:
        return args.fn(args)
    except Stop as reason:
        print("provision: " + str(reason), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
