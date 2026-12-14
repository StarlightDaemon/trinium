#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Local test of scripts/provision.py: a trial install under a temporary root, its idempotence and
refusals, OpenBao's own check of the written server.hcl, and a read-only preflight run.

    python3 -I tests/provision_test.py [--bao <openbao binary>]
"""

import argparse
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/provision.py"


def run(*argv):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *argv], capture_output=True, text=True, timeout=60)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bao", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="trinium-provision-") as temp:
        stage = Path(temp)
        base = ["install", "--package", str(ROOT), "--address", "192.168.50.10", "--name", "bao.home.arpa"]
        r = run(*base, "--root", str(stage))
        assert r.returncode == 0, r.stderr
        assert r.stdout.count("would run: useradd --system --no-create-home --shell /usr/sbin/nologin") == 2, r.stdout
        assert "would run: groupadd --system trinium-snapshots" in r.stdout and "--gid trinium-snapshots trinium-pull" in r.stdout
        hcl = (stage / "etc/trinium/server.hcl").read_text()
        assert "bao.home.arpa:8200" in hcl and "192.168.50.10:8200" in hcl and "192.168.50.10:8201" in hcl
        assert "example.internal" not in hcl and "192.0.2.10" not in hcl
        modes = {
            "etc/credstore.encrypted": 0o700, "usr/local/lib/trinium/plugins": 0o755,
            "usr/local/lib/trinium/backup.sh": 0o755, "usr/local/lib/trinium/github-egress.py": 0o755,
            "etc/systemd/system/trinium-openbao.service": 0o644, "etc/trinium/server.hcl": 0o644,
        }
        for rel, mode in modes.items():
            got = stat.S_IMODE((stage / rel).stat().st_mode)
            assert got == mode, (rel, oct(got))
        assert not list(stage.rglob(".*.new")), "a temporary file was left behind"
        assert (stage / "etc/systemd/system/nftables.service.d/trinium-egress.conf").is_file()
        assert list((stage / "etc/credstore.encrypted").iterdir()) == [], "the script must not create credentials"
        print("PASS trial install: placeholders replaced, modes set, accounts only printed, no credential written")

        r = run(*base, "--root", str(stage))
        assert r.returncode == 0 and "installed 0 file(s)" in r.stdout, r.stdout + r.stderr
        print("PASS a second run changes nothing")

        dry = stage / "dry"
        r = run(*base, "--root", str(dry), "--dry-run")
        assert r.returncode == 0 and "nothing was changed" in r.stdout and r.stdout.count("write ") >= 13, r.stdout
        assert not dry.exists(), "a dry run created files"
        r = run(*base, "--root", str(stage), "--dry-run")
        assert r.returncode == 0 and "0 to write" in r.stdout and "0 conflict" in r.stdout, r.stdout
        r = run(*base, "--dry-run")  # against this host's real /, read-only and without root
        assert r.returncode in (0, 2) and "nothing was changed" in r.stdout, r.stdout + r.stderr
        print("PASS --dry-run reports writes, files in place and conflicts, and changes nothing, even against /")

        unit = stage / "etc/systemd/system/trinium-backup.timer"
        unit.write_text(unit.read_text() + "# local edit\n")
        (stage / "usr/local/lib/trinium/backup.sh").unlink()
        r = run(*base, "--root", str(stage))
        assert r.returncode == 2 and "trinium-backup.timer" in r.stderr, r.stderr
        assert not (stage / "usr/local/lib/trinium/backup.sh").exists(), "files were written despite a conflict"
        r = run("install", "--package", str(ROOT), "--address", "192.168.50.11", "--name", "bao.home.arpa",
                "--root", str(stage))
        assert r.returncode == 2 and "server.hcl" in r.stderr, r.stderr
        print("PASS a changed file or a different address stops the run before anything is written")

        for address, name in (("127.0.0.1", "bao.home.arpa"), ("8.8.8.8", "bao.home.arpa"), ("169.254.1.1", "bao.home.arpa"), ("fd00::1", "bao.home.arpa"), ("bao", "bao.home.arpa"),
                              ("192.168.50.10", "Bao.home.arpa"), ("192.168.50.10", "bao"),
                              ("192.168.50.10", "bao..arpa"), ("192.168.50.10", 'bao.arpa"; x')):
            r = run("install", "--package", str(ROOT), "--address", address, "--name", name,
                    "--root", str(stage / "other"))
            assert r.returncode == 2 and r.stderr.startswith("provision: "), (address, name, r)
        print("PASS bad addresses and names are refused")

        import importlib.util
        mods = {}
        for name in ("provision", "snapshot-pull"):
            spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / (name + ".py"))
            mods[name] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mods[name])
        assert mods["provision"].SERVE == mods["snapshot-pull"].SERVE, "forced command differs between the two scripts"
        key = stage / "pull.pub"
        key.write_text("ssh-ed25519 " + "A" * 68 + " snapshot-pull@backup.example\n")
        keyed = stage / "keyed"
        r = run(*base, "--root", str(keyed), "--pull-key", str(key))
        assert r.returncode == 0, r.stderr
        auth = keyed / "var/lib/trinium-pull/.ssh/authorized_keys"
        assert auth.read_text() == 'restrict,command="%s" %s' % (mods["provision"].SERVE, key.read_text())
        assert stat.S_IMODE(auth.stat().st_mode) == 0o644 and stat.S_IMODE(auth.parent.stat().st_mode) == 0o755
        for bad in ("ssh-rsa " + "A" * 300, 'command="sh" ssh-ed25519 ' + "A" * 68, "ssh-ed25519 " + "A" * 68 + "\nssh-ed25519 " + "B" * 68):
            key.write_text(bad)
            r = run(*base, "--root", str(stage / "badkey"), "--pull-key", str(key))
            assert r.returncode == 2 and "--pull-key" in r.stderr, (bad, r.stderr)
        print("PASS the pull key is written with the read-only forced command; other key types or options are refused")

        trap = stage / "trap"
        (trap / "etc").mkdir(parents=True)
        outside = stage / "outside"
        outside.mkdir()
        (trap / "etc" / "trinium").symlink_to(outside)
        r = run(*base, "--root", str(trap))
        assert r.returncode == 2 and "symbolic link" in r.stderr, r.stderr
        assert list(outside.iterdir()) == [], "a file was written through a symbolic link"
        print("PASS a symbolic link on the way to a target stops the run before anything is written")

        if args.bao:
            fresh = stage / "fresh"
            assert run(*base, "--root", str(fresh)).returncode == 0
            v = subprocess.run([str(args.bao), "operator", "validate-config",
                                "-config=" + str(fresh / "etc/trinium/server.hcl")], capture_output=True, text=True)
            assert v.returncode == 0, v.stdout + v.stderr
            print("PASS OpenBao validates the written server.hcl")
        else:
            print("note: no --bao given; the server.hcl validation was skipped")

    r = run("preflight")
    assert r.returncode in (0, 1, 2) and r.stderr == "", r
    states = {line[:4].strip() for line in r.stdout.splitlines()}
    assert r.returncode == (2 if "FAIL" in states else 1 if "warn" in states else 0), r.stdout
    lines = r.stdout.strip().splitlines()
    assert len(lines) == 6 and all(line[:5] in ("ok   ", "warn ", "FAIL ") for line in lines), r.stdout
    print("PASS preflight runs read-only on this host and reports one line per check")


if __name__ == "__main__":
    main()
