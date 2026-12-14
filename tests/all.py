#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Run every local Trinium check in one go: Go checks, tool tests, two builds compared, and the labs.

The packaged, plugin and bootstrap labs run the built packages; the notifier lab and the
bootstrap tool itself run from the source tree. Nothing here contacts GitHub or a live
server: the tests use loopback sockets only. (Go downloads the one module dependency first
if it is not in the module cache yet.) A test that had to leave part of itself out, because
a tool such as nft or sshd is not installed, is listed as partly skipped.
Put the pinned Go compiler first on PATH, then from the source root:

    python3 -I tests/all.py --bao <openbao binary> [--plugin <token plugin binary>] [--out <folder>]

Each step's output goes to a file in the output folder. The exit status is 0 only if every step passed.
"""

import argparse
import ast
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LAB_PASSES = {"packaged-lab": 32, "plugin-lab": 17, "bootstrap-lab": 11, "notify-lab": 14}


def version():
    """The version scripts/build.py builds, so archives of earlier versions left in dist/ are ignored."""
    for line in (ROOT / "scripts/build.py").read_text().splitlines():
        if line.startswith("VERSION = "):
            return ast.literal_eval(line.split("=", 1)[1].strip())
    raise SystemExit("VERSION not found in scripts/build.py")


def digests():
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ROOT / "dist").iterdir())}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bao", type=Path, required=True, help="OpenBao binary for the labs")
    parser.add_argument("--plugin", type=Path, help="digest-verified token plugin binary; without it the plugin lab is skipped")
    parser.add_argument("--out", type=Path, help="folder for the step outputs (default: a new temporary folder)")
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.out or Path(tempfile.mkdtemp(prefix="trinium-checks-"))
    out.mkdir(parents=True, exist_ok=True)
    bao = str(args.bao.resolve())
    plugin = str(args.plugin.resolve()) if args.plugin else None
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    results = []
    partly = []

    def note(name, state, detail=""):
        results.append((name, state))
        print(f"{state:5} {name}{' ' + detail if detail else ''}", flush=True)

    def step(name, command, extra=None, check=None):
        began = time.monotonic()
        done = subprocess.run(command, env=dict(env, **(extra or {})), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / f"{name}.txt").write_bytes(done.stdout)
        good = done.returncode == 0 and (check is None or check(done.stdout))
        # A test that could not run part of itself says so on a line starting "note:".
        notes = [line.decode(errors="replace") for line in done.stdout.splitlines() if line.startswith(b"note:")]
        if good and notes:
            partly.append(name)
        note(name, "ok" if good else "FAIL", f"({time.monotonic() - began:.0f} s)" + "".join("; " + n for n in notes))
        return good

    step("go-version", ["go", "version"])
    step("mod-verify", ["go", "mod", "verify"])
    step("gofmt", ["gofmt", "-l", "."], check=lambda text: not text.strip())
    step("vet-linux-amd64", ["go", "vet", "./..."], {"GOOS": "linux", "GOARCH": "amd64"})
    step("vet-windows-amd64", ["go", "vet", "./..."], {"GOOS": "windows", "GOARCH": "amd64"})
    step("vet-linux-arm64", ["go", "vet", "./..."], {"GOOS": "linux", "GOARCH": "arm64"})
    step("go-test-race", ["go", "test", "-race", "-count=1", "./..."])

    try:
        tracked = subprocess.run(["git", "ls-files", "*.py", "*.sh"], capture_output=True, text=True).stdout.split()
    except OSError:
        tracked = []
    if not tracked:
        # Not a Git checkout (an unpacked archive, say): take the files from the source folders.
        tracked = sorted(str(p.relative_to(ROOT)) for folder in ("deploy", "packaging", "scripts", "tests")
                         for p in (ROOT / folder).rglob("*") if p.suffix in (".py", ".sh"))
    try:
        for name in (n for n in tracked if n.endswith(".py")):
            ast.parse(Path(name).read_text(), name)
        note("python-syntax", "ok")
    except SyntaxError as exc:
        note("python-syntax", "FAIL", str(exc))
    shell = [n for n in tracked if n.endswith(".sh")]
    if shutil.which("shellcheck"):
        step("shellcheck", ["shellcheck", *shell])
    else:
        note("shellcheck", "SKIP", "(shellcheck not installed)")

    step("git-context", ["sh", "tests/git-context.sh"])
    step("egress-test", [sys.executable, "-I", "tests/egress_test.py"])
    step("backup-test", [sys.executable, "-I", "tests/backup_test.py"])
    step("pull-sshd-test", [sys.executable, "-I", "tests/pull_sshd_test.py"])
    step("pilot-flow-test", [sys.executable, "-I", "tests/pilot_flow_test.py"])
    step("pr-tool-test", [sys.executable, "-I", "tests/pr_tool_test.py"])
    step("provision-test", [sys.executable, "-I", "tests/provision_test.py", "--bao", bao])

    built = step("build-1", [sys.executable, "-I", "scripts/build.py"])
    first = digests() if built else {}
    built = built and step("build-2", [sys.executable, "-I", "scripts/build.py"])
    if built:
        same = first == digests()
        (out / "build.sha256").write_text("".join(f"{d}  {n}\n" for n, d in first.items()))
        note("builds-identical", "ok" if same else "FAIL")

    if built:
        with tempfile.TemporaryDirectory(prefix="trinium-pkg-") as temp:
            client, deployment = Path(temp, "c"), Path(temp, "d")
            stem = "trinium-" + version()
            for folder, pattern in ((client, stem + "-linux-amd64.tar.gz"), (deployment, stem + "-openbao-deployment.tar.gz")):
                folder.mkdir()
                (archive,) = (ROOT / "dist").glob(pattern)
                with tarfile.open(archive) as tar:
                    tar.extractall(folder, filter="data")
            common = ["--bao", bao, "--bin", str(client), "--deployment", str(deployment)]

            def lab(name, script, *more, count=True):
                # A lab that stops early can still exit 0 in a broken harness, so the PASS lines are counted too.
                passes = (lambda text: text.count(b"PASS") == LAB_PASSES[name]) if count else None
                step(name, [sys.executable, "-I", script, *more], check=passes)

            lab("packaged-lab", "tests/lab.py", *common)
            if plugin:
                lab("plugin-lab", "tests/lab.py", *common, "--suite", "app", "--plugin", plugin)
                lab("bootstrap-lab", "tests/bootstrap_lab.py", *common, "--plugin", plugin)
            else:
                note("plugin-lab", "SKIP", "(no --plugin)")
                lab("bootstrap-lab", "tests/bootstrap_lab.py", *common, count=False)
            lab("notify-lab", "tests/notify_lab.py", "--bao", bao)
    else:
        note("labs", "FAIL", "(not run: the build failed)")

    failed = [name for name, state in results if state == "FAIL"]
    skipped = [name for name, state in results if state == "SKIP"]
    print(f"\noutputs: {out}")
    if skipped:
        print("skipped: " + ", ".join(skipped))
    if partly:
        print("partly skipped (see the note on each line above): " + ", ".join(partly))
    print("FAILED: " + ", ".join(failed) if failed else "all steps passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
