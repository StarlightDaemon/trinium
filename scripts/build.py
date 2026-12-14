#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Rebuild the client packages (linux amd64/arm64, windows amd64) with the pinned Go compiler. Run from source root."""

import gzip
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "1.0.0"
TOOLCHAIN = "go1.27.5"
TARGETS = (("linux", "amd64"), ("windows", "amd64"), ("linux", "arm64"))


def write_tar(archive, files, executables):
    with (
        archive.open("wb") as raw,
        gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as compressed,
    ):
        with tarfile.open(mode="w", fileobj=compressed) as output:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name in executables else 0o644
                output.addfile(info, io.BytesIO(data))


def main():
    os.chdir(ROOT)
    env = dict(
        os.environ,
        CGO_ENABLED="0",
        GOARCH="amd64",
        GOTOOLCHAIN="local",
        GOWORK="off",
        GOFLAGS="",
        GOENV="off",
        GOAMD64="v1",
        GOEXPERIMENT="",
        GODEBUG="",
    )
    if subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip() != TOOLCHAIN:
        raise SystemExit("build requires " + TOOLCHAIN)
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    sums = []
    for target, arch in TARGETS:
        env["GOOS"] = target
        env["GOARCH"] = arch
        ext = ".exe" if target == "windows" else ""
        bindir = ROOT / "bin" / (target if arch == "amd64" else target + "-" + arch)
        bindir.mkdir(parents=True, exist_ok=True)
        files = {}
        for name in ("git-credential-trinium", "triniumctl"):
            binary = bindir / (name + ext)
            subprocess.run(
                [
                    "go",
                    "build",
                    "-mod=readonly",
                    "-buildvcs=false",
                    "-trimpath",
                    "-ldflags=-s -w -buildid=",
                    "-o",
                    binary,
                    "./cmd/" + name,
                ],
                env=env,
                check=True,
            )
            files[binary.name] = binary.read_bytes()
        installer = "install.ps1" if ext else "install.sh"
        if target == "windows":
            files["test-windows.ps1"] = (ROOT / "tests/windows.ps1").read_bytes()
        files[installer] = (ROOT / "packaging" / target / installer).read_bytes()
        files["LICENSE"] = (ROOT / "LICENSE").read_bytes()
        files["INSTALL.md"] = (ROOT / "docs/operators/CLIENT.md").read_bytes()
        files["profile.example.json"] = (ROOT / "deploy/openbao/profile.example.json").read_bytes()
        goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], env=env, text=True).strip())
        sysdir = Path(
            subprocess.check_output(
                ["go", "list", "-m", "-f", "{{.Dir}}", "golang.org/x/sys"], env=env, text=True
            ).strip()
        )
        files["licenses/Go-PATENTS"] = (goroot / "PATENTS").read_bytes()
        files["licenses/Go.txt"] = (goroot / "LICENSE").read_bytes()
        files["licenses/x-sys.txt"] = (sysdir / "LICENSE").read_bytes()
        for project in ("crypto", "net", "sys", "text"):
            for notice in ("LICENSE", "PATENTS"):
                path = goroot / "src/vendor/golang.org/x" / project / notice
                files["licenses/go-vendor-" + project + "-" + notice] = path.read_bytes()
        stem = "trinium-" + VERSION + "-" + target + "-" + arch
        if ext:
            archive = dist / (stem + ".zip")
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
                for name, data in sorted(files.items()):
                    info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    output.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        else:
            archive = dist / (stem + ".tar.gz")
            write_tar(archive, files, {"triniumctl", "git-credential-trinium", "install.sh"})
        sums.append(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name)
    server_paths = [
        *sorted((ROOT / "deploy/openbao").glob("*")),
        *sorted((ROOT / "docs/operators").glob("*.md")),
        ROOT / "scripts/credential.py",
        ROOT / "scripts/grants.py",
        ROOT / "scripts/bootstrap.py",
        ROOT / "scripts/notify.py",
        ROOT / "scripts/health.py",
        ROOT / "scripts/admin-session.py",
        ROOT / "scripts/trinium-pr.py",
        ROOT / "scripts/github-egress.py",
        ROOT / "scripts/provision.py",
        ROOT / "scripts/snapshot-pull.py",
        ROOT / "scripts/verify-server.sh",
        ROOT / "scripts/verify-plugin.sh",
        ROOT / "LICENSE",
    ]
    server_files = {str(p.relative_to(ROOT)): p.read_bytes() for p in server_paths}
    archive = dist / ("trinium-" + VERSION + "-openbao-deployment.tar.gz")
    write_tar(
        archive,
        server_files,
        {
            "deploy/openbao/backup.sh",
            "scripts/verify-server.sh",
            "scripts/verify-plugin.sh",
            "scripts/credential.py",
            "scripts/grants.py",
            "scripts/bootstrap.py",
            "scripts/notify.py",
            "scripts/health.py",
            "scripts/admin-session.py",
            "scripts/trinium-pr.py",
            "scripts/github-egress.py",
            "scripts/provision.py",
            "scripts/snapshot-pull.py",
        },
    )
    sums.append(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name)
    (dist / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    print("\n".join(sums))


if __name__ == "__main__":
    main()
