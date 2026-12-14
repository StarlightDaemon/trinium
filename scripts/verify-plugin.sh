#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Run in a directory holding the plugin's Linux release binary for this
# machine: openbao-plugin-secrets-github_linux_amd64 or ..._linux_arm64.
# The amd64 digest was recorded from release v0.1.7 of
# github.com/rknightion/openbao-plugin-secrets-github during source review.
# The arm64 digest comes only from the publisher's checksum list for that
# release; we have not rebuilt or run that binary.
# A digest proves the file is the one reviewed. It does not prove who built
# it: check the release's build provenance separately before production.
set -eu
found=0
for arch in amd64 arm64; do
    file=openbao-plugin-secrets-github_linux_$arch
    if test ! -f "$file"; then
        continue
    fi
    case $arch in
        amd64) expected=89547a1893b7f1cc2ff21f3d8db0f7db5ea3751e664139e6312a6fc98f67e213 ;;
        arm64)
            expected=1e4beb23e435fff9a1d35a5e572a86f099980b23e3f8f4c64bf80eae28919b87
            echo 'Note: the arm64 digest comes from the publisher checksum list only; not rebuilt or run by us.'
            ;;
    esac
    printf '%s  %s\n' "$expected" "$file" | sha256sum --check --strict -
    echo "Register it in the plugin catalog with sha256=$expected"
    found=1
done
if test "$found" -eq 0; then
    echo 'No plugin binary (linux_amd64 or linux_arm64) found in this directory.' >&2
    exit 1
fi
