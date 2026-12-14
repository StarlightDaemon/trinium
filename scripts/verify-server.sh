#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Run in a directory with the upstream Linux amd64 tarball, manifest, detached
# signature and independently sourced public key. Uses a disposable public keyring.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gpg --batch --homedir "$work" --dearmor --output "$work/release.gpg" openbao-gpg-pub-20240618.asc
gpgv --homedir "$work" --keyring "$work/release.gpg" --status-fd=1 \
    checksums.txt.gpgsig checksums.txt >"$work/status"
awk '$2=="VALIDSIG" && $NF=="66D15FDD87287219C8E15478D200CD702853E6D0" {ok=1} END {exit !ok}' "$work/status"
expected=131df9a21cf3dd2dff47107110b369c9974cbdaa482bcbc723b81b3403c68ecd
file=openbao_2.7.3_linux_amd64.tar.gz
grep -Fx "$expected  $file" checksums.txt | sha256sum --check --strict -
