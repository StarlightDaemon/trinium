#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

set -eu
umask 077
src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
base="$HOME/.local/lib/trinium"
mkdir -p "$base"
dest="$base/1.0.0"
stage=$(mktemp -d "$base/.install.XXXXXXXX")
trap 'if test -d "$stage"; then rm -f "$stage/git-credential-trinium" "$stage/triniumctl"; rmdir "$stage"; fi' EXIT
install -m 0700 "$src/git-credential-trinium" "$src/triniumctl" "$stage/"
mv -T -n "$stage" "$dest"
if test -d "$stage"; then
    echo 'Version directory already exists; inspect it before upgrading.' >&2
    exit 1
fi
echo "Installed binaries in $dest. Add that directory to the trusted Git process PATH."
