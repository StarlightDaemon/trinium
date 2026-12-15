#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

set -eu
unset SSLKEYLOGFILE
umask 077
: "${BAO_ADDR:?configure the private HTTPS origin}"
case "$BAO_ADDR" in https://*) ;; *) exit 2;; esac
# Keep the newest BACKUP_KEEP local snapshots (default 14); checked before any work is done.
keep="${BACKUP_KEEP:-14}"
case "$keep" in ''|*[!0-9]*) exit 2;; esac
test "$keep" -ge 1
tmp=$(mktemp "$STATE_DIRECTORY/.pending.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT
status=$(curl -q --fail --silent --show-error --noproxy '*' --proto '=https' --tlsv1.3 --max-time 300 \
  --cacert "$CONFIGURATION_DIRECTORY/ca.pem" --cert "$CONFIGURATION_DIRECTORY/backup.pem" \
  --key "$CREDENTIALS_DIRECTORY/tls-key" \
  -H 'X-Vault-Inline-Auth-Path: auth/cert/login' \
  "$BAO_ADDR/v1/sys/storage/raft/snapshot" -o "$tmp" -w '%{http_code}' )
test "$status" = 200
gzip -t "$tmp"
tar -tzf "$tmp" | grep -qx SHA256SUMS
# A hard link publishes a complete file and refuses name collisions.
name="$STATE_DIRECTORY/$(date -u +%Y%m%dT%H%M%SZ).snap"
ln "$tmp" "$name"
# Readable by the snapshot group, so the off-host pull can copy it. A snapshot cannot be
# opened without the seal key.
chmod 0640 "$name"
# Prune to the newest $keep (the off-host copy keeps more). Names are fixed-width timestamps,
# so a reverse name sort is newest first. The snapshot just made is never removed, even if a
# wrong clock gave it an old-looking name.
find "$STATE_DIRECTORY" -maxdepth 1 -type f -name '[0-9]*T*Z.snap' | sort -r | tail -n +"$((keep + 1))" |
  while IFS= read -r old; do
    if [ "$old" != "$name" ]; then rm -f -- "$old"; fi
  done
