#!/bin/sh
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Linux Git plumbing preflight. All helpers and values are synthetic.
set -eu
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
url=https://forge.invalid/team/repo.git
ordinary='!f() { echo username=unmanaged; echo password=fixture; }; f'
# Git expands the variables when it invokes the helper.
# shellcheck disable=SC2016
managed='!f() { while IFS= read -r line; do if test "$line" = path=team/repo.git; then echo username=managed; echo password=fixture; exit; fi; done; echo quit=true; }; f'
stop='!f() { echo quit=true; }; f'
fill() {
    printf 'protocol=https\nhost=forge.invalid\npath=%s\n\n' "$1" |
        env -i PATH=/usr/bin:/bin HOME="$scratch" LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 \
        git -c "credential.helper=$ordinary" -c "credential.$url.helper=" \
            -c "credential.$url.helper=$2" -c "credential.$url.useHttpPath=true" credential fill
}
result=$(fill team/repo.git "$managed")
printf '%s\n' "$result" | grep -qx username=managed
if result=$(fill team/repo.git "$stop" 2>"$scratch/error"); then
    exit 1
fi
test -z "$result"
grep -q 'told us to quit' "$scratch/error"
result=$(fill team/other.git "$stop")
printf '%s\n' "$result" | grep -qx username=unmanaged
echo 'Passed managed path, managed refusal and unmanaged sibling.'
