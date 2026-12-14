# Upkeep

Recurring work that keeps a Trinium installation trustworthy. Each line points to the procedure. Intervals are suggestions for a small private installation; shorten them if a machine or key may have been exposed.

## Calendar

| When | What | Procedure |
| --- | --- | --- |
| Each working day | Look at pending requests and open windows; nothing should be open that you do not recognise. | `grants.py pending`, `grants.py active` in [Approving access](APPROVALS.md) |
| Weekly | Count the request queue per role and purge it if it holds requests nobody will act on. The request limit (6 per minute per client address, so per machine unless machines share an address) slows filing but does not cap the queue: one machine can still store thousands of requests a day, and `pending` shows only 50 per role, so a flood can hide a genuine request. If the notifier runs, it warns at once when a role's queue reaches `queue_warn` (default 50). | `grants.py pending`, `grants.py purge <role>` in [Approving access](APPROVALS.md) |
| Weekly | Read the grant history for windows you do not remember approving. | `grants.py history` in [Approving access](APPROVALS.md) |
| Weekly | Confirm a backup snapshot was written and copied off the host. | [Monitoring and backup](SERVER.md#monitoring-and-backup) |
| Monthly | Run `triniumctl doctor` on each client machine; it warns 14 days before a client certificate ends. | [Client guide](CLIENT.md) |
| Monthly | Check for a new OpenBao release on the installed line and for new advisories against the pinned plugin and Go version. | Sections below; [dependency inventory](../security/DEPENDENCIES.md) |
| Every 6 months, and at once after any suspected exposure | Rotate the GitHub App private key. | [Rotate the App private key](SERVER.md#rotate-the-app-private-key) |
| Before a certificate ends | Renew machine certificates through the issuing CA. | [Renewal, upgrade and removal](CLIENT.md#renewal-upgrade-and-removal) |
| Every 6 months | Restore a snapshot on an isolated node to prove the backups work. | [Recovery guide](RECOVERY.md) |
| When a machine or person leaves | Withdraw the machine role, or stop issuing operator tokens to that person. | [Register, replace and revoke](SERVER.md#register-replace-and-revoke), [Withdrawing a machine with app routes](SERVER.md#withdrawing-a-machine-with-app-routes) |

## Before any change: run the checks

From the source root, with the pinned Go compiler first on PATH:

```sh
python3 -I tests/all.py --bao <openbao binary> --plugin <token plugin binary>
```

It runs the Go checks, builds twice and compares, and runs the four labs from the built packages. Everything is local. Use it before and after each upgrade below, pointing `--bao` or `--plugin` at the candidate.

## Upgrade the token plugin

The plugin runs inside the server with the App private key, so every new version is new code to review. Do not upgrade just because a release exists.

1. Read the changes between the reviewed version and the candidate, and repeat the rebuild check of [gate 9](ACCEPTANCE.md): the binary rebuilt from the tagged commit must be byte-identical to the release.
2. Record the new SHA-256 in `scripts/verify-plugin.sh` and the [dependency inventory](../security/DEPENDENCIES.md).
3. Run `tests/all.py` with `--plugin` set to the candidate. The plugin lab mints and revokes against a stand-in for GitHub.
4. On the server, follow [Verify and install the plugin](SERVER.md#verify-and-install-the-plugin) with the new file and digest, then reload the mount so it runs the new binary. Take a snapshot first.
5. Mint once through a real client (`git ls-remote` on an app route) and check `grants.py active` still lists the open windows.
6. To go back, register the previous binary and digest again and reload.

Steps 4 to 6 have not been rehearsed in the lab. Rehearse them on a disposable node before the first real upgrade.

## Upgrade OpenBao

1. Stage the candidate apart from the running server. Verify the release signature and the archive digest before running the binary. `scripts/verify-server.sh` does this for the pinned 2.7.3 archive only: for a candidate, first record its file name and digest in that script (and `BAO_VERSION` in `scripts/provision.py`).
2. Scan the binary with the current Go vulnerability database and compare with the findings recorded for the installed version ([OL-007](../security/OL-007.md)).
3. Run `tests/all.py` with `--bao` set to the candidate.
4. Take a snapshot and confirm it restores on an isolated node with the candidate ([Recovery guide](RECOVERY.md)).
5. Replace the binary, restart the service, confirm it unseals, and probe `sys/health`.
6. Mint once through a real client and file and approve one test request.
7. To go back, restore the previous binary. If the data format changed, restore the snapshot from step 4 as well.

Stay on one release line unless there is a reason to move; a new line is a new review.

## Upgrade the Trinium client or the build compiler

- **Client:** [Renewal, upgrade and removal](CLIENT.md#renewal-upgrade-and-removal).
- **Go compiler:** change the pinned version in `scripts/build.py`, verify the archive digest against Go's release list, run `tests/all.py`, and scan the built client for vulnerabilities before any release.

## Not automated

`scripts/health.py` with its timer checks the server, its certificate, the clocks and the backup age every five minutes ([Monitoring and backup](SERVER.md#monitoring-and-backup)); it reports through the journal only. The rest of the calendar is manual, and nothing runs `tests/all.py` on a schedule. Both are open under OL-016.
