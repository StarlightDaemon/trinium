# Trinium 1.0.0 release notes

Release date: to be filled in on tag day. Not yet tagged or released; the source was published on 2026-12-13. 1.0 is a pilot-ready release, as decided on 2026-12-11 ([ADR 0005](adr/0005-pilot-release.md)).

## Status

Trinium 1.0 is feature-complete for a private pilot on one LAN server. It has been tested in an isolated lab against real OpenBao 2.7.3 and real Git, and against real GitHub in two gated runs (gates 8 and 10) with disposable test Apps and repositories, and one pilot server has been built with it. It is **not** approved for production: the platform acceptance gates 1 to 6 have not been run in full, and the pinned OpenBao 2.7.3 and token plugin v0.1.7 binaries carry published Go advisories that wait on upstream rebuilds (see "Known issues").

## What Trinium does

Trinium gives Git on a machine or OS account a repository-specific HTTPS credential from OpenBao, on demand, with nothing cached on the client. For GitHub it returns a short-lived GitHub App installation token limited to one repository and one permission level, under standing access or a time window the operator approved. For other providers it returns a stored personal access token.

## Main features, by the version that added them

- **0.1** Git credential helper and `triniumctl` for enrollment and profiles; per-account credential protection (DPAPI on Windows, systemd runtime credentials on Linux); repository-specific ACLs and Git configuration; registrar for stored tokens; OpenBao server template with TLS, Raft storage, declarative audit and static seal; snapshot backup with its own read-only identity; restore and seal-rotation procedures.
- **0.2** GitHub App tokens minted per Git operation through the `openbao-plugin-secrets-github` plugin; permission sets per repository and level; standing access; access requests (`triniumctl request`) and operator approval (`scripts/grants.py`) with OpenBao itself ending windows.
- **0.3** Windows of 5 minutes to 24 hours; `triniumctl wait` and `request --wait`; `triniumctl doctor`; split routes that give fetches only read tokens and pushes the write level; server bootstrap and machine onboarding (`scripts/bootstrap.py`); Linux ARM64 packages; a paste-ready instruction block for coding agents.
- **0.4** `triniumctl exec` runs one command with a GitHub API token at one level (`ci`, `logs`, `pr`, `issues`) and ends the session when the command stops; a read-only request notifier for ntfy.
- **1.0** Clear message when the request rate limit is reached; grant and revocation history (`grants.py history`); upkeep guide; credential-free health check with a timer; one command that runs every local check (`tests/all.py`); lab checks for a sealed and an uninitialized server and for per-address request limits; the notifier warns when a role's request queue grows large (`queue_warn`); `SECURITY.md`. For the pilot server, a dedicated Proxmox VM with a virtual TPM ([plan](operators/PILOT-VM.md)): `scripts/provision.py` (checks and file layout), a host firewall with `scripts/github-egress.py` (outbound HTTPS to GitHub's published API ranges only), local snapshot pruning in `backup.sh`, and `scripts/snapshot-pull.py` for an off-host copy that does not trust the server. These were tested locally, and the provisioning, firewall and backup parts were then used to build the pilot server. Added on 2026-12-13 after that build, and tested locally only: `scripts/admin-session.py` with a server-only admin listener in `server.hcl`, the `merge` API level, and the pull request tool `scripts/trinium-pr.py`.

## Upgrading from 0.4

Client: install the 1.0.0 package into its own directory beside 0.4.0, as in the [client guide](operators/CLIENT.md), switch the trusted PATH, run `triniumctl doctor`, and keep the old directory until the new one is confirmed. Profiles do not change. The only change in client behaviour since 0.4.0 is the plain message when the server's request limit is reached.

Server: from the 1.0.0 deployment archive,

- add the two history paths to the running approver policy, leaving the rest of it as it is: read it with `bao policy read approver`, add the two `trinium/data/history/*` and `trinium/metadata/history/*` blocks exactly as they appear in `deploy/openbao/approver.example.hcl` (`create` and `read` on data, `list` on metadata, nothing else), and write it back with `bao policy write approver <file>`. Do not replace the policy with the example: a policy you narrowed would lose its narrowing;
- set the request limit: `bao write sys/quotas/rate-limit/trinium-requests 'path=trinium/data/requests/*' rate=6 interval=1m` (6 per minute per client address, which is per machine unless machines share an address; see the [server guide](operators/SERVER.md#limit-the-request-queue));
- optionally, to use `scripts/admin-session.py` where no administrator login exists, add the second `listener` block (loopback only, port 8210) from `deploy/openbao/server.hcl` to the running configuration and restart the service; never bind it to a LAN address;
- optionally install the health check on another host: `scripts/health.py` with `trinium-health.service`, `trinium-health.timer` and a configuration based on `health.example.json`.

If the notifier runs, its 1.0 version adds a field to its state file; to roll the notifier back to 0.4.0, delete its state file first (every pending request is then announced once more). Before and after the change, run the checks in the [upkeep guide](operators/UPKEEP.md#before-any-change-run-the-checks) and `triniumctl doctor` on a client. OpenBao stays at 2.7.3 and the plugin at v0.1.7.

Packages are not signed for the pilot. Compare `sha256sum <file>` with the digest table in the [release checklist](RELEASE-CHECKLIST.md#trusted-copy-of-the-100-package-digests); do not rely on a `SHA256SUMS` file that came with the packages.

## Verified

- Isolated lab with the packaged client and deployment bundle against OpenBao 2.7.3: packaged suite, plugin suite with the real plugin and a stand-in GitHub API, bootstrap lab, notifier lab.
- Real GitHub: gate 8 (read cannot push, windows open and close, tokens revoked at session end and on `revoke --now`); gate 10 (API levels cannot merge, push, change workflows, re-run workflows or set statuses; tokens revoked seconds after `exec` ends; protected `main` holds against a `write` token).
- Plugin provenance: v0.1.7 rebuilt bit-identically from its tagged commit.
- One pilot server on a VM with a virtual TPM (2026-12-12 and 2026-12-13): it unsealed by its TPM after a restart and a hard power-off, and refused to start with Secure Boot off or the seal credential missing.
- Two identical builds of every package; Go tests with the race detector; vet for Linux, Windows and ARM64; client vulnerability scan clean.

## Not verified

- Windows at run time (compile-only); ARM hardware; a full recovery drill on a fresh server.
- The platform acceptance gates 1 to 6 as written. The pilot server showed part of gates 1 and 2 (see "Verified"); VM-copy protection, independent disaster recovery, native Windows and the agent harness gates have not been run at all.
- Split-route pushes against real GitHub (harness ready); the 15-minute default session lifetime and a GitHub outage against real GitHub.
- A real ntfy server; the notifier's systemd units under a booted system.
- `triniumctl` killed with SIGKILL (the token lives until its session ends).

## Known issues

- OpenBao 2.7.3, the pinned server, has ten published Go advisories in its own build (OpenTelemetry, go-jose v3, golang.org/x/net, Go 1.27.4 standard library). No fixed 2.7.x release exists yet. [Details](security/OL-007.md#recheck-2026-12-11)
- Token plugin v0.1.7 has seven (Go 1.27.4 standard library, golang.org/x/net, golang.org/x/crypto/openpgp). A 0.1.8 is in release candidate; adopting it requires repeating the provenance check. [Details](security/DEPENDENCIES.md)
- The plugin is young and has a single maintainer; treat each upgrade as a new review.
- The risk of the OpenBao and plugin advisories above is accepted for the private pilot (decision of 2026-12-11) and will be checked again before production.
- The request limit is counted per client address: machines that reach the server through one shared address share one limit of 6 per minute.
