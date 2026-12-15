# Trinium 1.1.0 release notes

Release date: to be filled in on tag day. Not yet tagged or released. 1.1.0 is a pilot-ready release in the sense decided on 2026-12-11 ([ADR 0005](adr/0005-pilot-release.md)); why the number changed is in [ADR 0007](adr/0007-version-1.1.0.md). The [1.0.0 notes](RELEASE-NOTES-1.0.md) describe what Trinium does and everything up to the build the first pilot server was made from. They still apply wherever these notes say nothing else.

## Status

As for 1.0.0: fit for a private pilot on one LAN server, and **not** approved for production. The platform acceptance gates 1 to 6 have not been run in full, and the pinned OpenBao 2.7.3 and token plugin v0.1.7 binaries carry published Go advisories (see "Known issues" in the [1.0.0 notes](RELEASE-NOTES-1.0.md#known-issues)).

Everything 1.1.0 adds has passed the local checks only. None of it has been run on a server or against GitHub in the form it has in this tree.

## What 1.1.0 adds to 1.0.0

- **Admin helper.** `scripts/admin-session.py` runs `bootstrap.py` or `grants.py` jobs, or loads the GitHub App key, with one temporary root token made from two recovery keys, then revokes the token and checks that it is refused. It is for a server with no standing administrator login. It needs the server-only admin listener (loopback, port 8210) that `deploy/openbao/server.hcl` now carries, because OpenBao refuses recovery-key root generation on a normal listener. See the [server guide](operators/SERVER.md).
- **`merge` API level.** A fifth level for `triniumctl exec`, with `contents=write`, `pull_requests=write` and `metadata=read`, meant only for repositories where GitHub enforces review on the default branch. See the [approver's guide](operators/APPROVALS.md).
- **Pull request tool.** `scripts/trinium-pr.py` opens a pull request, reports its approval and check state, and merges it, for machines without the GitHub CLI. It refuses a host other than github.com.
- **Standing-write agent block.** A [second paste-ready block](operators/AGENTS-SNIPPET-STANDING.md) for repositories with standing write and merge after the owner's approval.
- **Guide corrections** from the pilot build ([corrections page](operators/PILOT-BUILD-CORRECTIONS.md)) and from a review of the published tree.
- **Fixes from that review (2026-12-13).** The admin helper hands the root token only to `bootstrap.py` or `grants.py`, answers one hidden prompt only, revokes the token if its own check of it fails, and builds its TLS context without the key-log file that Python's default context honours. The pull request tool reads every page of reviews. `tests/all.py` also runs the Git context check and names steps that skipped part of their work.
- **TLS 1.3 only (hardening, 2026-12-14).** The client, the operator tools (`bootstrap.py`, `grants.py`, `admin-session.py`, `credential.py`, `notify.py`, `health.py`) and the backup job now refuse a connection to the Trinium server that is older than TLS 1.3, and the server template (`deploy/openbao/server.hcl`) sets `tls_min_version = "tls13"` on both listeners. Before, the minimum was TLS 1.2. A new test checks that the client sends nothing to a server that offers only TLS 1.2.
- **Fuzz tests (hardening, 2026-12-14).** `internal/client/fuzz_test.go` feeds random input to the parser for Git's credential request and to the checks on routes and server names, and asserts that anything accepted is plain text that cannot alter the Git configuration, policy or server path it is written into.

Apart from the TLS minimum, the client behaves as in 1.0.0. The rest of its Go code differs only in license headers, the module path and tests.

## Upgrading from 1.0.0

Client: nothing has to change, and profiles stay as they are. A 1.1.0 client needs TLS 1.3 from the server; OpenBao offers it by default, so a server built from the 1.0.0 package (minimum TLS 1.2) already works. If you do install the 1.1.0 package, it goes into its own `1.1.0` directory beside 1.0.0, as in the [client guide](operators/CLIENT.md): switch the trusted PATH, run `triniumctl doctor`, and keep the old directory until the new one is confirmed. If a machine uses `trinium-pr.py`, replace its copy with the one from the 1.1.0 deployment archive.

Server: from the verified 1.1.0 deployment archive,

- replace the copies of `scripts/grants.py`, `scripts/bootstrap.py` and, if you use it, `scripts/admin-session.py` that the operator runs. Compare each file's SHA-256 with the unpacked archive before and after copying. Permission sets, grants and machine roles already on the server are not changed by this;
- to use `scripts/admin-session.py` where no administrator login exists, add the second `listener` block (loopback only, port 8210) from `deploy/openbao/server.hcl` to the running configuration and restart the service; never bind it to a LAN address. The first use of the helper on a server is also its first test there: start with a job that changes nothing, such as `grants.py pending`;
- to offer `merge` on a route, first protect the default branch as the [approver's guide](operators/APPROVALS.md) describes, then define the level with `grants.py define`.
- optionally, change `tls_min_version` to `"tls13"` on both listeners in the running configuration and restart the service, so the server also refuses older connections. Do this only after every client and tool that talks to the server is at 1.1.0 or otherwise speaks TLS 1.3.

OpenBao stays at 2.7.3 and the plugin at v0.1.7. Before and after the change, run the checks in the [upkeep guide](operators/UPKEEP.md#before-any-change-run-the-checks) and `triniumctl doctor` on a client.

Packages are not signed for the pilot. Compare `sha256sum <file>` with the digest table in the [release checklist](RELEASE-CHECKLIST.md#trusted-copy-of-the-110-package-digests); do not rely on a `SHA256SUMS` file that came with the packages.

## Verified

- `tests/all.py` passed every step for the 1.1.0 build with the real plugin on 2026-12-14, including two identical builds of every package.
- What the [1.0.0 notes](RELEASE-NOTES-1.0.md#verified) list was verified with earlier builds: the labs, gates 8 and 10 against real GitHub, the plugin rebuild, and the pilot server built from the 1.0.0 packages.

## Not verified

- The admin helper, the `merge` level and the pull request tool, as they are in this tree, on a server or against GitHub.
- Whether an agent token can approve a pull request (OL-021 in the [open items](OPEN-LOOPS.md)).
- The gate 8 and gate 10 harnesses after their changes of 2026-12-13.
- The client vulnerability scan was not repeated for 1.1.0; it was clean on 2026-12-11.
- Everything in "Not verified" in the [1.0.0 notes](RELEASE-NOTES-1.0.md#not-verified).
