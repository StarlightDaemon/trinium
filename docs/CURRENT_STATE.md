# Trinium current state

This page says what Trinium is today, what has been tested and how, and what has not been tested. Open work is in the [open items](OPEN-LOOPS.md) and the [release checklist](RELEASE-CHECKLIST.md).

## What this version is

Trinium 1.1.0 is a pilot-ready release ([ADR 0005](adr/0005-pilot-release.md), decided 2026-12-11; [ADR 0007](adr/0007-version-1.1.0.md) explains the number). **Production use is on hold** until the platform acceptance gates 1 to 6 pass and the advisories in the pinned server and plugin builds are resolved or decided again.

The public repository starts from a single commit made on 2026-12-13; development before that was private. Nothing is tagged or released, no CI runs, and the packages are not signed.

Of the ten [acceptance gates](operators/ACCEPTANCE.md), gate 7 (the plugin in the lab), gates 8 and 10 (against real GitHub) and gate 9 (plugin provenance) have passed. Gates 1 to 6 (the platform gates) have not been run in full and none is recorded as passed; the pilot server showed part of gates 1 and 2 (see "Pilot server" below).

## What is implemented

| Version | Date | What it added |
| --- | --- | --- |
| 0.1 | 2026-12-03 | The Git credential helper; `triniumctl` for enrollment and profiles; per-account credential protection (DPAPI on Windows, systemd credentials on Linux); repository-specific policies and Git configuration; a registrar for stored tokens with expiry reporting; an OpenBao server template with private TLS, Raft storage, declarative audit and a static seal; snapshot backup with its own read-only identity; per-user installers and operator guides. [ADR 0003](adr/0003-client-and-deployment.md) |
| 0.2 | 2026-12-09 | Routes of type `app`: a short-lived GitHub App token minted for each Git operation, for one repository and one permission level. Standing access, access requests (`triniumctl request`, `triniumctl access`) and time-boxed approval with `scripts/grants.py`. Stored-token routes behave as in 0.1. [Design](DESIGN.md) · [ADR 0004](adr/0004-app-tokens-and-grants.md) |
| 0.3 | 2026-12-10 | Windows of 5 minutes to 24 hours; `triniumctl wait` and `request --wait`; `triniumctl doctor`; split routes; one-step `grants.py define`; `scripts/bootstrap.py`; Linux ARM64 packages; an [instruction snippet](operators/AGENTS-SNIPPET.md) for coding agents. None of it changes what the server enforces. |
| 0.4 | 2026-12-10 | `api` levels and `triniumctl exec`, which runs one command with a token for one API level and ends the session when the command stops; the read-only request notifier `scripts/notify.py`. Added on 2026-12-11 without a version change: `grants.py history`, the credential-free health check `scripts/health.py`, the one-command check `tests/all.py`, and a plain message when the request limit is reached. |
| 1.0.0 | 2026-12-11 | The version number, `SECURITY.md`, and a queue warning in the notifier (`queue_warn`). The client code is unchanged since 0.4.0 apart from the request-limit message. Added on 2026-12-12 for a server on a VM: `scripts/provision.py`, a host firewall with `scripts/github-egress.py`, snapshot pruning in `backup.sh`, `scripts/snapshot-pull.py`, the [pilot plan](operators/PILOT-VM.md), [build run sheet](operators/PILOT-BUILD-RUN.md) and [runbook](operators/PILOT-RUNBOOK.md). The pilot server was built from this version. |
| 1.1.0 | 2026-12-14 | The number for what was added on 2026-12-13 after the pilot build: the admin helper `scripts/admin-session.py` with a server-only admin listener in `deploy/openbao/server.hcl`, the `merge` API level in `grants.py`, the pull request tool `scripts/trinium-pr.py`, a [second agent snippet](operators/AGENTS-SNIPPET-STANDING.md) for standing write with merge after approval, [guide corrections](operators/PILOT-BUILD-CORRECTIONS.md), and the fixes from the review after publication (see "How the review was done"). The client behaves as in 1.0.0. [ADR 0007](adr/0007-version-1.1.0.md) |

Everything 1.1.0 adds has been tested locally only. 1.0.0 was never tagged or released; packages of the two versions differ, which is why the number changed.

## What has been tested, and how

**Local checks.** `python3 -I tests/all.py` runs module verification, formatting, vet for Linux, Windows and ARM64, the Go tests with the race detector, the Git context check, ShellCheck, the tool tests, two builds compared byte for byte, and the labs. It passed every step for the 1.0.0 build with the real plugin on 2026-12-11, when its failure reporting was also exercised with a deliberately broken OpenBao binary; again on 2026-12-13 on the published tree and on the tree with the review fixes described below; and for the 1.1.0 build on 2026-12-14. The digest table in the [release checklist](RELEASE-CHECKLIST.md#trusted-copy-of-the-110-package-digests) is from two identical builds of 1.1.0. The client vulnerability scan (govulncheck, Linux and Windows) found nothing on 2026-12-11 and was not repeated for 1.1.0.

**Isolated lab.** The labs run on loopback against a real, non-development OpenBao 2.7.3 node, real Git and a fixture HTTPS Git server, with the packaged client and the extracted deployment bundle. All identities, records and keys are synthetic, and the seal key is a synthetic key in a memory-only file descriptor. The labs cover:

- stored-token routes: certificate and AppRole reads, renewal, expiry, role withdrawal, revocation of existing sessions, wrong account, host or path, malformed input, refused redirects, invalid TLS trust, outages, an unavailable seal and an unavailable audit destination;
- backup and restore into a fresh isolated node, and rotation between two seal generations;
- app routes with a stand-in for the token plugin: certificate login, standing read, create-only requests, approval, refusal of malformed or ineligible requests, window expiry enforced by OpenBao, early revocation, and no token in the audit log or client files;
- `triniumctl exec`: the environment given to the command, exit status, refusal without a grant, and the session ended on INT, TERM, HUP and QUIT;
- the request limit (counted per client address), a provider outage against the stand-in, a sealed and a never-initialized server as seen by the health check, bootstrap and machine onboarding, and the notifier against a loopback stand-in for ntfy.

Tested locally on 2026-12-12 against fixtures and stand-ins: `provision.py` (including a dry-run install), the firewall range loader, `backup.sh` failure cases, the snapshot pull's restricted key under a real unprivileged OpenSSH server on loopback, and an end-to-end chain of the installed files.

**Gate 7, the plugin in the lab (2026-12-10).** The digest-checked plugin v0.1.7 ran inside OpenBao 2.7.3 against a loopback stand-in for the GitHub API. It showed catalog registration by SHA-256, `grants.py define` against the plugin's own paths, a mint that named exactly one repository and a permission list, upstream revocation when a session expired, and `revoke --now` refused without the revoker policy. The stand-in does not verify the App's signature or enforce scope.

**Gate 8, real GitHub (2026-12-10).** A test GitHub App (Contents read and write, Metadata read, no webhook) was installed on one disposable private repository. An isolated OpenBao 2.7.3 node on loopback ran the pinned plugin against the real GitHub API. Passed: read cannot push (HTTP 403 from GitHub); an approved window allows a push; the window end refuses a push with no operator action; a minted token is accepted by GitHub until its 120-second session ends and rejected after; `revoke --now` makes GitHub reject a live token within seconds; the push is attributed to the App. No token or key text was found in the audit log, server log or client files. Later changes to the gate 8 harness were not rerun against GitHub.

**Gate 9, plugin provenance (2026-12-10).** The plugin binary was rebuilt from the tagged commit `cfef0ec8b69c6ff2a819684e48fd54350d71b5d5` with Go 1.27.4 and the release workflow's flags; its SHA-256 equals the pinned digest. The fork's 13 changed non-test Go files against upstream were read and no unexplained change was found. Reviewed by an AI agent (Claude) only. A human sign-off, a review of the plugin's dependencies and the optional attestation check are open (OL-008).

**Gate 10, API access against real GitHub (2026-12-11).** Run against a public disposable repository and a test App, with GitHub CLI 2.107.0. `ci` reads checks; `pr` opens and comments on pull requests and is refused with no window; a `pr` token cannot merge, enable auto-merge or push; a `write` token cannot merge an unreviewed pull request or push to a protected `main`, and cannot push a workflow file; the token was rejected by GitHub 4 seconds after the command ended; `gh` ignores another login, token or `GH_REPO` in the caller's environment; `logs` reads a workflow log; no level could re-run a workflow or set a status; a second private repository answered 404; no token text was found in outputs, the audit log or client files. Changes made to the gate 10 harness on 2026-12-13 were not rerun against GitHub.

**Pilot server.** A pilot server was built on 2026-12-12 and 2026-12-13 on a VM with a virtual TPM (the worked example for Proxmox is in [PILOT-VM.md](operators/PILOT-VM.md)). It unsealed by its TPM after a restart and a hard power-off and refused to start with Secure Boot off or the seal credential missing. The reduced recovery drill (gate 4) is still open.

## What has not been tested

- Windows at run time. The Windows client is compile-checked only, and the Windows scripts were only parsed for syntax.
- ARM hardware. The ARM64 binaries have not been run, and the ARM64 plugin digest comes only from the publisher's checksum list.
- The platform gates 1 to 6 as written: TPM-protected unseal, unattended cold boot, VM-copy protection, independent disaster recovery, native Windows, and the agent harness gates (OL-006). The pilot server showed part of gates 1 and 2 only.
- A recovery drill on a fresh server, and any recovery section of the runbook on a real VM.
- Split-route pushes against real GitHub. The harness is ready and was smoke-tested locally with placeholder names only (OL-015).
- The 15-minute default session lifetime and a GitHub outage against real GitHub (OL-009).
- Refusal to read workflow runs at `ci`, `pr` and `write`, which a public test repository cannot show.
- Version 1.1.0 on a server: the admin helper, the `merge` level and the pull request tool as they are in this tree have passed the local checks only.
- Whether an agent token can approve a pull request (OL-021).
- A real ntfy server, https to it, and the notifier's systemd units (OL-014).
- The health check against a standby server; the plugin and OpenBao upgrade steps on a server (OL-016).
- `triniumctl` killed with SIGKILL, processes started by a command under `exec`, the real 10-minute time limit, and the `wait` timeout path.
- The plugin's build provenance attestation, and the plugin's own dependencies.
- Whether the ten advisories in the OpenBao 2.7.3 build can be reached in Trinium's configuration, apart from the original finding ([OL-007](security/OL-007.md)).

## Known limits

The [design](DESIGN.md) states the limits of each mechanism and the [security assessment](security/THREAT-MODEL.md) lists the residual risks. The main ones:

- An authorized process receives a usable token and can read it. Processes that share an OS account share that authority, and every tool under an enrolled account shares its rights.
- A forced kill of `triniumctl` leaves an `exec` token usable until its session expires.
- A token with `contents=write` can merge and push to the default branch unless branch protection prevents it. Trinium does not check that setting. GitHub does not enforce rulesets on private repositories of free personal accounts.
- Revocation at GitHub is best effort.
- The request limit is counted per client address, so machines behind one shared address share it. It is a rate, not a ceiling.
- The notifier cannot check that a requested repository is one the machine is eligible for, and a flood within one role can push a genuine request into the hourly summary.
- The health check reports only through the journal.
- OpenBao 2.7.3 refuses to create an audit device through the API, so the audit device is declared in `server.hcl`. OpenBao refuses recovery-key root generation on a normal listener, which is why the admin helper uses a separate server-only listener.

## Pinned versions and advisories

| Component | Version | Note |
| --- | --- | --- |
| Go | 1.27.5 | The build refuses any other version. |
| `golang.org/x/sys` | v0.50.0 | The only direct module dependency. |
| OpenBao | 2.7.3 | Ten published Go advisories in this build on 2026-12-11; no fixed 2.7.x release existed on that date. |
| `openbao-plugin-secrets-github` | v0.1.7 | Seven published Go advisories on 2026-12-11; a release candidate v0.1.8-rc.1 exists. |

It was decided on 2026-12-11 to accept the risk of the OpenBao and plugin advisories for the private pilot and to check again before production. Details are in [OL-007](security/OL-007.md#recheck-2026-12-11) and the [dependency inventory](security/DEPENDENCIES.md). The plugin is young and has a single maintainer; every upgrade is a new review, including a repeat of gate 9.

## How the review was done

- 0.2: a design review and a plugin source review found no critical or high issue; medium findings were folded into the design and the tool.
- 0.3: an independent review found no critical issue and one high issue (machine onboarding would have accepted a CA certificate as a machine's login), which is fixed and tested, as are the medium and low ones.
- 0.4: an independent review found no critical or high issue; its findings were fixed or recorded as documented limits.
- 1.0: the [release security review](release/SECURITY-REVIEW-2026-12-11.md) was written by the same AI agent that wrote the changes, so it is not independent. Fresh reviewers that had not written the changes then read the release changes (2026-12-11, no high finding), the snapshot pull (2026-12-12) and the VM tooling (2026-12-12, no high finding). Their findings were fixed or recorded as residual.
- After publication (2026-12-13): four fresh reviewers (AI agents) each read one part of the public tree in full, and each finding was checked against the code before anything was changed. Nothing secret or private was found, and there was no finding in the Go client beyond a leftover test line. Fixed in the operator tools: `admin-session.py` now runs only `bootstrap.py` or `grants.py`, answers one hidden prompt only with the root token, revokes the token if its own check of it fails, builds its TLS context without the key-log file that Python's default context honours, and shows `--help` without a server configuration; `trinium-pr.py` refuses to run for a host other than github.com and reads every page of reviews. The tests and harnesses got fixes too, `tests/all.py` now runs the Git context check and names steps that skipped part of their work, and out-of-date statements in the documents were corrected. `tests/all.py` passed every step afterwards. Not rerun: the gate 8 and gate 10 harnesses against GitHub, and the admin helper on a server.

A review called independent here is a read by a separate reviewer that had not written the change. Where the records name the reviewer, it is an AI agent (Claude). No human review or sign-off is recorded; the human sign-off on the gate 9 plugin review is open.
