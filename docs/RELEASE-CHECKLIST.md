# Release checklist toward Trinium 1.0

Started 2026-12-11 from Trinium 0.4.0 plus later tests and tools. This list says what is done, what is decided and what is still open. The open ones are also tracked as OL-019 in the [open items](OPEN-LOOPS.md). On 2026-12-14 the version became 1.1.0 ([ADR 0007](adr/0007-version-1.1.0.md)): "1.0" below means the pilot-ready release the checklist was written for, and the first tag will be `v1.1.0`.

The public repository starts from a single commit made on 2026-12-13; development before that was private. Nothing is tagged or released, no CI runs, and the packages are not signed.

Item IDs: **R** is release work, **D** is a decision, **P** is a precondition for a pilot, **B** is blocked on an upstream project.

## 0. The first decision: what "1.0" promises

The specification says Trinium must not be presented as production-ready until the platform gates pass, and production is on hold under OL-006, OL-007 and OL-008. A 1.0 tag therefore needed one of these meanings:

| Option | What 1.0 would mean | What it waits for |
| --- | --- | --- |
| A. Pilot-ready 1.0 | Feature-complete, lab- and GitHub-tested, fit for a private pilot; production still held, said plainly in the release notes | Section 2 items needed for the pilot |
| B. Production 1.0 | Fit for unattended production use | Everything in section 2, including gates 1 to 6 and a fixed or accepted OpenBao and plugin |
| C. Tag 1.0 for the feature set only | The version number marks the interface as stable; release notes say what is untested | Only the publication decisions (D8, D9) |

**Decided on 2026-12-11: option A, pilot-ready** (D1). Recorded in [ADR 0005](adr/0005-pilot-release.md) with the other decisions of that day. Gates 1 to 6 assume a TPM-backed VM and Windows hosts, so option B would have waited on hardware decisions first. Option C would have put a 1.0 label on software whose server dependency has open advisories. Since 2026-12-12 the pilot server is a VM with a virtual TPM ([ADR 0006](adr/0006-pilot-host-proxmox-vm.md)), so gates 1 and 2 apply to the pilot as [PILOT-VM.md](operators/PILOT-VM.md) section 6 describes.

## 1. Done

| Item | How it was checked |
| --- | --- |
| Core client, helper, enrollment, registrar, backup and restore (0.1) | Lab against real OpenBao 2.7.3 and real Git; isolated restore; two-generation seal rotation ([current state](CURRENT_STATE.md)) |
| Short-lived GitHub App tokens, standing access, approval windows (0.2) | Lab gate 7 with the real plugin; gate 8 against real GitHub on 2026-12-10 |
| Usability batch: minute windows, `wait`, `doctor`, split routes, bootstrap, ARM64 packages (0.3) | Lab; independent review; split routes not yet against GitHub (D4) |
| API access through `triniumctl exec`, request notifier (0.4) | Lab; gate 10 against real GitHub on 2026-12-11, every testable condition passed |
| Plugin provenance (gate 9) | Bit-identical rebuild of v0.1.7; fork diff read by an AI agent (Claude) only; human sign-off open (D11) |
| Go 1.27.5 build (OL-017) | Clean client scans on 2026-12-10 and again on 2026-12-11 |
| Branch protection guidance proven (OL-018) | Gate 10: unreviewed merge 405, direct push declined |
| One-command local checks (`tests/all.py`) | Passed in full on 2026-12-11; failure reporting exercised the same day (failing steps named, exit 1) |
| Grant history, upkeep guide, health check (OL-016, part) | Lab |
| Reproducible builds | Two builds identical in every `tests/all.py` run |
| License | MPL-2.0 in `LICENSE`, matching OpenBao |

## 2. Release work

### Done on 2026-12-11

| ID | Item | Result |
| --- | --- | --- |
| R1 | Split-route push check in the gate 10 harness (OL-015) | `gate10.py serve --split`, `check split-refuse`, `check split-push`; run sheet updated. Smoke-tested locally with placeholder names only; needs the real run (D4) |
| R2 | Health check against a sealed server (OL-016) | The lab seals its server at the end of the app suite and requires `FAIL server: sealed (HTTP 503)`; passed |
| R2b | Health check against an uninitialized server (OL-016) | The lab starts a fresh, never-initialized node after the sealed check and requires `FAIL server: not initialized (HTTP 501)`; passed |
| R3 | `tests/all.py` failure reporting | Run with a deliberately broken OpenBao: three lab steps reported FAIL, exit status 1 |
| R4 | Vulnerability rescan before release (OL-017 asks for it) | Client: none. OpenBao 2.7.3: ten (was one). Plugin v0.1.7: seven. Recorded in [OL-007](security/OL-007.md#recheck-2026-12-11) and [dependencies](security/DEPENDENCIES.md) |
| R5 | OL-007 recheck of OpenBao releases | No 2.7.x newer than 2.7.3 on 2026-12-11 |
| R7 | Release notes | [RELEASE-NOTES-1.0.md](RELEASE-NOTES-1.0.md). Since 2026-12-14 the current notes are [RELEASE-NOTES-1.1.md](RELEASE-NOTES-1.1.md) (R23), finished apart from the date (set on tag day) |
| R9 | Version 1.0.0 | `scripts/build.py`, both installers, README, client and server guides, dependency inventory. Rebuilt; `tests/all.py` passed every step and the client scan is clean (see [current state](CURRENT_STATE.md)). Fixed on the way: `tests/all.py` now ignores archives of other versions in `dist/` |
| R10 | Go module path | `github.com/StarlightDaemon/trinium`, set before publication |
| R14 | `SECURITY.md` | Added. Since 2026-12-13 it covers GitHub private vulnerability reporting, supported version, scope and accepted advisories |
| R16 | Quota counted per machine | New lab check: with the limit used up from 127.0.0.1, 127.0.0.2 is not limited and 127.0.0.1 still is. The server guide states 6 per minute per machine and the shared-address caveat |
| R17 | Decisions recorded | [ADR 0005](adr/0005-pilot-release.md); OL-010 and OL-011 closed in the [open items](OPEN-LOOPS.md) |
| R18 | Queue-size check (from the security review) | The notifier (`scripts/notify.py`) warns once when a role's queue reaches `queue_warn` (default 50) and at most once a day while it stays there, using its existing read-only list permission, so no new credential was needed. Older state files still load. Notifier lab: new check passed. Not seen against a real ntfy server. The health check is unchanged and still holds no credential |

### Done on 2026-12-12

| ID | Item | Result |
| --- | --- | --- |
| R19 | VM tooling | `scripts/provision.py` (`preflight` checks UEFI, Secure Boot, TPM, swap, systemd, clock and OpenBao; `install` lays out the server from the deployment package, is idempotent, never writes a credential and refuses to overwrite a changed file); the host firewall `deploy/openbao/nftables.example.conf` with `scripts/github-egress.py` and the `trinium-egress` timer, which load GitHub's API ranges; Proxmox commands in [PILOT-VM.md](operators/PILOT-VM.md) appendix A. Local tests `tests/provision_test.py` and `tests/egress_test.py` passed inside `tests/all.py`. Reviewed by a fresh AI agent; its findings are fixed (see the [review record](release/SECURITY-REVIEW-2026-12-11.md)) |
| R20 | Snapshot retention and off-host copy | `backup.sh` keeps the newest 14 snapshots (it kept every one before, which would have filled the disk) and makes them readable by the `trinium-snapshots` group; `provision.py --pull-key` creates the `trinium-pull` account, whose key may only stream the snapshots; `scripts/snapshot-pull.py` with the `trinium-snapshot-pull` units copies them to another host, keeping 14 daily and 8 weekly copies. Tested locally by `tests/backup_test.py` and the packaged lab; the restricted key was tested under a real OpenSSH server on loopback (`tests/pull_sshd_test.py`). After a fresh review the pull no longer trusts the server: it accepts only valid snapshot archives, newer than what it holds and not future-dated, at most 3 per run, with a download cap; the key file is root-owned ([review record](release/SECURITY-REVIEW-2026-12-11.md)) |
| R21 | Runbook and dry runs | [PILOT-RUNBOOK.md](operators/PILOT-RUNBOOK.md): key custody, first-boot checks, daily care and the recovery cases. Dry runs against fixtures: `provision.py install --dry-run`; the firewall loader's apply path with a stand-in `nft`; `backup.sh` with a server error, a non-snapshot answer, a missing SHA256SUMS and an http address; and `tests/pilot_flow_test.py`, which chains the installed files end to end. The dry run found that nothing wrote `/etc/trinium/backup.conf`, so a first backup would have failed: `provision.py` now writes it, and the plan now installs the CA as `/etc/trinium/ca.pem` for `backup.sh`. Not rehearsed: any recovery section on a real VM |
| R22 | Guided build sheet | [PILOT-BUILD-RUN.md](operators/PILOT-BUILD-RUN.md): eight steps, each with what the operator does and what is checked. The Debian installer image was verified against a checksum list signed by the Debian CD key (fingerprint checked against debian.org) |

### Done on 2026-12-14

| ID | Item | Result |
| --- | --- | --- |
| R23 | Version 1.1.0 (OL-021) | The packages built from this tree no longer matched the 1.0.0 packages installed for the pilot, so the number changed ([ADR 0007](adr/0007-version-1.1.0.md)): `scripts/build.py`, both installers, README, `SECURITY.md`, the client, server and pilot guides, the standing-write snippet and the dependency inventory; new [release notes](RELEASE-NOTES-1.1.md). No program code changed. Rebuilt; `tests/all.py` passed every step with the real plugin (see [current state](CURRENT_STATE.md)). The client vulnerability scan was not repeated |

### Trusted copy of the 1.1.0 package digests

SHA-256 digests of the 1.1.0 packages built from this tree (two identical builds). No package has been published, so the table is for packages built from this commit: a change to any packaged file, which includes the operator guides and `deploy/openbao`, changes the digests.

```
e3a672ecff58dd1bb0dc45130f53fc3cf37a8a489a373c45f4d0a5165daa4faf  trinium-1.1.0-linux-amd64.tar.gz
47b0e6ba5ee8180840d797e7e23de1b8de0141177bf0b3dd2812086069027228  trinium-1.1.0-linux-arm64.tar.gz
cb4bbce7ab63de059c75026a1cdb4ebb27b6a69c98c20629e2ad0069b4177619  trinium-1.1.0-openbao-deployment.tar.gz
abb04ef1c5e2ed0118c7b29750ed5b2fc0d1cacab06abe31e1ed17c726de51c3  trinium-1.1.0-windows-amd64.zip
```

### Release work still open

| ID | Item | Needed for | Waits for |
| --- | --- | --- | --- |
| R8 | Health check against a standby server | pilot, optional | Nothing, but it needs a second lab node; the answer is mapped by the same table as the sealed and uninitialized cases, which passed |
| R13 | CI workflow | public release | Drafted as [release/ci-proposal.yml](release/ci-proposal.yml), inactive, never run (D8) |
| R15 | Before production: check OpenBao and the plugin again; for a fixed release verify signatures, rescan, rerun all labs and gate 9 for the plugin | B | Upstream (B1, B2); not needed for the pilot (D2) |

### Decisions

| ID | Item | Status |
| --- | --- | --- |
| D1 | Meaning of 1.0 | **Decided 2026-12-11:** option A, pilot-ready |
| D2 | OpenBao 2.7.3 and plugin v0.1.7 advisories (OL-007, OL-008) | **Decided 2026-12-11:** risk accepted for the private pilot; check again before production |
| D3 | Quota numbers (OL-011) | **Decided 2026-12-11:** 6 requests per minute per machine |
| D4 | Split-route push check against GitHub (OL-015) | **Open.** Needs a test App and a disposable repository; the harness is ready (R1). The same run can cover the 15-minute default session and an outage against real GitHub (OL-009) |
| D5 | Batch tokens (OL-010) | **Decided 2026-12-11:** keep service tokens |
| D8 | CI | **Open.** There is no CI. On 2026-12-11 it was decided to leave it off for the private pilot and to decide again before any public release; that second decision has not been made. A draft exists (R13) |
| D9 | Package signing and publication | **Open.** The packages are not signed; there are SHA-256 digests only. On 2026-12-11 it was decided not to sign for the private pilot and to decide again before any public release; that second decision has not been made. Nothing is released |
| D10 | Pilot host | **Decided 2026-12-12:** a dedicated VM with a virtual TPM ([ADR 0006](adr/0006-pilot-host-proxmox-vm.md)). Plan: [PILOT-VM.md](operators/PILOT-VM.md) |
| D11 | Human sign-off on the gate 9 plugin review (OL-008) | **Open.** The review so far is by an AI agent only |
| D12 | Notifier (OL-012, OL-014) | **Open, optional for the pilot:** whether to run a real ntfy server |
| D13 | Platform gates 1 to 6 (OL-006) | **Open, needed for production only:** which gates apply beyond the pilot set (PILOT-VM.md section 6), and targets for them |
| D14 | The first tag: `v1.1.0` since 2026-12-14, before that `v1.0.0`, which will not be made | **Open** |

### What the 1.0 tag still waits for

Under option A the tag, now `v1.1.0`, waits only for the decision to tag (D14). The source was published on 2026-12-13 with no tag, no release and no packages. D8 (CI) and D9 (signing and publishing packages) were to be decided again before any public release; they are still open and need a decision before packages are published. The other open parts of OL-019 (the split-route run, the plugin review sign-off, the pilot recovery drill) do not hold the tag.

### Preconditions for a pilot

The [pilot decision](operators/ACCEPTANCE.md#pilot-decision) in the acceptance guide sets these. They are about running a pilot, not about the release.

| ID | Precondition |
| --- | --- |
| P1 | A pilot VM as in [PILOT-VM.md](operators/PILOT-VM.md) section 1, with the host firewall, CA enrollment of the pilot machine, and one named repository |
| P2 | A low-privilege pilot GitHub App installed on that one repository, with outbound HTTPS from the server limited to `api.github.com` |
| P3 | Named holders of the provisioner, approver and revoker duties, and named recovery custodians |
| P4 | The gates that apply to the VM (PILOT-VM.md section 6: gate 1, gate 2 with a PCR 7 change and recovery, a reduced gate 4 rebuild, and the check that no Proxmox backup holds the VM), measurable backup age and restore time, working health and audit alerts, protected client storage and a tested rollback |
| P5 | The request quota (6 per minute) applied on the server, and the client-refusal checks repeated on the pilot server |
| P6 | Gate 9 human sign-off (D11): the acceptance guide requires it for production, not for the pilot; recommended before the pilot |

A pilot server was built on 2026-12-12 and 2026-12-13 on a VM with a virtual TPM (the worked example for Proxmox is in [PILOT-VM.md](operators/PILOT-VM.md)). It unsealed by its TPM after a restart and a hard power-off and refused to start with Secure Boot off or the seal credential missing. The reduced recovery drill (gate 4) is still open.

### Blocked on others

| ID | Item |
| --- | --- |
| B1 | A signed OpenBao 2.7.x release built with Go 1.27.5 and fixed dependencies. None on 2026-12-11. |
| B2 | Plugin fork stable 0.1.8 (v0.1.8-rc.1 appeared 2026-12-11). Adopting it means repeating gate 9. |

## 3. Tag-day order

1. The version is 1.1.0 (R23). Rebuild twice, run `python3 -I tests/all.py --bao <verified bao> --plugin <verified plugin>` and keep its output.
2. Rescan the client and the server and plugin binaries with govulncheck. A finding beyond those accepted under D2 on 2026-12-11 needs a new decision.
3. Finalize the release notes, including the "not verified" list.
4. Create the `v1.1.0` tag (D14) and publish packages and digests (D9).
