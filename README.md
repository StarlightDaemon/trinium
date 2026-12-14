# Trinium

Short-lived, repository-scoped Git credentials from [OpenBao](https://openbao.org/), issued on demand.

Trinium gives Git on a machine or OS account a repository-specific HTTPS credential from OpenBao each time Git asks for one. For GitHub it returns a short-lived GitHub App token limited to one repository and one permission level, under standing access or a time window the operator approved. For other providers it returns a stored personal access token. Nothing is cached on the client.

It is built for a small fleet of machines and coding agents that need to push to a handful of repositories without a long-lived token sitting on any of them.

## Status

Version 1.1.0 is ready for a private pilot. **Production use is on hold** until the platform acceptance gates pass.

- Tested: the isolated Linux lab, including the lab with the real token plugin (gate 7); two gated runs against real GitHub with disposable test Apps and repositories (gates 8 and 10); a rebuild of the token plugin from source that reproduced the published binary (gate 9); and one pilot server on a VM with a virtual TPM.
- Not tested: Windows at run time (the Windows client is compile-checked only), ARM hardware, and a full recovery drill on a fresh server. The platform acceptance gates 1 to 6 have not been run in full; the pilot server showed part of gates 1 and 2 only.
- The pinned OpenBao 2.7.3 and token plugin v0.1.7 builds carry published Go advisories whose risk was accepted for the pilot only ([OL-007](docs/security/OL-007.md), [dependency inventory](docs/security/DEPENDENCIES.md)).
- There is no CI yet, and packages are unsigned (SHA-256 digests only).

[Current state](docs/CURRENT_STATE.md) says exactly what has run and what has not. The [release notes](docs/RELEASE-NOTES-1.1.md) and [release checklist](docs/RELEASE-CHECKLIST.md) list what is still open.

## How it works

- **`git-credential-trinium`** is a Git credential helper. Git calls it for each HTTPS request to a managed repository. It logs in to OpenBao with the machine's TLS client certificate and returns the credential for exactly that repository, or refuses.
- **`triniumctl`** enrolls a machine, checks its setup (`doctor`), files and waits for access requests (`request`, `wait`), and runs a command with a short-lived API token in its environment (`exec`).
- **The server** is an unmodified OpenBao with a third-party GitHub App token plugin. Trinium supplies its configuration, policies, bootstrap and operator tools: the operator defines permission sets, approves time-boxed access windows and revokes them with `scripts/grants.py`.

The [design](docs/DESIGN.md) explains each mechanism and its limits; the [security assessment](docs/security/THREAT-MODEL.md) lists the residual risks.

## Repository layout

| Path | Contents |
| --- | --- |
| [`cmd/`](cmd) | The two Go programs: `git-credential-trinium` and `triniumctl` |
| [`internal/client/`](internal/client) | Shared client code: configuration, identity protection, the OpenBao calls |
| [`scripts/`](scripts) | Build script and operator tools (Python, standard library only, plus two shell scripts that verify downloads): bootstrap, stored-token registration, grants, admin sessions, notifier, health check, provisioning, firewall egress list, snapshot pull, and a pull request tool for agents |
| [`deploy/openbao/`](deploy/openbao) | Server configuration, policy examples, systemd units, firewall and backup templates |
| [`packaging/`](packaging) | Per-user installers for Linux and Windows |
| [`tests/`](tests) | Isolated labs, unit-style tests and the real-GitHub gate harnesses |
| [`docs/`](docs) | Design, decision records, operator guides, security documents and project records |

## Build and verify

You need Go 1.27.5 (the build refuses any other version), a C compiler for the race tests, Python 3.13, and for the labs Linux with OpenSSL, Git, curl, tar, gzip and a verified OpenBao 2.7.3 binary. From the repository root:

```sh
go mod download
go mod verify
python3 scripts/build.py
(cd dist && sha256sum -c SHA256SUMS)
go test -buildvcs=false -race ./...
go vet -buildvcs=false ./...
sh tests/git-context.sh
python3 tests/lab.py --bao /absolute/path/to/verified/bao
```

`scripts/build.py` writes reproducible packages to `dist/` (not tracked). The last command runs both lab suites; `--suite pat` or `--suite app` selects one, and `--plugin <path>` replaces the stand-in token mount with the digest-verified plugin. The lab needs loopback sockets and a writable private tmpfs under `/dev/shm`. It launches disposable processes on random loopback ports and contacts nothing else. Its static seal uses a synthetic key in a memory-only file descriptor to test the OpenBao interface.

To run every local check in one go, including two builds compared byte for byte:

```sh
python3 -I tests/all.py --bao /absolute/path/to/verified/bao --plugin /absolute/path/to/plugin --out /some/output/folder
```

ShellCheck, `nft` and an OpenSSH server are optional: the checks that use them are skipped when they are missing, and the summary names every step that skipped something.

Verify the OpenBao download with `scripts/verify-server.sh` and the plugin with `scripts/verify-plugin.sh` before using either.

## Documentation

| Topic | Where |
| --- | --- |
| Installing and using the client | [client guide](docs/operators/CLIENT.md) |
| Installing and running the server | [server guide](docs/operators/SERVER.md), [upkeep](docs/operators/UPKEEP.md), [recovery](docs/operators/RECOVERY.md) |
| Approving and ending access | [approver's guide](docs/operators/APPROVALS.md) |
| Instructions to paste into a project for its coding agents | [agent snippet](docs/operators/AGENTS-SNIPPET.md), [variant for standing write with merge after approval](docs/operators/AGENTS-SNIPPET-STANDING.md) |
| A worked example deployment on a Proxmox VM with a virtual TPM | [pilot plan](docs/operators/PILOT-VM.md), [build run sheet](docs/operators/PILOT-BUILD-RUN.md), [corrections from the first build](docs/operators/PILOT-BUILD-CORRECTIONS.md) (read these first), [pilot runbook](docs/operators/PILOT-RUNBOOK.md) |
| All operator guides | [operator index](docs/operators/README.md) |
| If you are a coding agent asked to install, use or change Trinium | [AGENTS.md](AGENTS.md) |
| Design and decisions | [design](docs/DESIGN.md), [decision records](docs/adr), [development specification](docs/DEVELOPMENT-SPEC.txt) |
| Security | [security policy](SECURITY.md), [security assessment](docs/security/THREAT-MODEL.md), [dependency and license inventory](docs/security/DEPENDENCIES.md) |
| Project records | [current state](docs/CURRENT_STATE.md), [open items](docs/OPEN-LOOPS.md), [release checklist](docs/RELEASE-CHECKLIST.md), release notes for [1.1.0](docs/RELEASE-NOTES-1.1.md) and [1.0.0](docs/RELEASE-NOTES-1.0.md) |

Trinium was developed privately before publication, and the public history starts from a single commit. The records say plainly where a review was done by an AI agent only and what has not been tested.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); never put a real token, key or certificate in an issue, a pull request or a test.

## License

This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/. The full text is in [LICENSE](LICENSE).

Trinium contains no third-party source code. The built packages link the Go standard library and `golang.org/x/sys` and include their license texts; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
