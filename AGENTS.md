# Notes for coding agents

You are probably here because a person asked you to install, use or change Trinium. This file tells you what Trinium is, what you may do on your own, and where a human must act. Read it before running anything.

## What this is

Trinium hands Git a short-lived, repository-specific credential from an [OpenBao](https://openbao.org/) server each time Git asks. Nothing long-lived is stored on the client. It is pilot-grade software: read the Status section of the [README](README.md) to your person before they rely on it, including the accepted advisories in the pinned server and plugin versions.

## The rules that matter most

1. **You never handle a secret.** Do not ask for, read, print, copy, log or store a token, private key, passphrase, recovery key, seal key or GitHub App key. Do not ask your person to paste one into the conversation. Steps that touch a secret are the human operator's, even when they run on a machine you can reach. The guides mark those steps.
2. **You cannot approve your own access.** Access windows are approved by the operator with `scripts/grants.py`. Give them the approve command exactly as printed and wait. Never look for another way in: no other credential, remote, SSH key or token.
3. **Do not weaken a control to make something work.** That covers the OpenBao policies in `deploy/openbao/`, the firewall template, branch protection, the digest checks in `scripts/verify-server.sh` and `scripts/verify-plugin.sh`, and the client's refusals. A refusal is a result to report, with the exact message.
4. **Every example value is a placeholder.** `client-host`, `trinium.home.arpa`, `192.0.2.x`, `<test-repo>`, `example/project` and the names in the pilot documents stand for your person's own values. Ask for the real ones; do not deploy the examples.
5. **Never commit a real credential or environment-specific configuration** to this repository or to any repository you configure with it. Tests use synthetic values only.

## If you were asked to set it up

Read in this order, and tell your person which steps are theirs before you start:

1. [README](README.md) for what it is and what has and has not been tested.
2. [Client guide](docs/operators/CLIENT.md) for a machine that needs Git access.
3. [Server guide](docs/operators/SERVER.md) for the OpenBao server, then [upkeep](docs/operators/UPKEEP.md) and [recovery](docs/operators/RECOVERY.md).
4. [Approver's guide](docs/operators/APPROVALS.md) for permission sets and access windows.
5. The pilot documents ([plan](docs/operators/PILOT-VM.md), [corrections](docs/operators/PILOT-BUILD-CORRECTIONS.md), [runbook](docs/operators/PILOT-RUNBOOK.md)) as one worked example of a complete installation. Read the corrections before following the plan.

Build the packages yourself and compare two builds, or check the digests your person gives you; the packages are not signed. Verify the OpenBao download and the token plugin by digest before using either. Creating a GitHub App, installing it on a repository, protecting a branch and loading the App key are your person's steps.

## If you are an agent on a machine that already uses Trinium

Your project's own `AGENTS.md` should carry one of the paste-ready blocks: [request a write window](docs/operators/AGENTS-SNIPPET.md), or [standing write with merge after the owner's approval](docs/operators/AGENTS-SNIPPET-STANDING.md). In short:

- Fetching works without asking. `triniumctl access` shows what is granted; `triniumctl doctor` checks the setup.
- `triniumctl request --wait <route> <level> <duration> <reason>` files one request and waits. Do not file a second while one is pending.
- `triniumctl exec <route> <level> -- <command>` runs one command with a short-lived API token and revokes it afterwards. Never run a shell, `env` or `printenv` under it, and never run `git credential fill`: any of these can print a token.
- Do not edit the Trinium profile, the managed Git configuration or any credential helper setting.

## If you were asked to change the code

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and the [current state](docs/CURRENT_STATE.md) first. Design decisions go in [docs/adr/](docs/adr/), open work in [docs/OPEN-LOOPS.md](docs/OPEN-LOOPS.md).
- Use the pinned Go version; the build refuses any other. Do not add a dependency without a reason, a license check and an entry in the [dependency inventory](docs/security/DEPENDENCIES.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- `python3 -I tests/all.py --bao <verified openbao binary>` runs every local check. It uses loopback sockets and temporary folders only and is safe to run.
- `tests/gate8.py` and `tests/gate10.py` are different: they talk to real GitHub and write to a repository. Run them only when your person asks, against a disposable test repository and a disposable test App.
- Say exactly what you ran and what you did not. This project's records separate "tested in the lab", "tested against GitHub" and "not tested", and a change should keep that honest.

## If something looks wrong

Stop and tell your person. If it looks like a vulnerability, point them to [SECURITY.md](SECURITY.md) and do not open a public issue with the details.
