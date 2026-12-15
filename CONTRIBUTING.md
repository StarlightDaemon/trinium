# Contributing to Trinium

Trinium is a small project in a private pilot. Issues and pull requests are welcome, but the maintainer may be slow to respond.

## Ground rules

- **No secrets, ever.** Never commit or paste a real token, private key, certificate, recovery key or environment-specific configuration, in source, examples, tests, issues or pull requests. Tests use synthetic values only.
- **Security problems go through [SECURITY.md](SECURITY.md)**, not a public issue.
- **Keep the dependency set small.** The client has one Go module dependency and the tools use only the Python standard library. A new dependency needs a reason, a license check and an entry in the [dependency and license inventory](docs/security/DEPENDENCIES.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- **Do not copy code in.** If you adapt something from another project, say so in the pull request and keep its license notice.

## Before you open a pull request

Build with the pinned Go version (see the [README](README.md#build-and-verify)) and run every local check:

```sh
python3 -I tests/all.py --bao /absolute/path/to/verified/bao --out /some/output/folder
```

That run includes the fuzz tests' fixed examples. To search for new failing input, run one fuzz test at a time for as long as you like:

```sh
go test -run '^$' -fuzz '^FuzzParse$' -fuzztime 60s ./internal/client
```

The others are `FuzzRouteValid` and `FuzzAuthority`.

It runs module verification, formatting, vet for Linux, Windows and ARM64, the race tests, the Git context check, ShellCheck, a syntax check of the Python tools, the tool tests, two builds compared byte for byte, and the isolated labs (the lab with the real token plugin runs only with `--plugin`, and ShellCheck is skipped when it is not installed). Nothing in it contacts GitHub or a live server. The `gate8.py` and `gate10.py` harnesses do talk to GitHub and need a disposable test App; do not run them against a repository you care about.

## Where things go

- Durable design decisions: a new record in [`docs/adr/`](docs/adr).
- What has and has not been tested: [`docs/CURRENT_STATE.md`](docs/CURRENT_STATE.md).
- Outstanding work: [`docs/OPEN-LOOPS.md`](docs/OPEN-LOOPS.md).
- Operator-facing behaviour: the matching guide in [`docs/operators/`](docs/operators).

## License of contributions

Contributions are accepted under the Mozilla Public License 2.0, the license of the project. New Go, Python and shell source files start with the MPL notice used by the existing files.
