# Security policy

## Status

Trinium 1.1.0 is a pilot release. Production use is on hold until the platform acceptance gates pass; see the [release checklist](docs/RELEASE-CHECKLIST.md) and [ADR 0005](docs/adr/0005-pilot-release.md).

## Supported versions

Only the current version (1.1.0, the `main` branch) receives fixes; nothing is tagged or released yet. Version 1.0.0 was never released and is replaced by 1.1.0. Earlier versions (0.x) were development versions and are not supported.

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting: on this repository's **Security** tab, choose **Report a vulnerability**. Do not open a public issue or pull request for it. Include the version, what you did, what happened and what you expected. Never include a real token, private key or other credential in a report; describe it instead.

## Scope

In scope: the Git credential helper, `triniumctl`, the operator scripts in `scripts/`, the installers in `packaging/` and the server templates in `deploy/`.

Out of scope here, report upstream instead: OpenBao itself, the `openbao-plugin-secrets-github` plugin, Git, the Go toolchain and GitHub. Known advisories in the pinned OpenBao 2.7.3 and plugin v0.1.7 builds are recorded in [OL-007](docs/security/OL-007.md#recheck-2026-12-11) and the [dependency inventory](docs/security/DEPENDENCIES.md), and their risk is accepted for the private pilot.

## Design limits that are not vulnerabilities

The [security assessment](docs/security/THREAT-MODEL.md#residual-risks) lists the accepted residual risks, and the [design](docs/DESIGN.md) states the limits of each mechanism, for example that another process of the same OS account can read a token from the environment of a command run under `triniumctl exec`, and that a forced kill of `triniumctl` leaves the token usable until its session ends.
