# ADR 0001 — Initial scope and architecture

Accepted for scaffolding on 2026-12-03.

## Context

Trinium will provide machine credential and authentication infrastructure.
Git credential access is the initial product scope.

## Decision

Use OpenBao as the central secrets backend on a dedicated Linux VM.
Target Windows and Linux clients through the standard Git credential
helper interface. The intended authentication subject is a machine or
an OS account, with credential access scoped to individual repositories.
Prefer Go and use open-source dependencies.

The proposed executables are `git-credential-trinium` and
`triniumctl`. Keep future machine-secret use cases possible. A
`trinium-agent` remains an option if justified by a later design.

## Follow-up

The comprehensive development specification will establish the
authentication mechanism, credential lifecycle and repository access
rules, administrative behavior, and deployment and packaging details.
