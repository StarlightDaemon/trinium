# ADR 0004 — Short-lived GitHub App tokens and approved access windows

Accepted for local implementation on 2026-12-09. [ADR 0003](0003-client-and-deployment.md) records the 0.1 integration, which remains in force for PAT routes. The [design](../DESIGN.md) is the authoritative description of behaviour and limits. The [development specification](../DEVELOPMENT-SPEC.txt) still governs everything not listed under "Departures" below.

## Context

Trinium 0.1 returns one stored personal access token (PAT) per repository. The token is long-lived and the same value is handed out on every Git operation, so any process that receives it once can reuse it until someone revokes it at the provider. On 2026-12-09 it was concluded that this does not meet the goal of temporary, purpose-scoped keys, and decided that GitHub access moves to credentials that are minted per operation, limited to one repository and one permission level, and gated by an approval the operator can give for a bounded time.

## Decision

Add a second route type, `app`. For an app route OpenBao mints a GitHub App installation token for each Git operation through the third-party secrets plugin `openbao-plugin-secrets-github` v0.1.7. Access is controlled in two ways: standing access by a permanent policy (normally `read`), and time-boxed windows (normally `write`) that an agent requests and an operator approves. PAT routes are kept unchanged for providers with no equivalent (Forgejo, Gitea, GitLab).

## Departures from the specification

- **Section 1 is superseded for GitHub.** The specification states that initial GitHub authentication uses fine-grained personal access tokens. The decision of 2026-12-09 replaces that statement: GitHub routes are intended to use App installation tokens. PAT support stays in the product and is not removed.
- **Section 6, knowing deviation.** The specification asks that session tokens be revoked when practical. For an app route the helper does not revoke its OpenBao session token after a successful mint, because the minted GitHub token is a lease of that session and revoking the session would revoke the GitHub token before Git could use it. The session is left to expire (15 minutes by default), and that expiry is what revokes the GitHub token. When nothing was minted the helper does revoke the unused session.
- **Section 7, knowing deviation.** The specification says ordinary clients must not receive arbitrary secret write permissions. A role with app routes receives exactly one write path: `create` on `trinium/data/requests/<role>/+`, used only to file access requests. It is create-only, limited to that role's own prefix, and the client cannot read, list, update or delete what it wrote.

## Mechanism

The plugin is mounted once per GitHub App at `trinium-<provider>/` and holds the App private key. The operator defines one *permission set* per repository and level; each set fixes one installation, exactly one repository and a permission list. A client is only ever given `read` on `trinium-<provider>/token/<set>`, a path that accepts no scope parameters, so the scope is decided on the server and the client cannot widen it. The set name is computed identically by the Go client and the Python operator tool from the route's host, path and level.

Each machine role carries two policies. The standing policy `<role>` comes from `triniumctl policy` and is written by the provisioning operator. The window policy `trinium-grant.<role>` is written only by `scripts/grants.py`; it holds one stanza per approved window, each with an `expiration`. OpenBao ignores an expired stanza when it evaluates a request, so a window closes without any timer, daemon or client cooperation.

For a Git operation the helper logs in with the machine identity, asks for a token at each configured level in order, treats HTTP 403 as "not granted, try the next" and returns the first token it is given. Ordinary login replaces 0.1's inline authentication here because OpenBao refuses to return a leased secret to an inline-authenticated request. To ask for a window, `triniumctl request` writes a small record to the request path with inline authentication; the operator reviews it with `grants.py approve`, which checks it against an operator-written eligibility record and shows the scope stored on the server before asking for confirmation.

## Alternatives considered

- **OpenBao control groups** (the 2.7 approval feature). Each approval covers a single request. The helper keeps no cache and cannot wait for a person, so every Git command would need its own approval.
- **A client-held window token.** The operator would hand the client a vault token valid for the window. This puts a persistent vault token on the client, which the specification asks us to avoid.
- **Signing the App JWT through the transit engine on the client.** The client would then choose the token's scope when calling GitHub, so the repository and permission limits would not be enforced by the server.
- **A credential-injecting proxy.** Git would never see the token, but a secretless network proxy is a stated non-goal of the specification.
- **Keeping PATs only.** Rejected by the decision above.

## Consequences and residual risks

- A token is valid for one repository, one level and at most the session lifetime. An authorized process still receives a usable token and can read it; processes sharing an OS account share that authority, and during a write window any of them can mint write tokens. This is not secretless brokering.
- Git does not tell a helper whether it is fetching or pushing. During a write window a fetch also receives a write token; after it, a push receives a read token and GitHub refuses the push. `TRINIUM_LEVEL` lets a caller pin one level.
- The server now holds the App private key and needs outbound HTTPS to the GitHub API. A compromised server exposes everything the App is installed on.
- The approver credential can write any rule into any `trinium-grant.*` policy and is therefore administrative.
- Clients can file unlimited requests; the queue is bounded by a rate-limit quota and operator purge, not by design.
- Each Git operation leaves a session token and lease in OpenBao until expiry. Revocation at GitHub is best effort: after a few failed attempts the token stays valid until GitHub's own expiry.
- Pushes are attributed to the App, not to a person.
- The plugin is a new dependency: Apache-2.0, a fork of `martinbaillie/vault-plugin-secrets-github` ported to the OpenBao SDK, first released 2026-08-07, single maintainer, heavily automated releases. It is pinned by SHA-256. A source review found no critical or high issue and several medium and low ones, listed in the [security assessment](../security/THREAT-MODEL.md). The review's verdict is: acceptable for an isolated lab and a private pilot with a low-privilege, single-repository App; not yet for production.

## What remains unverified

This section records the state on 2026-12-09. Gates 7 to 10 have passed since: the plugin has run in the lab and against real GitHub, and its binary was rebuilt from source. [Current state](../CURRENT_STATE.md) is the up-to-date record.

The OpenBao behaviours this design depends on (per-request evaluation of a stanza's `expiration`, refusal of leased responses to inline authentication, lease revocation at token expiry, a role listing a policy that does not exist, KV v2 create-only with `cas=0`, and `+` matching one path segment) were first confirmed by reading the 2.7.3 source. Go unit tests for the new client paths pass locally. On 2026-12-09 the 0.1 stored-PAT lab suite passed with the 0.2.0 binaries, and a new app suite (`python3 tests/lab.py --bao <bao> --suite app`) passed against real OpenBao 2.7.3 with a KV v1 mount standing in for the token engine. That run exercised certificate login, standing read, request, approval, eligibility and malformed-request refusal, server-enforced window expiry, revocation of a window, `triniumctl access`, `TRINIUM_LEVEL` and Git `ls-remote`. It also showed that OpenBao refuses `sys/capabilities-self` under inline authentication, so `triniumctl access` logs in and revokes its own session. A KV stand-in issues no leases, so lease revocation at session expiry and `revoke --now` remain confirmed by source reading only. The plugin binary has not been executed here (the lab's `--plugin` mode is written but has not been run), the release's build-provenance attestation has not been verified, and nothing has been tested on Windows or against GitHub itself. [Current state](../CURRENT_STATE.md) records results as they are obtained; [acceptance gates 7 and 8](../operators/ACCEPTANCE.md) define what must pass before a pilot, and gate 9 what must pass before production.
