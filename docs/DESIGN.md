# Trinium 0.4 design: short-lived tokens with approval

Status: design, 2026-12-09, revised after two independent reviews (design and plugin source) the same day. Version 0.3.0 adds minute-length windows, `wait`, `doctor`, split routes and a `linux-arm64` client; they are described in the sections they change and were checked by Go unit tests and the loopback lab only. GitHub API access through `triniumctl exec` (section 5.6, decided 2026-12-10) adds the `api` profile field and four API levels; it was checked by Go unit tests and the loopback lab, and against real GitHub in gate 10 on 2026-12-11 ([current state](CURRENT_STATE.md)). A fifth API level, `merge`, was added on 2026-12-13, has been tested locally only and is part of version 1.1.0. Version 1.0.0 did not change this design. The [development specification](DEVELOPMENT-SPEC.txt) still governs. This document describes the whole kit after the change and is the contract between its parts. [ADR 0004](adr/0004-app-tokens-and-grants.md) records the decision and the alternatives.

## 1. What changes and why

Trinium 0.1 returns one stored personal access token (PAT) per repository. The token is long-lived and identical on every request. Trinium 0.2 adds a second credential type: a GitHub App installation token that OpenBao mints for each Git operation. It is limited to one repository and one permission level and is revoked at GitHub within minutes.

The operator controls access in two ways.

- **Standing access** (blanket approval): a permanent rule lets a machine account mint tokens for a repository at a given level, normally `read`.
- **Requested access** (approval on request): an agent asks for a level, normally `write`, for a number of minutes or hours (5 minutes to 24 hours). The operator approves once. Tokens are then minted automatically until the window closes. OpenBao enforces the end time itself.

PAT routes remain for providers without an equivalent (Forgejo, Gitea, GitLab).

Goals kept from the specification: no new vault, no client daemon, no persistent client credential cache, exact routing, fail closed, default deny, no custom cryptography.

## 2. Components

| Part | Where | Role |
| --- | --- | --- |
| `git-credential-trinium` | client | Git helper. For a PAT route it reads KV. For an app route it logs in, mints a token and returns it to Git. |
| `triniumctl` | client | Enrollment, Git configuration and policy generation as before. New in 0.2: `request` (ask for access) and `access` (show what is currently granted). New in 0.3: `wait` (poll until a level is granted) and `doctor` (check the machine). New with API access: `exec` (run one command with a token for one API level, section 5.6). |
| OpenBao 2.7.3 | server | Identity, policy, audit, KV, and the plugin host. |
| `openbao-plugin-secrets-github` v0.1.7 | server plugin | Holds the GitHub App private key and mints installation tokens from named permission sets. Third-party, Apache-2.0, pinned by SHA-256. |
| `scripts/grants.py` | operator station | Defines permission sets, lists and approves requests, grants and revokes windows. |
| `scripts/credential.py` | operator station | PAT registrar, unchanged. |

## 3. Server layout

Mounts:

- `trinium/` — KV v2, as in 0.1 (`max_versions=1`, `cas_required=true`).
  - `trinium/data/git/...` PAT records (0.1 layout).
  - `trinium/data/requests/<role>/<id>` access requests written by clients.
  - `trinium/data/eligible/<role>` which permission sets a role may be given, written when a set is defined.
  - `trinium/data/grants/<role>` the grant ledger written by the approver tool.
- `trinium-<provider>/` — one plugin mount per GitHub App, for example `trinium-github/`. The provider name in a route selects the mount.

Permission set name for a route and level:

```
<path parts joined by "."> "." <level> "." <first 12 hex of SHA-256("<host>/<path>")>
example.project.git.write.05fd132a159b
```

The hash removes ambiguity between paths such as `a.b/c` and `a/b.c`. The level matches `^[a-z][a-z0-9]{0,15}$`. Both the Go client and the Python tool compute this name; a shared test vector keeps them equal.

Default permissions per level, overridable when the set is defined: `read` is `contents=read,metadata=read`; `write` is `contents=write,metadata=read`. Five API levels have defaults too, listed in section 5.6. A set always names exactly one installation and one repository.

`R` below is the `role` value in the client profile: the certificate role name, or the RoleID for AppRole. A profile with app routes must use a lower-case role that does not start with `trinium-grant`, because OpenBao lower-cases policy names.

Policies, for a role `R`:

- `R` (standing, written by the provisioning operator from `triniumctl policy`):
  - `read` on each PAT route's KV path (0.1 behaviour).
  - `read` on `trinium-<provider>/token/<set>` for each standing level of each app route.
  - `create` on `trinium/data/requests/R/+`.
  - `update` on `sys/capabilities-self` and `auth/token/revoke-self`.
- `trinium-grant.R` (windows, written only by `grants.py`): one stanza per active grant, each `read` on a token path with an `expiration`. OpenBao drops an expired stanza when it evaluates a request. The policy may be absent.

The auth role for `R` carries `token_policies=R,trinium-grant.R`, `token_no_default_policy=true`, and `token_ttl` equal to `token_explicit_max_ttl` (default `15m`).

A permission set must fix one installation, exactly one repository and a non-empty permission list. The plugin itself accepts sets without those constraints and would then mint a token for the whole installation, so the operator tool refuses to define, approve or grant anything else and reads every set back after writing it.

Clients never receive: the bare `trinium-<provider>/token` path, `config`, `permissionset`, `installations`, any list capability, read on requests or grants, or policy writes.

## 4. Client profile

`config.json` gains five optional route fields. A route without `type` is a PAT route and behaves exactly as in 0.1.

```json
{"provider": "github", "host": "github.com", "path": "example/project.git",
 "username": "x-access-token", "type": "app",
 "access": ["write", "read"], "api": ["ci", "pr"], "standing": ["read", "ci"]}
```

- `type`: `pat` (default) or `app`.
- `access`: levels the helper tries, in order. Required and non-empty for `app`. No duplicates.
- `standing`: subset of the route's levels (`access` and `api` together) that `triniumctl policy` grants permanently. May be empty.
- `fetch` (0.3): optional proper subset of `access`, for example `["read"]`. It splits the route; see section 5.5. It must leave at least one level out, and a PAT route must not carry it. It does not change `triniumctl policy` output.
- `api` (API access): levels for the provider's web API, usable only through `triniumctl exec` (section 5.6). Optional, at most 8, same name rule as `access`. `access` and `api` share one name space of permission sets, so no name may be in both lists. A PAT route must not carry it. The Git helper never offers or accepts an API level: it tries only `access` levels, and `TRINIUM_LEVEL` naming an API level is refused as a context error. `triniumctl routes`, `policy`, `access`, `request`, `wait` and `doctor` treat API levels like any other level.

An app route must use the username `x-access-token`; the client rejects any other. The user name `trinium-push` is reserved for split routes and the client rejects it on every route.

## 5. Flows

### 5.1 Git operation on an app route

1. Git calls the helper. Parsing and exact matching are unchanged.
2. The helper logs in with the machine certificate (`auth/cert/login`) or AppRole. Inline authentication cannot be used here because OpenBao refuses leased responses to inline requests.
3. With that session token it requests `GET trinium-<provider>/token/<set>` for each level in `access` order. HTTP 403 means "not granted, try the next level". Any other failure stops with a backend error.
4. On HTTP 200 it validates the token (printable ASCII) and `expires_at` (in the future) and prints the username and token to Git.
5. The session token is discarded and never written anywhere. It is not revoked, because revoking it would revoke the GitHub token immediately. When it expires (15 minutes by default) OpenBao revokes the lease and the plugin revokes the token at GitHub.
6. If no level is granted the helper prints `quit=true` and the message `no access is currently granted; request it with triniumctl request`.

The fallback from `write` to `read` is not a fallback to an unrelated credential: both are for the same repository and identity, and the server decides which is allowed. Two consequences follow because Git does not tell a helper whether it is fetching or pushing. During a write window a fetch also receives a write token. After the window a push receives a read token and GitHub rejects it with its own error. Setting `TRINIUM_LEVEL=read` (or any single configured level) in the Git process environment makes the helper try only that level. A split route (section 5.5) removes both consequences.

### 5.2 Requesting access

`triniumctl request [--wait] <route-index> <level> <duration> [reason words...]`

- Validates the route is an app route, the level is in `access` or `api`, the duration is 5 minutes to 24 hours, and the reason is at most 200 printable ASCII characters.
- Writes, with inline authentication and `cas=0`, a record to `trinium/data/requests/<role>/<id>` where `<id>` is 16 random bytes in hex:

```json
{"v": 2, "mount": "trinium-github", "set": "<set>", "level": "write",
 "host": "github.com", "path": "example/project.git", "minutes": 45,
 "reason": "merge fix for issue 12"}
```

The duration is written as `30m`, `2h`, or a bare number meaning hours. Version 2 records carry `minutes`. Version 1 records from 0.2 clients carry `hours` instead; `grants.py` still accepts them and converts them to minutes.

- Prints the request ID and the exact operator command to approve it. The agent relays that to the operator. OpenBao does not notify anyone.
- With `--wait`, it then behaves like `wait` below.

`triniumctl wait <route-index> <level> [minutes]` polls until the level is granted. The default is 15 minutes and the most is 120. Each poll is one short login and one `sys/capabilities-self` question, every 15 seconds, with no token minted. It exits successfully with `Granted. Git can use it now.` and with a non-zero status on timeout. The request stays pending for the operator; nothing is withdrawn or repeated.

`triniumctl access` logs in, asks `sys/capabilities-self` about each route's token paths, prints `granted` or `not granted` per level, and revokes its own session. It mints nothing. The lab showed OpenBao refuses this endpoint under inline authentication, so a session is required.

`triniumctl doctor` runs the checks below and prints one line each as `<status> <name> <detail>`, where status is `ok`, `warn` or `FAIL`. It exits non-zero if any line is `FAIL`. It reads no stored token and mints none.

- `profile`: `config.json` loads and is private to the account.
- `certificate` (cert auth only): `client.pem` validity dates. `warn` within 14 days of expiry, `FAIL` if expired or not yet valid.
- `identity`: the trust CA and the protected identity can be loaded.
- `server`: verified TLS connection to the unauthenticated `sys/health` endpoint, unsealed and initialized; prints the server version.
- `clock`: `warn` if this machine and the server differ by more than a minute.
- `login` and one `access` line per app route and level: the same question as `access`. A `not granted` level is `ok`, unless the profile lists it as standing, which is a `warn`. With no app route, one `access` line says stored-token routes are not read.
- `helper`: `git-credential-trinium` is on the PATH of the process that ran the command.

A failed `profile`, `identity`, `server` or `login` check ends the run, so the later lines are then missing.

### 5.3 Approving

`python3 scripts/grants.py <command>` on the operator station, with a short-lived scoped token entered without echo. Three example policies separate the duties: `provisioner` (define), `approver` (everything else) and `revoker` (the privileged lease revocation behind `revoke --now`).

| Command | Effect |
| --- | --- |
| `define --route N [--level L] --installation ID [--role R] [--permissions k=v,...]` | Checks the installation belongs to the repository owner, writes the permission set for a profile route, reads it back, and records the role as eligible for it. Without `--level` it defines every level of the route that has default permissions (`read`, `write`, `ci`, `logs`, `pr`, `issues`, `merge`) after one confirmation, and lists the others as skipped. `--permissions` requires `--level`. |
| `pending` | Lists requests per role with server-side creation time. |
| `approve ROLE ID [--for 30m\|2h \| --hours N]` | Validates the request, shows the stored permission set from the server, asks for confirmation, records the grant and rewrites `trinium-grant.ROLE`. Deletes the request. |
| `deny ROLE ID` | Deletes the request. |
| `purge ROLE` | Deletes every pending request for a role. |
| `grant ROLE --mount M --set S (--for 30m\|2h \| --hours N)` | Grants a window without a request. |
| `active [ROLE]` | Shows the ledger with remaining time. |
| `revoke ROLE (--set S [--mount M] \| --all) [--now]` | Removes grants and rewrites the policy. If no window matched it says that nothing was removed, and it always says that standing access is unchanged. `--now` also revokes every outstanding token lease for the set, which revokes them at GitHub. Leases are per permission set, so this also ends tokens that other roles minted from the same set, including standing ones; they simply mint again. |

Request content is untrusted. The tool accepts only the fields above, checks each against a strict pattern, requires the set name to be consistent with the stated repository and level, limits the duration to 5 minutes to 24 hours (an operator `--for` or `--hours` wins), and accepts only printable ASCII in the reason. Consistency alone proves nothing, since the client wrote all of those fields. The binding control is the eligibility record: `approve` and `grant` refuse any set the operator has not made that role eligible for, and the repository and scope shown for confirmation come from the eligibility record and the server's stored permission set, never from the request.

Window times use the server's clock, read from `sys/health`, because the server enforces them.

The approver token can write any rule into a `trinium-grant.*` policy and every machine role carries one. It is therefore an administrative credential: issue it to a named person with a short lifetime.

Granting a set that already has an open window keeps whichever end time is later; use `revoke` to shorten one. The ledger at `trinium/data/grants/<role>` is `{"v": 1, "grants": [{"mount", "set", "expires", "request", "approved"}]}` and is written with compare-and-set. The policy is always rendered from the ledger with expired entries removed, so the two cannot drift for long and a failed policy write is repaired by the next command.

### 5.4 Window end and revocation

- A window ends when its stanza's `expiration` passes. No process has to run for that to happen.
- A token minted just before the end stays valid until its session token expires, at most `token_ttl` later. `revoke --now` removes that tail.
- Withdrawing a machine: remove its auth role and revoke session tokens by accessor as in 0.1. Revoking a session token now also revokes its GitHub tokens.
- Compromise of the App private key: rotate the key in the GitHub App settings and rewrite `trinium-<provider>/config`.

### 5.5 Split routes (0.3)

Section 5.1 notes that Git does not tell the helper whether it is fetching or pushing. A route with `"fetch": ["read"]` works around this by giving Git two addresses for the same repository.

- Ordinary operations (fetch, clone, `ls-remote`) use `https://<host>/<path>` with the route's own user name. The helper offers them only the `fetch` levels, even while a write window is open.
- `triniumctl git-config` also writes `[url "https://trinium-push@<host>/<path>"] pushInsteadOf = https://<host>/<path>`, so Git pushes through an address whose user name is `trinium-push`. The helper recognises that name and tries only the levels not in `fetch`. It answers Git with the real user name `x-access-token`; the push user name never reaches GitHub.
- If no write window is open, the push stops at the helper with `no access is currently granted; request it with triniumctl request`, not with a 403 from GitHub.
- `triniumctl access`, `request`, `wait` and `doctor` still use every level of the route. `TRINIUM_LEVEL` works within whichever levels apply to the address in use.

Limits. The split relies on the managed Git block being in effect and on the remote URL being the plain `https://<host>/<path>` form, with no explicit `pushurl` and no user name in it. If Git does not use the push address, a push is offered only the `fetch` levels and fails. A split route's path must end in `.git`, because Git rewrites push addresses by text prefix. A process can still ask the helper directly for the push levels, so this narrows accidental exposure. It is not a security boundary between processes of the same account. `trinium-push` is a reserved user name.

Verification: Go unit tests and the loopback lab, using real Git against a fixture server and real OpenBao. It has not been verified against GitHub.

### 5.6 GitHub API access with `exec`

Git is not the only thing an agent needs from GitHub. Opening a pull request or reading whether CI passed goes through the web API, and Git's credential helper is not involved. `triniumctl exec` hands a token for the API to one command and takes it back when the command ends.

`triniumctl exec <route-index> <api-level> -- <command> [args...]`

1. It finds the program on the PATH before doing anything else. If it is missing, nothing is minted: `command not found`.
2. It checks that the level is in the route's `api` list. A Git level, an unknown level or a level not on the route is refused with `that level is not an API level of the route`.
3. It logs in with the machine identity and requests `GET trinium-<provider>/token/<set>` for exactly that one level. There is no fallback to another level. HTTP 403 stops with `no access is currently granted; request it with triniumctl request`.
4. It runs the command directly, with no shell and nothing expanded, and passes standard input and output through. The environment is the caller's, with these removed: `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GH_HOST`, `GH_REPO`, `GH_CONFIG_DIR`, `GH_PROMPT_DISABLED` and `TRINIUM_LEVEL`. These are then set:

| Variable | Value |
| --- | --- |
| `GH_TOKEN`, `GITHUB_TOKEN` | The minted token. |
| `GH_REPO` | `owner/repo` from the route's path without `.git`; prefixed with the host (`host/owner/repo`) when the host is not `github.com`. |
| `GH_HOST` | The route's host, only when it is not `github.com`. |
| `GH_CONFIG_DIR` | A new private temporary folder, deleted afterwards, so `gh` cannot fall back to credentials in a user configuration. |
| `GH_PROMPT_DISABLED` | `1`. |

5. When the command ends, is interrupted (SIGINT or SIGTERM), or runs longer than 10 minutes (it is then killed), `triniumctl` revokes its own OpenBao session. That revokes the lease and the plugin revokes the token at GitHub. Unlike the Git path in section 5.1, which leaves the session to expire, `exec` ends it on purpose, so the token lives for the command's run time and not for the session lifetime. The 10 minutes are below the default 15-minute session.
6. The command's exit status is returned unchanged. `triniumctl` itself exits with 1 for its own failures, 130 after an interrupt or a closed terminal and 124 at the time limit, and prints a message that never contains the token.

The token is never printed, never an argument, and never written to a file by Trinium. The command is run directly, so a pipe, a redirect or `$GH_TOKEN` in the arguments does nothing; anything that needs a shell needs a wrapper script that the operator has reviewed.

API levels are ordinary permission sets with other permission lists. The mount, the set naming, the one-installation-one-repository rule, the eligibility record and the standing-versus-window choice are unchanged. `grants.py define` has these defaults:

| Level | Permissions in the set | Purpose |
| --- | --- | --- |
| `ci` | `checks=read`, `statuses=read`, `pull_requests=read`, `metadata=read` | Pass or fail of checks, and reading pull requests and review comments. No log contents. |
| `logs` | `actions=read`, `metadata=read` | Workflow logs and artifacts. Opt-in per repository: CI logs can contain secrets, and GitHub says redaction in logs is not guaranteed. |
| `pr` | `pull_requests=write`, `metadata=read` | Open, edit, comment on, label and review pull requests. It has no `contents` permission, because the pull request endpoints do not need it. |
| `issues` | `issues=write`, `metadata=read` | Open, edit and label issues. |
| `merge` | `contents=write`, `pull_requests=write`, `metadata=read` | Merge a pull request once GitHub's rules allow it (added 2026-12-13). It can also push, because merging needs `contents=write`. Opt-in per repository, and only where GitHub enforces a review rule on the default branch; the [approver's guide](operators/APPROVALS.md#api-levels) states the rule. |

Decisions (2026-12-10):

- No level carries Actions write, checks or statuses write, or `workflows`. Anyone with write access can set a commit status, so statuses or checks write would let an agent report its own pass; Actions write can re-run, cancel and dispatch workflows and delete logs; changing files under `.github/workflows` needs `workflows`.
- `pr` needs an approved window by default. The condition for letting it become standing was a test against real GitHub showing that a `pr` token cannot merge or enable auto-merge. Gate 10 showed that on 2026-12-11, so standing `pr` is now the owner's decision. `ci` and `issues` have no such condition; `logs` is opt-in per repository.
- One GitHub App carries every level, rather than a second App being added. It needs, in addition to Contents and Metadata: Pull requests (read and write), Checks (read), Commit statuses (read), Actions (read) and Issues (read and write). A token can never exceed what its permission set names, but a compromised server holds the App key and so exposes all of these across every installed repository.
- Every repository given a `write` or `merge` level must protect its main branch on GitHub with required human review. A token with `contents=write` can merge a pull request through the API and can push to the default branch unless protection prevents it. Trinium does not check that setting.

Limits:

- The command, and any process of the same OS account that can read its environment (for example `/proc/<pid>/environ` on Linux), can see the token while the command runs. A hostile command can copy it, but the copy is revoked when `exec` ends. This is the same class of exposure as the Git path, with a shorter life and an easier read.
- An agent may run any program under `exec`. The level's permissions are the boundary, not the command.
- The kill reaches the command's own process. A child process of that command may outlive it; the token is revoked anyway.
- The 10-minute cap is fixed. If the operator sets the session lifetime (`token_ttl`) below it, the token ends at the session's expiry instead and the command keeps running with a dead token.
- An installation token answers "who am I" differently from a user token, so some `gh` commands may not work.
- A pull request from a branch in the same repository runs CI with that repository's secrets, and events from an App token do trigger workflows. An agent that can push can change what CI executes even without `workflows`. That was already true of `write`; `pr` makes it easier, not newly possible.
- `exec` is not available through the Git helper and does not change anything about Git routes.

Verification: Go unit tests; the loopback lab with a stand-in for the token engine; and the loopback lab with the real plugin against a stand-in for the GitHub API, in which the plugin was asked for `pull_requests=write` on one repository with no `contents` permission and the token was revoked at the stand-in within seconds of the command ending, before the session would have expired. Not verified: anything against real GitHub; the `gh` tool itself (the lab runs a small Python child that records its environment, so whether `gh` honours `GH_CONFIG_DIR` and `GH_REPO` as intended is unconfirmed); Windows. This paragraph describes the lab; gate 10 later covered real GitHub and the `gh` tool ([current state](CURRENT_STATE.md)).

Ending the session, exactly:

- `exec` holds interrupt, terminate, hang-up and quit signals from before the token is minted until after the session has ended, so any of them ends the session.
- If the server does not confirm the end, `exec` prints a warning. The token then lasts until the session expires.
- A forced kill of `triniumctl` itself (SIGKILL, a harness's hard timeout, power loss) skips the cleanup. The token then lasts until the session expires, and the command may keep running with it.
- For a host other than github.com, `exec` also sets `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN`, which the GitHub CLI reads for such hosts.
- Except at the `merge` level, the token has no `contents` permission, so Git operations the GitHub CLI performs itself (pushing a branch in `gh pr create`, `gh pr checkout`) will fail. Push with `git` first.
- The machine identity stays open in memory for the command's run time, not for seconds as on the Git path.
- The Git and API lists are separated by the client. Someone who can edit the profile can move a level between them; they could already ask Git for that level, so this grants nothing new.

## 6. Security properties and limits

- A token is valid for one repository, one permission level and at most `token_ttl` (GitHub's own cap is one hour).
- Scope is fixed server-side by the permission set. A client cannot widen it.
- Windows fail closed: expiry is evaluated by OpenBao, not by a timer or by the client.
- An authorized process still receives a usable token and can read it. Processes sharing an OS account share that authority. This is not secretless brokering.
- During a write window any process under that account can mint write tokens, not only the agent that asked. A split route keeps ordinary Git operations from receiving them but does not stop a process that asks the helper for the push levels.
- The server now needs outbound HTTPS to the GitHub API. Inbound access stays private.
- The App private key and, for the life of each lease, the minted tokens are stored encrypted in OpenBao. A compromised server exposes the App's whole installation scope. Install the App only on repositories agents should reach.
- The plugin is young third-party code (first release August 2026, current release three days old at review). It is pinned by digest and must pass review and the acceptance gates before production. See OL-008 in the [open items](OPEN-LOOPS.md).
- A client can write unlimited requests, and a client using `wait` or `--wait` makes one short login every 15 seconds while it waits. The tool shows at most 50 per role and can purge a queue. A rate-limit quota on the request path bounds the rate.
- A Git operation that needs to authenticate again after `token_ttl` fails. Raise `token_ttl` (up to GitHub's one hour) for very large transfers.
- Revocation at GitHub is best effort. If GitHub is unreachable OpenBao retries a few times and then gives up, leaving the token valid until GitHub's own expiry.
- The plugin serves `info` and `metrics` without authentication. `metrics` shows installation IDs and mint counts. Keep the API on the private network and block that path where it matters.
- Each Git operation leaves a session token and lease in OpenBao until they expire. Withdrawing a machine means revoking more accessors than in 0.1. Batch tokens would avoid the stored session but cannot be revoked individually; that option was considered and not adopted (OL-010, closed 2026-12-11).
- Pushes made with an installation token are attributed to the App. Commit authorship still comes from Git configuration.
- API access through `exec` widens the App and adds the limits in section 5.6: the token is readable by the command and by same-account processes while it runs, any program may be run, and a `write` or `merge` token can merge unless the repository's main branch requires human review.

## 7. Compatibility

- 0.1 profiles load unchanged. PAT routes keep inline authentication and the 45-second session lifetime does not apply to them because no session is created.
- The KV namespace for PATs is unchanged.
- Version is now 0.4.0. Packages install side by side with earlier versions. (1.0.0, 2026-12-11, adds no change of design; see [ADR 0005](adr/0005-pilot-release.md). 1.1.0, 2026-12-14, is the number for the `merge` level and the operator tools added on 2026-12-13; see [ADR 0007](adr/0007-version-1.1.0.md).)
- A profile with an `api` field needs a client that knows the field; older clients reject unknown fields. The `exec` command and the API defaults exist only in clients and operator tools of this version.
- A 0.2 profile loads unchanged under 0.3; `fetch` is optional. `grants.py` accepts version 1 (`hours`) and version 2 (`minutes`) request records, so 0.2 clients keep working against 0.3 operator tools. A 0.3 client writes version 2 records, which a 0.2 `grants.py` refuses, so upgrade the operator station first.
- Client archives exist for `linux-amd64`, `linux-arm64` (for ARM64 hosts) and `windows-amd64`. `scripts/verify-plugin.sh` also knows the arm64 plugin digest. That digest comes only from the publisher's checksum list; it has not been rebuilt or run.

## 8. Verification plan

- Go unit tests: profile validation, set naming vector, helper flow against a TLS test server (login, level order, 403 fallthrough, malformed and expired responses, no redirect following, no token in diagnostics), request record shape.
- Python: set naming vector equal to Go; request validation; eligibility; ledger and policy rendering.
- Lab against real OpenBao 2.7.3 without the plugin: a KV v1 mount stands in for `trinium-github` so that certificate login, standing policy, request, approval, path expiration, window end, `access` and Git over HTTPS are exercised with real server enforcement.
- Lab with the pinned plugin and a loopback stand-in for the GitHub API (`--plugin`): real minting, leases and revocation at session expiry.
- 0.3: Go unit tests for the `fetch` rules, push-user matching, the push refusal, the managed Git block, the request record and the `doctor` health check; lab checks for one-step `define`, minute-length windows, `wait`, `doctor` and the split route (real Git against a fixture server, real OpenBao). Split routes and `doctor` have not been run against GitHub. The `linux-arm64` client is built but not tested on arm64.
- API access: Go unit tests for the `api` field rules, the environment given to the command and the one-level mint; lab checks (stand-in mount) for `routes` and `policy` output, one-step `define` of four levels, the clean environment, exit status passed on, refusal without a window, refusal of Git and unknown levels, the helper ignoring API levels and `TRINIUM_LEVEL`, and the audit log and client files holding no token; and the lab with the real plugin against a stand-in GitHub API, which showed the permission request for `pr` and the upstream revocation when the command ended. Against real GitHub and with the `gh` tool, API access was run in gate 10 of the [acceptance checklist](operators/ACCEPTANCE.md) on 2026-12-11 ([current state](CURRENT_STATE.md)). Nothing has been run on Windows.
- Acceptance gate on GitHub itself with a test App and a disposable repository, under separate authorization. Passed as gate 8 (2026-12-10) and gate 10 (2026-12-11); see [current state](CURRENT_STATE.md).
