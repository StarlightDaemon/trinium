# Installing and using Trinium 1.1.0

The client runs once per Git request. The packages target Linux amd64, Linux arm64 (for example a Raspberry Pi class host) and Windows amd64. The Windows package needs native acceptance before a pilot, and we have not run the arm64 package on arm64 hardware. Use a dedicated OS account where existing processes, startup files, Git configuration and executable search paths are trusted. Anyone able to run the helper as this account can receive its credentials: the stored PAT for a PAT route, or a freshly minted token at every currently granted level for an app route.

Version 0.2.0 added *app routes*, which return a short-lived GitHub App installation token instead of a stored PAT. PAT routes behave exactly as in 0.1.0 and a 0.1.0 profile loads unchanged. App routes have passed gate 7 (the lab with the real plugin) and gates 8 and 10 against real GitHub; they have not been run on Windows. Version 0.3.0 added minute-length durations, `triniumctl wait`, `triniumctl doctor` and split routes; split routes have not yet been checked against GitHub. [Current state](../CURRENT_STATE.md) holds the details.

## Install and verify

Verify SHA-256 against a copy of the digests obtained over a trusted channel, not one that travelled with the packages; for 1.1.0 that is the table in the [release checklist](../RELEASE-CHECKLIST.md#trusted-copy-of-the-110-package-digests). On Linux compare `sha256sum <archive>` with it (or use `sha256sum -c --ignore-missing` on a trusted manifest). On Windows compare `Get-FileHash .\trinium-1.1.0-windows-amd64.zip -Algorithm SHA256` with the manifest. Local packages have no publisher signature. Extract only the verified archive into an empty directory. Run `sh install.sh` on Linux or `.\install.ps1` on Windows under the intended user. Both installers create a new versioned directory and refuse an existing one. Binaries are staged together and renamed into place after both copies succeed. Version 1.1.0 installs beside earlier versions and does not replace them. Pick the archive for the machine: `linux-amd64`, `linux-arm64` or `windows-amd64`.

Put the installed directory on the trusted PATH used by Git and by the agent process. Linux uses `~/.local/lib/trinium/1.1.0`. Windows uses `%LOCALAPPDATA%\Programs\Trinium\1.1.0`. Relaunch the calling process and verify `command -v git-credential-trinium` or `Get-Command git-credential-trinium.exe`. Run Git with terminal prompts disabled (`GIT_TERMINAL_PROMPT=0`) for managed automation. Keep diagnostic tracing and HTTP credential injection disabled.

## Enroll an account

1. Create `$XDG_CONFIG_HOME/trinium` (default `~/.config/trinium`) or `%APPDATA%\trinium`. On Linux use mode 0700 for the directory, 0600 for files and umask 077. On Windows use a local, access-controlled user profile. Restrict the directory to the intended SID, SYSTEM and authorized administrators, verify inherited ACLs with `icacls`, and exclude it from cloud synchronization. Protect both integrity and confidentiality. Reject profiles or binaries writable by another untrusted principal.
2. Install the pinned OpenBao server trust CA as `ca.pem`. Copy `profile.example.json` to `config.json`. Set a bare HTTPS origin, the certificate role name, `auth` to `cert`, `protection` to `os`, and the approved routes. Use lowercase ASCII DNS or canonical IPv4 with optional decimal port. Supply namespace and repository with the exact casing and suffix Git sends. The helper preserves explicit ports and accepts ASCII letters, digits, dot, hyphen and underscore in path components, each starting with a letter or digit. Configure additional contexts explicitly. IDNs must use their DNS ASCII form. IPv6 literals and percent-encoded names are outside this version's routing grammar. For app routes see [the profile fields below](#app-routes-in-the-profile).
3. Run `triniumctl enroll build-linux > request.pem` under the account. On Windows PowerShell 5 use `cmd /d /c "triniumctl enroll build-windows > request.pem"` for ASCII output. Check the exit code. Enrollment generates a P-256 key locally, creates `identity.enc` exclusively and emits a public CSR. Linux requires systemd-creds with user-scoped host-plus-TPM2 protection, a verified platform measurement policy and noninteractive decrypt permission under the account. Windows uses current-user DPAPI. Disk/profile protection, local administrators and domain recovery authorities are part of its trust boundary.
4. Have the existing organizational CA verify the machine/account through its established enrollment process, issue a short-lived clientAuth leaf and return it as `client.pem` with any intermediate certificates appended. An operator registers the leaf and ACL separately using the server guide. Confirm the expected subject, issuer, fingerprint, validity and key usage through an independent channel.
5. For a systemd-managed Linux harness the alternative `systemd-runtime` mode reads the service credential named `trinium-identity`. Provision its encrypted PEM private key through `LoadCredentialEncrypted=` with the correct embedded name. For an injected PKCS#8 PEM private key, use `triniumctl csr build-linux > request.pem` to sign the request in process memory. The same command can regenerate a CSR from an existing protected key after a failed handoff. The process must see a private account-owned regular file on tmpfs or ramfs in `CREDENTIALS_DIRECTORY`. Disable swap for the service or encrypt swap. Avoid exporting a private key into a persistent file. This mode also supports an encrypted SecretID under the same credential name.

## App routes in the profile

A route without a `type` is a PAT route. An app route adds up to five fields:

```json
{"provider": "github", "host": "github.com", "path": "example/project.git",
 "username": "x-access-token", "type": "app",
 "access": ["write", "read"], "api": ["ci", "pr"], "standing": ["read", "ci"]}
```

| Field | Meaning |
| --- | --- |
| `type` | `app` for a minted token. Omit it, or use `pat`, for a stored PAT. A PAT route must not carry `access`, `standing`, `fetch` or `api`. |
| `access` | The levels the helper asks for, in order, on every Git operation. Required for an app route: one to eight distinct names, each a lowercase letter followed by up to 15 lowercase letters or digits. List the strongest level first, as in the example, so an open write window is used when there is one and `read` is used otherwise. |
| `api` | Optional. Levels for the provider's web API, used only through `triniumctl exec` (see [Using the GitHub API through exec](#using-the-github-api-through-exec)). Up to eight, same name rule as `access`. Levels share one name space with `access`, so no name may be in both lists. The Git helper never offers an API level, and `TRINIUM_LEVEL` naming one is refused. Not allowed on a PAT route. |
| `standing` | The levels that are granted permanently. It must be a subset of `access` and `api` together and may be empty. `triniumctl policy` puts only these levels into the role's standing policy; every other level needs an approved window. |
| `fetch` | Optional. A proper subset of `access`, for example `["read"]`, that makes this a *split route*: ordinary Git operations are offered only these levels and pushes use the rest. At least one level of `access` must stay out of it. Not allowed on a PAT route. It does not change `triniumctl policy` output. See [Separating pushes from fetches](#separating-pushes-from-fetches). |
| `username` | For GitHub this must be `x-access-token`. GitHub expects that user name with an installation token. The client rejects an app route with any other user name. `trinium-push` is reserved for split routes and is rejected as a user name on every route. |

Other rules the client enforces when a profile has any app route: the `role` value must be lower case and must not begin with `trinium-grant`, and an app route's `path` is limited to 200 characters. The `provider` selects the server mount `trinium-<provider>`, so `github` uses `trinium-github`. The profile only says what the helper will ask for. What it actually receives is decided by server policy, and editing the profile cannot grant anything.

`triniumctl routes` prints the profile as JSON for the operator tools. For an app route it shows the mount, the server-side permission set name for each level (API levels included), the standing levels and any `api` levels. `triniumctl policy` prints the complete standing policy for the profile; when the profile has an app route this includes the request path and two self-service paths in addition to the route stanzas. A reviewed copy of that output is what the operator installs on the server.

## Activate the Git route

Generate a configuration fragment under the protected profile directory using `triniumctl git-config > managed.gitconfig` (use cmd redirection on Windows PowerShell 5). Generate to a new file, validate its exit status and parse it with `git config --file managed.gitconfig --list --name-only` before using the fragment. Multiple accounts for a single repository require an explicit username in the HTTPS URL. Supply no password in the URL. The fragment is the same for PAT and app routes; for a GitHub app route it sets the user name `x-access-token`.

Review the selected local checkout, its fetch URL and every push URL privately. Run `git rev-parse --show-toplevel` and confirm the intended checkout. Using `git config --local --edit`, append the generated block (including its BEGIN and END comments) at the end of local configuration. On updates replace only that block. Keep a protected backup of the previous configuration. This embeds the guard in the active configuration, so deleting a separate generated file cannot silently re-enable an inherited helper. Review linked worktrees that share this local configuration. Inspect effective configuration origins for helper, extraHeader, cookie, proxy, TLS, redirects and URL rewrites with an operator who can avoid displaying credential values. The context-specific empty helper entry resets lower-priority helpers. A final shell helper returns quit if the binary cannot start. Git's HTTP section disables redirects and clears inherited extra headers for the managed URL. The helper also performs its own exact path and account check. Never append another credential store after the managed block. Disable competing askpass, netrc credentials, cookie authentication, URL passwords and injected authorization headers in the managed account. Global settings for unrelated repositories need no edits.

Use `git ls-remote --heads <managed-remote>` for a read-only pilot after authorization. Preserve named fetch and publication remotes and their separate URLs. For SSH migration, record both nonsecret URLs privately, add a temporary HTTPS remote or translate each intended URL explicitly, and verify fetch and push routing independently. Require separate approval for actual provider writes or retiring a deploy key.

## Using an app route

On each Git operation the helper logs in to OpenBao with the machine identity, asks for a token at each level in `access` order and gives Git the first one the server grants. A level the server refuses is skipped silently. Nothing is cached, so the next Git command repeats the whole exchange.

Things to know about the token:

- **Lifetime.** The token works until the helper's OpenBao session expires, 15 minutes by default, and OpenBao then revokes it at GitHub. The operator can set a different lifetime on the server, up to GitHub's own limit of one hour. A single Git operation that has to authenticate again after the lifetime has passed fails; ask the operator to raise the lifetime for very large transfers.
- **A fetch during a write window gets a write token.** Git does not tell the helper whether it is fetching or pushing, so the helper always takes the first granted level. A split route avoids this; see [Separating pushes from fetches](#separating-pushes-from-fetches).
- **A push after the window gets a read token.** If `read` is still granted, the helper succeeds and it is GitHub that refuses the push with its own permission error. The Trinium message below does not appear in that case. On a split route the helper itself refuses the push with that message.
- **`TRINIUM_LEVEL`.** Set this variable in the environment of the Git process to make the helper try one level only, for example `TRINIUM_LEVEL=read git fetch origin` during a write window. The value must be one of the route's `access` levels; anything else is refused as a context error. It cannot add a level the profile does not list, and it has no effect on PAT routes. On a split route the value must be one of the levels that apply to the address in use: the `fetch` levels for ordinary operations, the other levels for pushes.

If no level is granted the helper stops Git and prints `trinium: no access is currently granted; request it with triniumctl request`.

### See what is granted

`triniumctl access` asks the server which levels are open right now and prints one line per app route and level:

```
0 github.com/example/project.git write: not granted
0 github.com/example/project.git read: granted
```

The first number is the route's position in the profile, counted from zero. The command mints no token. It logs in, asks the server one question and then revokes its own session, so it leaves nothing behind and is safe to run as often as needed.

### Request access

`triniumctl request [--wait] <route-index> <level> <duration> [reason words...]` files a request for the operator. The level must be one of the route's `access` or `api` levels. The duration is `30m` for minutes, `2h` for hours, or a bare number, which means hours. It must be 5 minutes to 24 hours. The reason is optional plain ASCII text of at most 200 characters. Ask for the shortest time that will do the job.

```
$ triniumctl request 0 write 45m merge fix for issue 12
Request <id> filed for role build-linux: write on github.com/example/project.git for 45 minute(s).
Nothing is granted until the operator approves it:
  python3 scripts/grants.py approve build-linux <id>
Check the result with: triniumctl access
```

A whole number of hours prints as `hour(s)`, for example `for 4 hour(s)`. With `--wait` (it must come straight after `request`) the command waits as described below instead of printing the last line.

### Wait for approval

`triniumctl wait <route-index> <level> [minutes]` polls until that level is granted. The default is 15 minutes and the most is 120. About every 15 seconds it makes one short login and asks the server one question; it mints no token. It prints `Granted. Git can use it now.` and exits with status 0 when the level is open. If the time runs out it exits non-zero with `not approved in time; the request stays pending for the operator`. Nothing is withdrawn, so the operator can still approve later; run `wait` again or `triniumctl access`. `request --wait` waits 15 minutes.

Filing a request grants nothing and notifies nobody, unless the operator runs the optional [notifier](SERVER.md#notify-the-operator-of-pending-requests). OpenBao does not send messages, so the requester has to pass the printed approve command to the operator. The client cannot read, change or withdraw a request after filing it. The reason is shown to the operator marked as requester-written; keep it factual.

### What an agent should do when a push is refused

1. Run `triniumctl access`. If the needed level shows `granted`, the refusal has another cause; see troubleshooting.
2. If it shows `not granted`, run `triniumctl request --wait` once with the route index, the level, the shortest sensible duration and a short reason.
3. Give the operator the approve command exactly as printed. Do not file repeated requests: each one adds a new record to the operator's queue. If the wait times out, tell the operator the request is still pending and stop; use `triniumctl wait` later, not a new request.
4. When the level shows `granted` (`wait` says so, or run `triniumctl access`), retry the Git command. No client change or restart is needed.
5. When the window ends, `access` shows `not granted` again and the helper returns to the standing level by itself.

The harness's own push approval still applies. An open window only decides what OpenBao will mint. [AGENTS-SNIPPET.md](AGENTS-SNIPPET.md) is a block to paste into a project's `AGENTS.md` so an agent follows these steps.

## Using the GitHub API through exec

Git is not the only thing an agent needs. Opening a pull request, or reading whether CI passed, goes through GitHub's web API. `triniumctl exec` gives one command a short-lived token for one API level, then takes the token back.

```
triniumctl exec <route-index> <api-level> -- <command> [args...]
```

The route needs an `api` list in the profile, and the operator needs to have defined the sets (see the [approvals guide](APPROVALS.md#api-levels)). The route index counts from zero, as in `triniumctl request`.

Examples, with route 0 and the levels `ci` and `pr`:

```
triniumctl exec 0 ci -- gh pr checks
triniumctl exec 0 ci -- gh pr view 12 --comments
triniumctl exec 0 pr -- gh pr create --fill
triniumctl exec 0 pr -- gh pr comment 12 --body "Fixed in the last commit."
```

The levels, and what each one lets you do, are in the [approvals guide](APPROVALS.md#api-levels). In short: `ci` reads checks and pull requests; `logs` reads workflow logs; `pr` opens, edits and comments on pull requests; `issues` opens, edits and labels issues. None can push, merge, change workflow files or set a check result.

What `exec` does, in order:

1. It looks up the program on the PATH. If the program is missing it stops with `command not found` and mints nothing.
2. It checks that the level is an API level of the route. A Git level such as `write` or `read` is refused with `that level is not an API level of the route`.
3. It logs in and asks for a token for exactly that one level. It never falls back to another level. If the server refuses, it stops with `no access is currently granted; request it with triniumctl request`, and the command is not started. Use `triniumctl access` to see what is granted, then `request` and `wait` as for Git.
4. It runs the command and passes standard input and output through.
5. When the command ends, `exec` ends its OpenBao session, which revokes the token at GitHub.

**The command is run directly, with no shell.** Pipes, redirects, `&&` and `$VARIABLE` in the arguments are not interpreted. Do not try to read the token this way. If a task needs a shell (a pipeline, for example), put it in a script that the operator has reviewed, and run the script under `exec`. The script then gets the same environment.

**The environment the command gets.** It is your environment with these removed: `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GH_HOST`, `GH_REPO`, `GH_CONFIG_DIR`, `GH_PROMPT_DISABLED` and `TRINIUM_LEVEL`. Then `exec` sets:

| Variable | Value |
| --- | --- |
| `GH_TOKEN`, `GITHUB_TOKEN` | The token for this one level. |
| `GH_REPO` | `owner/repo` for the route (the path without `.git`). For a host other than `github.com` it is `host/owner/repo`. `gh` commands then act on that repository without being told. |
| `GH_HOST` | Set only when the host is not `github.com`. |
| `GH_CONFIG_DIR` | A new private temporary folder. It is deleted when the command ends. It keeps `gh` from using credentials stored in your own configuration. |
| `GH_PROMPT_DISABLED` | `1`, so `gh` never waits for input. |

**Limits and results.**

- **10 minutes.** A command still running after 10 minutes is killed and the session is ended. `triniumctl` prints that it ran too long and exits with 124. Break long work into shorter commands.
- **Interrupts.** Ctrl-C (SIGINT) or SIGTERM to `triniumctl` stops the command and revokes the token. A process the command started itself may keep running after the kill; its token no longer works.
- **Exit status.** If the command runs, `triniumctl` exits with the command's own status, with no extra message. When `triniumctl` itself cannot proceed (no grant, unknown level, program not found) it prints `triniumctl: <reason>` and exits with 1. It exits with 130 after an interrupt or a closed terminal and with 124 at the time limit; in both cases the command was stopped and the session ended. A forced kill of `triniumctl` itself skips that; the token then lasts until the session expires. A status of 1 can come from the command or from `triniumctl`, so read the message.
- **The token is not shown.** It is not printed, not an argument and not written to a file by Trinium. It is in the command's environment while the command runs, so the command and any process of the same account that can read that environment can see it. Never run `env`, `printenv`, `set` or a shell under `exec`, and never echo `GH_TOKEN`. An agent may run any program under `exec`; what limits it is what the level permits, not which command it names.
- **A token is not a user.** An installation token answers some questions differently from a personal token, so a few `gh` commands may not work. `gh pr create`, `gh pr view`, `gh pr checks` and `gh api` are the ones the acceptance test checks.
- **Proven with `gh` on Linux only.** Gate 10 (2026-12-11) ran `gh` 2.107.0 under `exec` against real GitHub: it read checks, opened and commented on pull requests, and ignored another login, token or `GH_REPO` in the caller's environment. Nothing has run on Windows ([current state](../CURRENT_STATE.md)).
- **Merging.** The levels `ci`, `logs`, `pr` and `issues` cannot merge; gate 10 and pilot testing showed GitHub refusing `pr` and `ci` tokens (403). The optional `merge` level can, and only once GitHub's rule on the branch is satisfied by the owner's approval ([approvals guide](APPROVALS.md#api-levels)). Do not look for a way around a refusal.
- **Without `gh`.** The client package does not install the GitHub CLI. `scripts/trinium-pr.py` in the deployment package opens a pull request, reports its approval state and merges an approved one using only Python; copy it to `~/.local/lib/trinium/tools/`. It reads `GH_TOKEN` and `GH_REPO` from `exec`, never prints the token, and sends it only to `api.github.com` (no redirects, no proxy from the environment). Pull requests opened with a Trinium token are authored by the App's bot account, so the owner can approve them.
- **A public repository proves little.** `git fetch` and `ls-remote` succeed there without any credential. The first real check of the helper is a push to an unprotected branch, or a fetch from a private repository.

Troubleshooting `exec`:

| Message or symptom | Likely cause and check |
| --- | --- |
| `exec requires a route index, an API level, then -- and the command to run` | The `--` is missing, or the arguments are in the wrong order. The form is `exec <route-index> <level> -- <command>`. |
| `route index invalid` | The index is not a number or is past the end of the profile. `triniumctl routes` shows the positions. |
| `command not found` | The program is not on the PATH of this process. Nothing was minted. |
| `that level is not an API level of the route` | The level is a Git level, is misspelt, or is not in the route's `api` list. `triniumctl routes` lists the levels. |
| `no access is currently granted; request it with triniumctl request` | The level is not granted now. Run `triniumctl access`. For a level that needs a window, `triniumctl request --wait <route-index> <level> <duration> <reason>` and pass the approve command to the operator, then run the `exec` command again. |
| `OpenBao request failed` | Login or mint failed for another reason: the set is not defined, the plugin is not configured, the App lacks the permission, or the server cannot reach GitHub. The operator checks the audit log. |
| The command runs but GitHub answers 403 or 404 | The level does not permit that call (for example `ci` cannot comment, `pr` cannot read logs), or the repository is not the one in the route. Check the level against the [approvals guide](APPROVALS.md#api-levels). |
| The command runs but GitHub answers 401 | The token was revoked or expired. Run the command again; each run gets a new token. A command that outlives the session lifetime also loses its token. |
| A `gh` command fails with a message about who you are or about your user | Installation tokens have no user. Use `gh api` with the path you need, or another command. |
| `the command ran longer than 10 minutes; it was stopped` | The 10-minute limit. Split the work. |
| `interrupted; the command was stopped` | `triniumctl` received Ctrl-C, a terminate signal or a closed terminal. The session was ended. |
| `warning: the server did not confirm the session ended; ...` | The token lasts until the session expires (15 minutes by default). Check the server is reachable. |
| `command could not be started` or `cannot create a private working folder` | The program is not executable by this account, or the temporary directory is not writable. |

## Separating pushes from fetches

By default one route serves both fetches and pushes, so a fetch during a write window receives a write token. A *split route* prevents that. Add `"fetch": ["read"]` to the app route:

```json
{"provider": "github", "host": "github.com", "path": "example/project.git",
 "username": "x-access-token", "type": "app",
 "access": ["write", "read"], "standing": ["read"], "fetch": ["read"]}
```

Then regenerate the managed block with `triniumctl git-config` and replace the old block. The new block adds one more entry for the route:

```
[url "https://trinium-push@github.com/example/project.git"]
    pushInsteadOf = https://github.com/example/project.git
```

What happens:

- Fetch, clone and `ls-remote` use the plain address. The helper offers them only the `fetch` levels, even while a write window is open.
- A push is rewritten to the `trinium-push@` address. The helper sees that user name, tries only the levels not in `fetch` (here `write`), and answers Git with the real user name `x-access-token`. GitHub never sees `trinium-push`.
- With no write window open, a push stops with `trinium: no access is currently granted; request it with triniumctl request`, not with a 403 from GitHub.
- `access`, `request`, `wait` and `doctor` still cover every level. `TRINIUM_LEVEL` still works within whichever levels apply.

Limits:

- It depends on the managed block being in effect and on the remote being the plain `https://<host>/<path>` form, with no `pushurl` and no user name in the URL. Otherwise Git does not use the push address, so a push is offered only the `fetch` levels and fails; correct the remote instead of working around it. A split route's path must end in `.git`.
- A process can still ask the helper directly for the push levels. This narrows accidental exposure. It is not a security boundary between processes of the same account.
- `trinium-push` is a reserved user name.
- It was checked with real Git against a fixture server and real OpenBao in the local lab, and by unit tests. It has not been verified against GitHub.

## Checking a machine with doctor

`triniumctl doctor` checks the machine without reading a stored token or minting one. Each line is `<status> <name> <detail>`. The command exits non-zero if any line is `FAIL`; `warn` does not change the exit status.

```
ok   profile     role build-linux, 2 route(s), 1 of them short-lived token routes
ok   certificate valid until 2027-01-20
ok   identity    trust anchor and protected identity loaded
ok   server      reachable and unsealed, version 2.7.3
ok   clock       within a minute of the server
ok   login       the server accepted this machine's identity
ok   access      0 github.com/example/project.git write: not granted
ok   access      0 github.com/example/project.git read: granted
ok   helper      git-credential-trinium is on PATH
```

| Line | What it checks | If it is `FAIL` or `warn` |
| --- | --- | --- |
| `profile` | `config.json` loads and is private to the account. | Fix the file or its permissions; see `invalid Trinium configuration` below. |
| `certificate` | Validity dates of `client.pem` (cert auth only). `warn` within 14 days of the end, `FAIL` if expired or not yet valid. | Renew through the issuing CA. If not yet valid, check this machine's clock. |
| `identity` | `ca.pem`, `client.pem` and the protected identity can be used here. | Check file permissions, key pairing, the trust CA, the systemd credential or the DPAPI account. |
| `server` | Verified TLS connection to the server, unsealed, and its version. | Check DNS, the address, the trust CA and the server's seal state with the operator. |
| `clock` | `warn` if this machine and the server differ by more than a minute. | Fix the machine's time source. Grant windows follow the server's clock, so access is not affected. |
| `login` | The server accepts the identity, role and policy. | Ask the operator to check the auth role, the certificate registration and the audit log. |
| `access` | One line per app route and level, as `triniumctl access`. `not granted` is `ok` for a level that needs a window and `warn` for a standing level. With no app route one line says stored-token routes are not read; test one with `git ls-remote`. | A standing level showing `not granted` means the role's policy does not match the profile; see troubleshooting. |
| `helper` | `git-credential-trinium` is on the PATH of this process. | Put the installed directory on the PATH Git and the agent use, then relaunch. |

A failed `profile`, `identity`, `server` or `login` ends the run, so later lines are missing. Run `doctor` from the same environment as the agent, because the PATH check applies to that process only.

## Renewal, upgrade and removal

Renew through the issuing CA before expiration. Stage a new protected profile and key under the same OS account using a private staging config directory, issue the new certificate, install a new narrowly scoped role, then switch profiles and test. Revoke the old role, certificate, active sessions and any exposed provider PAT. Roll back only to an identity that remains valid and authorized. See the server guide for revocation. Monitor the certificate with `openssl x509 -in client.pem -noout -enddate` or native Windows certificate inspection.

For upgrade, verify and install a new version into its own directory, switch the trusted PATH for that process, and run the isolated routing tests. To roll back, restore the previous PATH and managed block. A profile that contains app routes is a 0.2.0 or later profile: keep a copy of the previous profile and restore it together with the previous PATH when rolling back to 0.1.0. To disengage one checkout, use `git config --local --edit` to remove only the marked Trinium block. Restore recorded remotes only where explicitly migrated. Before removing client files, revoke centrally, check all consumers, then remove the dedicated installation and profile under operator authorization. Other Git managers retain their own settings.

Moving a GitHub repository from a PAT route to an app route changes the route's user name to `x-access-token`. Regenerate and replace the managed Git block, have the operator replace the role's standing policy with the new `triniumctl policy` output, and revoke the old PAT at GitHub once the app route works.

## Troubleshooting

A context refusal means Git supplied a different host, port, path or username. Inspect public configuration and remotes without requesting a real credential. An identity error calls for checking profile permissions, key pairing, trust CA, systemd credential availability or the DPAPI account. A backend error can indicate DNS, TLS, timeout, audit failure, seal status, expired identity or an ACL denial. Use OpenBao health and protected audit records to distinguish these. A record error means an inconsistent username, malformed PAT or expired operator timestamp. A provider 401 can mean revocation, provider-side expiry or insufficient provider permission even when the local record looks valid. Avoid testing real identities with `git credential fill` because its normal output includes the PAT or minted token.

Additional cases for app routes:

| Message or symptom | Likely cause and check |
| --- | --- |
| `no access is currently granted; request it with triniumctl request` | The server refused every level in `access`. Run `triniumctl access`. If a standing level shows `not granted`, the role's standing policy on the server does not match the profile; give the operator fresh `triniumctl policy` output. Otherwise request a window. |
| `credential context refused` on an app route that normally works | `TRINIUM_LEVEL` is set to a value that is not in the route's `access` list. Unset it or correct it. |
| `invalid Trinium configuration` after editing the profile | Check the app-route rules above: `access` present and non-empty, no duplicate levels, no level in both `access` and `api`, `api` at most eight, `standing` within `access` and `api` together, `fetch` a proper subset of `access`, lowercase role, no `access`, `standing`, `fetch` or `api` on a PAT route, no `trinium-push` user name, no unknown fields. |
| `OpenBao request failed` on an app route only | Login was refused or the mint failed for a reason other than a missing grant: the permission set has not been defined, the plugin is not configured, or the server cannot reach GitHub. The operator checks the audit log and the mount. Also seen when `triniumctl request` is refused, for example by the server's rate limit on requests. |
| `the server's request limit is reached; wait a minute and try again` | `triniumctl request` was refused by the operator's rate limit on filing requests. Nothing was filed. Wait and file once; do not retry in a loop. |
| `credential record invalid or expired` on an app route | The server answered but the token or its expiry time was malformed or already past. Check the client's clock, then have the operator check the mount. |
| Push refused by GitHub with a permission error | The write window has ended, or was never opened, and the helper supplied a read token. Follow the steps for a refused push. Consider a split route so the helper refuses it first. |
| A split route still sends pushes with a read token or gets a GitHub 403 | Git is not using the push address. Check that the managed block is present in the checkout's configuration, that the remote is the plain `https://<host>/<path>` form, and that there is no `pushurl` or user name in the URL. |
| `triniumctl wait` ends with `not approved in time` | The operator has not approved yet. The request stays pending. Tell the operator; do not file another. |
| Git fails partway through a long transfer | The token's lifetime passed and Git had to authenticate again. Ask the operator about a longer lifetime. |
| `request refused: use an app route, ...` or `route index or duration invalid` | The route index points at a PAT route, the level is not in `access`, the duration is not `30m`, `2h` or a number of hours within 5 minutes to 24 hours, or the reason has non-ASCII characters or is too long. |
