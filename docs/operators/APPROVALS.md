# Approving access

This guide is for the person who decides whether a machine account may mint GitHub tokens. It covers `scripts/grants.py`, run on a trusted operator station. Server setup, the three operator policies and the GitHub App are in the [server guide](SERVER.md). The requester's side is in the [client guide](CLIENT.md). Version 0.3.0 changes durations to minutes, adds `--for`, and lets `define` cover every default level at once; these were run in the local lab only. The procedures here are written from the tool and the [design](../DESIGN.md). Requesting, listing, approving, refusal of ineligible and malformed requests, window expiry and `revoke` have been run in the local lab against a real OpenBao server with a stand-in for the token engine. The plugin and real GitHub, including `revoke --now`, were run afterwards in gates 7 and 8 (2026-12-10) and gate 10 (2026-12-11). [Current state](../CURRENT_STATE.md) holds the details.

## Two kinds of access

- **Standing access** is permanent. The role's own policy lets it mint tokens for a repository at a level, normally `read`, at any time. It is set up once by the provisioning operator from `triniumctl policy` output and is not handled by this tool. Changing it means replacing that policy.
- **A window** is temporary. It lets a role mint tokens at a level, normally `write`, until a fixed end time. You open it by approving a request or by granting it directly. OpenBao enforces the end time itself; nothing has to run for the window to close.

Either way the role never chooses what a token can do. Each repository and level has a *permission set* stored on the server that fixes one GitHub App installation, one repository and a list of permissions. A window is permission to mint from one set.

## Before you start

Use an account on the operator station that has `triniumctl` on PATH and, in its own Trinium configuration directory, the public profile (`config.json`) and `ca.pem` for the server. Every command prompts `Short-lived operator token:` and reads it without echo. Use a token issued to you by name with a short lifetime and the policy for the task: provisioner for `define`, approver for everything else, with the revoker policy added only when you need `revoke --now`. The approver token is an administrative credential; do not store it, and never give it to an agent.

All times are UTC and come from the server's clock, because the server enforces them. Durations run from 5 minutes to 24 hours. Write them as `30m` or `2h` with `--for`, or as whole hours with the older `--hours N`.

## Define a permission set

A set has to exist, and the role has to be made eligible for it, before any window can be opened. This is a provisioner task and is done once per route and level:

```sh
python3 scripts/grants.py define --route 0 --installation <installation-id>
```

Without `--level` this defines every level of the route that has default permissions (`read`, `write` and the API levels `ci`, `logs`, `pr`, `issues` and `merge`), shows each one, and asks for one confirmation. If the route lists `logs` or `merge` and you do not want that level for this repository, define the others with `--level` instead (see the caution under [API levels](#api-levels)). Other levels are listed as skipped; define those with `--level` and `--permissions`. `--level L` defines one level only.

`--route` is the zero-based position of an app route in the operator station's profile. The tool checks that the installation belongs to the repository's owner, prints the set name, repository, permissions and the role that becomes eligible, and waits for `yes`. `--role R` makes a different role eligible; `--permissions name=read|write,...` replaces the default permissions and needs `--level`. Details are in the [server guide](SERVER.md#define-permission-sets).

Defining a set opens nothing. Standing access still needs the role's policy, and a window still needs a grant.

## See what is waiting

```sh
python3 scripts/grants.py pending
```

Each line shows the role, the request ID, when the server received it, and what was asked:

```
build-linux 0123456789abcdef0123456789abcdef 2026-12-09T14:02:11Z write on github.com/example/project.git for 45 minute(s): merge fix for issue 12
```

The role and the time come from the server: a machine can only file requests under its own role. Everything after the time was written by the requester. A line marked `MALFORMED` is a record the tool will not act on; deny it. At most 50 requests are shown per role, followed by a count of the rest.

OpenBao does not notify anyone of a new request; the optional [notifier](SERVER.md#notify-the-operator-of-pending-requests) can. Without it, expect the requester to send you the approve command.

## Approve

```sh
python3 scripts/grants.py approve build-linux 0123456789abcdef0123456789abcdef
```

The tool validates the request, looks up the eligibility record and the stored permission set, and shows:

```
Role build-linux asks for write access
  repository: github.com/example/project.git
  stated reason (written by the requester): merge fix for issue 12
  the server will mint: installation <installation-id>, repository project, permissions contents=write, metadata=read
  window: 45 minute(s) from now
Approve? Type yes to continue:
```

How far to trust each line:

| Line | Source | Trust |
| --- | --- | --- |
| Role | The path the request was stored under, which you typed. Server policy confines each machine to its own role. | Trustworthy. |
| Access level and `repository:` | The eligibility record an operator wrote with `define`. Not taken from the request. | Trustworthy. |
| `the server will mint:` | The permission set as stored on the server right now. This is the actual scope of every token in the window. | Trustworthy. Read this line most carefully. |
| `stated reason` | Free text from the requester. | Not verified. It is a note, not evidence. A compromised agent can write anything here. |
| `window:` | The time the requester asked for, unless you passed `--for` or `--hours`. | Your decision. Use `--for 30m` or `--for 2h` (or `--hours N`) to set a different length; your value wins. |

Type `yes` to approve. Anything else leaves everything unchanged. On approval the tool records the grant, rewrites the role's window policy, deletes the request and prints the end time. The window is open from that moment; the requester can confirm with `triniumctl access`.

The tool refuses, and changes nothing, when the request is malformed, when the role has not been made eligible for that repository and level, or when the stored permission set does not fix an installation, exactly one repository and a permission list.

Approving a level that already has an open window for that role keeps whichever end time is later. An approval never shortens a window; to shorten one, revoke it and grant again.

## Deny and purge

```sh
python3 scripts/grants.py deny build-linux 0123456789abcdef0123456789abcdef
python3 scripts/grants.py purge build-linux
```

`deny` deletes one request and grants nothing. It prints the same confirmation whether or not that ID existed, so check the ID against `pending`. `purge` deletes every pending request for a role after you type `yes`; use it when a role has flooded its queue. Neither tells the requester anything. Unanswered requests do not expire; deny or purge them.

## Grant without a request

```sh
python3 scripts/grants.py grant build-linux --mount trinium-github \
  --set example.project.git.write.05fd132a159b --for 2h
```

This opens the same kind of window on your own initiative. The same eligibility and scope checks apply, the same trustworthy lines are shown, and `yes` is required. The set name for a route and level is printed by `define` and by `triniumctl routes`.

## See open windows

```sh
python3 scripts/grants.py active
python3 scripts/grants.py active build-linux
```

```
build-linux trinium-github/token/example.project.git.write.05fd132a159b until 2026-12-09T18:02:40Z (3h41m left)
```

Only windows appear here. Standing access is not listed, because it is not a grant.

## End a window early

```sh
python3 scripts/grants.py revoke build-linux --set example.project.git.write.05fd132a159b
python3 scripts/grants.py revoke build-linux --all
```

If no window matched, the tool says `nothing was removed`. It always adds that standing access is unchanged, because standing access is not a grant. Without `--now`, the window closes immediately for new tokens: the next mint at that level is refused. Tokens already handed out keep working until the sessions that minted them expire, which is at most the role's token lifetime, 15 minutes by default.

```sh
python3 scripts/grants.py revoke build-linux --set example.project.git.write.05fd132a159b --now
```

With `--now` the tool also asks OpenBao to revoke the outstanding token leases for each permission set it removed, and the plugin then revokes those tokens at GitHub. This needs the revoker policy on your token. Two things to know:

- It works per permission set, not per role. Every outstanding token minted from that set is revoked, including tokens another eligible role minted from it.
- Revocation at GitHub is best effort. If GitHub cannot be reached the plugin retries a few times and then gives up quietly, and the token lasts until GitHub's own expiry, at most one hour after it was minted.

`--set` with `--now` works even after the window has already ended by time, so it can cut off the last tokens of an expired window. `--set` names a set on the `trinium-github` mount unless `--mount` says otherwise. `--all --now` covers only windows still open. To end everything one machine holds, revoke its sessions by accessor as described in the [server guide](SERVER.md#withdrawing-a-machine-with-app-routes).

## See the history

```sh
python3 scripts/grants.py history
python3 scripts/grants.py history build-linux --limit 20
```

```
2026-12-09T14:21:05Z build-linux granted trinium-github/token/example.project.git.write.05fd132a159b until 2026-12-09T18:21:05Z (request 3f9c0a1b2c3d4e5f60718293a4b5c6d7)
2026-12-09T15:02:40Z build-linux revoked trinium-github/token/example.project.git.write.05fd132a159b (issued tokens left to expire)
```

Every approval, direct grant and revocation made with `grants.py` adds one record under `trinium/data/history/<role>/`. The list is oldest first and shows the latest 50 unless `--limit` says otherwise. Times are the server's.

- **What is not in it.** A window that simply ran out leaves no record of its own; the grant line already says when it ended. Requests that were denied or purged, the requester's reason, and tokens minted inside a window are not recorded here. The OpenBao audit log has every server call and remains the authoritative record.
- **Write-once.** The approver policy lets the tool add records and read them, not change or delete one. Someone holding an approver token could still add a false record, so treat the history as a convenience for review, not as evidence.
- **Never in the way.** If a record cannot be written, the grant or revocation still happens and the tool prints a warning. On a server set up before this command existed, add the two `trinium/.../history/*` paths from `deploy/openbao/approver.example.hcl` to the approver policy (the bootstrap script offers the replacement).
- **Upkeep.** Records are small and are never removed by the tool. An administrator can delete old ones under `trinium/metadata/history/`.

## API levels

Besides Git, an agent can use GitHub's web API through `triniumctl exec` (see the [client guide](CLIENT.md#using-the-github-api-through-exec)). The route's `api` list in the profile names the levels. They are permission sets like `read` and `write`: you define them with `define`, make roles eligible, and open windows or standing access the same way. The Git helper never receives an API level, and `exec` accepts only API levels, so a push never gets a pull request token or the reverse.

`define` has these defaults. Review the line `the server will mint:` as for any set.

| Level | Permissions | What an agent can do | What it cannot do |
| --- | --- | --- | --- |
| `ci` | `checks=read`, `statuses=read`, `pull_requests=read`, `metadata=read` | See whether checks and statuses passed. Read pull requests, reviews and comments. | Read workflow logs. Change anything. |
| `logs` | `actions=read`, `metadata=read` | Read workflow run logs and artifacts. | Re-run, cancel or dispatch workflows. Change anything. |
| `pr` | `pull_requests=write`, `metadata=read` | Open, edit, comment on, label and review pull requests. | Merge, enable auto-merge or push (no `contents` permission). Read checks. Change workflow files. |
| `issues` | `issues=write`, `metadata=read` | Open, edit and label issues. | Anything on code, checks or workflows. |
| `merge` | `contents=write`, `pull_requests=write`, `metadata=read` | Merge a pull request once GitHub's rules allow it. It can also push, because merging needs `contents=write`. | Get past a rule GitHub enforces on the branch. Change workflow files. |

No level carries Actions write, checks or statuses write, or `workflows`. Only `merge` carries `contents` write. Anyone with write access can set a commit status, so a level that could write checks or statuses would let an agent report its own pass.

**Standing or window.**

| Level | Recommendation |
| --- | --- |
| `ci` | Standing is reasonable. It only reads, and it carries no log contents. |
| `issues` | A window is the safer default. Standing is your call: it can create noise but not change code. |
| `pr` | An approved window by default. The condition for letting it become standing was a test against real GitHub showing that a `pr` token cannot merge or enable auto-merge; gate 10 showed that on 2026-12-11, so standing `pr` is the owner's decision. |
| `merge` | Opt-in per repository, and only where GitHub enforces a rule on the default branch: a pull request with one approval, no bypass, stale approvals dismissed on new commits, and approval of the most recent push required. With that rule the owner's approval on GitHub is the gate and standing is reasonable; without it `merge` is the same as unreviewed write. In pilot testing a `merge` token was refused before approval and again after a commit pushed following an approval, and merged only after a fresh approval. Not yet tested: whether an agent's token can approve a pull request that the owner opened. |
| `logs` | Opt-in per repository, and a window. Do not define it for a repository whose workflows might print a secret. |

**The `logs` caution.** CI logs can contain secrets, and GitHub states that redaction of secrets in logs is not guaranteed. An agent with `logs` can read, and put into its own transcript, whatever the workflows printed. Define `logs` only for repositories where you accept that.

**What `pr` still allows.** A pull request is a way to put text and code in front of you and of CI. An agent with `pr` can open misleading pull requests or comment at volume. A pull request from a branch in the same repository can run CI with that repository's secrets (see the [threat model](../security/THREAT-MODEL.md)). Check the workflows' triggers and what secrets they expose before giving any agent `write` and `pr` on the same repository.

**Before you give any repository a `write` level: protect its main branch.** A token with `contents=write` can merge a pull request through the API and can push to the default branch unless GitHub prevents it. For every repository with a `write` level, turn on branch protection (or a ruleset) for the main branch that requires a pull request with human review, and do not let the App bypass it. Trinium does not check this setting. The acceptance test (gate 10) proves that a `write` token is refused on a protected branch. **GitHub does not enforce rulesets or branch protection on private repositories of a personal account on the free plan** (GitHub's ruleset form said so in December 2026). There the brake does not exist: use write windows with no standing `write` or `merge`, make the repository public, or move it to an organization on a plan that enforces rules.

Windows for API levels are approved, listed and revoked with the same commands as for Git levels. A token minted by `exec` ends when the command ends; `revoke --now` still ends any that are running.

## What a window does and does not limit

It limits:

- **Which repository.** One, fixed by the permission set.
- **What can be done to it.** The permissions in the set, for example `contents=write`.
- **For how long.** New tokens stop at the end time. OpenBao checks the time on every request.

It does not limit:

- **Who on the machine uses it.** Any process running under that OS account can mint a token during the window, not only the agent that asked.
- **Which Git operation.** Unless the route is split (`fetch` in the profile, see the [client guide](CLIENT.md#separating-pushes-from-fetches)), a fetch during a write window also receives a write token. Even on a split route, a process that asks the helper directly can get the write token.
- **What is pushed.** The window says nothing about branches or content. Branch protection and required reviews at GitHub are separate controls, as is the push approval inside the agent harness.
- **The last minutes.** A token minted just before the end stays valid for up to the token lifetime unless you use `revoke --now`.
- **Reuse of a token.** The requester receives a real token and could copy it elsewhere for as long as it lives.

Pushes made in a window appear at GitHub as made by the App. Commit authorship still comes from the Git configuration on the machine.

## Worked example

The names are the synthetic ones in `deploy/openbao/profile.example.json`: role `build-linux`, route 0 is `github.com/example/project.git` with `access` of `write` then `read`, and `read` standing.

1. An agent on the build machine tries to push and is refused. Without a split route GitHub refuses it, because the helper supplied a read token; on a split route the helper refuses it with `no access is currently granted`. The agent runs `triniumctl access` and sees `0 github.com/example/project.git write: not granted`.
2. The agent runs `triniumctl request --wait 0 write 2h merge fix for issue 12` and sends you the line it printed, then waits: `python3 scripts/grants.py approve build-linux 0123456789abcdef0123456789abcdef`.
3. You run `python3 scripts/grants.py pending` and find the same role and ID, received a minute ago.
4. You run the approve command with `--for 45m`, because forty-five minutes is enough. You check that the screen says role `build-linux`, repository `github.com/example/project.git`, and that the server will mint `repository project, permissions contents=write, metadata=read`. You read the reason as a note. You type `yes`. The tool prints `Granted until 2026-12-09T14:48:05Z.`
5. The agent's `wait` prints `Granted. Git can use it now.` (or it runs `triniumctl access` and sees `write: granted`), and it pushes.
6. The work finishes after thirty minutes. You run `python3 scripts/grants.py revoke build-linux --set example.project.git.write.05fd132a159b --now` rather than leaving the window open. The agent's next fetch receives a read token again.
7. Had you done nothing, the window would have closed by itself at 14:48:05 UTC, and the last write token would have been revoked within 15 minutes after that.
