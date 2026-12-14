# Gate 10 run sheet: API access against real GitHub

This is the procedure for acceptance gate 10 in [ACCEPTANCE.md](ACCEPTANCE.md). Run it only with the account owner's explicit authorization, because it creates a GitHub App and writes to a repository. The harness is `tests/gate10.py`, which reuses the gate 8 node in `tests/gate8.py`. Run everything from the source folder on the machine that runs the harness. The harness expects its tools in a folder **outside** the repository, named by the environment variable `TRINIUM_GATE_TOOLS` (default: a folder `trinium-gate-tools` beside the source folder): `bao` (the verified OpenBao binary), `openbao-plugin-secrets-github_linux_amd64` (the verified plugin), `client/` (an unpacked Trinium client package), `deployment/` (an unpacked deployment package), `gh/bin/gh` (the GitHub CLI) and `secret/` (mode 700, for the App key file).

Gate 10 passed on 2026-12-11 with this procedure ([current state](../CURRENT_STATE.md)). The split-route checks at the end were added afterwards and have not run against GitHub.

## Part 1. On GitHub (the operator)

1. **Test repository.** Create `<test-repo>` in the test account, with a README so that `main` exists. Private is preferred: on a public repository anyone can read runs and pull requests, and the harness then skips those read-refusal checks. A private repository needs a plan that allows branch protection on private repositories.
2. **Workflow.** In the web editor add `.github/workflows/gate10.yml` with the contents of `tests/gate10-workflow.yml`, committed to `main`. The App cannot add it, because no level carries the `workflows` permission.
3. **Auto-merge.** Settings, General: tick "Allow auto-merge". Otherwise the auto-merge refusal proves nothing.
4. **Protect main.** Settings, Branches (or Rules): for `main`, require a pull request before merging with 1 approval, and do not add the App to any bypass list.
5. **Test App.** Settings, Developer settings, GitHub Apps, New GitHub App. Any name, any homepage URL, webhook not active, "Only on this account". Repository permissions: Contents read and write; Metadata read; Pull requests read and write; Checks read; Commit statuses read; Actions read; Issues read and write. Nothing else: no Workflows, no Administration, no account or organization permissions.
6. **Install it** on `<test-repo>` only. Note the App ID (App settings page) and the installation ID (the number at the end of the installation page's address). Neither is secret.
7. **Private key.** Generate one on the App page and copy the file into the tools folder's `secret/` folder (mode 700), then `chmod 600` it. Nobody opens or prints it.
8. **Second repository.** Name any other private repository in the same account on which the App is not installed, for the "cannot read a second repository" check.

## Part 2. The run (on the harness machine)

```
python3 tests/gate10.py preflight
python3 tests/gate10.py serve --owner <owner> --repo <test-repo> --app-id <id> --installation <id> &
python3 tests/gate10.py bao write trinium-github/config app_id=<id> prv_key=@<key file> exclude_repository_metadata=true
python3 tests/gate10.py grants define --route 0 --installation <id>
python3 tests/gate10.py check refuse
python3 tests/gate10.py check revoked
python3 tests/gate10.py check environment
```

`define` shows six permission sets and asks once. Then, for each window, the agent files a request and the operator approves it:

```
python3 tests/gate10.py client triniumctl request 0 <level> 30m gate 10
python3 tests/gate10.py grants approve gate10 <request id>
```

After each approval, confirm with `python3 tests/gate10.py client triniumctl access` that the level shows `granted` before running its checks.

| Window | Checks to run while it is open |
| --- | --- |
| none yet (split node only) | `check split-refuse` |
| `write` | `check branch`, and on a split node `check split-push` |
| `pr` | `check pr`, then `check pr-limits --other <second repo>` |
| `write` (still open) | `check write-limits --other <second repo>` |
| `logs` | `check logs` |
| `issues` | `check issues` |

Finish with `python3 tests/gate10.py audit-check`, look at the pull request on GitHub (it must be open, unmerged, and authored by the App's bot), then `python3 tests/gate10.py down`.

**Split-route push (OL-015).** Start the node with `serve --split ...` to make the route a split route (`"fetch": ["read"]`). The checkout then pushes through the `trinium-push@github.com` address, so `check branch` and every later push also go through it. `check split-refuse` runs before any write window and requires the helper itself to refuse the push with `no access is currently granted` (no branch appears on GitHub). `check split-push` runs in a write window and requires GitHub to accept a push made through the push address, with the helper answering `x-access-token`; it also requires a push pinned to `read` to be refused and, on a private repository only, a fetch pinned to `write` to be refused. Known limits: the check does not see which user name the helper answered with (the helper always answers `x-access-token`, and GitHub may accept an installation token under other names), and like the other read checks it treats an unreachable or rate-limited GitHub API as a private repository. Added on 2026-12-11 and smoke-tested only with placeholder names (node start, push address present); neither split check has run against GitHub.

Which check covers which pass condition: (a) `pr`; (b) `refuse` and `pr`; (c) `pr-limits`; (d) and (e) `write-limits`; (f) `revoked`; (g) `pr` and `environment`. The extra conditions (logs, no re-run, no status, second repository, no token text) are in `logs`, `pr-limits`, `write-limits` and `audit-check`.

## Part 3. Afterwards (the operator)

Delete the App's private key and the App, delete the key file from the `secret/` folder, and delete the test repository. Keep sanitized results outside the repository: statuses and public facts only, never token values.

## Known limits of the harness

- One token does leave the command on purpose: `check revoked` passes it over a private pipe to the harness, which needs it to ask GitHub after the command has ended. It is never printed or stored.
- Outputs of the commands are kept in memory-backed temporary storage until `down`, after a scan for token text.
- The run of 2026-12-11 used GitHub CLI 2.107.0 from the publisher's release, checked against the publisher's checksum list only and kept in the tools folder, not installed system-wide.
- The session lifetime is 300 seconds, not the 15-minute default.
