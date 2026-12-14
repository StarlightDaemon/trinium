# Agent instructions for Trinium Git access

Paste the block between the markers into a project's `AGENTS.md`. It is written for any coding agent. It assumes the machine has a split route (`fetch` in the profile, see the [client guide](CLIENT.md#separating-pushes-from-fetches)), that route 0 is the project's repository, and that the route has the API levels `ci` and `pr` (`api` in the profile, see [using the GitHub API through exec](CLIENT.md#using-the-github-api-through-exec)). Change the route index or drop the API part if it does not apply.

<!-- BEGIN Trinium agent instructions -->
## Git access on this machine (Trinium)

Git here gets short-lived credentials from a helper called Trinium. You never handle a token yourself.

- Fetch, clone and `ls-remote` work without asking.
- A push needs a write window that the human operator approves. Read access does not change.

If a push is refused (the message says `no access is currently granted`, or GitHub answers 403):

1. Run `triniumctl access`. If the route's `write` line says `granted`, the cause is something else; report the exact error and stop.
2. If it says `not granted`, run once: `triniumctl request --wait <route-index> write <duration> <reason>`.
   - Choose the shortest sensible duration: `15m` for one push, `30m` for a small change, `2h` at most. Use `m` for minutes and `h` for hours.
   - Give a short factual reason in plain ASCII, at most 200 characters.
3. The command prints a line starting `python3 scripts/grants.py approve`. Give that line to the operator exactly as printed. The operator runs it; you cannot.
4. The command then waits up to 15 minutes. When it prints `Granted. Git can use it now.`, retry the push once.

If the wait times out, the request is still pending. Tell the operator: "The Trinium request is still pending; please run the approve command above, then I will retry." Do not file another request. After they reply, run `triniumctl wait <route-index> write` and retry the push.

Never:

- ask for, print, copy or store a token or password;
- edit the Trinium profile, the managed Git configuration or any credential helper setting;
- file requests in a loop, or file a second request while one is pending;
- work around a refusal with another credential, remote, SSH key or token;
- run `git credential fill`, which prints the token.

If `triniumctl doctor` is asked for, run it and report its output unchanged.

## GitHub API access (Trinium)

Pull requests and CI results go through `triniumctl exec`, which gives one command a token for one level and revokes it when the command ends.

- Read CI: `triniumctl exec <route-index> ci -- gh pr checks`. `ci` is normally granted.
- Open a pull request: run `triniumctl access`. If `pr` says `not granted`, file one request with `triniumctl request --wait <route-index> pr 15m <reason>`, give the operator the approve line exactly as printed, and wait, as for a push. Then run `triniumctl exec <route-index> pr -- gh pr create --fill`.
- The command after `--` runs directly, with no shell. It lasts at most 10 minutes.

Never:

- print, echo or store `GH_TOKEN` or `GITHUB_TOKEN`;
- run a shell, `env` or `printenv` under `exec`;
- try to merge a pull request or enable auto-merge, or ask for a level to do so.
<!-- END Trinium agent instructions -->
