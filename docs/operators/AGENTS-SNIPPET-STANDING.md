# Agent instructions for Trinium: standing write and merge after approval

Paste the block between the markers into the `AGENTS.md` of a repository whose route has standing `write`, `read`, `ci`, `pr` and `merge` (see the [approvals guide](APPROVALS.md#api-levels)) and whose default branch GitHub protects with an enforced rule: a pull request with one approval, no bypass, stale approvals dismissed, approval of the most recent push required. Replace `<route>` with the route's index from `triniumctl routes`. It assumes `scripts/trinium-pr.py` from the deployment package is installed as `~/.local/lib/trinium/tools/trinium-pr.py`. For a repository where pushes need an approved window, use the [window snippet](AGENTS-SNIPPET.md) instead.

Every agent tool running under the enrolled account gets the same rights; Trinium cannot tell them apart.

<!-- BEGIN Trinium agent instructions -->
## Git and GitHub access on this machine (Trinium)

Git here gets short-lived GitHub credentials from a helper called Trinium. You never see, ask for or handle a token. Use the full paths below; put `~/.local/lib/trinium/1.0.0` on PATH if `triniumctl` is not found.

**What you may do without asking:** fetch, pull, and push to your own branches. Never push to `main`: GitHub refuses it, and trying is a mistake to report, not to work around.

**Getting work into `main`:** always through a pull request that the owner approves on GitHub.

1. Push your branch: `git push -u origin <branch>`.
2. Open the pull request (it also asks the owner to review it):
   `triniumctl exec <route> pr -- python3 -I ~/.local/lib/trinium/tools/trinium-pr.py open <branch> "<short title>"`
   For a longer description, write it to a file first and add `--body-file <file>`.
3. Give the owner the approval message the command prints, **exactly as printed**, at the end of your reply. It looks like:

   > Ready for your approval: \<title\>
   > https://github.com/\<owner\>/\<repo\>/pull/\<n\>/files
   > Click Review changes -> Approve -> Submit review. I'll merge once you've approved.

   Above it, say in plain words what changed and why, especially when many files changed, so the owner does not have to read every file.
4. Stop and wait. Do not merge until the owner says they have approved.
5. When they say so, check and merge:
   `triniumctl exec <route> ci -- python3 -I ~/.local/lib/trinium/tools/trinium-pr.py status <n>`
   `triniumctl exec <route> merge -- python3 -I ~/.local/lib/trinium/tools/trinium-pr.py merge <n>`
   If `merge` says the commit is not approved although the owner said they approved, tell them GitHub shows no submitted approval: choosing Approve is not enough, they must also click Submit review. The merge only happens if the owner approved the latest commit. If you push anything after their approval, that approval no longer counts: give them the approval message again (run `status <n>` to print it) and wait.

**If something is refused:** run `triniumctl access` and `triniumctl doctor`, and report their output and the exact error unchanged. Do not retry in a loop.

**Never:**
- ask for, print, copy or store a token or password, or run `env`, `printenv` or a shell under `triniumctl exec`;
- run `git credential fill` (it prints a token);
- edit the Trinium profile (`~/.config/trinium/`), the Trinium block in `.git/config`, or any credential helper setting;
- work around a refusal with another credential, remote, SSH key or token;
- merge without the owner's approval of the latest commit, or approve anything yourself.
<!-- END Trinium agent instructions -->
