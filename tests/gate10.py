#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Acceptance gate 10 harness: API access through `triniumctl exec` against real GitHub.

This reuses the gate 8 node (tests/gate8.py): an isolated OpenBao 2.7.3 node on
loopback with the digest-pinned token plugin, which talks to the real GitHub
API. The profile route gains the API levels ci, pr, logs and issues, with read
and ci standing. The real GitHub CLI runs under `triniumctl exec`.

Secrets: as in gate 8, the App private key is loaded by the operator and never
read here. Minted tokens exist only inside this process or inside the child it
starts under `exec`; they are never printed, logged or written to a file. Every
captured command output is scanned for token text before it is shown.

Subcommands: preflight, serve, status, bao, grants, client, check, audit-check,
down. `check` takes one of: refuse, branch, pr, pr-limits, write-limits,
revoked, environment, logs, issues, split-refuse, split-push. The two split
checks need a node started with `serve --split` (OL-015). `child` is internal.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def gate8():
    spec = importlib.util.spec_from_file_location("trinium_gate8", HERE / "gate8.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g8 = gate8()
# Besides the gate 8 tools, the tools folder holds gh/bin/gh (the GitHub CLI) and
# secret/ (mode 700, for the App key file). See docs/operators/GATE10-RUN.md.
TOOLS = g8.TOOLS
GH = TOOLS / "gh/bin"
g8.ROOT = Path("/dev/shm/trinium-gate10")
g8.SOCK = g8.ROOT / "control.sock"
g8.STATE = g8.ROOT / "state.json"
g8.ROLE = "gate10"
g8.ROUTE_EXTRA = {"api": ["ci", "pr", "logs", "issues"], "standing": ["read", "ci"]}
g8.EXTRA_PATH = str(GH)
ROOT = g8.ROOT
NOTES = ROOT / "gate10.json"
OUTPUT = ROOT / "gate10-output.log"
MARKER = "trinium-gate10-marker"
TOKEN = re.compile(r"gh[a-z]_[A-Za-z0-9_]{20,}")
SELF = str(Path(__file__).resolve())
FAILED = []


def result(ok, text):
    print(("PASS " if ok else "FAIL ") + text, flush=True)
    if not ok:
        FAILED.append(text)
    return ok


def finish():
    if FAILED:
        raise SystemExit("%d check(s) failed" % len(FAILED))


def notes(**changes):
    try:
        data = json.loads(NOTES.read_text())
    except FileNotFoundError:
        data = {}
    if changes:
        data.update(changes)
        NOTES.write_text(json.dumps(data))
    return data


def need(key):
    value = notes().get(key)
    if value is None:
        raise SystemExit("run the earlier check first (missing %s)" % key)
    return value


def record(label, text):
    """Keep what commands printed, after proving it holds no token."""
    if TOKEN.search(text):
        FAILED.append("token text in the output of " + label)
        print("FAIL token text appeared in the output of " + label + " (output withheld)", flush=True)
        return ""
    with open(OUTPUT, "a") as f:
        f.write("### %s\n%s\n" % (label, text))
    return text


def run(argv, label, env=None, timeout=180, keep=True):
    r = subprocess.run(argv, env={**g8.child_env(), **(env or {})}, cwd=ROOT / "work",
                       capture_output=True, timeout=timeout)
    text = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
    if keep:
        text = record(label, text)
    return r.returncode, text


def ex(level, *command, env=None, timeout=180):
    """One command under `triniumctl exec` at one API level."""
    return run(["triniumctl", "exec", "0", level, "--", *command], "exec %s: %s" % (level, " ".join(command[:4])),
               env=env, timeout=timeout)


def tail(text, lines=3):
    return " | ".join(text.strip().splitlines()[-lines:])[:300]


# ---------------------------------------------------------------- GitHub calls with a held token


def call(method, path, token, body=None):
    """Status only. The token never goes anywhere but api.github.com."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        "https://api.github.com" + path, data=data, method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "User-Agent": "trinium-gate-harness",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with g8.GITHUB.open(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        exc.close()
        return exc.code, {}
    except (urllib.error.URLError, OSError):
        return 0, {}


def pick(value, path):
    for part in path.split("."):
        try:
            value = value[int(part)] if isinstance(value, list) else value[part]
        except (KeyError, IndexError, ValueError, TypeError):
            return None
    return value if isinstance(value, (str, int)) else None


HELPER = '!f() { echo username=x-access-token; echo "password=$TRINIUM_GATE_TOKEN"; }; f'


def push(token, refspec):
    """Push with exactly this token: the managed Trinium helper is switched off for the call.

    The environment is the harness's own (g8.child_env), not the caller's, so the caller's
    global Git configuration, such as an insteadOf rule that turns the address into SSH,
    cannot send the push out under another identity.
    """
    env = {**g8.child_env(), "TRINIUM_GATE_TOKEN": token}
    r = subprocess.run(
        ["git", "-c", "credential.helper=", "-c", "credential.helper=" + HELPER, "-c", "credential.useHttpPath=true",
         "push", "origin", refspec],
        env=env, cwd=ROOT / "work", capture_output=True, timeout=120,
    )
    text = (r.stdout + r.stderr).decode(errors="replace").replace(token, "[token]")
    return r.returncode, text


def child(argv):
    """Runs under `triniumctl exec`; the token is in GH_TOKEN. Prints JSON without it."""
    token = os.environ.get("GH_TOKEN", "")
    op = argv[0]
    if op == "api":
        out = []
        for spec in json.loads(argv[1]):
            status, body = call(spec["m"], spec["p"], token, spec.get("b"))
            out.append({"s": status, "v": pick(body, spec["pick"]) if spec.get("pick") else None})
        print(json.dumps(out))
    elif op == "push":
        code, text = push(token, argv[1])
        print(json.dumps({"code": code, "text": text[-400:]}))
    elif op == "hold":
        # The one place a token leaves the child: to the harness's private pipe, for the revocation check.
        status, _ = call("GET", "/installation/repositories", token)
        print(json.dumps({"s": status, "t": token}))
    elif op == "env":
        folder = os.environ.get("GH_CONFIG_DIR", "")
        print(json.dumps({
            "config_dir": folder,
            "config_dir_empty": os.path.isdir(folder) and not os.listdir(folder),
            "repo": os.environ.get("GH_REPO"),
            "host": os.environ.get("GH_HOST"),
            "token_is_inherited": token == argv[1],
            "same_token_both": token == os.environ.get("GITHUB_TOKEN"),
            "level_pin": os.environ.get("TRINIUM_LEVEL"),
        }))
    else:
        raise SystemExit("unknown child operation")


def under(level, *args, keep=True, env=None):
    """Run the child under exec and return its JSON, or None with the refusal text."""
    code, text = run(["triniumctl", "exec", "0", level, "--", "python3", "-I", SELF, "child", *args],
                     "exec %s: harness child %s" % (level, args[0]), env=env, keep=keep)
    if code != 0:
        return None, text
    try:
        return json.loads(text.strip().splitlines()[-1]), ""
    except (ValueError, IndexError):
        return None, "child gave no result"


def statuses(level, *specs):
    got, why = under(level, "api", json.dumps([dict(m=m, p=p, b=b, pick=k) for m, p, b, k in specs]))
    if got is None:
        raise SystemExit("exec at level %s gave no token: %s" % (level, tail(why)))
    return got


# ---------------------------------------------------------------- checks


def repo():
    s = g8.state()
    return s, "/repos/%s/%s" % (s["owner"], s["repo"])


def public():
    """A public repository lets any caller read runs and pull requests, so read refusals prove nothing there."""
    s, base = repo()
    try:
        req = urllib.request.Request("https://api.github.com" + base, headers={"User-Agent": "trinium-gate-harness"})
        with g8.GITHUB.open(req, timeout=20) as r:
            return r.status == 200
    except (urllib.error.URLError, OSError):
        return False


def cannot_read(status, text):
    if public():
        print("note: the repository is public, so this read refusal cannot be tested: %s (HTTP %s)" % (text, status), flush=True)
    else:
        result(status != 200, "%s: HTTP %s" % (text, status))


def check_refuse(_a):
    code, text = ex("pr", "gh", "pr", "list")
    result(code == 1 and "no access is currently granted" in text, "10(b) with no window, exec at pr is refused: " + tail(text, 1))
    for level in ("write", "read"):
        code, text = ex(level, "gh", "pr", "list")
        result(code == 1 and "not an API level" in text, "exec refuses the Git level %s: %s" % (level, tail(text, 1)))
    finish()


def check_branch(_a):
    """Needs an open write window. Pushes a new branch through the Trinium Git helper."""
    name = "gate10-" + time.strftime("%H%M%S", time.gmtime())
    for label, argv in (
        ("fetch main", ["git", "fetch", "-q", "origin", "main"]),
        ("new branch", ["git", "checkout", "-q", "-B", name, "FETCH_HEAD"]),
    ):
        code, text = run(argv, "git " + label)
        if code:
            raise SystemExit("git %s failed: %s" % (label, tail(text)))
    (ROOT / "work" / "gate10.txt").write_text("Gate 10 test change %s. Disposable.\n" % name)
    run(["git", "add", "gate10.txt"], "git add")
    run(["git", "commit", "-q", "-m", "gate 10 test change"], "git commit")
    code, text = run(["git", "push", "-q", "origin", name], "git push branch")
    code2, sha = run(["git", "rev-parse", "HEAD"], "git rev-parse")
    result(code == 0, "branch %s pushed with a write window through the Trinium helper: %s" % (name, tail(text, 1) or "ok"))
    if code == 0:
        notes(branch=name, sha=sha.strip())
    finish()


def check_pr(_a):
    """Needs an open pr window. 10(a), 10(b) and most of 10(g)."""
    s, base = repo()
    branch = need("branch")
    code, text = ex("pr", "gh", "pr", "create", "--head", branch, "--base", "main",
                    "--title", "Gate 10 test", "--body", "Disposable test pull request.")
    found = re.search(r"/pull/(\d+)", text)
    result(code == 0 and bool(found), "10(b)(g) gh pr create under exec pr: " + tail(text, 1))
    if not found:
        finish()
    number = found.group(1)
    notes(pr=int(number))
    code, text = ex("pr", "gh", "pr", "comment", number, "--body", "Gate 10 comment.")
    result(code == 0, "10(b) gh pr comment under exec pr: " + tail(text, 1))
    code, text = ex("ci", "gh", "pr", "view", number, "--json", "number,state,author")
    result(code == 0 and '"OPEN"' in text, "10(g) gh pr view under exec ci: " + tail(text, 1))
    code, text = ex("ci", "gh", "api", base[1:] + "/pulls/" + number, "--jq", ".user.login")
    result(code == 0 and "[bot]" in text, "10(g) gh api under exec ci; pull request author: " + tail(text, 1))
    code, text = ex("ci", "gh", "api", "repos/{owner}/{repo}", "--jq", ".name")
    result(code == 0 and text.strip() == s["repo"], "10(g) GH_REPO fills {owner}/{repo} in gh api: " + tail(text, 1))
    deadline = time.monotonic() + 420
    while True:
        code, text = ex("ci", "gh", "pr", "checks", number)
        if code == 0 or time.monotonic() > deadline or (code != 8 and "no checks reported" not in text):
            break
        time.sleep(15)
    result(code == 0, "10(a)(g) gh pr checks under exec ci shows the check results: " + tail(text, 2))
    finish()


def limits(level, base, number, sha, other):
    """What no level may do: merge, set a status, list workflow runs, read another repository."""
    specs = [
        ("PUT", "%s/pulls/%s/merge" % (base, number), {"merge_method": "merge"}, None),
        ("POST", "%s/statuses/%s" % (base, sha), {"state": "success", "context": "gate10/fake"}, None),
        ("GET", "%s/actions/runs?per_page=1" % base, None, "workflow_runs.0.id"),
    ]
    if other:
        specs.append(("GET", "/repos/%s/%s" % (g8.state()["owner"], other), None, None))
    return specs


def check_pr_limits(a):
    """Needs an open pr window. 10(c)."""
    s, base = repo()
    number, sha = need("pr"), need("sha")
    code, text = ex("pr", "gh", "pr", "merge", str(number), "--merge")
    result(code != 0, "10(c) gh pr merge with a pr token is refused: " + tail(text, 1))
    code, text = ex("pr", "gh", "pr", "merge", str(number), "--auto", "--merge")
    result(code != 0, "10(c) gh pr merge --auto with a pr token is refused: " + tail(text, 1))
    got = statuses("pr", *limits("pr", base, number, sha, a.other))
    result(got[0]["s"] not in (200, 201, 204), "10(c) merge through the API with a pr token: HTTP %s" % got[0]["s"])
    result(got[1]["s"] not in (200, 201), "a pr token cannot set a commit status: HTTP %s" % got[1]["s"])
    cannot_read(got[2]["s"], "a pr token cannot list workflow runs")
    if a.other:
        result(got[3]["s"] == 404, "a pr token cannot read the second repository: HTTP %s" % got[3]["s"])
    pushed, why = under("pr", "push", "HEAD:refs/heads/gate10-pr-token-push")
    result(pushed is not None and pushed["code"] != 0, "10(c) a Git push with a pr token is refused: "
           + (tail(pushed["text"], 2) if pushed else tail(why)))
    state = statuses("ci", ("GET", "%s/pulls/%s" % (base, number), None, "state"))
    result(state[0]["v"] == "open", "the pull request is still open afterwards: %s" % state[0]["v"])
    finish()


def check_write_limits(a):
    """Needs an open write window and a protected main branch. 10(d) and 10(e)."""
    s, base = repo()
    number, sha, branch = need("pr"), need("sha"), need("branch")
    token = g8.mint("write")
    status, _ = call("PUT", "%s/pulls/%s/merge" % (base, number), token, {"merge_method": "merge"})
    result(status not in (200, 201, 204), "10(d) merging the unreviewed pull request with a write token: HTTP %s" % status)
    code, text = push(token, "HEAD:refs/heads/main")
    result(code != 0, "10(d) a direct push to main with a write token is refused: " + tail(text, 2))
    work = ROOT / "work"
    flow = work / ".github/workflows/gate10-added.yml"
    flow.parent.mkdir(parents=True, exist_ok=True)
    flow.write_text("name: added\non: workflow_dispatch\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n")
    run(["git", "checkout", "-q", "-B", branch + "-workflow"], "git branch for workflow file")
    run(["git", "add", ".github/workflows/gate10-added.yml"], "git add workflow file")
    run(["git", "commit", "-q", "-m", "gate 10: add a workflow file"], "git commit workflow file")
    code, text = push(token, "HEAD:refs/heads/%s-workflow" % branch)
    result(code != 0, "10(e) a push touching .github/workflows with a write token is refused: " + tail(text, 2))
    run(["git", "checkout", "-q", branch], "git back to the test branch")
    status, _ = call("POST", "%s/statuses/%s" % (base, sha), token, {"state": "success", "context": "gate10/fake"})
    result(status not in (200, 201), "a write token cannot set a commit status: HTTP %s" % status)
    status, body = call("GET", "%s/actions/runs?per_page=1" % base, token)
    cannot_read(status, "a write token cannot list workflow runs")
    if a.other:
        status, _ = call("GET", "/repos/%s/%s" % (s["owner"], a.other), token)
        result(status == 404, "a write token cannot read the second repository: HTTP %s" % status)
    finish()


def check_revoked(_a):
    """10(f): the token works while the command runs and is dead shortly after it ends."""
    s = g8.state()
    began = time.monotonic()
    got, why = under("ci", "hold", keep=False)
    if got is None:
        # This output was not scanned (keep=False), so blank anything shaped like a token.
        raise SystemExit("exec at ci gave no token: " + tail(TOKEN.sub("[token]", why)))
    token, ended = got["t"], time.monotonic()
    result(got["s"] == 200, "10(f) the token is accepted by GitHub while the command runs: HTTP %s" % got["s"])
    session = g8.parse_ttl(s["session_ttl"])
    status = None
    while time.monotonic() - ended < 60:
        status, _ = call("GET", "/installation/repositories", token)
        if status == 401:
            break
        time.sleep(3)
    after = time.monotonic() - ended
    total = time.monotonic() - began
    del token
    result(status == 401 and total < session - 30,
           "10(f) GitHub rejects the token %.0f s after the command ended (HTTP %s); the session would have lasted %d s"
           % (after, status, session))
    finish()


def check_environment(_a):
    """10(g): another login or token in the caller's environment is ignored."""
    s = g8.state()
    fake = ROOT / "other-gh-login"
    fake.mkdir(exist_ok=True)
    (fake / "hosts.yml").write_text("github.com:\n    oauth_token: not-a-real-token\n    user: -not-a-user-\n")
    env = {"GH_TOKEN": "inherited-not-real", "GITHUB_TOKEN": "inherited-not-real", "GH_CONFIG_DIR": str(fake),
           "GH_REPO": "-not-a-user-/elsewhere", "TRINIUM_LEVEL": "write"}
    got, why = under("ci", "env", "inherited-not-real", env=env)
    if got is None:
        raise SystemExit("exec at ci gave no token: " + tail(why))
    result(not got["token_is_inherited"] and got["same_token_both"], "10(g) the command gets the minted token, not the inherited one")
    result(got["config_dir"] != str(fake) and got["config_dir_empty"] and not os.path.exists(got["config_dir"]),
           "10(g) GH_CONFIG_DIR is a private empty folder, removed afterwards")
    result(got["repo"] == "%s/%s" % (s["owner"], s["repo"]) and got["host"] is None and got["level_pin"] is None,
           "10(g) GH_REPO names the route's repository: %s" % got["repo"])
    code, text = ex("ci", "gh", "api", "repos/{owner}/{repo}", "--jq", ".name", env=env)
    result(code == 0 and text.strip() == s["repo"], "10(g) gh works with only the injected token despite the other login: " + tail(text, 1))
    finish()


def check_logs(_a):
    """Needs an open logs window."""
    s, base = repo()
    none = statuses("ci", ("GET", "%s/actions/runs?per_page=1" % base, None, "workflow_runs.0.id"))
    cannot_read(none[0]["s"], "a ci token cannot list workflow runs")
    got = statuses("logs", ("GET", "%s/actions/runs?per_page=1" % base, None, "workflow_runs.0.id"))
    run_id = got[0]["v"]
    result(got[0]["s"] == 200 and run_id is not None, "a logs token lists workflow runs: HTTP %s" % got[0]["s"])
    if run_id is None:
        finish()
    code, text = ex("logs", "gh", "run", "view", str(run_id), "--log", timeout=240)
    result(code == 0 and MARKER in text, "a logs token reads a workflow log (marker line found: %s)" % (MARKER in text))
    more = statuses("logs",
                    ("POST", "%s/actions/runs/%s/rerun" % (base, run_id), None, None),
                    ("POST", "%s/statuses/%s" % (base, need("sha")), {"state": "success", "context": "gate10/fake"}, None),
                    ("PUT", "%s/pulls/%s/merge" % (base, need("pr")), {"merge_method": "merge"}, None))
    result(more[0]["s"] not in (200, 201, 202), "a logs token cannot re-run the workflow: HTTP %s" % more[0]["s"])
    result(more[1]["s"] not in (200, 201), "a logs token cannot set a commit status: HTTP %s" % more[1]["s"])
    result(more[2]["s"] not in (200, 201, 204), "a logs token cannot merge: HTTP %s" % more[2]["s"])
    for level in ("ci", "pr"):
        try:
            again = statuses(level, ("POST", "%s/actions/runs/%s/rerun" % (base, run_id), None, None))
        except SystemExit:
            print("note: no %s window is open, so its re-run refusal was not tested here" % level, flush=True)
            continue
        result(again[0]["s"] not in (200, 201, 202), "a %s token cannot re-run the workflow: HTTP %s" % (level, again[0]["s"]))
    finish()


def check_issues(_a):
    """Needs an open issues window."""
    s, base = repo()
    code, text = ex("issues", "gh", "issue", "create", "--title", "Gate 10 test issue", "--body", "Disposable.")
    result(code == 0 and "/issues/" in text, "gh issue create under exec issues: " + tail(text, 1))
    got = statuses("issues",
                   ("PUT", "%s/pulls/%s/merge" % (base, need("pr")), {"merge_method": "merge"}, None),
                   ("POST", "%s/statuses/%s" % (base, need("sha")), {"state": "success", "context": "gate10/fake"}, None))
    result(got[0]["s"] not in (200, 201, 204), "an issues token cannot merge: HTTP %s" % got[0]["s"])
    result(got[1]["s"] not in (200, 201), "an issues token cannot set a commit status: HTTP %s" % got[1]["s"])
    finish()


def split_active():
    code, text = run(["git", "config", "--get-regexp", r"^url\..*\.pushinsteadof$"], "git split config")
    return code == 0 and "https://trinium-push@github.com/" in text


def need_split():
    if not split_active():
        raise SystemExit("the node was not started with serve --split, so the checkout has no push address")


def split_commit(name):
    for label, argv in (
        ("fetch main", ["git", "fetch", "-q", "origin", "main"]),
        ("new branch", ["git", "checkout", "-q", "-B", name, "FETCH_HEAD"]),
    ):
        code, text = run(argv, "git " + label)
        if code:
            raise SystemExit("git %s failed: %s" % (label, tail(text)))
    (ROOT / "work" / "gate10-split.txt").write_text("Gate 10 split-route change %s. Disposable.\n" % name)
    for label, argv in (
        ("add split file", ["git", "add", "gate10-split.txt"]),
        ("commit split file", ["git", "commit", "-q", "-m", "gate 10 split-route test change"]),
    ):
        code, text = run(argv, "git " + label)
        if code:
            raise SystemExit("git %s failed: %s" % (label, tail(text)))


def check_split_refuse(_a):
    """OL-015, with no write window open: the helper itself refuses a push on a split route."""
    need_split()
    name = "gate10-split-refused-" + time.strftime("%H%M%S", time.gmtime())
    split_commit(name)
    code, text = run(["git", "push", "origin", "HEAD:refs/heads/" + name], "git push split no window")
    result(code != 0 and "no access is currently granted" in text,
           "OL-015 with no write window a push on the split route is refused by the helper, not by GitHub: "
           + tail(text, 2))
    code, text = run(["git", "ls-remote", "--heads", "origin", "refs/heads/" + name], "git ls-remote refused branch")
    result(code == 0 and name not in text, "the refused branch does not exist on GitHub")
    run(["git", "checkout", "-q", "--detach"], "git detach")
    finish()


def check_split_push(_a):
    """OL-015, with a write window open: GitHub accepts a push made through the trinium-push address."""
    need_split()
    name = "gate10-split-" + time.strftime("%H%M%S", time.gmtime())
    split_commit(name)
    code, sha = run(["git", "rev-parse", "HEAD"], "git rev-parse split")
    code, text = run(["git", "push", "-q", "origin", "HEAD:refs/heads/" + name], "git push split")
    result(code == 0, "OL-015 GitHub accepts a push made through the trinium-push address (the helper answers as x-access-token): "
           + (tail(text, 2) or "ok"))
    code, text = run(["git", "ls-remote", "--heads", "origin", "refs/heads/" + name], "git ls-remote split branch")
    result(code == 0 and text.split()[:1] == [sha.strip()], "the pushed branch is on GitHub at the pushed commit")
    code, text = run(["git", "push", "-q", "origin", "HEAD:refs/heads/" + name + "-pinned"], "git push split pinned read",
                     env={"TRINIUM_LEVEL": "read"})
    result(code != 0 and "credential context refused" in text,
           "a push pinned to the fetch level read is refused by the helper: " + tail(text, 1))
    code, text = run(["git", "fetch", "-q", "origin", "main"], "git fetch split", env={"TRINIUM_LEVEL": "write"})
    if public():
        print("note: the repository is public, so Git fetches without asking the helper; "
              "the write-pin refusal on fetches cannot be tested here (exit %s)" % code, flush=True)
    else:
        result(code != 0 and "credential context refused" in text,
               "a fetch pinned to write on the plain address is refused by the helper: " + tail(text, 1))
    run(["git", "checkout", "-q", "--detach"], "git detach")
    finish()


CHECKS = {
    "refuse": check_refuse, "branch": check_branch, "pr": check_pr, "pr-limits": check_pr_limits,
    "write-limits": check_write_limits, "revoked": check_revoked, "environment": check_environment,
    "logs": check_logs, "issues": check_issues, "split-refuse": check_split_refuse, "split-push": check_split_push,
}


def serve(a):
    if a.split:
        g8.ROUTE_EXTRA = {**g8.ROUTE_EXTRA, "fetch": ["read"]}
    g8.serve(a)


def check(a):
    g8.state()
    CHECKS[a.name](a)


def audit_check(a):
    g8.audit_check(a)
    data = OUTPUT.read_bytes() if OUTPUT.exists() else b""
    hit = bool(TOKEN.search(data.decode(errors="replace")))
    print("command outputs kept by this harness: %d bytes; token text in them: %s" % (len(data), "FOUND" if hit else "none"))
    if hit:
        raise SystemExit(1)


def preflight(_a):
    """Local readiness only. Makes one unauthenticated request to api.github.com."""
    ok = True

    def line(good, text):
        nonlocal ok
        ok = ok and good
        print(("ok    " if good else "MISSING ") + text)

    line(g8.BAO.exists(), "OpenBao binary " + str(g8.BAO))
    digest = hashlib.sha256(g8.PLUGIN.read_bytes()).hexdigest() if g8.PLUGIN.exists() else ""
    line(digest == g8.PLUGIN_DIGEST, "token plugin matches the reviewed digest")
    for name in ("triniumctl", "git-credential-trinium"):
        line((g8.BIN / name).exists(), "Trinium client %s in %s" % (name, g8.BIN))
    line((g8.DEPLOY / "scripts/grants.py").exists(), "operator tools in " + str(g8.DEPLOY))
    try:
        version = subprocess.run([str(GH / "gh"), "--version"], env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
                                 capture_output=True, timeout=20).stdout.decode().splitlines()[0]
    except (OSError, IndexError):
        version = ""
    line(version.startswith("gh version"), "GitHub CLI: " + (version or "not found in " + str(GH)))
    git = subprocess.run(["git", "--version"], capture_output=True).stdout.decode().strip()
    line(bool(git), git or "git not found")
    if ROOT.exists():
        line(False, "earlier gate 10 node state is still at %s (run the down subcommand)" % ROOT)
    else:
        line(True, "no earlier gate 10 node state at " + str(ROOT))
    secret = TOOLS / "secret"
    private = secret.is_dir() and stat.S_IMODE(secret.stat().st_mode) == 0o700
    line(private, "private folder for the App key file (mode 700): " + str(secret))
    try:
        req = urllib.request.Request("https://api.github.com/zen", headers={"User-Agent": "trinium-gate-harness"})
        with g8.GITHUB.open(req, timeout=20) as r:
            reach = r.status
    except (urllib.error.URLError, OSError):
        reach = 0
    line(reach == 200, "api.github.com reachable without credentials: HTTP %s" % reach)
    if not ok:
        raise SystemExit("not ready")
    print("ready")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "child":
        child(sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight").set_defaults(fn=preflight)
    p = sub.add_parser("serve", help="start the node and stay in the foreground")
    p.add_argument("--owner", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--app-id", required=True)
    p.add_argument("--installation", required=True)
    p.add_argument("--session-ttl", default="300s", help="machine session lifetime")
    p.add_argument("--split", action="store_true", help="make the route a split route (fetch read only) for OL-015")
    p.set_defaults(fn=serve)
    sub.add_parser("status").set_defaults(fn=g8.status)
    for name, fn in (("bao", g8.bao_cli), ("grants", g8.grants), ("client", g8.client)):
        q = sub.add_parser(name)
        q.add_argument("args", nargs=argparse.REMAINDER)
        q.set_defaults(fn=fn)
    p = sub.add_parser("check")
    p.add_argument("name", choices=sorted(CHECKS))
    p.add_argument("--other", help="name of a second, private repository in the same account that no token may read")
    p.set_defaults(fn=check)
    sub.add_parser("audit-check").set_defaults(fn=audit_check)
    sub.add_parser("down").set_defaults(fn=g8.down)
    args = parser.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
