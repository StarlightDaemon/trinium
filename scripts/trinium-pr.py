#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Pull requests for agents through Trinium: open, check, merge after the owner's approval.

Run every command under `triniumctl exec`, which hands this script a short-lived
token for one level and revokes it when the script ends:

  triniumctl exec <route> pr    -- python3 -I trinium-pr.py open <branch> "<title>" [--body-file FILE]
  triniumctl exec <route> ci    -- python3 -I trinium-pr.py status <number>
  triniumctl exec <route> merge -- python3 -I trinium-pr.py merge <number>

open    opens a pull request from <branch> into the default branch, asks the
        reviewer (TRINIUM_REVIEWER, default the repository's owner) to review it, and
        prints the approval message to give to the owner.
status  says whether the latest commit is approved, and prints the review link.
merge   merges only if the latest commit carries the reviewer's approval, and
        pins the merge to that commit; GitHub's own rules are checked as well.

Reads GH_TOKEN and GH_REPO from the environment (set by triniumctl exec).
Works for repositories on github.com only, and refuses a route on any other host.
Never prints the token. Exit 0 on success, 1 on refusal or error.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request


API_BASE = "https://api.github.com"
# Most pages of 100 reviews read for one pull request.
PAGES = 20


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never carry the token to another address (as tests/gate8.py)."""

    def redirect_request(self, *_args, **_kw):
        return None


# No proxy from the environment, no redirects: the token only ever goes to API_BASE.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def fail(msg):
    print("Refused: " + msg)
    sys.exit(1)


try:
    TOKEN, REPO = os.environ["GH_TOKEN"], os.environ["GH_REPO"]
except KeyError:
    fail("run this under `triniumctl exec <route> <level> -- python3 -I trinium-pr.py ...`")

# For a route on another host, triniumctl exec sets GH_HOST and puts the host in front of
# GH_REPO. That host's token must never be sent to API_BASE, so stop before any request.
if os.environ.get("GH_HOST") or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", REPO):
    fail("this tool works only for repositories on github.com; nothing was sent")


# The reviewer whose approval counts: TRINIUM_REVIEWER, or the account that owns the repository.
REVIEWER = os.environ.get("TRINIUM_REVIEWER") or REPO.split("/", 1)[0]


def api(method, path, body=None):
    req = urllib.request.Request(
        "%s/repos/%s%s" % (API_BASE, REPO, path), method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + TOKEN,
                 "Accept": "application/vnd.github+json",
                 "X-GitHub-Api-Version": "2022-11-28",
                 "User-Agent": "trinium-pr"})
    try:
        with OPENER.open(req, timeout=30) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw) if raw.strip() else {}
        except ValueError:
            return e.code, {}


def message(data):
    text = (data.get("message") or "").strip()
    return " ".join(text.split())[:300]


def review_link(number):
    return "https://github.com/%s/pull/%d/files" % (REPO, number)


def approval_message(number, title):
    return ("Ready for your approval: %s\n"
            "  %s\n"
            "  Click Review changes -> Approve -> Submit review. I'll merge once you've approved."
            % (title, review_link(number)))


def approved_head(number):
    """(head sha, approved?, title, state) for the pull request."""
    status, pr = api("GET", "/pulls/%d" % number)
    if status != 200:
        fail("cannot read pull request %d (HTTP %d %s)" % (number, status, message(pr)))
    head = pr["head"]["sha"]
    reviews = []
    for page in range(1, PAGES + 2):
        if page > PAGES:
            fail("pull request %d has more than %d reviews; not deciding on a partial list" % (number, PAGES * 100))
        status, batch = api("GET", "/pulls/%d/reviews?per_page=100&page=%d" % (number, page))
        if status != 200 or not isinstance(batch, list):
            fail("cannot read the reviews (HTTP %d %s)" % (status, message(batch) if isinstance(batch, dict) else ""))
        reviews += batch
        if len(batch) < 100:
            break
    latest = None
    for r in reviews:  # oldest first; keep the reviewer's last decision
        if (r.get("user") or {}).get("login", "").lower() == REVIEWER.lower() and r.get("state") in (
                "APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest = r
    ok = bool(latest and latest["state"] == "APPROVED" and latest.get("commit_id") == head)
    return head, ok, pr.get("title", ""), pr.get("state"), pr.get("merged")


def cmd_open(args):
    if len(args) not in (2, 4) or (len(args) == 4 and args[2] != "--body-file"):
        fail('usage: open <branch> "<title>" [--body-file FILE]')
    branch, title = args[0], args[1]
    body = "Opened by an agent through Trinium."
    if len(args) == 4:
        with open(args[3], encoding="utf-8") as f:
            body = f.read()[:60000]
    status, repo = api("GET", "")
    if status != 200:
        fail("cannot read the repository (HTTP %d %s)" % (status, message(repo)))
    base = repo["default_branch"]
    if branch == base:
        fail("the branch is the default branch; push your work to its own branch first")
    status, pr = api("POST", "/pulls", {"head": branch, "base": base, "title": title, "body": body})
    if status != 201:
        fail("GitHub did not open the pull request (HTTP %d %s)" % (status, message(pr)))
    number = pr["number"]
    status, data = api("POST", "/pulls/%d/requested_reviewers" % number, {"reviewers": [REVIEWER]})
    if status not in (200, 201):
        print("Note: could not request a review from %s (HTTP %d %s)" % (REVIEWER, status, message(data)))
    print("Opened pull request %d: %s into %s" % (number, branch, base))
    print()
    print(approval_message(number, title))


def cmd_status(args):
    if len(args) != 1 or not args[0].isdigit():
        fail("usage: status <number>")
    number = int(args[0])
    head, ok, title, state, merged = approved_head(number)
    if merged:
        print("Pull request %d is merged." % number)
        return
    if state != "open":
        print("Pull request %d is %s." % (number, state))
        return
    if ok:
        print("Pull request %d: the latest commit %s is approved by %s; it can be merged." % (number, head[:7], REVIEWER))
    else:
        print("Pull request %d: the latest commit %s is NOT approved by %s yet." % (number, head[:7], REVIEWER))
        print()
        print(approval_message(number, title))


def cmd_merge(args):
    if len(args) != 1 or not args[0].isdigit():
        fail("usage: merge <number>")
    number = int(args[0])
    head, ok, title, state, merged = approved_head(number)
    if merged:
        print("Pull request %d is already merged." % number)
        return
    if state != "open":
        fail("pull request %d is %s" % (number, state))
    if not ok:
        print("Refused: the latest commit %s is not approved by %s; nothing was merged." % (head[:7], REVIEWER))
        print()
        print(approval_message(number, title))
        sys.exit(1)
    status, data = api("PUT", "/pulls/%d/merge" % number, {"sha": head, "merge_method": "merge"})
    if status == 200 and data.get("merged"):
        print("Merged pull request %d (approved commit %s); merge commit %s." % (number, head[:7], data.get("sha", "")[:7]))
    else:
        fail("GitHub did not merge (HTTP %d %s)" % (status, message(data)))


COMMANDS = {"open": cmd_open, "status": cmd_status, "merge": cmd_merge}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        sys.exit(1)
    COMMANDS[sys.argv[1]](sys.argv[2:])
