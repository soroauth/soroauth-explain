#!/usr/bin/env python3
"""Merge gate: the required `auto-merge` check.

This script is the only thing that merges pull requests automatically. It
runs from the default branch (never from pull-request code) and, for each
open pull request it is asked about, it:

1. looks for an approval from a maintainer named in .github/merge-gate.json,
   given on the pull request's latest commit: an Approve review on that
   commit, a comment that is just `/approve` posted after that commit was
   pushed, or a comment `/approve <first 7+ characters of the commit>`.
   A new push therefore always needs a new approval;
2. reads the other required checks on that commit;
3. sets the `auto-merge` commit status: pending while it waits for the
   approval or a check, failure if a required check failed, success once the
   approval and every required check are in;
4. merges the pull request with a merge commit, pinned to the approved
   commit so that nothing pushed afterwards can ride along;
5. starts the workflows listed under `after_merge` on main, because a merge
   made with the Actions token does not trigger `push` workflows by itself.

A pull request that changes .github/workflows/ is never merged by the gate,
because GitHub does not let the Actions token write workflow files. Once
approved and green, a maintainer merges it by hand.

The gate adds to the ruleset on main; it replaces none of it. GitHub still
enforces the ruleset's own approving review, resolved threads and
up-to-date branch when the gate asks it to merge.

Standard library only. It talks to the GitHub REST API over HTTPS and never
starts another process. The tests are in scripts/merge_gate_test.py.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ.get("GITHUB_REPOSITORY", "")
TOKEN = os.environ.get("GH_TOKEN", "")
CONFIG_PATH = os.environ.get("MERGE_GATE_CONFIG", ".github/merge-gate.json")
APPROVE_RE = re.compile(r"^\s*/approve\s+([0-9a-f]{7,40})\b", re.IGNORECASE | re.MULTILINE)
# A line that is only `/approve`: it approves whatever commit was the head
# when the comment was posted, so it only counts if posted after that push.
BARE_APPROVE_RE = re.compile(r"^\s*/approve\s*$", re.IGNORECASE | re.MULTILINE)
# Changes here alter how pull requests are checked, so the status says so.
SENSITIVE_PREFIXES = (".github/", "scripts/")


def api(method: str, path: str, body: dict | None = None):
    url = path if path.startswith("http") else f"{API}/repos/{REPO}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"message": raw.decode(errors="replace")}


def get_all(path: str) -> list:
    items: list = []
    page = 1
    sep = "&" if "?" in path else "?"
    while True:
        status, data = api("GET", f"{path}{sep}per_page=100&page={page}")
        if status != 200:
            raise RuntimeError(f"GET {path} failed: {status} {data}")
        batch = data if isinstance(data, list) else data.get("check_runs", [])
        items.extend(batch)
        if len(batch) < 100:
            return items
        page += 1


def is_maintainer(login: str, config: dict, cache: dict) -> bool:
    """Listed in merge-gate.json and holding admin or maintain on the repo."""
    if login.lower() not in {m.lower() for m in config["maintainers"]}:
        return False
    if login not in cache:
        status, data = api("GET", f"/collaborators/{login}/permission")
        role = (data or {}).get("role_name", "") if status == 200 else ""
        cache[login] = role in ("admin", "maintain")
    return cache[login]


def find_approval(pr: dict, head: str, config: dict, cache: dict) -> str | None:
    """Return the maintainer who approved `head`, or None."""
    number = pr["number"]
    latest: dict[str, dict] = {}
    for review in get_all(f"/pulls/{number}/reviews"):
        login = (review.get("user") or {}).get("login", "")
        if review.get("state") in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[login] = review
    if any(
        r["state"] == "CHANGES_REQUESTED" and is_maintainer(u, config, cache)
        for u, r in latest.items()
    ):
        return None
    for login, review in latest.items():
        if (
            review["state"] == "APPROVED"
            and review.get("commit_id") == head
            and is_maintainer(login, config, cache)
        ):
            return login
    pushed_at = None
    for comment in get_all(f"/issues/{number}/comments"):
        login = (comment.get("user") or {}).get("login", "")
        body = comment.get("body") or ""
        for prefix in APPROVE_RE.findall(body):
            if head.lower().startswith(prefix.lower()) and is_maintainer(login, config, cache):
                return login
        if BARE_APPROVE_RE.search(body) and is_maintainer(login, config, cache):
            if pushed_at is None:
                pushed_at = head_pushed_at(head)
            posted = comment.get("created_at") or ""
            if pushed_at and posted > pushed_at:
                return login
    return None


def head_pushed_at(head: str) -> str:
    """When `head` reached GitHub, as an ISO 8601 UTC string, or "".

    A commit's own dates are written by whoever made it and can be set to
    anything, so a bare `/approve` is measured against the later of the
    committer date and the time GitHub created the commit's first check
    suite, which GitHub stamps itself when the commit is pushed. With no
    check suite yet the answer is "", and a bare `/approve` does not count.
    """
    status, data = api("GET", f"/commits/{head}/check-suites?per_page=100")
    suites = (data or {}).get("check_suites", []) if status == 200 else []
    created = sorted(s.get("created_at") or "" for s in suites if s.get("created_at"))
    if not created:
        return ""
    status, data = api("GET", f"/commits/{head}")
    committed = ""
    if status == 200:
        committed = (((data or {}).get("commit") or {}).get("committer") or {}).get("date") or ""
    return max(created[0], committed)


def check_states(head: str, required: list[str]) -> dict[str, str]:
    """success | failure | pending for each required check on `head`."""
    runs = get_all(f"/commits/{head}/check-runs")
    statuses = get_all(f"/commits/{head}/statuses")
    states: dict[str, str] = {}
    for name in required:
        matching = [r for r in runs if r.get("name") == name]
        if matching:
            run = max(matching, key=lambda r: r.get("id", 0))
            if run.get("status") != "completed":
                states[name] = "pending"
            elif run.get("conclusion") in ("success", "neutral", "skipped"):
                states[name] = "success"
            else:
                states[name] = "failure"
            continue
        ctx = [s for s in statuses if s.get("context") == name]
        if ctx:
            newest = max(ctx, key=lambda s: s.get("id", 0))
            states[name] = {"success": "success", "pending": "pending"}.get(
                newest.get("state", ""), "failure"
            )
        else:
            states[name] = "pending"
    return states


def set_status(head: str, context: str, state: str, description: str) -> None:
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        run_url = f"{server}/{REPO}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
    body = {"state": state, "context": context, "description": description[:140]}
    if run_url:
        body["target_url"] = run_url
    status, data = api("POST", f"/statuses/{head}", body)
    if status != 201:
        print(f"  could not set status: {status} {data}", file=sys.stderr)


def run_after_merge(config: dict, branch: str) -> None:
    """Start the push-to-main workflows that a token-made merge does not trigger."""
    for workflow in config.get("after_merge", []):
        status, data = api("POST", f"/actions/workflows/{workflow}/dispatches", {"ref": branch})
        if status == 204:
            print(f"  started {workflow} on {branch}")
        else:
            print(f"  could not start {workflow}: {status} {data}", file=sys.stderr)


def evaluate(pr: dict, config: dict, cache: dict) -> bool:
    """Set the status for one pull request. True if the gate merged it."""
    number, head = pr["number"], pr["head"]["sha"]
    short = head[:7]
    context = config.get("status_context", "auto-merge")
    print(f"#{number} at {short}: {pr['title']}")
    if pr.get("draft"):
        set_status(head, context, "pending", "Draft: mark it ready for review first")
        return False
    files = [f["filename"] for f in get_all(f"/pulls/{number}/files")]
    sensitive = sorted({f for f in files if f.startswith(SENSITIVE_PREFIXES)})
    touches_workflows = any(f.startswith(".github/workflows/") for f in files)
    note = " Changes CI files." if sensitive else ""
    if sensitive:
        print("  changes CI files: " + ", ".join(sensitive))

    owners = " or ".join("@" + m for m in config["maintainers"])
    approver = find_approval(pr, head, config, cache)
    if not approver:
        set_status(head, context, "pending", f"Waiting for {owners} to comment /approve on {short}.{note}")
        print("  no maintainer approval on this commit yet")
        return False

    states = check_states(head, config["required_checks"])
    failed = [n for n, s in states.items() if s == "failure"]
    waiting = [n for n, s in states.items() if s == "pending"]
    if failed:
        set_status(head, context, "failure", "Approved, but failed: " + ", ".join(failed))
        print("  failed: " + ", ".join(failed))
        return False
    if waiting:
        set_status(head, context, "pending", "Approved; waiting for: " + ", ".join(waiting))
        print("  waiting for: " + ", ".join(waiting))
        return False

    if touches_workflows:
        set_status(
            head, context, "success",
            f"Approved by @{approver}, all checks green. Changes workflows: merge by hand.",
        )
        print("  green, but changes workflows: left for a maintainer to merge")
        return False

    set_status(head, context, "success", f"Approved by @{approver}, all checks green. Merging.")
    status, data = api(
        "PUT",
        f"/pulls/{number}/merge",
        {
            "sha": head,
            "merge_method": config.get("merge_method", "merge"),
            "commit_title": f"Merge pull request #{number} from {pr['head']['label']}",
            "commit_message": f"{pr['title']}\n\nApproved by @{approver}; merged by the merge gate.",
        },
    )
    if status == 200 and (data or {}).get("merged"):
        print(f"  merged as {data.get('sha', '')[:7]}")
        return True
    message = (data or {}).get("message", "unknown error")
    set_status(head, context, "failure", f"Approved and green, but GitHub refused the merge: {message}")
    print(f"  merge refused: {status} {message}", file=sys.stderr)
    return False


def pull_requests_for_event() -> list[dict]:
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as fh:
        event = json.load(fh)
    numbers: list[int] = []
    if event_name == "issue_comment":
        if not (event.get("issue") or {}).get("pull_request"):
            return []
        if not APPROVE_RE.search((event.get("comment") or {}).get("body") or ""):
            return []
        numbers = [event["issue"]["number"]]
    elif event_name == "workflow_run":
        run = event["workflow_run"]
        numbers = [p["number"] for p in run.get("pull_requests") or []]
        if not numbers:  # pull requests from forks are not listed on the run
            numbers = [
                p["number"]
                for p in get_all("/pulls?state=open")
                if p["head"]["sha"] == run.get("head_sha")
            ]
    elif event_name == "workflow_dispatch" and (event.get("inputs") or {}).get("pr"):
        numbers = [int(event["inputs"]["pr"])]
    else:  # schedule, or a dispatch with no number: every open pull request
        return [
            p for p in get_all("/pulls?state=open")
            if p["base"]["ref"] == event["repository"]["default_branch"]
        ]
    prs = []
    for n in numbers:
        status, data = api("GET", f"/pulls/{n}")
        if status == 200 and data["state"] == "open":
            prs.append(data)
    return prs


def main() -> int:
    with open(CONFIG_PATH, encoding="utf-8") as fh:
        config = json.load(fh)
    cache: dict = {}
    merged_into: set[str] = set()
    for pr in pull_requests_for_event():
        if pr["base"]["ref"] != pr["base"]["repo"]["default_branch"]:
            continue
        try:
            if evaluate(pr, config, cache):
                merged_into.add(pr["base"]["ref"])
        except Exception as e:  # one bad pull request must not stop the rest
            print(f"#{pr['number']}: {e}", file=sys.stderr)
    for branch in sorted(merged_into):
        run_after_merge(config, branch)
    return 0


if __name__ == "__main__":
    sys.exit(main())
