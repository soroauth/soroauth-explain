#!/usr/bin/env python3
"""Tests for scripts/merge_gate.py.

    python3 -I -B scripts/merge_gate_test.py -v

They replace the script's one network function, `api`, with a fake GitHub
that serves canned answers and records every write, so nothing here touches
the network. Run with -I like the workflow does; the script is loaded by
path because -I keeps the script's own directory off sys.path.
"""

from __future__ import annotations

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("merge_gate", os.path.join(HERE, "merge_gate.py"))
mg = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mg)

HEAD = "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"
OLD = "ffffffffffffffffffffffffffffffffffffffff"
CHECKS = ["supply chain scan", "vet and test", "snapshots are reproducible", "modules are tidy"]
CONFIG = {
    "maintainers": ["ciscokwiz"],
    "required_checks": CHECKS,
    "status_context": "auto-merge",
    "merge_method": "merge",
    "after_merge": ["ci.yml", "ci-extra.yml"],
}


class FakeGitHub:
    def __init__(self, reviews=(), comments=(), runs=None, files=("explain.go",),
                 roles=None, merge_answer=(200, {"merged": True, "sha": "abcdef0123"}),
                 suites=("2026-12-23T12:00:00Z",), committed="2026-12-23T11:59:00Z"):
        self.reviews = list(reviews)
        self.comments = list(comments)
        self.runs = runs if runs is not None else [
            {"id": i, "name": n, "status": "completed", "conclusion": "success"}
            for i, n in enumerate(CHECKS)
        ]
        self.files = [{"filename": f} for f in files]
        self.roles = roles if roles is not None else {"ciscokwiz": "admin"}
        self.merge_answer = merge_answer
        self.suites = [{"created_at": t} for t in suites]
        self.committed = committed
        self.writes: list[tuple[str, str, dict | None]] = []

    def __call__(self, method, path, body=None):
        if method != "GET":
            self.writes.append((method, path, body))
            if method == "PUT" and path.endswith("/merge"):
                return self.merge_answer
            if path.startswith("/statuses/"):
                return 201, {}
            return 204, None
        base = path.split("?")[0]
        page = int(path.rsplit("&page=", 1)[1]) if "&page=" in path else 1
        if page > 1:
            return 200, []
        if base.endswith("/reviews"):
            return 200, self.reviews
        if base.endswith("/comments"):
            return 200, self.comments
        if base.endswith("/files"):
            return 200, self.files
        if base.endswith("/check-suites"):
            return 200, {"check_suites": self.suites}
        if base == f"/commits/{HEAD}":
            return 200, {"commit": {"committer": {"date": self.committed}}}
        if base.endswith("/check-runs"):
            return 200, {"check_runs": self.runs}
        if base.endswith("/statuses"):
            return 200, []
        if base.startswith("/collaborators/"):
            login = base.split("/")[2]
            if login in self.roles:
                return 200, {"role_name": self.roles[login]}
            return 404, {"message": "Not Found"}
        raise AssertionError(f"unexpected GET {path}")

    def statuses(self):
        return [(b["state"], b["description"]) for m, p, b in self.writes if p.startswith("/statuses/")]

    def merged(self):
        return any(m == "PUT" and p.endswith("/merge") for m, p, _ in self.writes)


def pr(**extra):
    d = {"number": 7, "title": "fix: a thing", "draft": False,
         "head": {"sha": HEAD, "label": "someone:fix"}, "base": {"ref": "main"}}
    d.update(extra)
    return d


def review(user, state, commit=HEAD):
    return {"user": {"login": user}, "state": state, "commit_id": commit}


def comment(user, body, at="2026-12-23T12:30:00Z"):
    return {"user": {"login": user}, "body": body, "created_at": at}


class GateTest(unittest.TestCase):
    def run_gate(self, gh, p=None):
        saved = mg.api
        mg.api = gh
        try:
            return mg.evaluate(p or pr(), CONFIG, {})
        finally:
            mg.api = saved

    def test_no_approval_waits(self):
        gh = FakeGitHub()
        self.assertFalse(self.run_gate(gh))
        self.assertEqual(gh.statuses()[-1][0], "pending")
        self.assertIn("Waiting for @ciscokwiz to comment /approve on 1a2b3c4", gh.statuses()[-1][1])
        self.assertFalse(gh.merged())

    def test_review_on_latest_commit_merges_with_merge_commit_pinned_to_head(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")])
        self.assertTrue(self.run_gate(gh))
        merge = [b for m, p, b in gh.writes if m == "PUT"][0]
        self.assertEqual(merge["sha"], HEAD)
        self.assertEqual(merge["merge_method"], "merge")
        self.assertEqual(gh.statuses()[-1][0], "success")

    def test_approval_of_an_earlier_commit_does_not_count(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED", commit=OLD)],
                        comments=[comment("ciscokwiz", "/approve fffffff")])
        self.assertFalse(self.run_gate(gh))
        self.assertFalse(gh.merged())

    def test_approve_comment_with_head_prefix_counts(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "looks good\n/approve 1A2B3C4")])
        self.assertTrue(self.run_gate(gh))

    def test_bare_approve_after_the_push_counts(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "/approve")])
        self.assertTrue(self.run_gate(gh))
        self.assertTrue(gh.merged())

    def test_bare_approve_before_the_push_does_not_count(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "/approve", at="2026-12-23T11:00:00Z")])
        self.assertFalse(self.run_gate(gh))
        self.assertFalse(gh.merged())

    def test_bare_approve_ignores_a_backdated_commit(self):
        # The commit claims an old date, but GitHub saw it pushed at 12:00.
        gh = FakeGitHub(comments=[comment("ciscokwiz", "/approve", at="2026-12-23T11:30:00Z")],
                        committed="2020-01-01T00:00:00Z")
        self.assertFalse(self.run_gate(gh))

    def test_bare_approve_with_no_check_suite_yet_does_not_count(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "/approve")], suites=())
        self.assertFalse(self.run_gate(gh))

    def test_bare_approve_from_someone_not_listed_does_not_count(self):
        gh = FakeGitHub(comments=[comment("intruder", "/approve")], roles={"intruder": "admin"})
        self.assertFalse(self.run_gate(gh))

    def test_approve_inside_a_sentence_is_not_an_approval(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "I will /approve this later")])
        self.assertFalse(self.run_gate(gh))

    def test_approve_prefix_shorter_than_seven_is_ignored(self):
        gh = FakeGitHub(comments=[comment("ciscokwiz", "/approve 1a2b3c")])
        self.assertFalse(self.run_gate(gh))

    def test_someone_not_listed_cannot_approve(self):
        gh = FakeGitHub(reviews=[review("intruder", "APPROVED")],
                        comments=[comment("intruder", "/approve 1a2b3c4")],
                        roles={"ciscokwiz": "admin", "intruder": "admin"})
        self.assertFalse(self.run_gate(gh))
        self.assertFalse(gh.merged())

    def test_listed_but_without_admin_or_maintain_cannot_approve(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")], roles={"ciscokwiz": "write"})
        self.assertFalse(self.run_gate(gh))

    def test_changes_requested_blocks_a_comment_approval(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "CHANGES_REQUESTED")],
                        comments=[comment("ciscokwiz", "/approve 1a2b3c4")])
        self.assertFalse(self.run_gate(gh))

    def test_failed_check_sets_failure_and_does_not_merge(self):
        runs = [{"id": i, "name": n, "status": "completed",
                 "conclusion": "failure" if n == "vet and test" else "success"}
                for i, n in enumerate(CHECKS)]
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")], runs=runs)
        self.assertFalse(self.run_gate(gh))
        self.assertEqual(gh.statuses()[-1], ("failure", "Approved, but failed: vet and test"))

    def test_missing_check_waits(self):
        runs = [{"id": 1, "name": "vet and test", "status": "completed", "conclusion": "success"}]
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")], runs=runs)
        self.assertFalse(self.run_gate(gh))
        self.assertEqual(gh.statuses()[-1][0], "pending")
        self.assertIn("modules are tidy", gh.statuses()[-1][1])

    def test_newest_run_of_a_check_wins(self):
        runs = [{"id": i, "name": n, "status": "completed", "conclusion": "success"}
                for i, n in enumerate(CHECKS)]
        runs.append({"id": 99, "name": "vet and test", "status": "in_progress", "conclusion": None})
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")], runs=runs)
        self.assertFalse(self.run_gate(gh))
        self.assertIn("waiting for: vet and test", gh.statuses()[-1][1])

    def test_workflow_change_is_never_merged(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")],
                        files=[".github/workflows/ci.yml"])
        self.assertFalse(self.run_gate(gh))
        self.assertFalse(gh.merged())
        self.assertIn("merge by hand", gh.statuses()[-1][1])

    def test_draft_waits(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")])
        self.assertFalse(self.run_gate(gh, pr(draft=True)))
        self.assertFalse(gh.merged())

    def test_refused_merge_is_reported(self):
        gh = FakeGitHub(reviews=[review("ciscokwiz", "APPROVED")],
                        merge_answer=(405, {"message": "Required status check is expected."}))
        self.assertFalse(self.run_gate(gh))
        self.assertEqual(gh.statuses()[-1][0], "failure")
        self.assertIn("refused", gh.statuses()[-1][1])

    def test_after_merge_starts_the_listed_workflows_on_main(self):
        gh = FakeGitHub()
        saved = mg.api
        mg.api = gh
        try:
            mg.run_after_merge(CONFIG, "main")
        finally:
            mg.api = saved
        self.assertEqual(
            [(p, b) for m, p, b in gh.writes],
            [("/actions/workflows/ci.yml/dispatches", {"ref": "main"}),
             ("/actions/workflows/ci-extra.yml/dispatches", {"ref": "main"})],
        )

    def test_shipped_config_matches_what_the_tests_assume(self):
        import json
        with open(os.path.join(HERE, "..", ".github", "merge-gate.json"), encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), CONFIG)


if __name__ == "__main__":
    unittest.main()
