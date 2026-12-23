"""Unit tests for the Role-Model Showcase repo, idempotent seeder, Project v2 cards, and UI wiring."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from dark_factory.config import (
    VALID_SHOWCASE_STACKS,
    CompanyProfile,
    ConfigStore,
    OrgBlueprint,
    StarterRepoSpec,
    export_blueprint,
)
from dark_factory.github_app import GitHubAPIError
from dark_factory.org_bootstrap import bootstrap_organization, verify_coder_scope
from dark_factory.projects import add_item_to_project_v2, fetch_project_v2_fields
from dark_factory.showcase import (
    SHOWCASE_AI_READY_TITLE,
    SHOWCASE_BLOCKED_BRANCH,
    SHOWCASE_CLEAN_BRANCH,
    render_showcase_pr_files,
    render_showcase_walkthrough,
    seed_showcase_repository,
)
from dark_factory.uninstall import build_uninstall_preview, execute_uninstall
from dark_factory.wizard import create_server


class _MockShowcaseGitHub:
    """In-memory mock for Issues, PRs, branches, contents, milestones, and GraphQL Project v2."""

    def __init__(self, *, graphql_fail: bool = False) -> None:
        self.graphql_fail = graphql_fail
        self.milestones = [
            {"number": 1, "title": "Sprint 1"},
            {"number": 2, "title": "Backlog"},
        ]
        self.issues: list[dict] = []
        self.prs: list[dict] = []
        self.refs: dict[str, str] = {"refs/heads/main": "a" * 40}
        self.contents: dict[tuple[str, str], dict] = {}
        self.gql_calls: list[str] = []
        self.added_items: list[str] = []
        self.field_updates: list[dict] = []
        self._seq = 0

    def _next_num(self) -> int:
        self._seq += 1
        return self._seq

    def request(self, method: str, path: str, *, token=None, data=None, api_base="", timeout=20):
        # GraphQL Project v2
        if path.endswith("/graphql"):
            q = (data or {}).get("query", "")
            self.gql_calls.append(q)
            if self.graphql_fail:
                raise GitHubAPIError(403, "Resource not accessible by integration")
            if "fields(first: 30)" in q:
                return 200, {
                    "data": {
                        "node": {
                            "fields": {
                                "nodes": [
                                    {
                                        "id": "f-status",
                                        "name": "Status",
                                        "options": [
                                            {"id": "opt-backlog", "name": "Backlog"},
                                            {"id": "opt-ready", "name": "Ready (AI Approved)"},
                                            {"id": "opt-prog", "name": "In Progress"},
                                            {"id": "opt-review", "name": "In Review"},
                                            {"id": "opt-done", "name": "Done"},
                                        ],
                                    },
                                    {
                                        "id": "f-prio",
                                        "name": "Priority",
                                        "options": [
                                            {"id": "opt-p1", "name": "P1"},
                                            {"id": "opt-p2", "name": "P2"},
                                        ],
                                    },
                                    {
                                        "id": "f-owner",
                                        "name": "Owner Type",
                                        "options": [
                                            {"id": "opt-human", "name": "Human"},
                                            {"id": "opt-ai", "name": "AI Agent"},
                                            {"id": "opt-pair", "name": "Pair"},
                                        ],
                                    },
                                ]
                            }
                        }
                    }
                }
            if "addProjectV2ItemById" in q:
                cid = ((data or {}).get("variables") or {}).get("contentId", "")
                self.added_items.append(cid)
                return 200, {"data": {"addProjectV2ItemById": {"item": {"id": f"pvti-{len(self.added_items)}"}}}}
            if "updateProjectV2ItemFieldValue" in q:
                self.field_updates.append((data or {}).get("variables") or {})
                return 200, {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": "pvti-ok"}}}}
            return 200, {"data": {}}

        if "/milestones?" in path and method == "GET":
            return 200, list(self.milestones)
        if "/issues?" in path and method == "GET":
            return 200, list(self.issues)
        if path.endswith("/issues") and method == "POST":
            n = self._next_num()
            rec = {
                "number": n,
                "node_id": f"I_node_{n}",
                "title": data["title"],
                "body": data.get("body", ""),
                "labels": data.get("labels", []),
                "milestone": data.get("milestone"),
                "state": "open",
                "html_url": f"https://github.com/acme-corp/df-role-model-demo/issues/{n}",
            }
            self.issues.append(rec)
            return 201, dict(rec)
        if "/issues/" in path and method == "PATCH":
            num = int(path.rsplit("/", 1)[1])
            for rec in self.issues:
                if rec["number"] == num:
                    rec.update(data or {})
                    return 200, dict(rec)
            raise GitHubAPIError(404, "Not Found")
        if "/pulls?" in path and method == "GET":
            return 200, list(self.prs)
        if path.endswith("/pulls") and method == "POST":
            n = self._next_num()
            rec = {
                "number": n,
                "node_id": f"PR_node_{n}",
                "title": data["title"],
                "body": data.get("body", ""),
                "head": {"ref": data["head"]},
                "base": {"ref": data["base"]},
                "html_url": f"https://github.com/acme-corp/df-role-model-demo/pull/{n}",
            }
            self.prs.append(rec)
            return 201, dict(rec)
        if "/git/ref/heads/" in path and method == "GET":
            branch = path.split("/git/ref/heads/", 1)[1]
            sha = self.refs.get(f"refs/heads/{branch}")
            if not sha:
                raise GitHubAPIError(404, "Not Found")
            return 200, {"object": {"sha": sha}}
        if path.endswith("/git/refs") and method == "POST":
            ref = data["ref"]
            if ref in self.refs:
                raise GitHubAPIError(422, "Reference already exists")
            self.refs[ref] = data["sha"]
            return 201, {"ref": ref}
        if "/contents/" in path:
            rel_and_q = path.split("/contents/", 1)[1]
            if "?" in rel_and_q:
                rel, qs = rel_and_q.split("?", 1)
                branch = qs.replace("ref=", "")
            else:
                rel, branch = rel_and_q, (data or {}).get("branch", "main")
            if method == "GET":
                entry = self.contents.get((branch, rel))
                if not entry:
                    raise GitHubAPIError(404, "Not Found")
                return 200, entry
            if method == "PUT":
                self.contents[(branch, rel)] = {"sha": f"sha-{branch}-{rel}", "content": data["content"]}
                return 201, {"content": {"path": rel}}
        return 200, {}


class TestShowcaseBlueprintAndTemplates(unittest.TestCase):
    def test_blueprint_defaults_validation_and_visibility_matching(self) -> None:
        bp_free = OrgBlueprint(org_name="acme-corp", github_plan="free", enable_showcase_repo=True)
        bp_free.validate()
        spec_free = bp_free.showcase_spec()
        self.assertIsNotNone(spec_free)
        self.assertEqual(spec_free.visibility, "public")
        self.assertEqual(spec_free.tier, "1")
        self.assertTrue(spec_free.create_holdout)
        self.assertTrue(bp_free.needs_secrets_step())

        bp_team = OrgBlueprint(org_name="acme-corp", github_plan="team", enable_showcase_repo=True)
        bp_team.validate()
        self.assertEqual(bp_team.showcase_spec().visibility, "private")

        # Export preserves showcase fields
        prof = CompanyProfile(slug="acme", owner="acme-corp", blueprint=bp_free.to_dict())
        exported = export_blueprint(prof)
        self.assertTrue(exported["enable_showcase_repo"])
        self.assertEqual(exported["showcase_repo_name"], "df-role-model-demo")
        self.assertEqual(exported["showcase_stack"], "python-fastapi")

        # Collisions and bad stack rejected
        with self.assertRaises(ValueError):
            OrgBlueprint(
                org_name="acme-corp",
                enable_showcase_repo=True,
                showcase_repo_name="platform-gates",
            ).validate()
        with self.assertRaises(ValueError):
            OrgBlueprint(
                org_name="acme-corp",
                enable_showcase_repo=True,
                showcase_repo_name="api",
                starter_repos=[StarterRepoSpec(name="api", tier="2")],
            ).validate()
        with self.assertRaises(ValueError):
            OrgBlueprint(
                org_name="acme-corp",
                enable_showcase_repo=True,
                showcase_stack="cobol",
            ).validate()

    def test_all_four_showcase_stacks_render_clean_and_blocked_pr_diffs(self) -> None:
        expected_suppression = {
            "python-fastapi": "nosemgrep",
            "nestjs-api": "eslint-disable-next-line",
            "nextjs-app": "eslint-disable-next-line",
            "rust-axum": "#[allow(unsafe_code)]",
        }
        for stack in VALID_SHOWCASE_STACKS:
            clean, blocked = render_showcase_pr_files(stack, "df-role-model-demo")
            self.assertGreaterEqual(len(clean), 2, f"{stack} missing clean PR test/source")
            self.assertEqual(len(blocked), 1, f"{stack} should emit 1 blocked guardrail file")
            blocked_body = next(iter(blocked.values()))
            self.assertIn(expected_suppression[stack], blocked_body)

        walk = render_showcase_walkthrough(
            org="acme-corp",
            repo_name="df-role-model-demo",
            stack="python-fastapi",
            project_url="https://github.com/orgs/acme-corp/projects/1",
        )
        self.assertIn("acme-corp/df-role-model-demo", walk)
        self.assertIn("Select Demo Repos Only", walk)
        self.assertIn("https://github.com/orgs/acme-corp/projects/1", walk)
        self.assertNotIn("wasla-demo", walk)


class TestShowcaseSeederAndProjectV2(unittest.TestCase):
    def test_seed_showcase_is_idempotent_and_places_kanban_cards(self) -> None:
        gh = _MockShowcaseGitHub()
        with mock.patch("dark_factory.showcase.github_request", side_effect=gh.request), \
             mock.patch("dark_factory.projects.github_request", side_effect=gh.request):
            first = seed_showcase_repository(
                org="acme-corp",
                repo_name="df-role-model-demo",
                stack="python-fastapi",
                branch="main",
                token="tok",
                project_id="PVT_123",
                project_url="https://github.com/orgs/acme-corp/projects/1",
            )
            self.assertTrue(first["passed"], first)
            self.assertEqual(len(first["issues"]), 5)
            self.assertEqual(first["clean_pr"]["branch"], SHOWCASE_CLEAN_BRANCH)
            self.assertEqual(first["blocked_pr"]["branch"], SHOWCASE_BLOCKED_BRANCH)
            self.assertEqual(first["board_items_synced"], 6)  # 5 issues + 1 clean PR
            self.assertIn(SHOWCASE_AI_READY_TITLE, [i["title"] for i in gh.issues])
            # Issue #1 is closed (Done)
            self.assertEqual(gh.issues[0]["state"], "closed")
            # Clean PR references Closes #<in_review_issue>
            in_rev = next(i for i in first["issues"] if i["key"] == "in_review")
            clean_pr_obj = next(p for p in gh.prs if p["head"]["ref"] == SHOWCASE_CLEAN_BRANCH)
            self.assertIn(f"Closes #{in_rev['number']}", clean_pr_obj["body"])
            self.assertTrue(clean_pr_obj["title"].startswith("feat(api):"))
            # Blocked PR deliberately breaks title & ticket rules
            blocked_pr_obj = next(p for p in gh.prs if p["head"]["ref"] == SHOWCASE_BLOCKED_BRANCH)
            self.assertEqual(blocked_pr_obj["title"], "quick fix")
            self.assertNotIn("Closes #", blocked_pr_obj["body"])

            # Re-run must create 0 duplicate issues and 0 duplicate PRs
            second = seed_showcase_repository(
                org="acme-corp",
                repo_name="df-role-model-demo",
                stack="python-fastapi",
                branch="main",
                token="tok",
                project_id="PVT_123",
                project_url="https://github.com/orgs/acme-corp/projects/1",
            )
            self.assertTrue(second["passed"])
            self.assertEqual(len(gh.issues), 5)
            self.assertEqual(len(gh.prs), 2)

    def test_project_v2_helpers_degrade_gracefully_on_403(self) -> None:
        gh = _MockShowcaseGitHub(graphql_fail=True)
        with mock.patch("dark_factory.projects.github_request", side_effect=gh.request):
            with self.assertRaises(GitHubAPIError):
                fetch_project_v2_fields(project_id="PVT_1", token="tok")
            res = add_item_to_project_v2(
                project_id="PVT_1",
                content_node_id="I_1",
                token="tok",
                status="Done",
            )
        self.assertEqual(res["status"], "warn")


class TestShowcaseBootstrapScopeUninstallAndWizard(unittest.TestCase):
    def test_bootstrap_runs_showcase_and_coder_scope_includes_it(self) -> None:
        from tests.test_org_bootstrap import _MockOrgGitHub

        mock_gh = _MockOrgGitHub()
        sc_gh = _MockShowcaseGitHub()

        def combined(method, path, **kwargs):
            if path.endswith("/graphql") or "/issues" in path or "/pulls" in path or "/milestones" in path:
                return sc_gh.request(method, path, **kwargs)
            return mock_gh.request(method, path, **kwargs)

        bp = OrgBlueprint(
            org_name="acme-corp",
            github_plan="free",
            codeowners=["@alice", "@bob"],
            enable_showcase_repo=True,
            showcase_repo_name="df-role-model-demo",
            showcase_stack="nestjs-api",
        )
        with mock.patch("dark_factory.org_bootstrap.github_request", side_effect=combined), \
             mock.patch("dark_factory.provision.github_request", side_effect=combined), \
             mock.patch("dark_factory.labels.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})), \
             mock.patch("dark_factory.projects.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})), \
             mock.patch("dark_factory.showcase.github_request", side_effect=combined):
            report = bootstrap_organization(blueprint=bp, token="tok")

        self.assertTrue(report["passed"], report)
        self.assertIn("acme-corp/df-role-model-demo", mock_gh.repos)
        self.assertIn("acme-corp/df-role-model-demo-holdout", mock_gh.repos)
        self.assertIsNotNone(report["showcase"])
        self.assertEqual(len(report["showcase"]["issues"]), 5)

        # Scope check warns when showcase repo is missing from coder app selection
        prof = CompanyProfile(
            slug="acme",
            owner="acme-corp",
            repositories=[],
            permissions={"contents": "write", "pull_requests": "write"},
        )
        scope = verify_coder_scope(profile=prof, blueprint=bp, repository_selection="selected")
        self.assertTrue(any("df-role-model-demo" in w for w in scope["warnings"]))

    def test_uninstall_classifies_showcase_role_and_disables_on_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = ConfigStore(root=root / "cfg", admin_root=root / "sealed")
            bp = OrgBlueprint(
                org_name="AcmeOrg",
                enable_showcase_repo=True,
                showcase_repo_name="df-role-model-demo",
            )
            store.save_profile(
                CompanyProfile(
                    slug="acme",
                    owner="AcmeOrg",
                    blueprint=bp.to_dict(),
                    bootstrap_state={"showcase": {"repo": "AcmeOrg/df-role-model-demo"}},
                )
            )
            preview = build_uninstall_preview(store=store, slug="acme", mode="selected")
            by_repo = {r["repo"]: r["role"] for r in preview["repos"]}
            self.assertEqual(by_repo.get("AcmeOrg/df-role-model-demo"), "showcase")
            self.assertEqual(by_repo.get("AcmeOrg/df-role-model-demo-holdout"), "holdout")

            pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
            store.save_admin_private_key("acme", pem)
            prof = store.load_profile("acme")
            prof.admin_app_id = 1
            prof.admin_installation_id = 2
            store.save_profile(prof)

            from dark_factory.github_app import MintedToken

            fake_mint = MintedToken(token="t", expires_at="", permissions={}, repository_selection="all", repositories=[])
            with mock.patch("dark_factory.uninstall.mint_installation_token", return_value=fake_mint), \
                 mock.patch("dark_factory.uninstall.list_installation_repositories", return_value=[{"full_name": "AcmeOrg/df-role-model-demo", "private": False, "default_branch": "main"}]), \
                 mock.patch("dark_factory.uninstall.github_request", return_value=(204, None)):
                receipt = execute_uninstall(
                    store=store,
                    slug="acme",
                    confirm_slug="acme",
                    mode="selected",
                    selected_repos=["AcmeOrg/df-role-model-demo"],
                    delete_repos=["AcmeOrg/df-role-model-demo"],
                )
            self.assertTrue(receipt["passed"])
            updated = store.load_profile("acme")
            self.assertFalse(updated.blueprint["enable_showcase_repo"])
            self.assertNotIn("showcase", updated.bootstrap_state or {})

    def test_wizard_html_exposes_showcase_controls_and_tour(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp) / "cfg", admin_root=Path(tmp) / "sealed")
            server, state = create_server(store, port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"{state.base_url}/", timeout=5) as r:
                    html = r.read().decode("utf-8")
                self.assertIn("bEnableShowcase", html)
                self.assertIn("bShowcaseName", html)
                self.assertIn("bShowcaseStack", html)
                self.assertIn("bootstrapTourCard", html)
                self.assertIn("verifyTourCard", html)
                self.assertIn("Select Demo Repos Only", html)
                self.assertIn("renderShowcaseTour", html)

                # Save blueprint with showcase enabled via API
                req = urllib.request.Request(
                    f"{state.base_url}/api/blueprint",
                    data=json.dumps({
                        "slug": "acme",
                        "blueprint": {
                            "org_name": "acme-corp",
                            "github_plan": "free",
                            "enable_showcase_repo": True,
                            "showcase_repo_name": "df-role-model-demo",
                            "showcase_stack": "rust-axum",
                        },
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-DF-CSRF": state.csrf_token},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    payload = json.loads(r.read().decode("utf-8"))
                self.assertTrue(payload["company"]["blueprint"]["enable_showcase_repo"])
                self.assertEqual(payload["company"]["blueprint"]["showcase_stack"], "rust-axum")
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
