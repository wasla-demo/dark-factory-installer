"""Tests for Control Mode (solo_owner vs enterprise_strict) and Org Repos Coverage dashboard."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from dark_factory.config import (
    CompanyProfile,
    ConfigStore,
    OrgBlueprint,
    StarterRepoSpec,
    export_blueprint,
)
from dark_factory.github_app import GitHubAPIError, MintedToken, list_installation_repositories
from dark_factory.onboard import generate_lockdown_script
from dark_factory.org_bootstrap import bootstrap_organization
from dark_factory.provision import provision_repository
from dark_factory.repos_coverage import scan_org_repo_coverage, sync_control_mode_for_org
from dark_factory.secrets_helper import discover_org_profile
from dark_factory.wizard import create_server


class TestControlModeBlueprintAndProvision(unittest.TestCase):
    def test_control_mode_validation_and_warning_suppression(self) -> None:
        bp_strict = OrgBlueprint(
            org_name="acme",
            control_mode="enterprise_strict",
            codeowners=["@founder"],
            required_approvals=1,
        )
        warns_strict = bp_strict.validate()
        self.assertTrue(bp_strict.enforce_admins)
        self.assertTrue(any("Only 1 CODEOWNER" in w for w in warns_strict))

        bp_solo = OrgBlueprint(
            org_name="acme",
            control_mode="solo_owner",
            codeowners=["@founder"],
            required_approvals=1,
        )
        warns_solo = bp_solo.validate()
        self.assertFalse(bp_solo.enforce_admins)
        self.assertFalse(any("Only 1 CODEOWNER" in w for w in warns_solo))
        self.assertEqual(bp_solo.to_dict()["control_mode"], "solo_owner")

        bp_bad = OrgBlueprint(org_name="acme", control_mode="invalid_mode")
        with self.assertRaises(ValueError):
            bp_bad.validate()

        profile = CompanyProfile(slug="acme", owner="acme", control_mode="solo_owner")
        exported = export_blueprint(profile)
        self.assertEqual(exported["control_mode"], "solo_owner")

    def test_lockdown_script_supports_solo_owner(self) -> None:
        script_strict = generate_lockdown_script(repo="acme/app", tier="3", enforce_admins=True)
        self.assertIn('"enforce_admins": True', script_strict)
        self.assertIn('enabled") is True', script_strict)

        script_solo = generate_lockdown_script(repo="acme/app", tier="3", enforce_admins=False)
        self.assertIn('"enforce_admins": False', script_solo)
        self.assertIn('enabled") is False', script_solo)

    def test_provision_repository_enforce_admins_false_and_extra_files(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_gh(method: str, path: str, *, token=None, data=None, api_base=None, timeout=20):
            calls.append((method, path, data))
            if method == "GET" and path == "/repos/acme/app":
                return 200, {"default_branch": "main", "private": False, "delete_branch_on_merge": True}
            if method == "GET" and "/contents/" in path:
                raise GitHubAPIError(404, "Not Found", url=path)
            if method == "GET" and path == "/repos/acme/app/git/ref/heads/main":
                return 200, {"object": {"sha": "a" * 40}}
            if method == "POST" and path == "/repos/acme/app/pulls":
                return 201, {"html_url": "https://github.com/acme/app/pull/42"}
            if method == "GET" and path == "/repos/acme/app/rulesets":
                return 200, []
            if method == "GET" and path == "/repos/acme/app/branches/main/protection":
                return 200, {
                    "enforce_admins": {"enabled": False},
                    "required_pull_request_reviews": {
                        "require_code_owner_reviews": True,
                        "required_approving_review_count": 1,
                    },
                    "required_status_checks": {
                        "strict": True,
                        "contexts": ["secrets (gitleaks)"],
                    },
                }
            if method == "GET" and "fork-pr-contributor-approval" in path:
                return 200, {"approval_policy": "all_external_contributors"}
            return 200, {}

        with mock.patch("dark_factory.provision.github_request", side_effect=fake_gh):
            report = provision_repository(
                repo="acme/app",
                token="tok",
                tier="3",
                codeowners=["@founder"],
                required_checks=["secrets (gitleaks)"],
                enforce_admins=False,
                scaffold_mode="pr",
                extra_scaffold_files={".github/workflows/pr-governance.yml": "name: pr-governance\n"},
            )
        self.assertTrue(report.passed, [s.to_dict() for s in report.steps])
        self.assertIn(".github/workflows/pr-governance.yml", report.committed_files)
        put_prot = [c for c in calls if c[0] == "PUT" and c[1].endswith("/protection")]
        self.assertEqual(len(put_prot), 1)
        self.assertIs(put_prot[0][2]["enforce_admins"], False)

    def test_provision_repository_readback_flags_solo_owner_mismatch(self) -> None:
        def fake_gh(method: str, path: str, *, token=None, data=None, api_base=None, timeout=20):
            if method == "GET" and path == "/repos/acme/app":
                return 200, {"default_branch": "main", "private": False, "delete_branch_on_merge": True}
            if method == "GET" and path == "/repos/acme/app/rulesets":
                return 200, []
            if method == "GET" and path == "/repos/acme/app/branches/main/protection":
                return 200, {
                    "enforce_admins": {"enabled": True},
                    "required_pull_request_reviews": {
                        "require_code_owner_reviews": True,
                        "required_approving_review_count": 1,
                    },
                    "required_status_checks": {"strict": True, "contexts": ["secrets (gitleaks)"]},
                }
            return 200, {}

        with (
            mock.patch("dark_factory.provision.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.provision.time.sleep"),
        ):
            report = provision_repository(
                repo="acme/app",
                token="tok",
                tier="3",
                required_checks=["secrets (gitleaks)"],
                enforce_admins=False,
                scaffold_mode="skip",
            )
        self.assertFalse(report.passed)
        rb = next(s for s in report.steps if s.id == "readback-verify")
        self.assertIn("solo_owner", rb.detail)

    def test_bootstrap_organization_forwards_enforce_admins_false(self) -> None:
        bp = OrgBlueprint(
            org_name="acme",
            control_mode="solo_owner",
            codeowners=["@founder"],
            create_org_dot_github=True,
            enable_project_board=False,
            starter_repos=[
                StarterRepoSpec(name="api", tier="2", visibility="public", template="node-ts")
            ],
        )
        seen_enforce: list[tuple[str, bool]] = []

        def fake_prov(**kwargs):
            seen_enforce.append((kwargs["repo"], kwargs["enforce_admins"]))
            return mock.Mock(passed=True, to_dict=lambda: {"passed": True, "steps": []})

        with (
            mock.patch(
                "dark_factory.org_bootstrap.create_org_repository",
                side_effect=lambda **kw: ({"default_branch": "main"}, True),
            ),
            mock.patch(
                "dark_factory.org_bootstrap.commit_files_atomic",
                return_value=("b" * 40, True),
            ),
            mock.patch("dark_factory.org_bootstrap.provision_repository", side_effect=fake_prov),
            mock.patch("dark_factory.org_bootstrap.sync_repo_milestones", return_value={"status": "pass"}),
            mock.patch("dark_factory.org_bootstrap.audit_org_security_posture", return_value={"items": []}),
        ):
            report = bootstrap_organization(blueprint=bp, token="tok")

        self.assertTrue(report["passed"])
        self.assertEqual(
            seen_enforce,
            [
                ("acme/platform-gates", False),
                ("acme/api", False),
                ("acme/.github", False),
            ],
        )


class TestDiscoverOrgProfileControlMode(unittest.TestCase):
    def test_recommends_solo_owner_for_single_member_org(self) -> None:
        fake_rev = {
            "org": "solo-org",
            "account_type": "organization",
            "gh_authenticated": True,
            "members": ["@founder"],
            "teams": [],
            "local_accounts": ["@founder"],
            "suggested": ["@founder"],
            "invite_url": "https://github.com/orgs/solo-org/people",
            "detail": "Found 1 member(s).",
        }
        proc_ok = mock.Mock(
            returncode=0,
            stdout=json.dumps({"plan": {"name": "team"}, "two_factor_requirement_enabled": False}),
            stderr="",
        )
        with (
            mock.patch("dark_factory.secrets_helper.discover_org_reviewers", return_value=fake_rev),
            mock.patch("dark_factory.secrets_helper.subprocess.run", return_value=proc_ok),
        ):
            res = discover_org_profile("solo-org", account_type="organization")
        self.assertEqual(res["recommended_control_mode"], "solo_owner")
        self.assertEqual(res["github_plan"], "team")

    def test_recommends_enterprise_strict_for_multi_member_org(self) -> None:
        fake_rev = {
            "org": "team-org",
            "account_type": "organization",
            "gh_authenticated": True,
            "members": ["@alice", "@bob"],
            "teams": [],
            "local_accounts": ["@alice"],
            "suggested": ["@alice", "@bob"],
            "invite_url": None,
            "detail": "Found 2 member(s).",
        }
        proc_ok = mock.Mock(
            returncode=0,
            stdout=json.dumps({"plan": {"name": "team"}, "two_factor_requirement_enabled": True}),
            stderr="",
        )
        with (
            mock.patch("dark_factory.secrets_helper.discover_org_reviewers", return_value=fake_rev),
            mock.patch("dark_factory.secrets_helper.subprocess.run", return_value=proc_ok),
        ):
            res = discover_org_profile("team-org", account_type="organization")
        self.assertEqual(res["recommended_control_mode"], "enterprise_strict")


class TestPaginationAndReposCoverage(unittest.TestCase):
    def test_list_installation_repositories_paginates(self) -> None:
        pages = [
            {"total_count": 102, "repositories": [{"full_name": f"acme/r{i}"} for i in range(100)]},
            {"total_count": 102, "repositories": [{"full_name": "acme/r100"}, {"full_name": "acme/r101"}]},
        ]
        seen_paths: list[str] = []

        def fake_gh(method: str, path: str, *, token=None, api_base=None):
            seen_paths.append(path)
            return 200, pages.pop(0)

        with mock.patch("dark_factory.github_app.github_request", side_effect=fake_gh):
            repos = list_installation_repositories("tok")
        self.assertEqual(len(repos), 102)
        self.assertEqual(len(seen_paths), 2)
        self.assertIn("page=2", seen_paths[1])

    def test_scan_org_repo_coverage_classifies_all_states(self) -> None:
        profile = CompanyProfile(
            slug="acme",
            owner="acme",
            account_type="organization",
            github_plan="free",
            control_mode="solo_owner",
            central_gate_repo="acme/platform-gates",
            repositories=["acme/protected-app", "acme/bad-holdout"],
            created_at="2026-12-20T00:00:00Z",
        )
        repo_list = [
            {"full_name": "acme/platform-gates", "name": "platform-gates", "default_branch": "main", "private": False, "archived": False, "created_at": "2026-12-19T00:00:00Z"},
            {"full_name": "acme/protected-app", "name": "protected-app", "default_branch": "main", "private": False, "archived": False, "created_at": "2026-12-19T00:00:00Z"},
            {"full_name": "acme/drift-app", "name": "drift-app", "default_branch": "main", "private": False, "archived": False, "created_at": "2026-12-19T00:00:00Z"},
            {"full_name": "acme/new-service", "name": "new-service", "default_branch": "main", "private": False, "archived": False, "created_at": "2026-12-22T00:00:00Z"},
            {"full_name": "acme/private-free", "name": "private-free", "default_branch": "main", "private": True, "archived": False, "created_at": "2026-12-21T00:00:00Z"},
            {"full_name": "acme/bad-holdout", "name": "bad-holdout", "default_branch": "main", "private": True, "archived": False, "created_at": "2026-12-19T00:00:00Z"},
            {"full_name": "acme/old-archive", "name": "old-archive", "default_branch": "main", "private": False, "archived": True, "created_at": "2025-01-01T00:00:00Z"},
        ]

        def fake_gh(method: str, path: str, *, token=None, data=None, api_base=None):
            if path.startswith("/installation/repositories"):
                return 200, {"total_count": len(repo_list), "repositories": repo_list}
            if path.startswith("/repos/acme/platform-gates/contents?"):
                return 200, [{"name": "CODEOWNERS"}, {"name": "engine"}]
            if path.startswith("/repos/acme/platform-gates/contents/.github/workflows"):
                return 200, [{"name": "self-check.yml"}]
            if path == "/repos/acme/platform-gates/branches/main/protection":
                return 200, {"enforce_admins": {"enabled": False}, "required_status_checks": {"contexts": ["engine tests & pins check"]}}
            if path.startswith("/repos/acme/protected-app/contents?"):
                return 200, [{"name": "CODEOWNERS"}, {"name": "AGENTS.md"}, {"name": "Cargo.toml"}]
            if path.startswith("/repos/acme/protected-app/contents/.github/workflows"):
                return 200, [{"name": "dark-factory-security.yml"}, {"name": "pr-governance.yml"}]
            if path == "/repos/acme/protected-app/branches/main/protection":
                return 200, {"enforce_admins": {"enabled": False}, "required_status_checks": {"contexts": ["tier-2 / security / code (semgrep)"]}}
            if path.startswith("/repos/acme/drift-app/contents?"):
                return 200, [{"name": "CODEOWNERS"}, {"name": "package.json"}]
            if path.startswith("/repos/acme/drift-app/contents/.github/workflows"):
                return 200, [{"name": "dark-factory-security.yml"}]
            if path == "/repos/acme/drift-app/branches/main/protection":
                return 200, {"enforce_admins": {"enabled": True}, "required_status_checks": {"contexts": ["tier-2 / security / code (semgrep)"]}}
            if path.startswith("/repos/acme/new-service/contents?"):
                return 200, [{"name": "package.json"}, {"name": "nest-cli.json"}]
            if path.startswith("/repos/acme/new-service/contents/.github/workflows"):
                raise GitHubAPIError(404, "Not Found", url=path)
            if path == "/repos/acme/new-service/branches/main/protection":
                raise GitHubAPIError(404, "Branch not protected", url=path)
            if path.startswith("/repos/acme/private-free/contents?"):
                return 200, [{"name": "CODEOWNERS"}, {"name": "pyproject.toml"}]
            if path.startswith("/repos/acme/private-free/contents/.github/workflows"):
                return 200, [{"name": "dark-factory-security.yml"}]
            if path == "/repos/acme/private-free/branches/main/protection":
                raise GitHubAPIError(403, "Upgrade to GitHub Pro", url=path)
            if path.startswith("/repos/acme/bad-holdout/contents?"):
                return 200, [{"name": "CODEOWNERS"}]
            if path.startswith("/repos/acme/bad-holdout/contents/.github/workflows"):
                raise GitHubAPIError(404, "Not Found", url=path)
            if path == "/repos/acme/bad-holdout/actions/permissions":
                return 200, {"enabled": False}
            raise GitHubAPIError(404, "Not Found", url=path)

        with (
            mock.patch("dark_factory.repos_coverage.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.github_app.github_request", side_effect=fake_gh),
        ):
            report = scan_org_repo_coverage(profile=profile, token="tok")

        by_name = {r["name"]: r for r in report["repos"]}
        self.assertEqual(by_name["platform-gates"]["status"], "protected")
        self.assertEqual(by_name["protected-app"]["status"], "protected")
        self.assertEqual(by_name["protected-app"]["detected_stack"], "rust")
        self.assertEqual(by_name["protected-app"]["detected_tier"], "2")
        self.assertEqual(by_name["drift-app"]["status"], "partial")
        self.assertTrue(by_name["drift-app"]["policy_drift"])
        self.assertEqual(by_name["new-service"]["status"], "unprotected")
        self.assertTrue(by_name["new-service"]["is_new"])
        self.assertEqual(by_name["new-service"]["detected_stack"], "nestjs")
        self.assertEqual(by_name["private-free"]["status"], "partial")
        self.assertTrue(by_name["private-free"]["free_plan_private_blocked"])
        self.assertEqual(by_name["bad-holdout"]["status"], "violation")
        self.assertEqual(by_name["old-archive"]["status"], "archived")
        self.assertEqual(report["summary"]["protected"], 2)
        self.assertEqual(report["summary"]["partial"], 2)
        self.assertEqual(report["summary"]["unprotected"], 1)
        self.assertEqual(report["summary"]["violation"], 1)
        self.assertEqual(report["summary"]["archived"], 1)

    def test_sync_control_mode_for_org_toggles_enforce_admins(self) -> None:
        profile = CompanyProfile(slug="acme", owner="acme", control_mode="enterprise_strict")
        calls: list[tuple[str, str]] = []

        def fake_gh(method: str, path: str, *, token=None, data=None, api_base=None):
            calls.append((method, path))
            if path.startswith("/installation/repositories"):
                return 200, {
                    "total_count": 2,
                    "repositories": [
                        {"full_name": "acme/a", "default_branch": "main", "archived": False},
                        {"full_name": "acme/b", "default_branch": "main", "archived": False},
                    ],
                }
            if path == "/repos/acme/a/branches/main/protection":
                return 200, {"enforce_admins": {"enabled": True}}
            if path == "/repos/acme/b/branches/main/protection":
                return 200, {"enforce_admins": {"enabled": False}}
            return 204, None

        with (
            mock.patch("dark_factory.repos_coverage.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.github_app.github_request", side_effect=fake_gh),
        ):
            res_solo = sync_control_mode_for_org(
                profile=profile, token="tok", control_mode="solo_owner"
            )
        self.assertTrue(res_solo["passed"])
        self.assertEqual(res_solo["updated"], ["acme/a"])
        self.assertEqual(res_solo["unchanged"], ["acme/b"])
        self.assertIn(("DELETE", "/repos/acme/a/branches/main/protection/enforce_admins"), calls)

        calls.clear()
        with (
            mock.patch("dark_factory.repos_coverage.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.github_app.github_request", side_effect=fake_gh),
        ):
            res_strict = sync_control_mode_for_org(
                profile=profile, token="tok", control_mode="enterprise_strict"
            )
        self.assertTrue(res_strict["passed"])
        self.assertEqual(res_strict["updated"], ["acme/b"])
        self.assertIn(("POST", "/repos/acme/b/branches/main/protection/enforce_admins"), calls)


class TestWizardOrgReposEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ConfigStore(root=self.root / "cfg", admin_root=self.root / "sealed")
        self.server, self.state = create_server(self.store, port=0)
        self.base = self.state.base_url
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def _get(self, path: str) -> tuple[int, dict]:
        try:
            with urllib.request.urlopen(f"{self.base}{path}") as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _post(self, path: str, body: dict, *, csrf: str | None = None) -> tuple[int, dict]:
        tok = self.state.csrf_token if csrf is None else csrf
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-DF-CSRF": tok},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8"))

    def _seed_company_with_admin(self) -> None:
        self.store.save_admin_private_key(
            "acme", "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n"
        )
        p = CompanyProfile(
            slug="acme",
            owner="acme",
            account_type="organization",
            github_plan="team",
            control_mode="enterprise_strict",
            admin_app_id=101,
            admin_app_slug="acme-df-admin",
            admin_installation_id=202,
            app_id=303,
            app_slug="acme-df-coder",
            installation_id=404,
            central_gate_repo="acme/platform-gates",
            central_gate_ref="c" * 40,
            blueprint=OrgBlueprint(
                org_name="acme",
                github_plan="team",
                control_mode="enterprise_strict",
                codeowners=["@founder"],
                enable_pr_governance=True,
                enable_milestones=True,
            ).to_dict(),
            bootstrap_state={"project_url": "https://github.com/orgs/acme/projects/1"},
        )
        self.store.save_profile(p)

    def test_org_repos_get_onboard_and_sync_control_mode(self) -> None:
        self._seed_company_with_admin()
        fake_mint = MintedToken(
            token="tok",
            expires_at=datetime.now(timezone.utc).isoformat(),
            permissions={"administration": "write"},
            repository_selection="all",
            repositories=[],
        )
        fake_coverage = {
            "org": "acme",
            "company": "acme",
            "control_mode": "enterprise_strict",
            "expected_enforce_admins": True,
            "summary": {"total": 1, "protected": 0, "partial": 0, "unprotected": 1, "violation": 0, "archived": 0},
            "repos": [{"repo": "acme/new-api", "status": "unprotected"}],
        }

        with (
            mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint),
            mock.patch("dark_factory.wizard.scan_org_repo_coverage", return_value=fake_coverage),
        ):
            st, body = self._get("/api/org/repos?company=acme")
        self.assertEqual(st, 200, body)
        self.assertEqual(body["summary"]["unprotected"], 1)
        self.assertIn("installations/404", body["coder_manage_url"])

        # CSRF enforced on sync-control-mode
        bad_st, _ = self._post(
            "/api/org/repos/sync-control-mode",
            {"company": "acme", "control_mode": "solo_owner"},
            csrf="bad",
        )
        self.assertEqual(bad_st, 403)

        # Valid sync-control-mode persists profile + blueprint
        with (
            mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint),
            mock.patch(
                "dark_factory.wizard.sync_control_mode_for_org",
                return_value={"passed": True, "control_mode": "solo_owner", "updated": ["acme/platform-gates"], "detail": "ok"},
            ),
        ):
            st2, sync_body = self._post(
                "/api/org/repos/sync-control-mode",
                {"company": "acme", "control_mode": "solo_owner"},
            )
        self.assertEqual(st2, 200, sync_body)
        reloaded = self.store.load_profile("acme")
        self.assertEqual(reloaded.control_mode, "solo_owner")
        self.assertEqual(reloaded.blueprint["control_mode"], "solo_owner")

        # Onboard a new repo inherits solo_owner + pr-governance + project-sync
        captured_prov: dict = {}

        def fake_prov(**kw):
            captured_prov.update(kw)
            return mock.Mock(
                passed=True,
                pull_request_url="https://github.com/acme/new-api/pull/1",
                steps=[],
            )

        with (
            mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint),
            mock.patch("dark_factory.wizard.resolve_central_gate_sha", return_value="c" * 40),
            mock.patch("dark_factory.wizard.provision_repository", side_effect=fake_prov),
            mock.patch("dark_factory.wizard.sync_repo_milestones", return_value={"status": "pass"}),
        ):
            st3, ob_body = self._post(
                "/api/org/repos/onboard",
                {"company": "acme", "repo": "acme/new-api", "tier": "2"},
            )
        self.assertEqual(st3, 200, ob_body)
        self.assertTrue(ob_body["passed"])
        self.assertIs(captured_prov["enforce_admins"], False)
        self.assertIn(".github/workflows/pr-governance.yml", captured_prov["extra_scaffold_files"])
        self.assertIn(".github/workflows/project-sync.yml", captured_prov["extra_scaffold_files"])

    def test_push_org_secret_stdin_validation_and_wizard_endpoint(self) -> None:
        from dark_factory.secrets_helper import push_org_secret

        with self.assertRaises(ValueError):
            push_org_secret(org="bad/org", name="GATES_READ_TOKEN", value="secret")
        with self.assertRaises(ValueError):
            push_org_secret(org="acme", name="GATES_READ_TOKEN", value="secret", visibility="selected")

        proc_ok = mock.Mock(returncode=0, stdout="", stderr="")
        with (
            mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"),
            mock.patch("dark_factory.secrets_helper.subprocess.run", return_value=proc_ok) as run_mock,
        ):
            ok, msg = push_org_secret(
                org="acme",
                name="GATES_READ_TOKEN",
                value="ghp_super_secret_value",
                visibility="all",
            )
        self.assertTrue(ok)
        self.assertIn("acme", msg)
        called_cmd = run_mock.call_args.args[0]
        self.assertEqual(
            called_cmd,
            ["gh", "secret", "set", "GATES_READ_TOKEN", "--org", "acme", "--visibility", "all"],
        )
        self.assertNotIn("ghp_super_secret_value", called_cmd)
        self.assertEqual(run_mock.call_args.kwargs["input"], "ghp_super_secret_value")

        proc_fail = mock.Mock(returncode=1, stdout="", stderr="403 failed with ghp_super_secret_value")
        with (
            mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"),
            mock.patch("dark_factory.secrets_helper.check_gh_auth", return_value={"installed": True, "authenticated": True, "accounts": ["one"]}),
            mock.patch("dark_factory.secrets_helper.subprocess.run", return_value=proc_fail),
        ):
            ok_fail, err_msg = push_org_secret(
                org="acme",
                name="GATES_READ_TOKEN",
                value="ghp_super_secret_value",
                visibility="private",
            )
        self.assertFalse(ok_fail)
        self.assertNotIn("ghp_super_secret_value", err_msg)
        self.assertIn("[REDACTED]", err_msg)

        self._seed_company_with_admin()
        with mock.patch(
            "dark_factory.wizard.push_org_secret",
            return_value=(True, "Updated org secret GATES_READ_TOKEN on acme (visibility: all)."),
        ) as push_mock:
            st, body = self._post(
                "/api/secrets/push",
                {
                    "company": "acme",
                    "scope": "org",
                    "kind": "org_secret",
                    "org": "acme",
                    "name": "GATES_READ_TOKEN",
                    "visibility": "all",
                    "value": "dummy_pat",
                },
            )
        self.assertEqual(st, 200, body)
        self.assertTrue(body["passed"])
        push_mock.assert_called_once_with(
            org="acme", name="GATES_READ_TOKEN", value="dummy_pat", visibility="all"
        )


if __name__ == "__main__":
    unittest.main()
