"""Tests for Smart Repo Migrator (pre-flight diagnosis, dry-run, atomic PR migration, API & CLI)."""

from __future__ import annotations

import base64
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from dark_factory import cli
from dark_factory.config import CompanyProfile, ConfigStore, OrgBlueprint
from dark_factory.github_app import GitHubAPIError, MintedToken
from dark_factory.migrate import diagnose_repo_migration, migrate_repository
from dark_factory.wizard import create_server


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


CI_LEGACY_YAML = """name: CI
on:
  push:
    branches: [main]
jobs:
  ci-ok:
    name: ci-ok
    runs-on: [self-hosted, hetzner]
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - run: npm test
"""

SECURITY_LEGACY_YAML = """name: Security scan
on:
  pull_request:
    branches: [main]
jobs:
  gitleaks:
    name: Secret scan (gitleaks)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7
"""

CUSTOM_E2E_YAML = """name: Web E2E
on:
  pull_request:
    branches: [main]
jobs:
  e2e:
    name: Playwright E2E
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - run: npx playwright test
"""


def _make_fake_github(workflows: dict[str, str], *, tree_log: list[dict] | None = None, calls: list[tuple[str, str]] | None = None):
    def fake_gh(method: str, path: str, *, token=None, data=None, api_base=None, timeout=20):
        if calls is not None:
            calls.append((method, path))
        if method == "GET" and path == "/repos/acme/legacy":
            return 200, {"default_branch": "main", "private": True, "archived": False}
        if method == "GET" and path == "/repos/acme/legacy/actions/runners":
            return 200, {"total_count": 0, "runners": []}
        if method == "GET" and path == "/repos/acme/legacy/branches/main/protection":
            return 200, {
                "enforce_admins": {"enabled": True},
                "required_status_checks": {
                    "strict": True,
                    "contexts": ["ci-ok", "Secret scan (gitleaks)"],
                },
            }
        if method == "GET" and path.startswith("/repos/acme/legacy/contents?ref="):
            return 200, [
                {"name": "package.json", "type": "file"},
                {"name": "AGENTS.md", "type": "file"},
                {"name": "Dockerfile", "type": "file"},
            ]
        if method == "GET" and path.startswith("/repos/acme/legacy/contents/.github/workflows?ref="):
            return 200, [{"name": k, "type": "file"} for k in workflows]
        for wf_name, wf_body in workflows.items():
            if method == "GET" and path.startswith(f"/repos/acme/legacy/contents/.github/workflows/{wf_name}?ref="):
                return 200, {"size": len(wf_body), "content": _b64(wf_body)}
        if method == "GET" and path == "/repos/acme/legacy/git/ref/heads/main":
            return 200, {"object": {"sha": "1" * 40}}
        if method == "GET" and path == "/repos/acme/legacy/git/commits/" + ("1" * 40):
            return 200, {"tree": {"sha": "2" * 40}}
        if method == "POST" and path == "/repos/acme/legacy/git/blobs":
            return 201, {"sha": "3" * 40}
        if method == "POST" and path == "/repos/acme/legacy/git/trees":
            if tree_log is not None and isinstance(data, dict):
                tree_log.append(data)
            return 201, {"sha": "4" * 40}
        if method == "POST" and path == "/repos/acme/legacy/git/commits":
            return 201, {"sha": "5" * 40}
        if method == "POST" and path == "/repos/acme/legacy/pulls":
            return 201, {"html_url": "https://github.com/acme/legacy/pull/99"}
        if method == "POST" and path == "/repos/acme/legacy/git/refs":
            return 201, {}
        if method == "PATCH" and path.startswith("/repos/acme/legacy/git/refs/"):
            return 200, {}
        raise GitHubAPIError(404, "Not Found", url=path)

    return fake_gh


class TestSmartRepoMigrator(unittest.TestCase):
    def _profile(self, *, gate_vis: str = "private", control_mode: str = "solo_owner") -> CompanyProfile:
        return CompanyProfile(
            slug="acme",
            owner="acme",
            account_type="organization",
            github_plan="team",
            control_mode=control_mode,
            central_gate_repo="acme/platform-gates",
            central_gate_ref="a" * 40,
            blueprint=OrgBlueprint(
                org_name="acme",
                account_type="organization",
                github_plan="team",
                control_mode=control_mode,
                codeowners=["@founder"],
                central_gate_visibility=gate_vis,
                enable_pr_governance=True,
                enable_milestones=True,
            ).to_dict(),
            bootstrap_state={"project_url": "https://github.com/orgs/acme/projects/1"},
        )

    def test_diagnose_detects_all_legacy_conflicts(self) -> None:
        fake_gh = _make_fake_github(
            {
                "ci.yml": CI_LEGACY_YAML,
                "security-scan.yml": SECURITY_LEGACY_YAML,
                "web-e2e.yml": CUSTOM_E2E_YAML,
            }
        )
        with mock.patch("dark_factory.migrate.github_request", side_effect=fake_gh):
            diag = diagnose_repo_migration(
                repo="acme/legacy", profile=self._profile(), token="tok"
            )
        codes = {i["code"] for i in diag["issues"]}
        self.assertIn("branch_protection_deadlock", codes)
        self.assertIn("self_hosted_runner", codes)
        self.assertIn("paid_gitleaks_action", codes)
        self.assertIn("duplicate_security", codes)
        self.assertIn("unpinned_actions", codes)
        self.assertIn("private_platform_gates", codes)
        self.assertTrue(diag["requires_gates_read_token"])
        self.assertEqual(diag["detected_stack"], "node")
        self.assertEqual(diag["recommended_tier"], "2")
        self.assertEqual([w["name"] for w in diag["conflict_workflows"]], ["ci.yml", "security-scan.yml"])
        self.assertEqual([w["name"] for w in diag["custom_workflows"]], ["web-e2e.yml"])

    def test_migrate_dry_run_makes_zero_mutations(self) -> None:
        calls: list[tuple[str, str]] = []
        fake_gh = _make_fake_github(
            {
                "ci.yml": CI_LEGACY_YAML,
                "security-scan.yml": SECURITY_LEGACY_YAML,
                "web-e2e.yml": CUSTOM_E2E_YAML,
            },
            calls=calls,
        )
        with (
            mock.patch("dark_factory.migrate.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.migrate.resolve_central_gate_sha", return_value="a" * 40),
        ):
            res_keep = migrate_repository(
                repo="acme/legacy",
                profile=self._profile(),
                token="tok",
                keep_custom_workflows=True,
                dry_run=True,
            )
            res_all = migrate_repository(
                repo="acme/legacy",
                profile=self._profile(),
                token="tok",
                keep_custom_workflows=False,
                dry_run=True,
            )
        self.assertTrue(all(m == "GET" for m, _ in calls))
        self.assertEqual([a["from"] for a in res_keep["archived_workflows"]], [".github/workflows/ci.yml", ".github/workflows/security-scan.yml"])
        self.assertEqual(res_keep["kept_workflows"], [".github/workflows/web-e2e.yml"])
        self.assertNotIn("AGENTS.md", res_keep["added_files"])
        self.assertIn(".github/workflows/ci.yml", res_keep["added_files"])
        self.assertIn(".github/workflows/dark-factory-security.yml", res_keep["added_files"])
        self.assertEqual(len(res_all["archived_workflows"]), 3)
        self.assertEqual(res_all["kept_workflows"], [])

    def test_migrate_live_creates_atomic_tree_and_aligns_protection(self) -> None:
        tree_log: list[dict] = []
        prov_kw: dict = {}
        fake_gh = _make_fake_github(
            {
                "ci.yml": CI_LEGACY_YAML,
                "security-scan.yml": SECURITY_LEGACY_YAML,
                "web-e2e.yml": CUSTOM_E2E_YAML,
            },
            tree_log=tree_log,
        )

        def fake_prov(**kw):
            prov_kw.update(kw)
            return mock.Mock(passed=True, steps=[])

        with (
            mock.patch("dark_factory.migrate.github_request", side_effect=fake_gh),
            mock.patch("dark_factory.migrate.resolve_central_gate_sha", return_value="a" * 40),
            mock.patch("dark_factory.migrate.provision_repository", side_effect=fake_prov),
            mock.patch("dark_factory.migrate.sync_repo_milestones", return_value={"status": "pass"}),
        ):
            res = migrate_repository(
                repo="acme/legacy",
                profile=self._profile(control_mode="solo_owner"),
                token="tok",
                tier="2",
                keep_custom_workflows=True,
                dry_run=False,
            )
        self.assertTrue(res["passed"])
        self.assertEqual(res["pull_request_url"], "https://github.com/acme/legacy/pull/99")
        self.assertEqual(len(tree_log), 1)
        entries = tree_log[0]["tree"]
        paths = {e["path"]: e["sha"] for e in entries}
        # Archived copies exist
        self.assertIsNotNone(paths[".github/workflows-legacy/ci.yml"])
        self.assertIsNotNone(paths[".github/workflows-legacy/security-scan.yml"])
        # Old security-scan.yml is deleted via sha: None; ci.yml is replaced with quality gate caller
        self.assertIsNone(paths[".github/workflows/security-scan.yml"])
        self.assertIsNotNone(paths[".github/workflows/ci.yml"])
        # Custom web-e2e.yml untouched; existing AGENTS.md preserved
        self.assertNotIn(".github/workflows/web-e2e.yml", paths)
        self.assertNotIn("AGENTS.md", paths)
        # Protection respects solo_owner control mode & skips re-scaffolding
        self.assertEqual(prov_kw["scaffold_mode"], "skip")
        self.assertIs(prov_kw["enforce_admins"], False)


class TestWizardAndCliMigrate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ConfigStore(root=self.root / "cfg", admin_root=self.root / "sealed")
        self.store.save_admin_private_key(
            "acme", "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n"
        )
        self.store.save_profile(
            CompanyProfile(
                slug="acme",
                owner="acme",
                account_type="organization",
                github_plan="team",
                control_mode="solo_owner",
                admin_app_id=101,
                admin_app_slug="acme-df-admin",
                admin_installation_id=202,
                app_id=303,
                app_slug="acme-df-coder",
                installation_id=404,
                central_gate_repo="acme/platform-gates",
                central_gate_ref="a" * 40,
            )
        )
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

    def test_wizard_diagnose_and_migrate_endpoints_plus_cli(self) -> None:
        fake_mint = MintedToken(
            token="tok",
            expires_at=datetime.now(timezone.utc).isoformat(),
            permissions={"administration": "write"},
            repository_selection="all",
            repositories=[],
        )
        fake_diag = {
            "repo": "acme/legacy",
            "issues": [{"code": "paid_gitleaks_action", "severity": "critical", "title": "t", "detail": "d"}],
            "conflict_workflows": [],
            "custom_workflows": [],
            "df_workflows": [],
            "recommended_tier": "2",
            "ready_to_migrate": True,
        }
        fake_mig = {
            "dry_run": True,
            "passed": True,
            "repo": "acme/legacy",
            "tier": "2",
            "archived_workflows": [],
            "kept_workflows": [],
            "added_files": [],
            "diagnosis": fake_diag,
            "steps": [],
        }
        with (
            mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint),
            mock.patch("dark_factory.wizard.diagnose_repo_migration", return_value=dict(fake_diag)),
        ):
            st, body = self._get("/api/org/repos/diagnose?company=acme&repo=acme/legacy")
        self.assertEqual(st, 200, body)
        self.assertIn("installations/404", body["coder_manage_url"])

        bad_st, _ = self._post(
            "/api/org/repos/migrate",
            {"company": "acme", "repo": "acme/legacy"},
            csrf="wrong",
        )
        self.assertEqual(bad_st, 403)

        with (
            mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint),
            mock.patch("dark_factory.wizard.migrate_repository", return_value=dict(fake_mig)),
        ):
            st2, mig_body = self._post(
                "/api/org/repos/migrate",
                {"company": "acme", "repo": "acme/legacy", "dry_run": True},
            )
        self.assertEqual(st2, 200, mig_body)
        self.assertTrue(mig_body["passed"])

        # CLI migrate --dry-run --json
        parser = cli.build_parser()
        args = parser.parse_args(
            ["migrate", "--company", "acme", "--repo", "acme/legacy", "--dry-run", "--json"]
        )
        buf = io.StringIO()
        with (
            mock.patch("dark_factory.cli.mint_installation_token", return_value=fake_mint),
            mock.patch("dark_factory.cli.migrate_repository", return_value=dict(fake_mig)),
            redirect_stdout(buf),
        ):
            rc = cli._cmd_migrate(args, self.store)
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["repo"], "acme/legacy")


if __name__ == "__main__":
    unittest.main()
