"""Unit & E2E tests for Dark Factory Uninstall (selected repos + full org reset)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from dark_factory.config import CompanyProfile, ConfigStore, OrgBlueprint, StarterRepoSpec
from dark_factory.github_app import GitHubAPIError, MintedToken, delete_app_installation
from dark_factory.org_bootstrap import bootstrap_platform_gates
from dark_factory.uninstall import (
    DARK_FACTORY_MANAGED_FILES,
    build_uninstall_preview,
    execute_uninstall,
    uninstall_repository,
)
from dark_factory.wizard import create_server

FAKE_PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIBfake\n-----END RSA PRIVATE KEY-----\n"


class _MockUninstallGitHub:
    def __init__(self, repos: dict[str, dict], files_by_repo: dict[str, list[str]] | None = None) -> None:
        self.repos = {k: dict(v) for k, v in repos.items()}
        self.files = {k: list(v) for k, v in (files_by_repo or {}).items()}
        self.protections = {k: {"enforce_admins": {"enabled": True}} for k in repos}
        self.calls: list[tuple[str, str]] = []
        self.deleted_repos: list[str] = []
        self.removed_paths: dict[str, list[str]] = {}
        self.deleted_installs: list[int] = []
        self.access_levels: dict[str, str] = {}

    def request(self, method: str, path: str, *, token=None, data=None, api_base="", timeout=20):
        clean = path.split("?", 1)[0]
        self.calls.append((method, clean))

        if method == "DELETE" and clean.startswith("/app/installations/"):
            iid = int(clean.rsplit("/", 1)[1])
            self.deleted_installs.append(iid)
            return 204, None

        if method == "GET" and clean == "/installation/repositories":
            return 200, {"repositories": list(self.repos.values())}

        if clean.startswith("/repos/"):
            parts = clean.strip("/").split("/")
            full = f"{parts[1]}/{parts[2]}"
            rest = "/".join(parts[3:])

            if method == "GET" and rest == "":
                if full not in self.repos:
                    raise GitHubAPIError(404, "Not Found", url=path)
                return 200, self.repos[full]

            if method == "DELETE" and rest == "":
                if full not in self.repos:
                    raise GitHubAPIError(404, "Not Found", url=path)
                del self.repos[full]
                self.protections.pop(full, None)
                self.deleted_repos.append(full)
                return 204, None

            if method == "DELETE" and rest.endswith("/protection"):
                if full not in self.protections:
                    raise GitHubAPIError(404, "Branch not protected", url=path)
                del self.protections[full]
                return 204, None

            if method == "GET" and rest.endswith("/protection"):
                if full not in self.protections:
                    raise GitHubAPIError(404, "Branch not protected", url=path)
                return 200, self.protections[full]

            if method == "GET" and rest.startswith("git/ref/heads/"):
                return 200, {"object": {"sha": "1" * 40}}
            if method == "GET" and rest.startswith("git/commits/"):
                return 200, {"sha": "1" * 40, "tree": {"sha": "2" * 40}}
            if method == "GET" and rest.startswith("git/trees/"):
                blobs = [{"path": p, "type": "blob"} for p in self.files.get(full, [])]
                return 200, {"tree": blobs}
            if method == "POST" and rest == "git/trees":
                removed = [t["path"] for t in (data or {}).get("tree", []) if t.get("sha") is None]
                self.removed_paths[full] = removed
                self.files[full] = [p for p in self.files.get(full, []) if p not in removed]
                return 201, {"sha": "3" * 40}
            if method == "POST" and rest == "git/commits":
                return 201, {"sha": "4" * 40}
            if method == "PATCH" and rest.startswith("git/refs/heads/"):
                return 200, {"object": {"sha": data["sha"]}}
            if method == "PUT" and rest == "actions/permissions/access":
                self.access_levels[full] = data["access_level"]
                return 204, None
            return 204, None

        return 200, {}


class TestUninstallEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.store = ConfigStore(root=self.root / "cfg", admin_root=self.root / "sealed")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _seed_profile(self, slug: str = "acme") -> CompanyProfile:
        prof = CompanyProfile(
            slug=slug,
            owner="AcmeOrg",
            account_type="organization",
            github_plan="team",
            app_id=101,
            app_slug="acme-df-coder",
            installation_id=1001,
            admin_app_id=202,
            admin_app_slug="acme-df-admin",
            admin_installation_id=2002,
            central_gate_repo="AcmeOrg/platform-gates",
            central_gate_ref="a" * 40,
            repositories=["AcmeOrg/app-one"],
            admin_repositories=[
                "AcmeOrg/app-one",
                "AcmeOrg/app-one-holdout",
                "AcmeOrg/platform-gates",
            ],
            blueprint=OrgBlueprint(
                org_name="AcmeOrg",
                account_type="organization",
                github_plan="team",
                central_gate_visibility="private",
                starter_repos=[
                    StarterRepoSpec(name="app-one", tier="1", visibility="public", create_holdout=True)
                ],
            ).to_dict(),
        )
        self.store.save_profile(prof)
        self.store.save_private_key(slug, FAKE_PEM)
        self.store.save_admin_private_key(slug, FAKE_PEM)
        return prof

    def test_delete_app_installation_success_and_404_idempotent(self) -> None:
        key = self.root / "k.pem"
        key.write_text(FAKE_PEM, encoding="utf-8")
        with mock.patch("dark_factory.github_app.create_app_jwt", return_value="jwt"), \
             mock.patch("dark_factory.github_app.github_request", return_value=(204, None)):
            ok, _ = delete_app_installation(1, key, 99)
            self.assertTrue(ok)
        with mock.patch("dark_factory.github_app.create_app_jwt", return_value="jwt"), \
             mock.patch(
                 "dark_factory.github_app.github_request",
                 side_effect=GitHubAPIError(404, "Not Found"),
             ):
            ok, msg = delete_app_installation(1, key, 99)
            self.assertTrue(ok)
            self.assertIn("404", msg)

    def test_delete_company_removes_home_dir_and_detects_sealed(self) -> None:
        self._seed_profile("acme")
        sealed_dir = self.store.sealed_admin_key_path("acme").parent
        sealed_dir.mkdir(parents=True, exist_ok=True)
        res = self.store.delete_company("acme")
        self.assertTrue(res["removed_home_dir"])
        self.assertFalse(self.store.company_dir("acme").exists())
        self.assertIn("sudo rm -rf", res["sealed_cleanup_command"])

    def test_uninstall_repo_revert_keeps_user_code_and_verifies_404(self) -> None:
        gh = _MockUninstallGitHub(
            repos={
                "AcmeOrg/app-one": {
                    "full_name": "AcmeOrg/app-one",
                    "private": False,
                    "default_branch": "main",
                }
            },
            files_by_repo={
                "AcmeOrg/app-one": ["app/main.py", "CODEOWNERS", "AGENTS.md", ".github/workflows/dark-factory-security.yml"]
            },
        )
        with mock.patch("dark_factory.uninstall.github_request", side_effect=gh.request):
            res = uninstall_repository(repo="AcmeOrg/app-one", token="tok")
        self.assertTrue(res["passed"], res)
        self.assertNotIn("AcmeOrg/app-one", gh.protections)
        self.assertIn("app/main.py", gh.files["AcmeOrg/app-one"])
        for managed in ("CODEOWNERS", "AGENTS.md", ".github/workflows/dark-factory-security.yml"):
            self.assertNotIn(managed, gh.files["AcmeOrg/app-one"])
            self.assertIn(managed, DARK_FACTORY_MANAGED_FILES)

    def test_uninstall_repo_delete_mode_and_idempotent_404(self) -> None:
        gh = _MockUninstallGitHub(
            repos={"AcmeOrg/temp-repo": {"full_name": "AcmeOrg/temp-repo", "private": True, "default_branch": "main"}}
        )
        with mock.patch("dark_factory.uninstall.github_request", side_effect=gh.request):
            first = uninstall_repository(repo="AcmeOrg/temp-repo", token="tok", delete_repo=True)
            second = uninstall_repository(repo="AcmeOrg/temp-repo", token="tok", delete_repo=True)
        self.assertTrue(first["passed"])
        self.assertTrue(second["passed"])
        self.assertEqual(gh.deleted_repos, ["AcmeOrg/temp-repo"])

    def test_full_uninstall_strict_order_and_confirm_slug_guard(self) -> None:
        self._seed_profile("acme")
        gh = _MockUninstallGitHub(
            repos={
                "AcmeOrg/app-one": {"full_name": "AcmeOrg/app-one", "private": False, "default_branch": "main"},
                "AcmeOrg/app-one-holdout": {"full_name": "AcmeOrg/app-one-holdout", "private": True, "default_branch": "main"},
                "AcmeOrg/platform-gates": {"full_name": "AcmeOrg/platform-gates", "private": True, "default_branch": "main"},
            },
            files_by_repo={"AcmeOrg/app-one": ["app/main.py", "CODEOWNERS"]},
        )

        # Wrong confirm slug MUST raise before any API call
        with self.assertRaises(ValueError):
            execute_uninstall(store=self.store, slug="acme", confirm_slug="wrong", mode="full")
        self.assertEqual(gh.calls, [])

        fake_mint = MintedToken(token="t", expires_at="", permissions={}, repository_selection="all", repositories=[])
        with mock.patch("dark_factory.uninstall.mint_installation_token", return_value=fake_mint), \
             mock.patch("dark_factory.uninstall.github_request", side_effect=gh.request), \
             mock.patch("dark_factory.github_app.create_app_jwt", return_value="jwt"), \
             mock.patch("dark_factory.github_app.github_request", side_effect=gh.request):
            receipt = execute_uninstall(
                store=self.store,
                slug="acme",
                confirm_slug="acme",
                mode="full",
                delete_repos=["AcmeOrg/app-one-holdout", "AcmeOrg/platform-gates"],
            )
        self.assertTrue(receipt["passed"], receipt)
        # Strict order: Coder App (1001) uninstalled BEFORE Admin App (2002)
        self.assertEqual(gh.deleted_installs, [1001, 2002])
        # All repo calls happened before Admin App uninstall
        admin_del_idx = gh.calls.index(("DELETE", "/app/installations/2002"))
        last_repo_idx = max(i for i, (_, p) in enumerate(gh.calls) if p.startswith("/repos/"))
        self.assertLess(last_repo_idx, admin_del_idx)
        # app-one kept (reverted), holdout + platform-gates deleted, local profile wiped
        self.assertIn("AcmeOrg/app-one", gh.repos)
        self.assertNotIn("AcmeOrg/app-one-holdout", gh.repos)
        self.assertNotIn("AcmeOrg/platform-gates", gh.repos)
        self.assertFalse(self.store.company_dir("acme").exists())
        self.assertEqual(len(receipt["manual_followup_links"]), 3)

    def test_selected_uninstall_keeps_apps_and_prunes_profile(self) -> None:
        self._seed_profile("acme")
        gh = _MockUninstallGitHub(
            repos={
                "AcmeOrg/app-one": {"full_name": "AcmeOrg/app-one", "private": False, "default_branch": "main"},
                "AcmeOrg/platform-gates": {"full_name": "AcmeOrg/platform-gates", "private": True, "default_branch": "main"},
            },
            files_by_repo={"AcmeOrg/app-one": ["app/main.py", "CODEOWNERS"]},
        )
        fake_mint = MintedToken(token="t", expires_at="", permissions={}, repository_selection="all", repositories=[])
        with mock.patch("dark_factory.uninstall.mint_installation_token", return_value=fake_mint), \
             mock.patch("dark_factory.uninstall.github_request", side_effect=gh.request), \
             mock.patch("dark_factory.github_app.create_app_jwt", return_value="jwt"), \
             mock.patch("dark_factory.github_app.github_request", side_effect=gh.request):
            receipt = execute_uninstall(
                store=self.store,
                slug="acme",
                confirm_slug="acme",
                mode="selected",
                selected_repos=["AcmeOrg/app-one"],
            )
        self.assertTrue(receipt["passed"])
        self.assertEqual(gh.deleted_installs, [])
        self.assertTrue(self.store.company_dir("acme").exists())
        updated = self.store.load_profile("acme")
        self.assertNotIn("AcmeOrg/app-one", updated.repositories)
        self.assertIn("AcmeOrg/platform-gates", updated.admin_repositories)

    def test_private_org_platform_gates_sets_organization_access(self) -> None:
        from tests.test_org_bootstrap import _MockOrgGitHub

        mock_gh = _MockOrgGitHub()
        access_calls: list[dict] = []
        orig_req = mock_gh.request

        def wrapped(method, path, **kwargs):
            if method == "PUT" and path.endswith("/actions/permissions/access"):
                access_calls.append(kwargs.get("data") or {})
                return 204, None
            return orig_req(method, path, **kwargs)

        bp = OrgBlueprint(
            org_name="AcmeOrg",
            account_type="organization",
            github_plan="team",
            central_gate_repo_name="platform-gates",
            central_gate_visibility="private",
            codeowners=["@alice", "@bob"],
        )
        with mock.patch("dark_factory.org_bootstrap.github_request", side_effect=wrapped), \
             mock.patch("dark_factory.provision.github_request", side_effect=wrapped):
            res = bootstrap_platform_gates(blueprint=bp, token="tok")
        self.assertTrue(res["passed"])
        self.assertEqual(access_calls, [{"access_level": "organization"}])


class TestWizardUninstallEndpoints(unittest.TestCase):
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

    def test_preview_and_execute_csrf_and_confirm_slug(self) -> None:
        prof = CompanyProfile(slug="demo-org", owner="DemoOrg", account_type="organization", central_gate_repo="DemoOrg/platform-gates")
        self.store.save_profile(prof)

        s_csrf, _ = self._post("/api/uninstall/preview", {"company": "demo-org"}, csrf="bad")
        self.assertEqual(s_csrf, 403)

        s_prev, prev = self._post("/api/uninstall/preview", {"company": "demo-org", "mode": "full"})
        self.assertEqual(s_prev, 200)
        self.assertEqual(prev["company"], "demo-org")

        s_bad, bad = self._post(
            "/api/uninstall/execute",
            {"company": "demo-org", "confirm_slug": "nope", "mode": "full"},
        )
        self.assertEqual(s_bad, 400)
        self.assertIn("Confirmation mismatch", bad["error"])

        with urllib.request.urlopen(f"{self.base}/") as r:
            html = r.read().decode("utf-8")
        self.assertIn("pane-uninstall", html)
        self.assertNotIn("wasla-demo", html)
        self.assertNotIn("qbizns", html)
        self.assertIn("Open All Cleanup Tabs", html)
        self.assertIn("copyAppSlug", html)
        self.assertIn("uninstallCompleteCard", html)
        self.assertIn("verifyCleanUninstallUI", html)
        self.assertIn("finishUninstallUI", html)

    def test_verify_clean_uninstall_and_unretire_endpoint(self) -> None:
        self.store.record_retired_app_names(["gone-df-coder", "gone-df-admin"])
        self.assertEqual(self.store.choose_available_app_name("gone-df-coder"), "gone-df-coder-2")

        s_csrf, _ = self._post("/api/uninstall/verify", {"company": "gone"}, csrf="bad")
        self.assertEqual(s_csrf, 403)

        with mock.patch(
            "dark_factory.uninstall.github_request",
            side_effect=GitHubAPIError(404, "Not Found"),
        ):
            status, body = self._post(
                "/api/uninstall/verify",
                {
                    "company": "gone",
                    "deleted_repos": ["GoneOrg/platform-gates"],
                    "reverted_repos": ["GoneOrg/my-app"],
                    "expect_local_removed": True,
                    "cleared_app_slugs": ["gone-df-coder", "gone-df-admin"],
                },
            )
        self.assertEqual(status, 200, body)
        self.assertTrue(body["passed"], body)
        # Confirmed deleted app names are now freed for reuse
        self.assertEqual(self.store.choose_available_app_name("gone-df-coder"), "gone-df-coder")
        self.assertEqual(self.store.load_retired_app_names(), [])

    def test_retired_app_names_and_secret_delete_and_pat_link_hidden(self) -> None:
        from dark_factory.secrets_helper import delete_repo_secret

        # delete_repo_secret idempotent on 404 & missing gh
        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value=None):
            ok_no_gh, _ = delete_repo_secret(repo="acme/api", name="HOLDOUT_TOKEN")
            self.assertFalse(ok_no_gh)
        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch(
                 "dark_factory.secrets_helper.subprocess.run",
                 return_value=mock.Mock(returncode=1, stdout="", stderr="HTTP 404: Not Found"),
             ):
            ok_404, msg_404 = delete_repo_secret(repo="acme/api", name="HOLDOUT_TOKEN")
            self.assertTrue(ok_404)
            self.assertIn("already absent", msg_404)

        # Retired app name collision avoidance
        self.assertEqual(self.store.choose_available_app_name("acme-df-admin"), "acme-df-admin")
        self.store.record_retired_app_names(["acme-df-admin"])
        self.assertEqual(self.store.choose_available_app_name("acme-df-admin"), "acme-df-admin-2")
        self.store.record_retired_app_names(["acme-df-admin-2"])
        self.assertEqual(self.store.choose_available_app_name("acme-df-admin"), "acme-df-admin-3")

        # Hide PAT revocation link when no holdout/secrets were configured
        no_pat_prof = CompanyProfile(
            slug="clean-org",
            owner="CleanOrg",
            account_type="organization",
            app_id=10,
            app_slug="clean-org-df-coder",
            installation_id=100,
            admin_app_id=20,
            admin_app_slug="clean-org-df-admin",
            admin_installation_id=200,
            central_gate_repo="CleanOrg/platform-gates",
            repositories=["CleanOrg/docs"],
        )
        self.store.save_profile(no_pat_prof)
        prev = build_uninstall_preview(store=self.store, slug="clean-org", mode="full")
        labels = [lk["label"] for lk in prev["manual_followup_links"]]
        self.assertEqual(len(labels), 2)
        self.assertFalse(any("PAT" in lb for lb in labels))
        self.assertTrue(all(lk.get("copy_text") for lk in prev["manual_followup_links"]))


if __name__ == "__main__":
    unittest.main()
