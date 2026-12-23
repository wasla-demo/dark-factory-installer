"""E2E tests for Wizard v2 guided 6-step API endpoints and backward compatibility."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from dark_factory.config import CompanyProfile, ConfigStore
from dark_factory.wizard import create_server


class TestWizardV2Endpoints(unittest.TestCase):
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

    def _get(self, path: str) -> tuple[int, dict | str]:
        with urllib.request.urlopen(f"{self.base}{path}") as r:
            raw = r.read().decode("utf-8")
            ctype = r.headers.get("Content-Type", "")
            return r.status, json.loads(raw) if "json" in ctype else raw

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

    def test_html_renders_without_legacy_hardcodes(self) -> None:
        status, html = self._get("/")
        self.assertEqual(status, 200)
        assert isinstance(html, str)
        self.assertIn("Wizard v2", html)
        self.assertNotIn("wasla-demo", html)
        self.assertNotIn("qbizns", html)
        self.assertIn("manage_install_url", html)
        self.assertIn("activeCompany').value = ACTIVE.slug", html)
        self.assertIn("coderNoReposWarn", html)

    def test_manage_install_urls_for_org_and_personal(self) -> None:
        org_prof = CompanyProfile(
            slug="acme-org",
            owner="AcmeOrg",
            account_type="organization",
            app_id=10,
            app_slug="acme-coder",
            installation_id=991,
            admin_app_id=11,
            admin_app_slug="acme-admin",
            admin_installation_id=992,
        )
        pers_prof = CompanyProfile(
            slug="solo-dev",
            owner="solodev",
            account_type="personal",
            app_id=20,
            app_slug="solo-coder",
            installation_id=881,
            admin_app_id=21,
            admin_app_slug="solo-admin",
            admin_installation_id=882,
        )
        self.store.save_profile(org_prof)
        self.store.save_profile(pers_prof)
        status, state = self._get("/api/state")
        self.assertEqual(status, 200)
        assert isinstance(state, dict)
        by_slug = {c["slug"]: c for c in state["companies"]}
        self.assertEqual(
            by_slug["acme-org"]["manage_install_url"],
            "https://github.com/organizations/AcmeOrg/settings/installations/991",
        )
        self.assertEqual(
            by_slug["acme-org"]["admin_manage_install_url"],
            "https://github.com/organizations/AcmeOrg/settings/installations/992",
        )
        self.assertEqual(
            by_slug["solo-dev"]["manage_install_url"],
            "https://github.com/settings/installations/881",
        )
        self.assertEqual(
            by_slug["solo-dev"]["admin_manage_install_url"],
            "https://github.com/settings/installations/882",
        )

    def test_blueprint_save_export_and_csrf_enforced(self) -> None:
        bad_status, _ = self._post("/api/blueprint", {"slug": "acme"}, csrf="wrong")
        self.assertEqual(bad_status, 403)

        status, resp = self._post(
            "/api/blueprint",
            {
                "slug": "acme-org",
                "blueprint": {
                    "org_name": "acme-org",
                    "account_type": "organization",
                    "github_plan": "free",
                    "codeowners": ["@alice", "@bob"],
                    "required_approvals": 1,
                    "central_gate_repo_name": "platform-gates",
                    "central_gate_visibility": "public",
                    "starter_repos": [
                        {
                            "name": "store",
                            "tier": "1",
                            "visibility": "public",
                            "create_holdout": True,
                            "template": "python-fastapi-tier1",
                        }
                    ],
                },
            },
        )
        self.assertEqual(status, 200, resp)
        self.assertEqual(resp["next_step"], "admin")
        self.assertEqual(resp["warnings"], [])

        es, exported = self._get("/api/blueprint/export?company=acme-org")
        self.assertEqual(es, 200)
        assert isinstance(exported, dict)
        self.assertEqual(exported["org_name"], "acme-org")
        self.assertNotIn("admin_app_id", exported)
        self.assertNotIn("app_id", exported)

    def test_legacy_profile_backward_compatible(self) -> None:
        legacy = CompanyProfile(
            slug="legacy-co",
            owner="legacy-co",
            app_id=12345,
            installation_id=67890,
            repositories=["legacy-co/app"],
        )
        self.store.save_profile(legacy)
        status, state = self._get("/api/state")
        self.assertEqual(status, 200)
        assert isinstance(state, dict)
        self.assertEqual(len(state["companies"]), 1)
        self.assertEqual(state["companies"][0]["slug"], "legacy-co")
        self.assertIn("next_step", state["companies"][0])

    def test_secrets_status_and_mark_done_and_coder_scope_endpoint(self) -> None:
        self._post(
            "/api/blueprint",
            {"slug": "acme", "blueprint": {"org_name": "acme", "starter_repos": [{"name": "api", "tier": "1", "create_holdout": True}]}},
        )
        st, gh = self._get("/api/secrets/status")
        self.assertEqual(st, 200)
        assert isinstance(gh, dict)
        self.assertIn("installed", gh)

        st2, done = self._post("/api/secrets/push", {"company": "acme", "mark_done": True})
        self.assertEqual(st2, 200)
        self.assertTrue(done["passed"])

        # Mock sync_company_installation to test /api/verify-coder-scope blocking over-scope
        def fake_sync(slug: str):
            p = self.store.load_profile(slug)
            p.app_id = 1
            p.installation_id = 2
            p.repositories = ["acme/api", "acme/api-holdout"]
            p.coder_repository_selection = "selected"
            p.permissions = {"contents": "write", "pull_requests": "write"}
            self.store.save_profile(p)
            return p

        with mock.patch.object(self.state, "sync_company_installation", side_effect=fake_sync):
            sc, body = self._post("/api/verify-coder-scope", {"company": "acme"})
        self.assertEqual(sc, 200)
        self.assertFalse(body["passed"])
        self.assertTrue(any("api-holdout" in iss for iss in body["issues"]))


if __name__ == "__main__":
    unittest.main()
