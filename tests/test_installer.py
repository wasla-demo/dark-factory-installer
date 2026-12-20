"""Automated unit and integration tests for dark-factory-installer (stdlib unittest)."""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from dark_factory.config import CompanyProfile, ConfigStore, validate_slug
from dark_factory.github_app import (
    DEFAULT_AGENT_PERMISSIONS,
    DEFAULT_PROVISIONER_PERMISSIONS,
    build_app_manifest,
    build_provisioner_app_manifest,
    create_app_jwt,
    manifest_registration_url,
)
from dark_factory.onboard import (
    audit_repository,
    build_scaffold_files,
    required_checks_for_tier,
    write_scaffold_to_directory,
)
from dark_factory.wizard import create_server


def _generate_rsa_keypair(tmpdir: Path) -> tuple[Path, Path]:
    priv = tmpdir / "test-key.pem"
    pub = tmpdir / "test-key.pub.pem"
    subprocess.run(
        ["openssl", "genrsa", "-out", str(priv), "2048"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "rsa", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.chmod(priv, 0o600)
    return priv, pub


class TestConfigStore(unittest.TestCase):
    def test_isolated_company_storage_and_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = ConfigStore(Path(td) / "df-home")
            priv, _ = _generate_rsa_keypair(Path(td))
            pem = priv.read_text(encoding="utf-8")

            store.save_private_key("acme-corp", pem)
            store.save_profile(
                CompanyProfile(slug="acme-corp", owner="acme", account_type="organization", app_id=101)
            )
            store.save_profile(
                CompanyProfile(slug="wasla-demo", owner="wasla-demo", account_type="personal", app_id=202)
            )

            key_mode = stat.S_IMODE(store.key_path("acme-corp").stat().st_mode)
            dir_mode = stat.S_IMODE(store.company_dir("acme-corp").stat().st_mode)
            self.assertEqual(key_mode, 0o600)
            self.assertEqual(dir_mode, 0o700)
            self.assertTrue(store.has_private_key("acme-corp"))
            self.assertFalse(store.has_admin_private_key("acme-corp"))
            store.save_admin_private_key("acme-corp", pem)
            admin_mode = stat.S_IMODE(store.admin_key_path("acme-corp").stat().st_mode)
            self.assertEqual(admin_mode, 0o600)
            self.assertTrue(store.has_admin_private_key("acme-corp"))
            self.assertNotEqual(store.key_path("acme-corp"), store.admin_key_path("acme-corp"))
            self.assertFalse(store.has_private_key("wasla-demo"))
            self.assertEqual([c.slug for c in store.list_companies()], ["acme-corp", "wasla-demo"])

    def test_rejects_bad_slug_and_bad_pem(self) -> None:
        with self.assertRaises(ValueError):
            validate_slug("../escape")
        with tempfile.TemporaryDirectory() as td:
            store = ConfigStore(Path(td))
            with self.assertRaises(ValueError):
                store.save_private_key("valid", "not-a-pem")

    def test_resolve_admin_key_priority_and_home_exposure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home_root = Path(td) / "df-home"
            sealed_root = Path(td) / "etc-df"
            explicit_key = Path(td) / "explicit.pem"
            priv, _ = _generate_rsa_keypair(Path(td))
            pem = priv.read_text(encoding="utf-8")
            explicit_key.write_text(pem, encoding="utf-8")

            store = ConfigStore(home_root, admin_root=sealed_root)
            self.assertEqual(store.resolve_admin_key_path("acme"), (None, "missing"))
            self.assertFalse(store.is_admin_key_exposed_in_home("acme"))

            # Unsealed key in $HOME is flagged as exposed
            store.save_admin_private_key("acme", pem)
            self.assertTrue(store.is_admin_key_exposed_in_home("acme"))
            self.assertEqual(
                store.resolve_admin_key_path("acme"),
                (store.admin_key_path("acme"), "home_unsealed"),
            )

            # Sealed key in admin_root takes precedence over $HOME
            sealed_path = store.sealed_admin_key_path("acme")
            sealed_path.parent.mkdir(parents=True, exist_ok=True)
            sealed_path.write_text(pem, encoding="utf-8")
            self.assertEqual(store.resolve_admin_key_path("acme"), (sealed_path, "sealed"))

            # Explicit path takes highest precedence
            self.assertEqual(
                store.resolve_admin_key_path("acme", explicit_path=explicit_key),
                (explicit_key, "explicit"),
            )

            # Removing $HOME copy clears exposure flag
            store.admin_key_path("acme").unlink()
            self.assertFalse(store.is_admin_key_exposed_in_home("acme"))

    def test_wizard_reports_sealed_admin_key_without_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home_root = Path(td) / "df-home"
            sealed_root = Path(td) / "etc-df"
            sealed_dir = sealed_root / "companies" / "acme"
            sealed_dir.mkdir(parents=True, exist_ok=True)
            (sealed_dir / "owner-provisioner.pem").write_text("PRIVATE KEY\n", encoding="utf-8")
            os.chmod(sealed_root, 0o000)
            try:
                store = ConfigStore(home_root, admin_root=sealed_root)
                store.save_profile(
                    CompanyProfile(
                        slug="acme",
                        owner="acme",
                        admin_app_id=888,
                        admin_installation_id=999,
                        admin_key_sealed=True,
                    )
                )
                wiz_srv, wiz_state = create_server(store, port=0)
                try:
                    companies = wiz_state.serialize_companies()
                    self.assertEqual(len(companies), 1)
                    self.assertEqual(companies[0]["admin_key_status"], "sealed")
                    self.assertFalse(companies[0]["admin_key_exposed_in_home"])
                finally:
                    wiz_srv.server_close()
            finally:
                os.chmod(sealed_root, 0o700)

    def test_doctor_cli_flags_home_admin_key_and_passes_when_sealed(self) -> None:
        import io
        from contextlib import redirect_stdout
        from dark_factory.cli import main as cli_main

        with tempfile.TemporaryDirectory() as td:
            home_root = Path(td) / "df-home"
            sealed_root = Path(td) / "etc-df"
            priv, _ = _generate_rsa_keypair(Path(td))
            pem = priv.read_text(encoding="utf-8")

            store = ConfigStore(home_root, admin_root=sealed_root)
            store.save_profile(
                CompanyProfile(
                    slug="wasla-demo",
                    owner="wasla-demo",
                    app_id=101,
                    installation_id=202,
                    admin_app_id=303,
                    admin_installation_id=404,
                )
            )
            store.save_admin_private_key("wasla-demo", pem)

            old_home = os.environ.get("DARK_FACTORY_HOME")
            old_admin = os.environ.get("DARK_FACTORY_ADMIN_ROOT")
            os.environ["DARK_FACTORY_HOME"] = str(home_root)
            os.environ["DARK_FACTORY_ADMIN_ROOT"] = str(sealed_root)
            try:
                # 1. Exposed in $HOME -> doctor fails (exit 1)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli_main(["doctor", "--company", "wasla-demo", "--json"])
                self.assertEqual(rc, 1, buf.getvalue())
                report = json.loads(buf.getvalue())
                self.assertFalse(report["passed"])

                # 2. Sealed in admin_root & removed from $HOME -> doctor passes (exit 0)
                sealed_path = store.sealed_admin_key_path("wasla-demo")
                sealed_path.parent.mkdir(parents=True, exist_ok=True)
                sealed_path.write_text(pem, encoding="utf-8")
                os.chmod(sealed_path, 0o400)
                store.admin_key_path("wasla-demo").unlink()
                prof = store.load_profile("wasla-demo")
                prof.admin_key_sealed = True
                store.save_profile(prof)

                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = cli_main(["doctor", "--company", "wasla-demo", "--json"])
                self.assertEqual(rc2, 0, buf2.getvalue())
                report2 = json.loads(buf2.getvalue())
                self.assertTrue(report2["passed"])
            finally:
                if old_home is None:
                    os.environ.pop("DARK_FACTORY_HOME", None)
                else:
                    os.environ["DARK_FACTORY_HOME"] = old_home
                if old_admin is None:
                    os.environ.pop("DARK_FACTORY_ADMIN_ROOT", None)
                else:
                    os.environ["DARK_FACTORY_ADMIN_ROOT"] = old_admin


class TestGitHubAppCryptoAndManifest(unittest.TestCase):
    def test_rs256_jwt_verifies_with_openssl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            priv, pub = _generate_rsa_keypair(Path(td))
            jwt = create_app_jwt(987654, priv, now=1_700_000_000)
            parts = jwt.split(".")
            self.assertEqual(len(parts), 3)

            def _b64dec(s: str) -> bytes:
                pad = "=" * ((4 - len(s) % 4) % 4)
                return base64.urlsafe_b64decode(s + pad)

            header = json.loads(_b64dec(parts[0]))
            payload = json.loads(_b64dec(parts[1]))
            self.assertEqual(header, {"alg": "RS256", "typ": "JWT"})
            self.assertEqual(payload["iss"], "987654")
            self.assertEqual(payload["iat"], 1_699_999_940)
            self.assertEqual(payload["exp"], 1_700_000_540)

            sig_file = Path(td) / "sig.bin"
            sig_file.write_bytes(_b64dec(parts[2]))
            verify = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig_file)],
                input=f"{parts[0]}.{parts[1]}".encode("ascii"),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr.decode())

    def test_manifest_guardrails(self) -> None:
        manifest = build_app_manifest(
            app_name="acme-df-coder",
            homepage_url="https://github.com/acme",
            redirect_url="http://127.0.0.1:4199/callback/manifest",
            setup_url="http://127.0.0.1:4199/callback/installed",
        )
        self.assertFalse(manifest["public"])
        self.assertFalse(manifest["hook_attributes"]["active"])
        self.assertEqual(manifest["default_permissions"], DEFAULT_AGENT_PERMISSIONS)
        self.assertNotIn("workflows", manifest["default_permissions"])

        with self.assertRaises(ValueError):
            build_app_manifest(
                app_name="bad",
                homepage_url="https://github.com/acme",
                redirect_url="http://127.0.0.1/cb",
                setup_url="http://127.0.0.1/st",
                permissions={"contents": "write", "workflows": "write"},
            )

        self.assertIn(
            "https://github.com/organizations/acme/settings/apps/new?state=abc",
            manifest_registration_url("acme", "organization", "abc"),
        )
        self.assertIn(
            "https://github.com/settings/apps/new?state=abc",
            manifest_registration_url("wasla-demo", "personal", "abc"),
        )

    def test_provisioner_manifest_guardrails(self) -> None:
        manifest = build_provisioner_app_manifest(
            app_name="acme-df-admin",
            homepage_url="https://github.com/acme",
            redirect_url="http://127.0.0.1:4199/callback/manifest",
            setup_url="http://127.0.0.1:4199/callback/admin-installed",
        )
        self.assertFalse(manifest["public"])
        self.assertEqual(manifest["default_permissions"], DEFAULT_PROVISIONER_PERMISSIONS)
        self.assertEqual(manifest["default_permissions"]["administration"], "write")
        self.assertEqual(manifest["default_permissions"]["workflows"], "write")
        self.assertNotIn("secrets", manifest["default_permissions"])

        with self.assertRaises(ValueError):
            build_provisioner_app_manifest(
                app_name="bad-admin",
                homepage_url="https://github.com/acme",
                redirect_url="http://127.0.0.1/cb",
                setup_url="http://127.0.0.1/st",
                permissions={"administration": "write", "secrets": "write"},
            )


class TestOnboardScaffold(unittest.TestCase):
    def test_tier_scaffolds_and_lockdown_script_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for tier in ("1", "2", "3"):
                out = Path(td) / f"t{tier}"
                files = build_scaffold_files(
                    repo="wasla-demo/demo-app",
                    tier=tier,
                    codeowners=["wasla-demo", "@qbizns"],
                    holdout_repo="wasla-demo/demo-holdout" if tier == "1" else None,
                )
                written = write_scaffold_to_directory(files, out)
                self.assertGreaterEqual(len(written), 6)
                script = out / "scripts" / "lockdown-repo.sh"
                res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)

    def test_central_platform_gates_scaffold_and_checks(self) -> None:
        sha = "dbd229402c337bca8dedf228c9074749bf9325e8"
        files = build_scaffold_files(
            repo="wasla-demo/wasla",
            tier="3",
            codeowners=["@wasla-demo"],
            central_gate_repo="wasla-demo/platform-gates",
            central_gate_ref=sha,
            include_lockdown_script=False,
        )
        self.assertIn(".github/workflows/dark-factory-security.yml", files)
        self.assertNotIn(".gates/security-policy.json", files)
        self.assertNotIn(".gates/pins.json", files)
        self.assertNotIn("scripts/lockdown-repo.sh", files)
        self.assertIn(f"tier-3.yml@{sha}", files[".github/workflows/dark-factory-security.yml"])
        self.assertNotIn("secrets: inherit", files[".github/workflows/dark-factory-security.yml"])
        checks = required_checks_for_tier("3", central_gate_repo="wasla-demo/platform-gates")
        self.assertEqual(len(checks), 5)
        self.assertIn("tier-3 / security / secrets (gitleaks)", checks)

        tier2_files = build_scaffold_files(
            repo="wasla-demo/api",
            tier="2",
            codeowners=["@wasla-demo"],
            central_gate_repo="wasla-demo/platform-gates",
            central_gate_ref=sha,
            include_lockdown_script=False,
        )
        self.assertIn(".gates/security-policy.json", tier2_files)
        self.assertNotIn(".gates/pins.json", tier2_files)
        parsed_policy = json.loads(tier2_files[".gates/security-policy.json"])
        self.assertEqual(parsed_policy["version"], 1)
        self.assertIn("verdict", parsed_policy)
        self.assertIn("actionlint", parsed_policy)

    def test_build_scaffold_rejects_floating_central_gate_ref(self) -> None:
        for bad_ref in (None, "", "main", "v1", "deadbeef"):
            with self.assertRaises(ValueError, msg=f"Should reject floating ref {bad_ref!r}"):
                build_scaffold_files(
                    repo="wasla-demo/api",
                    tier="2",
                    codeowners=["@wasla-demo"],
                    central_gate_repo="wasla-demo/platform-gates",
                    central_gate_ref=bad_ref,
                )

    def test_lockdown_script_enforces_at_least_one_approval(self) -> None:
        files = build_scaffold_files(
            repo="wasla-demo/api",
            tier="2",
            codeowners=["@wasla-demo", "@qbizns"],
        )
        script = files["scripts/lockdown-repo.sh"]
        self.assertIn('"required_approving_review_count": 1', script)
        self.assertNotIn('"required_approving_review_count": 0', script)


class TestWizardEndToEnd(unittest.TestCase):
    """Full end-to-end HTTP test of wizard + mock GitHub API."""

    def test_manifest_install_prove_and_audit_flow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            priv, _ = _generate_rsa_keypair(Path(td))
            pem_text = priv.read_text(encoding="utf-8")
            deleted_refs: list[str] = []

            class MockGitHub(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    return

                def _reply(self, status: int, body: dict | list) -> None:
                    raw = json.dumps(body).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length:
                        self.rfile.read(length)
                    if self.path == "/app-manifests/testcode123/conversions":
                        self._reply(
                            201,
                            {
                                "id": 555001,
                                "slug": "wasla-demo-df-coder",
                                "name": "wasla-demo-df-coder",
                                "html_url": "https://github.com/apps/wasla-demo-df-coder",
                                "pem": pem_text,
                                "permissions": DEFAULT_AGENT_PERMISSIONS,
                            },
                        )
                        return
                    if self.path == "/app/installations/777001/access_tokens":
                        self._reply(
                            201,
                            {
                                "token": "ghs_mocktoken1234567890",
                                "expires_at": "2026-12-20T13:00:00Z",
                                "permissions": DEFAULT_AGENT_PERMISSIONS,
                                "repository_selection": "selected",
                                "repositories": [{"full_name": "wasla-demo/dark-factory-store"}],
                            },
                        )
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-store/git/refs":
                        self._reply(201, {"ref": "refs/heads/df-proof/temp"})
                        return
                    self._reply(404, {"message": f"Unhandled POST {self.path}"})

                def do_GET(self) -> None:
                    if self.path.startswith("/installation/repositories"):
                        self._reply(
                            200,
                            {"repositories": [{"full_name": "wasla-demo/dark-factory-store"}]},
                        )
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-holdout":
                        self._reply(404, {"message": "Not Found"})
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-store/git/ref/heads/main":
                        self._reply(200, {"object": {"sha": "abc123def456"}})
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-store":
                        self._reply(200, {"full_name": "wasla-demo/dark-factory-store", "delete_branch_on_merge": True})
                        return
                    if self.path in (
                        "/repos/wasla-demo/dark-factory-store/contents/CODEOWNERS",
                        "/repos/wasla-demo/dark-factory-store/contents/AGENTS.md",
                        "/repos/wasla-demo/dark-factory-store/contents/.gates/security-policy.json",
                    ):
                        self._reply(200, {"name": self.path.split("/")[-1]})
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-store/contents/.github/workflows":
                        self._reply(200, [{"name": "gates.yml"}, {"name": "security-gate.yml"}])
                        return
                    if self.path == "/repos/wasla-demo/dark-factory-store/branches/main":
                        self._reply(
                            200,
                            {
                                "protected": True,
                                "protection": {
                                    "required_status_checks": {
                                        "contexts": [
                                            "gates",
                                            "code (semgrep)",
                                            "dependencies (trivy)",
                                            "image (trivy)",
                                            "secrets (gitleaks)",
                                            "secrets-verified (trufflehog)",
                                            "workflows (zizmor, actionlint)",
                                            "pins (expiry)",
                                            "policy (pass, warn, block)",
                                            "publish findings (SARIF)",
                                        ]
                                    }
                                },
                            },
                        )
                        return
                    self._reply(404, {"message": f"Unhandled GET {self.path}"})

                def do_PUT(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length:
                        self.rfile.read(length)
                    if "/contents/.github/workflows/" in self.path:
                        self._reply(
                            422,
                            {
                                "message": "refusing to allow a GitHub App to create or update workflow without `workflows` permission"
                            },
                        )
                        return
                    if "/contents/.df-proof-main-" in self.path:
                        self._reply(
                            409,
                            {"message": "Changes must be made through a pull request."},
                        )
                        return
                    self._reply(404, {"message": f"Unhandled PUT {self.path}"})

                def do_DELETE(self) -> None:
                    deleted_refs.append(self.path)
                    self.send_response(204)
                    self.end_headers()

            gh_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockGitHub)
            gh_port = gh_srv.server_address[1]
            gh_thread = threading.Thread(target=gh_srv.serve_forever, daemon=True)
            gh_thread.start()

            store = ConfigStore(Path(td) / "store")
            wiz_srv, wiz_state = create_server(
                store, port=0, api_base=f"http://127.0.0.1:{gh_port}"
            )
            wiz_thread = threading.Thread(target=wiz_srv.serve_forever, daemon=True)
            wiz_thread.start()

            try:
                base = wiz_state.base_url

                # 1. CSRF rejection check
                bad_req = urllib.request.Request(
                    f"{base}/api/manifest/prepare",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req)
                self.assertEqual(ctx.exception.code, 403)

                # 2. Prepare manifest
                def post_json(path: str, payload: dict) -> dict:
                    req = urllib.request.Request(
                        f"{base}{path}",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "X-DF-CSRF": wiz_state.csrf_token,
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                prep = post_json(
                    "/api/manifest/prepare",
                    {
                        "slug": "wasla-demo",
                        "owner": "wasla-demo",
                        "account_type": "personal",
                        "app_name": "wasla-demo-df-coder",
                    },
                )
                state_nonce = prep["state"]

                # 3. Manifest callback (no redirect follow needed — urllib follows to /)
                with urllib.request.urlopen(
                    f"{base}/callback/manifest?code=testcode123&state={state_nonce}"
                ) as resp:
                    self.assertEqual(resp.status, 200)

                self.assertTrue(store.has_private_key("wasla-demo"))
                self.assertEqual(store.load_profile("wasla-demo").app_id, 555001)

                # 4. Install callback
                with urllib.request.urlopen(
                    f"{base}/callback/installed?installation_id=777001&setup_action=install"
                ) as resp:
                    self.assertEqual(resp.status, 200)

                prof = store.load_profile("wasla-demo")
                self.assertEqual(prof.installation_id, 777001)
                self.assertEqual(prof.repositories, ["wasla-demo/dark-factory-store"])

                # 5. Live proof
                proof = post_json(
                    "/api/prove",
                    {
                        "company": "wasla-demo",
                        "repo": "wasla-demo/dark-factory-store",
                        "holdout_repo": "wasla-demo/dark-factory-holdout",
                    },
                )
                self.assertTrue(proof["passed"], proof)
                self.assertEqual(len(proof["checks"]), 5)
                self.assertTrue(all(c["status"] == "pass" for c in proof["checks"]))
                self.assertEqual(len(deleted_refs), 1, "Temp proof branch must be deleted!")

                # 6. Audit
                audit = post_json(
                    "/api/audit",
                    {
                        "company": "wasla-demo",
                        "repo": "wasla-demo/dark-factory-store",
                        "tier": "1",
                    },
                )
                self.assertEqual(audit["score"], audit["total"])
                refreshed = store.load_profile("wasla-demo")
                self.assertTrue(refreshed.last_proof_passed)
                self.assertTrue(refreshed.last_audit_passed)
            finally:
                wiz_srv.shutdown()
                wiz_srv.server_close()
                gh_srv.shutdown()
                gh_srv.server_close()

    def test_owner_provisioner_manifest_and_zero_click_provision_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            priv_admin, _ = _generate_rsa_keypair(Path(td))
            admin_pem = priv_admin.read_text(encoding="utf-8")
            gates_sha = "dbd229402c337bca8dedf228c9074749bf9325e8"
            recorded_puts: list[str] = []
            applied_protection: dict = {}
            fork_pr_policy: dict = {"approval_policy": "first_time_contributors"}
            committed_contents: dict[str, str] = {}

            class MockProvisionGitHub(BaseHTTPRequestHandler):
                def log_message(self, *args):
                    return

                def _reply(self, status: int, body: dict | list | None = None) -> None:
                    raw = json.dumps(body).encode("utf-8") if body is not None else b""
                    self.send_response(status)
                    if body is not None:
                        self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    if raw:
                        self.wfile.write(raw)

                def _read_json(self) -> dict:
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length) if length else b"{}"
                    return json.loads(raw.decode("utf-8")) if raw else {}

                def do_POST(self) -> None:
                    body = self._read_json()
                    if self.path == "/app-manifests/admincode999/conversions":
                        self._reply(
                            201,
                            {
                                "id": 888001,
                                "slug": "wasla-demo-df-admin",
                                "name": "wasla-demo-df-admin",
                                "html_url": "https://github.com/apps/wasla-demo-df-admin",
                                "pem": admin_pem,
                                "permissions": DEFAULT_PROVISIONER_PERMISSIONS,
                            },
                        )
                        return
                    if self.path == "/app/installations/999001/access_tokens":
                        self._reply(
                            201,
                            {
                                "token": "ghs_adminmocktoken987654",
                                "expires_at": "2026-12-20T14:00:00Z",
                                "permissions": DEFAULT_PROVISIONER_PERMISSIONS,
                                "repository_selection": "all",
                                "repositories": [{"full_name": "wasla-demo/new-site"}],
                            },
                        )
                        return
                    if self.path == "/repos/wasla-demo/new-site/git/refs":
                        self._reply(201, {"ref": body.get("ref")})
                        return
                    if self.path == "/repos/wasla-demo/new-site/pulls":
                        self._reply(
                            201,
                            {"html_url": "https://github.com/wasla-demo/new-site/pull/1"},
                        )
                        return
                    self._reply(404, {"message": f"Unhandled POST {self.path}"})

                def do_GET(self) -> None:
                    if self.path.startswith("/installation/repositories"):
                        self._reply(200, {"repositories": [{"full_name": "wasla-demo/new-site"}]})
                        return
                    if self.path == "/repos/wasla-demo/new-site":
                        self._reply(
                            200,
                            {
                                "full_name": "wasla-demo/new-site",
                                "default_branch": "main",
                                "delete_branch_on_merge": True,
                            },
                        )
                        return
                    if self.path == "/repos/wasla-demo/platform-gates/git/ref/heads/main":
                        self._reply(200, {"object": {"sha": gates_sha}})
                        return
                    if self.path == "/repos/wasla-demo/new-site/git/ref/heads/main":
                        self._reply(200, {"object": {"sha": "1111111111111111111111111111111111111111"}})
                        return
                    if self.path.startswith("/repos/wasla-demo/new-site/contents/"):
                        rel = self.path.split("/contents/", 1)[1].split("?", 1)[0]
                        if rel in committed_contents:
                            self._reply(200, {"name": rel.split("/")[-1], "sha": "file-sha"})
                        elif rel == ".github/workflows":
                            self._reply(200, [{"name": "dark-factory-security.yml"}])
                        else:
                            self._reply(404, {"message": "Not Found"})
                        return
                    if self.path == "/repos/wasla-demo/new-site/branches/main/protection":
                        self._reply(
                            200,
                            {
                                "enforce_admins": {"enabled": bool(applied_protection.get("enforce_admins"))},
                                "required_pull_request_reviews": applied_protection.get(
                                    "required_pull_request_reviews", {}
                                ),
                                "required_status_checks": applied_protection.get(
                                    "required_status_checks", {}
                                ),
                            },
                        )
                        return
                    if self.path == "/repos/wasla-demo/new-site/actions/permissions/fork-pr-contributor-approval":
                        self._reply(200, fork_pr_policy)
                        return
                    if self.path == "/repos/wasla-demo/new-site/branches/main":
                        self._reply(
                            200,
                            {
                                "protected": True,
                                "protection": {
                                    "required_status_checks": applied_protection.get(
                                        "required_status_checks", {}
                                    )
                                },
                            },
                        )
                        return
                    self._reply(404, {"message": f"Unhandled GET {self.path}"})

                def do_PATCH(self) -> None:
                    self._read_json()
                    if self.path == "/repos/wasla-demo/new-site":
                        self._reply(200, {"delete_branch_on_merge": True})
                        return
                    self._reply(404, {"message": f"Unhandled PATCH {self.path}"})

                def do_PUT(self) -> None:
                    body = self._read_json()
                    recorded_puts.append(self.path)
                    if self.path.startswith("/repos/wasla-demo/new-site/contents/"):
                        rel = self.path.split("/contents/", 1)[1]
                        committed_contents[rel] = base64.b64decode(body["content"]).decode("utf-8")
                        self._reply(201, {"content": {"path": rel}})
                        return
                    if self.path == "/repos/wasla-demo/new-site/branches/main/protection":
                        applied_protection.clear()
                        applied_protection.update(body)
                        self._reply(200, applied_protection)
                        return
                    if self.path == "/repos/wasla-demo/new-site/actions/permissions/fork-pr-contributor-approval":
                        fork_pr_policy.clear()
                        fork_pr_policy.update(body)
                        self._reply(204)
                        return
                    if self.path in (
                        "/repos/wasla-demo/new-site/vulnerability-alerts",
                        "/repos/wasla-demo/new-site/automated-security-fixes",
                        "/repos/wasla-demo/new-site/actions/permissions",
                        "/repos/wasla-demo/new-site/actions/permissions/workflow",
                    ):
                        self._reply(204)
                        return
                    self._reply(404, {"message": f"Unhandled PUT {self.path}"})

            gh_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockProvisionGitHub)
            gh_port = gh_srv.server_address[1]
            threading.Thread(target=gh_srv.serve_forever, daemon=True).start()

            store = ConfigStore(Path(td) / "store")
            store.save_profile(
                CompanyProfile(slug="wasla-demo", owner="wasla-demo", account_type="personal", app_id=6310128)
            )
            wiz_srv, wiz_state = create_server(
                store, port=0, api_base=f"http://127.0.0.1:{gh_port}"
            )
            threading.Thread(target=wiz_srv.serve_forever, daemon=True).start()

            try:
                base = wiz_state.base_url

                def post_json(path: str, payload: dict) -> dict:
                    req = urllib.request.Request(
                        f"{base}{path}",
                        data=json.dumps(payload).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "X-DF-CSRF": wiz_state.csrf_token,
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(req) as resp:
                        return json.loads(resp.read().decode("utf-8"))

                # 1. Prepare Owner Provisioner App manifest
                prep = post_json(
                    "/api/manifest/prepare",
                    {
                        "slug": "wasla-demo",
                        "owner": "wasla-demo",
                        "account_type": "personal",
                        "role": "admin",
                    },
                )
                self.assertEqual(prep["role"], "admin")
                parsed_manifest = json.loads(prep["manifest_json"])
                self.assertEqual(parsed_manifest["name"], "wasla-demo-df-admin")
                self.assertIn("/callback/admin-installed", parsed_manifest["setup_url"])

                # 2. Manifest callback saves admin key separately without clobbering coder app_id
                with urllib.request.urlopen(
                    f"{base}/callback/manifest?code=admincode999&state={prep['state']}"
                ) as resp:
                    self.assertEqual(resp.status, 200)
                prof = store.load_profile("wasla-demo")
                self.assertEqual(prof.app_id, 6310128)
                self.assertEqual(prof.admin_app_id, 888001)
                self.assertTrue(store.has_admin_private_key("wasla-demo"))
                self.assertFalse(store.has_private_key("wasla-demo"))

                # 3. Admin install callback
                with urllib.request.urlopen(
                    f"{base}/callback/admin-installed?installation_id=999001&setup_action=install"
                ) as resp:
                    self.assertEqual(resp.status, 200)
                prof = store.load_profile("wasla-demo")
                self.assertEqual(prof.admin_installation_id, 999001)

                # 4. Run 1-Click Provision & Lock
                report = post_json(
                    "/api/provision",
                    {
                        "company": "wasla-demo",
                        "repo": "wasla-demo/new-site",
                        "tier": "3",
                        "codeowners": "@wasla-demo",
                        "central_gate_repo": "wasla-demo/platform-gates",
                    },
                )
                self.assertTrue(report["passed"], report)
                self.assertEqual(report["central_gate_ref"], gates_sha)
                self.assertEqual(
                    report["pull_request_url"], "https://github.com/wasla-demo/new-site/pull/1"
                )
                self.assertIn(".github/workflows/dark-factory-security.yml", committed_contents)
                self.assertIn(f"tier-3.yml@{gates_sha}", committed_contents[".github/workflows/dark-factory-security.yml"])
                self.assertEqual(
                    len(applied_protection["required_status_checks"]["contexts"]), 5
                )
                self.assertEqual(
                    applied_protection["required_pull_request_reviews"]["required_approving_review_count"],
                    1,
                    "CODEOWNERS is inert unless required_approving_review_count >= 1",
                )
                self.assertIn(
                    "/repos/wasla-demo/new-site/actions/permissions/fork-pr-contributor-approval",
                    recorded_puts,
                    "Provisioner must lock fork PR contributor approval to all_external_contributors",
                )

                # 5. Verify fixed Tier 3 audit passes 100% against central platform-gates checks
                audit_rep = audit_repository(
                    repo="wasla-demo/new-site",
                    token="ghs_adminmocktoken987654",
                    tier="3",
                    api_base=f"http://127.0.0.1:{gh_port}",
                )
                self.assertEqual(audit_rep.score, audit_rep.total, audit_rep.to_dict())
                # Also verify audit FAILS when approvals=0 (inert CODEOWNERS)
                applied_protection["required_pull_request_reviews"]["required_approving_review_count"] = 0
                bad_audit = audit_repository(
                    repo="wasla-demo/new-site",
                    token="ghs_adminmocktoken987654",
                    tier="3",
                    api_base=f"http://127.0.0.1:{gh_port}",
                )
                self.assertLess(bad_audit.score, bad_audit.total, bad_audit.to_dict())
                self.assertTrue(
                    any(i.id == "codeowner-enforcement" and i.status == "fail" for i in bad_audit.items),
                    bad_audit.to_dict(),
                )
            finally:
                wiz_srv.shutdown()
                wiz_srv.server_close()
                gh_srv.shutdown()
                gh_srv.server_close()


if __name__ == "__main__":
    unittest.main()
