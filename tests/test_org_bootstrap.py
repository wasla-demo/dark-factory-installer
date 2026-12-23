"""Unit tests for OrgBlueprint, org bootstrap engine, coder scope guard, and gh secrets helper."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dark_factory.config import (
    CompanyProfile,
    OrgBlueprint,
    StarterRepoSpec,
    compute_next_step,
    export_blueprint,
    validate_repo_name,
)
from dark_factory.org_bootstrap import (
    bootstrap_organization,
    render_holdout_starter_files,
    render_platform_gates_files,
    render_starter_app_files,
    verify_coder_scope,
)
from dark_factory.secrets_helper import check_gh_auth, push_repo_secret, push_repo_variable


class _MockOrgGitHub:
    """In-memory mock for GitHub Org Repos, Git Data API, and Branch Protection."""

    def __init__(self, *, free_private_403: bool = False) -> None:
        self.free_private_403 = free_private_403
        self.repos: dict[str, dict] = {}
        self.branches: dict[tuple[str, str], str] = {}
        self.commits: dict[str, dict] = {}
        self.trees: dict[str, list[dict]] = {}
        self.blobs: dict[str, str] = {}
        self.protections: dict[str, dict] = {}
        self.actions_perms: dict[str, dict] = {}
        self.fork_policy: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self._seq = 0

    def _next_sha(self) -> str:
        self._seq += 1
        return f"{self._seq:040x}"

    def request(self, method: str, path: str, *, token=None, data=None, api_base="", timeout=20):
        from dark_factory.github_app import GitHubAPIError

        self.calls.append((method, path))
        clean = path.split("?", 1)[0]

        if method == "POST" and (clean.endswith("/repos") and (clean.startswith("/orgs/") or clean == "/user/repos")):
            org = clean.split("/")[2] if clean.startswith("/orgs/") else "acme"
            name = data["name"]
            full = f"{org}/{name}"
            if full in self.repos:
                raise GitHubAPIError(422, "name already exists on this account", url=path)
            repo_obj = {
                "full_name": full,
                "name": name,
                "private": bool(data.get("private", False)),
                "default_branch": "main",
                "delete_branch_on_merge": bool(data.get("delete_branch_on_merge", True)),
            }
            self.repos[full] = repo_obj
            tree_sha = self._next_sha()
            init_sha = self._next_sha()
            self.trees[tree_sha] = []
            self.commits[init_sha] = {"sha": init_sha, "tree": {"sha": tree_sha}}
            self.branches[(full, "main")] = init_sha
            return 201, repo_obj

        if method == "GET" and clean.startswith("/repos/"):
            parts = clean.strip("/").split("/")
            full = f"{parts[1]}/{parts[2]}"
            rest = "/".join(parts[3:])
            if full not in self.repos:
                raise GitHubAPIError(404, "Not Found", url=path)
            if rest == "":
                return 200, self.repos[full]
            if rest.startswith("git/ref/heads/"):
                br = rest.split("git/ref/heads/", 1)[1]
                return 200, {"object": {"sha": self.branches[(full, br)]}}
            if rest.startswith("git/commits/"):
                sha = rest.split("git/commits/", 1)[1]
                return 200, self.commits[sha]
            if rest.startswith("git/trees/"):
                tsha = rest.split("git/trees/", 1)[1]
                return 200, {"tree": self.trees.get(tsha, [])}
            if rest.startswith("branches/") and rest.endswith("/protection"):
                if full not in self.protections:
                    raise GitHubAPIError(404, "Branch not protected", url=path)
                return 200, self.protections[full]
            if rest == "actions/permissions/fork-pr-contributor-approval":
                return 200, self.fork_policy.get(full, {"approval_policy": "all_external_contributors"})

        if method == "PATCH" and clean.startswith("/repos/"):
            parts = clean.strip("/").split("/")
            full = f"{parts[1]}/{parts[2]}"
            rest = "/".join(parts[3:])
            if rest == "":
                if "delete_branch_on_merge" in (data or {}):
                    self.repos[full]["delete_branch_on_merge"] = bool(data["delete_branch_on_merge"])
                return 200, self.repos[full]
            if rest.startswith("git/refs/heads/"):
                br = rest.split("git/refs/heads/", 1)[1]
                self.branches[(full, br)] = data["sha"]
                return 200, {"object": {"sha": data["sha"]}}

        if method == "POST" and clean.startswith("/repos/"):
            parts = clean.strip("/").split("/")
            full = f"{parts[1]}/{parts[2]}"
            rest = "/".join(parts[3:])
            if rest == "git/blobs":
                bsha = self._next_sha()
                self.blobs[bsha] = data["content"]
                return 201, {"sha": bsha}
            if rest == "git/trees":
                tsha = self._next_sha()
                base_items = list(self.trees.get(data.get("base_tree", ""), []))
                by_path = {i["path"]: i for i in base_items}
                for item in data["tree"]:
                    by_path[item["path"]] = item
                self.trees[tsha] = list(by_path.values())
                return 201, {"sha": tsha}
            if rest == "git/commits":
                csha = self._next_sha()
                self.commits[csha] = {"sha": csha, "tree": {"sha": data["tree"]}}
                return 201, {"sha": csha}

        if method == "PUT" and clean.startswith("/repos/"):
            parts = clean.strip("/").split("/")
            full = f"{parts[1]}/{parts[2]}"
            rest = "/".join(parts[3:])
            if rest.startswith("branches/") and rest.endswith("/protection"):
                if self.free_private_403 and self.repos[full]["private"]:
                    raise GitHubAPIError(403, "Upgrade to GitHub Pro or make this repository public", url=path)
                self.protections[full] = {
                    "enforce_admins": {"enabled": bool(data.get("enforce_admins"))},
                    "required_linear_history": bool(data.get("required_linear_history")),
                    "required_pull_request_reviews": data.get("required_pull_request_reviews"),
                    "required_status_checks": data.get("required_status_checks"),
                }
                return 200, self.protections[full]
            if rest == "actions/permissions":
                self.actions_perms[full] = dict(data or {})
                return 204, None
            if rest == "actions/permissions/fork-pr-contributor-approval":
                self.fork_policy[full] = dict(data or {})
                return 204, None
            return 204, None

        return 200, {}


class TestBlueprintModel(unittest.TestCase):
    def test_validate_repo_name_rejects_traversal_and_slashes(self) -> None:
        self.assertEqual(validate_repo_name("my-service_1.0"), "my-service_1.0")
        for bad in ("a/b", "../evil", "", "has space"):
            with self.assertRaises(ValueError):
                validate_repo_name(bad)

    def test_blueprint_warns_free_private_and_single_codeowner(self) -> None:
        bp = OrgBlueprint(
            org_name="acme-corp",
            github_plan="free",
            codeowners=["founder"],
            required_approvals=1,
            central_gate_visibility="private",
            starter_repos=[
                StarterRepoSpec(name="api", tier="1", visibility="private", create_holdout=True, template="python-fastapi-tier1")
            ],
        )
        warnings = bp.validate()
        self.assertEqual(bp.codeowners, ["@founder"])
        self.assertTrue(any("Only 1 CODEOWNER" in w for w in warnings))
        self.assertTrue(any("platform-gates" in w for w in warnings))
        self.assertTrue(any("api" in w for w in warnings))
        self.assertTrue(bp.needs_secrets_step())

    def test_export_blueprint_strips_ids_and_keys(self) -> None:
        prof = CompanyProfile(
            slug="acme",
            owner="acme-corp",
            app_id=111,
            installation_id=222,
            admin_app_id=333,
            admin_installation_id=444,
            blueprint=OrgBlueprint(org_name="acme-corp", codeowners=["@a", "@b"]).to_dict(),
        )
        exported = export_blueprint(prof)
        serialized = json.dumps(exported)
        self.assertNotIn("app_id", serialized)
        self.assertNotIn("installation_id", serialized)
        self.assertNotIn("333", serialized)
        self.assertEqual(exported["org_name"], "acme-corp")

    def test_compute_next_step_progresses_cleanly_and_skips_secrets(self) -> None:
        self.assertEqual(compute_next_step(None), "blueprint")
        prof = CompanyProfile(slug="acme", owner="acme-corp")
        self.assertEqual(compute_next_step(prof), "blueprint")
        prof.blueprint = OrgBlueprint(
            org_name="acme-corp",
            starter_repos=[StarterRepoSpec(name="site", tier="3", create_holdout=False)],
        ).to_dict()
        prof.bootstrap_state = {"blueprint_saved": True}
        self.assertEqual(compute_next_step(prof), "admin")
        prof.admin_app_id = 10
        prof.admin_installation_id = 20
        self.assertEqual(compute_next_step(prof), "bootstrap")
        prof.bootstrap_state["platform_gates_bootstrapped"] = True
        self.assertEqual(compute_next_step(prof), "coder")
        prof.app_id = 30
        prof.installation_id = 40
        prof.bootstrap_state["coder_scope_verified"] = True
        # No holdout & no coolify_url -> skips secrets straight to verify
        self.assertEqual(compute_next_step(prof), "verify")


class TestTemplateRendering(unittest.TestCase):
    def test_platform_gates_render_has_zero_hardcoded_legacy_values(self) -> None:
        files = render_platform_gates_files(
            org="acme-corp",
            repo_name="acme-gates",
            codeowners=["@alice", "@bob"],
        )
        self.assertIn("CODEOWNERS", files)
        self.assertIn("engine/pins.json", files)
        self.assertIn("examples/caller-tier-1.yml", files)
        self.assertIn("@alice @bob", files["CODEOWNERS"])
        for rel, content in files.items():
            self.assertNotIn("wasla-demo", content, f"{rel} leaked wasla-demo")
            self.assertNotIn("qbizns", content, f"{rel} leaked qbizns")
            if rel.startswith("examples/"):
                self.assertNotIn("@main", content, f"{rel} used floating @main")
                self.assertNotIn("secrets: inherit", content, f"{rel} used secrets: inherit")
                self.assertIn("acme-corp/acme-gates", content)

    def test_starter_and_holdout_templates(self) -> None:
        sha = "a" * 40
        spec = StarterRepoSpec(
            name="billing",
            tier="1",
            visibility="public",
            create_holdout=True,
            template="python-fastapi-tier1",
        )
        files = render_starter_app_files(
            org="acme-corp",
            spec=spec,
            codeowners=["@alice", "@bob"],
            central_gate_repo="acme-corp/platform-gates",
            central_gate_ref=sha,
        )
        self.assertIn("app/main.py", files)
        self.assertIn("Dockerfile", files)
        self.assertIn("USER app", files["Dockerfile"])
        self.assertIn(".github/workflows/dark-factory-security.yml", files)
        self.assertNotIn("secrets: inherit", files[".github/workflows/dark-factory-security.yml"])
        self.assertIn(sha, files[".github/workflows/dark-factory-security.yml"])

        holdout = render_holdout_starter_files(org="acme-corp", app_name="billing", codeowners=["@alice"])
        self.assertIn("tests/test_smoke_holdout.py", holdout)
        self.assertNotIn("wasla-demo", holdout["README.md"])


class TestOrgBootstrapAndScope(unittest.TestCase):
    def test_bootstrap_idempotent_and_free_private_graceful_warn(self) -> None:
        mock_gh = _MockOrgGitHub(free_private_403=True)
        bp = OrgBlueprint(
            org_name="acme-corp",
            github_plan="free",
            codeowners=["@alice", "@bob"],
            required_approvals=1,
            central_gate_repo_name="platform-gates",
            central_gate_visibility="public",
            starter_repos=[
                StarterRepoSpec(name="api", tier="1", visibility="private", create_holdout=True, template="python-fastapi-tier1"),
                StarterRepoSpec(name="docs", tier="3", visibility="public", create_holdout=False, template="static-site-tier3"),
            ],
        )
        with mock.patch("dark_factory.org_bootstrap.github_request", side_effect=mock_gh.request), \
             mock.patch("dark_factory.provision.github_request", side_effect=mock_gh.request), \
             mock.patch("dark_factory.labels.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})), \
             mock.patch("dark_factory.projects.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})):
            first = bootstrap_organization(blueprint=bp, token="tok")
            self.assertTrue(first["passed"], first)
            self.assertEqual(len(first["central_gate_ref"]), 40)
            self.assertIn("acme-corp/platform-gates", mock_gh.repos)
            self.assertIn("acme-corp/api", mock_gh.repos)
            self.assertIn("acme-corp/api-holdout", mock_gh.repos)
            self.assertTrue(mock_gh.repos["acme-corp/api-holdout"]["private"])
            self.assertEqual(mock_gh.actions_perms["acme-corp/api-holdout"], {"enabled": False})
            # Private repo on Free plan degrades branch protection to warn (not fail)
            api_steps = {s["id"]: s for s in first["repos"][0]["provision"]["steps"]}
            self.assertEqual(api_steps["branch-protection"]["status"], "warn")
            # Public repo gets full branch protection + approvals=1 + all_external_contributors
            self.assertEqual(
                mock_gh.protections["acme-corp/docs"]["required_pull_request_reviews"]["required_approving_review_count"],
                1,
            )
            self.assertEqual(
                mock_gh.fork_policy["acme-corp/docs"]["approval_policy"],
                "all_external_contributors",
            )

            # Re-run must be idempotent (422 -> reuse existing repo, no duplicate commits)
            second = bootstrap_organization(blueprint=bp, token="tok")
            self.assertTrue(second["passed"])
            self.assertFalse(second["platform_gates"]["created"])
            self.assertFalse(second["platform_gates"]["committed"])

    def test_verify_coder_scope_blocks_all_and_holdout_and_gates(self) -> None:
        bp = OrgBlueprint(
            org_name="acme-corp",
            starter_repos=[StarterRepoSpec(name="api", tier="1", create_holdout=True)],
        )
        prof = CompanyProfile(
            slug="acme",
            owner="acme-corp",
            repositories=["acme-corp/api", "acme-corp/api-holdout", "acme-corp/platform-gates"],
            permissions={"contents": "write", "pull_requests": "write", "workflows": "write"},
        )
        bad = verify_coder_scope(profile=prof, blueprint=bp, repository_selection="all")
        self.assertFalse(bad["passed"])
        self.assertGreaterEqual(len(bad["issues"]), 4)

        prof.repositories = ["acme-corp/api"]
        prof.permissions = {"contents": "write", "pull_requests": "write", "checks": "read"}
        good = verify_coder_scope(profile=prof, blueprint=bp, repository_selection="selected")
        self.assertTrue(good["passed"], good)
        self.assertEqual(good["issues"], [])


class TestSecretsHelper(unittest.TestCase):
    def test_push_repo_secret_pipes_via_stdin_never_argv(self) -> None:
        captured = {}

        def fake_run(cmd, input=None, **kwargs):
            captured["cmd"] = cmd
            captured["input"] = input
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch("dark_factory.secrets_helper.subprocess.run", side_effect=fake_run):
            ok, msg = push_repo_secret(
                repo="acme-corp/api",
                name="HOLDOUT_TOKEN",
                value="super-secret-value-123",
                env_name="production",
            )
        self.assertTrue(ok)
        self.assertNotIn("super-secret-value-123", " ".join(captured["cmd"]))
        self.assertNotIn("super-secret-value-123", msg)
        self.assertEqual(captured["input"], "super-secret-value-123")
        self.assertIn("--env", captured["cmd"])

    def test_push_repo_secret_rejects_invalid_names(self) -> None:
        with self.assertRaises(ValueError):
            push_repo_secret(repo="badrepo", name="HOLDOUT_TOKEN", value="abc")
        with self.assertRaises(ValueError):
            push_repo_secret(repo="acme/api", name="lowercase-bad", value="abc")

    def test_push_repo_variable_and_auth_check(self) -> None:
        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value=None):
            status = check_gh_auth()
            self.assertFalse(status["installed"])

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch(
                 "dark_factory.secrets_helper.subprocess.run",
                 return_value=mock.Mock(returncode=0, stdout="", stderr=""),
             ):
            ok, msg = push_repo_variable(repo="acme/api", name="COOLIFY_URL", value="https://coolify.example.com")
            self.assertTrue(ok)
            self.assertIn("COOLIFY_URL", msg)


class TestPolyglotSupport(unittest.TestCase):
    def test_all_polyglot_starter_templates_render_securely(self) -> None:
        sha = "b" * 40
        expectations = {
            "rust-axum": ("Cargo.toml", "src/main.rs", "Dockerfile", ".github/workflows/ci.yml"),
            "nestjs-api": ("package.json", "src/main.mjs", "test/health.test.mjs", "Dockerfile", ".github/workflows/ci.yml"),
            "nextjs-app": ("package.json", "next.config.mjs", "app/api/health/route.js", "Dockerfile", ".github/workflows/ci.yml"),
            "node-ts": ("package.json", "src/main.mjs", "test/health.test.mjs", "Dockerfile", ".github/workflows/ci.yml"),
            "python-fastapi": ("app/main.py", "requirements.txt", "Dockerfile", ".github/workflows/ci.yml"),
            "static-site": ("index.html", "README.md"),
            "empty-hardened": ("CODEOWNERS", "AGENTS.md", ".github/workflows/dark-factory-security.yml"),
        }
        for tpl, required_paths in expectations.items():
            spec = StarterRepoSpec(name="svc", tier="2", visibility="public", template=tpl)
            files = render_starter_app_files(
                org="acme-org",
                spec=spec,
                codeowners=["@alice", "@bob"],
                central_gate_repo="acme-org/platform-gates",
                central_gate_ref=sha,
            )
            for req in required_paths:
                self.assertIn(req, files, f"{tpl} missing {req}")
            if "Dockerfile" in files:
                self.assertIn("USER ", files["Dockerfile"], f"{tpl} Dockerfile must run non-root")
            for rel, content in files.items():
                self.assertNotIn("wasla-demo", content, f"{tpl}/{rel} leaked wasla-demo")
                self.assertNotIn("secrets: inherit", content, f"{tpl}/{rel} used secrets: inherit")
                if rel.startswith(".github/workflows/"):
                    self.assertIn(sha, content, f"{tpl}/{rel} missing pinned SHA")

    def test_detect_repo_stack_across_languages(self) -> None:
        from dark_factory.onboard import detect_repo_stack

        cases = [
            (["Cargo.toml", "src"], "rust"),
            (["package.json", "next.config.mjs"], "nextjs"),
            (["package.json", "nest-cli.json"], "nestjs"),
            (["package.json", "index.js"], "node"),
            (["pyproject.toml", "app"], "python"),
            (["README.md"], "auto"),
        ]
        for file_names, expected in cases:
            payload = [{"name": n} for n in file_names]
            with mock.patch("dark_factory.onboard.github_request", return_value=(200, payload)):
                self.assertEqual(detect_repo_stack("acme/repo", "tok"), expected)


class TestMultiProviderDeploy(unittest.TestCase):
    def test_legacy_coolify_url_auto_migrates(self) -> None:
        bp = OrgBlueprint.from_dict({"org_name": "acme", "coolify_url": "https://coolify.acme.io"})
        bp.validate()
        self.assertEqual(bp.deploy_provider, "coolify")
        self.assertEqual(bp.deploy_endpoint, "https://coolify.acme.io")
        self.assertEqual(bp.coolify_url, "https://coolify.acme.io")
        self.assertTrue(bp.needs_secrets_step())

    def test_validation_rules_for_deploy_fields(self) -> None:
        bad_provider = OrgBlueprint(org_name="acme", deploy_provider="invalid-cloud")
        with self.assertRaises(ValueError):
            bad_provider.validate()

        bad_health = OrgBlueprint(org_name="acme", deploy_provider="aws", deploy_health_url="ftp://bad")
        with self.assertRaises(ValueError):
            bad_health.validate()

        # ssh-docker allows bare hostname without http:// scheme
        vps = OrgBlueprint(
            org_name="acme",
            deploy_provider="ssh-docker",
            deploy_endpoint="hetzner-01.acme.io",
            deploy_health_url="https://api.acme.io/health",
        )
        vps.validate()
        self.assertTrue(vps.needs_secrets_step())

    def test_per_repo_override_and_all_provider_deploy_workflows(self) -> None:
        from dark_factory.config import DEPLOY_PROVIDER_CATALOG, VALID_DEPLOY_PROVIDERS

        sha = "c" * 40
        bp = OrgBlueprint(
            org_name="acme",
            deploy_provider="ssh-docker",
            deploy_endpoint="vps.acme.io",
            starter_repos=[
                StarterRepoSpec(name="api", tier="2", visibility="public", deploy_provider="inherit"),
                StarterRepoSpec(name="web", tier="3", visibility="public", deploy_provider="cloudflare"),
                StarterRepoSpec(name="lib", tier="3", visibility="public", deploy_provider="none"),
            ],
        )
        self.assertEqual(bp.effective_deploy_provider(bp.starter_repos[0]), "ssh-docker")
        self.assertEqual(bp.effective_deploy_provider(bp.starter_repos[1]), "cloudflare")
        self.assertEqual(bp.effective_deploy_provider(bp.starter_repos[2]), "none")

        for provider in VALID_DEPLOY_PROVIDERS:
            spec = StarterRepoSpec(name="svc", tier="2", visibility="public", deploy_provider=provider)
            files = render_starter_app_files(
                org="acme",
                spec=spec,
                codeowners=["@alice", "@bob"],
                central_gate_repo="acme/platform-gates",
                central_gate_ref=sha,
                deploy_provider=provider,
                deploy_environment="production",
                deploy_endpoint="app.acme.io" if provider == "ssh-docker" else "https://hook.acme.io",
                deploy_region="eu-central-1",
                deploy_health_url="https://app.acme.io/health",
            )
            if provider == "none":
                self.assertNotIn(".github/workflows/deploy.yml", files)
                continue
            self.assertIn(".github/workflows/deploy.yml", files, f"Missing deploy.yml for {provider}")
            wf = files[".github/workflows/deploy.yml"]
            self.assertIn(f"deploy-gate.yml@{sha}", wf)
            self.assertIn(f"provider: {provider}", wf)
            self.assertNotIn("secrets: inherit", wf)
            for sec in DEPLOY_PROVIDER_CATALOG[provider]["secrets"]:
                self.assertIn(sec["name"], wf, f"{provider} deploy.yml missing secret {sec['name']}")
            if provider == "cloudflare":
                self.assertIn("build_image: false", wf)

    def test_push_repo_variable_supports_env_name(self) -> None:
        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch(
                 "dark_factory.secrets_helper.subprocess.run",
                 return_value=mock.Mock(returncode=0, stdout="", stderr=""),
             ) as run_mock:
            ok, msg = push_repo_variable(
                repo="acme/api",
                name="DEPLOY_HOST",
                value="hetzner.acme.io",
                env_name="production",
            )
            self.assertTrue(ok)
            self.assertIn("env: production", msg)
            cmd = run_mock.call_args[0][0]
            self.assertIn("--env", cmd)
            self.assertIn("production", cmd)

    def test_wizard_state_exposes_deploy_provider_catalog(self) -> None:
        import urllib.request
        from dark_factory.config import ConfigStore, VALID_DEPLOY_PROVIDERS
        from dark_factory.wizard import create_server

        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp))
            server, _state = create_server(store, port=0)
            port = server.server_address[1]
            import threading

            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=5) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                providers = payload.get("deploy_providers") or {}
                for pk in VALID_DEPLOY_PROVIDERS:
                    self.assertIn(pk, providers)
            finally:
                server.shutdown()
                server.server_close()


class TestReviewerAutoDiscovery(unittest.TestCase):
    def test_discover_org_reviewers_returns_members_teams_and_local_accounts(self) -> None:
        from dark_factory.secrets_helper import discover_org_reviewers

        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["gh", "auth", "status"]:
                return mock.Mock(returncode=0, stdout="Logged in to github.com account alice\nLogged in to github.com account bob-personal\n", stderr="")
            if "orgs/acme/members" in cmd:
                return mock.Mock(returncode=0, stdout="alice\ncarol\n", stderr="")
            if "orgs/acme/teams" in cmd:
                return mock.Mock(returncode=0, stdout="reviewers\n", stderr="")
            if cmd[:3] == ["gh", "auth", "token"]:
                return mock.Mock(returncode=0, stdout="tok-placeholder\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch("dark_factory.secrets_helper.subprocess.run", side_effect=fake_run):
            res = discover_org_reviewers("acme", account_type="organization")

        self.assertTrue(res["gh_authenticated"])
        self.assertEqual(res["members"], ["@alice", "@carol"])
        self.assertEqual(res["teams"], ["@acme/reviewers"])
        self.assertEqual(res["local_accounts"], ["@alice", "@bob-personal"])
        self.assertEqual(res["suggested"], ["@alice", "@carol"])
        self.assertEqual(res["invite_url"], "https://github.com/orgs/acme/people")

    def test_discover_org_reviewers_rejects_invalid_org_name(self) -> None:
        from dark_factory.secrets_helper import discover_org_reviewers

        for bad in ("../evil", "org name", "acme/repo", "-flag"):
            with self.assertRaises(ValueError):
                discover_org_reviewers(bad)

    def test_discover_org_reviewers_graceful_when_gh_missing(self) -> None:
        from dark_factory.secrets_helper import discover_org_reviewers

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value=None):
            res = discover_org_reviewers("acme", account_type="organization")
        self.assertFalse(res["gh_authenticated"])
        self.assertEqual(res["members"], [])
        self.assertEqual(res["suggested"], [])
        self.assertEqual(res["invite_url"], "https://github.com/orgs/acme/people")

    def test_wizard_github_reviewers_endpoint(self) -> None:
        import threading
        import urllib.request
        from dark_factory.config import ConfigStore
        from dark_factory.wizard import create_server

        fake_payload = {
            "org": "acme",
            "account_type": "organization",
            "gh_authenticated": True,
            "members": ["@alice"],
            "teams": [],
            "local_accounts": ["@alice", "@alice-personal"],
            "suggested": ["@alice"],
            "invite_url": "https://github.com/orgs/acme/people",
            "detail": "Found 1 member(s) in acme.",
        }
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch("dark_factory.wizard.discover_org_reviewers", return_value=fake_payload):
            store = ConfigStore(root=Path(tmp))
            server, _state = create_server(store, port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/github/reviewers?org=acme&account_type=organization",
                    timeout=5,
                ) as resp:
                    payload = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(payload["members"], ["@alice"])
                self.assertIn("@alice-personal", payload["local_accounts"])
            finally:
                server.shutdown()
                server.server_close()


class TestEnterpriseGovernanceAndLabels(unittest.TestCase):
    def test_sync_repository_labels_creates_updates_prunes_and_warns_403(self) -> None:
        from dark_factory.github_app import GitHubAPIError
        from dark_factory.labels import ENTERPRISE_LABELS, sync_repository_labels

        calls: list[tuple[str, str]] = []

        def fake_req(method: str, path: str, *, token=None, data=None, api_base="", timeout=20):
            calls.append((method, path))
            if method == "GET" and path.startswith("/repos/acme/api/labels"):
                return 200, [
                    {"name": "bug", "color": "d73a4a", "description": "default"},
                    {"name": "ai/ready", "color": "000000", "description": "old"},
                ]
            return 200, {}

        with mock.patch("dark_factory.labels.github_request", side_effect=fake_req):
            res = sync_repository_labels(repo="acme/api", token="tok", prune_defaults=True)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["total"], len(ENTERPRISE_LABELS))
        self.assertEqual(res["updated"], 1)
        self.assertEqual(res["pruned"], 1)
        self.assertEqual(res["created"], len(ENTERPRISE_LABELS) - 1)
        self.assertTrue(any(m == "DELETE" and p.endswith("/bug") for m, p in calls))

        def forbidden(*args, **kwargs):
            raise GitHubAPIError(403, "Resource not accessible by integration")

        with mock.patch("dark_factory.labels.github_request", side_effect=forbidden):
            warn = sync_repository_labels(repo="acme/api", token="tok")
        self.assertEqual(warn["status"], "warn")

    def test_org_dot_github_templates_valid_yaml_and_no_legacy_leaks(self) -> None:
        import subprocess
        from dark_factory.org_bootstrap import render_org_dot_github_files

        files = render_org_dot_github_files(org="acme-org", codeowners=["@alice", "@bob"])
        for required in (
            "CODEOWNERS",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "profile/README.md",
            ".github/release.yml",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/ai-task.yml",
            ".github/ISSUE_TEMPLATE/bug-report.yml",
            ".github/ISSUE_TEMPLATE/feature-request.yml",
            ".github/ISSUE_TEMPLATE/security-incident.yml",
        ):
            self.assertIn(required, files, f"Missing {required}")
            self.assertNotIn("wasla-demo", files[required])
            if required.endswith(".yml"):
                res = subprocess.run(
                    ["ruby", "-ryaml", "-e", "YAML.load(STDIN.read)"],
                    input=files[required],
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(res.returncode, 0, f"Invalid YAML in {required}: {res.stderr}")

    def test_starter_files_include_pr_governance_dependabot_and_ai_contract(self) -> None:
        sha = "d" * 40
        spec = StarterRepoSpec(name="svc", tier="2", visibility="public", template="rust-axum")
        files = render_starter_app_files(
            org="acme",
            spec=spec,
            codeowners=["@alice", "@bob"],
            central_gate_repo="acme/platform-gates",
            central_gate_ref=sha,
            enable_pr_governance=True,
            max_pr_lines=600,
            max_pr_files=20,
        )
        for path in (
            "AGENTS.md",
            "CLAUDE.md",
            ".github/copilot-instructions.md",
            ".github/release.yml",
            ".github/dependabot.yml",
            ".github/workflows/pr-governance.yml",
        ):
            self.assertIn(path, files, f"Missing {path}")
        self.assertIn("ai/ready", files["AGENTS.md"])
        self.assertIn(f"pr-governance-gate.yml@{sha}", files[".github/workflows/pr-governance.yml"])
        self.assertIn("max_lines: 600", files[".github/workflows/pr-governance.yml"])
        self.assertIn('"cargo"', files[".github/dependabot.yml"])
        self.assertIn('"docker"', files[".github/dependabot.yml"])
        self.assertIn('"github-actions"', files[".github/dependabot.yml"])

    def test_app_permissions_and_uninstall_org_health_role(self) -> None:
        from dark_factory.github_app import (
            DEFAULT_AGENT_PERMISSIONS,
            DEFAULT_PROVISIONER_PERMISSIONS,
            FORBIDDEN_PERMISSIONS,
            PROVISIONER_FORBIDDEN_PERMISSIONS,
        )
        from dark_factory.uninstall import DARK_FACTORY_MANAGED_FILES, _classify_repo_role

        self.assertEqual(DEFAULT_AGENT_PERMISSIONS.get("issues"), "read")
        self.assertEqual(DEFAULT_PROVISIONER_PERMISSIONS.get("issues"), "write")
        for f in FORBIDDEN_PERMISSIONS:
            self.assertNotIn(f, DEFAULT_AGENT_PERMISSIONS)
        for f in PROVISIONER_FORBIDDEN_PERMISSIONS:
            self.assertNotIn(f, DEFAULT_PROVISIONER_PERMISSIONS)

        self.assertIn(".github/workflows/pr-governance.yml", DARK_FACTORY_MANAGED_FILES)
        self.assertIn("CLAUDE.md", DARK_FACTORY_MANAGED_FILES)
        prof = CompanyProfile(slug="acme", owner="acme", account_type="organization")
        self.assertEqual(_classify_repo_role("acme/.github", prof, None), "org-health")

    def test_bootstrap_organization_creates_dot_github_and_squash_linear_history(self) -> None:
        gh = _MockOrgGitHub()
        bp = OrgBlueprint(
            org_name="acme",
            account_type="organization",
            github_plan="team",
            codeowners=["@alice", "@bob"],
            required_approvals=1,
            starter_repos=[
                StarterRepoSpec(name="api", tier="2", visibility="public", template="python-fastapi")
            ],
        )
        with mock.patch("dark_factory.org_bootstrap.github_request", side_effect=gh.request), \
             mock.patch("dark_factory.provision.github_request", side_effect=gh.request), \
             mock.patch("dark_factory.labels.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})), \
             mock.patch("dark_factory.projects.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})):
            res = bootstrap_organization(blueprint=bp, token="tok")

        self.assertTrue(res["passed"])
        self.assertIn("acme/.github", gh.repos)
        self.assertIsNotNone(res["org_dot_github"])
        prot = gh.protections["acme/api"]
        self.assertTrue(prot["required_linear_history"])
        self.assertTrue(prot["required_pull_request_reviews"]["require_last_push_approval"])


class TestProjectsAndOrgPosture(unittest.TestCase):
    def test_sync_repo_milestones_idempotent_and_warns_403(self) -> None:
        from dark_factory.github_app import GitHubAPIError
        from dark_factory.projects import sync_repo_milestones

        created_titles: list[str] = []

        def fake_req(method: str, path: str, *, token=None, data=None, api_base="", timeout=20):
            if method == "GET":
                return 200, [{"title": "Sprint 1"}]
            if method == "POST":
                created_titles.append(data["title"])
                return 201, data
            return 200, {}

        with mock.patch("dark_factory.projects.github_request", side_effect=fake_req):
            res = sync_repo_milestones(repo="acme/api", token="tok")
        self.assertEqual(res["status"], "pass")
        self.assertEqual(created_titles, ["Backlog"])

        def forbidden(*args, **kwargs):
            raise GitHubAPIError(403, "Forbidden")

        with mock.patch("dark_factory.projects.github_request", side_effect=forbidden):
            warn = sync_repo_milestones(repo="acme/api", token="tok")
        self.assertEqual(warn["status"], "warn")

    def test_bootstrap_org_project_v2_create_reuse_and_403_warn(self) -> None:
        from dark_factory.github_app import GitHubAPIError
        from dark_factory.projects import bootstrap_org_project_v2

        created_fields: list[str] = []

        def fake_create(method: str, url: str, *, token=None, data=None, api_base="", timeout=20):
            q = data["query"]
            if "projectsV2(" in q:
                return 200, {"data": {"organization": {"id": "ORG1", "projectsV2": {"nodes": []}}}}
            if "createProjectV2(" in q:
                return 200, {
                    "data": {
                        "createProjectV2": {
                            "projectV2": {
                                "id": "PROJ1",
                                "number": 3,
                                "title": "Engineering & AI Delivery",
                                "url": "https://github.com/orgs/acme/projects/3",
                                "fields": {"nodes": [{"id": "F1", "name": "Status"}]},
                            }
                        }
                    }
                }
            if "createProjectV2Field(" in q:
                created_fields.append(data["variables"]["name"])
                return 200, {"data": {"createProjectV2Field": {"projectV2Field": {"id": "FX"}}}}
            return 200, {}

        with mock.patch("dark_factory.projects.github_request", side_effect=fake_create):
            res = bootstrap_org_project_v2(org="acme", token="tok")
        self.assertEqual(res["status"], "pass")
        self.assertTrue(res["created"])
        self.assertEqual(res["project_number"], 3)
        self.assertEqual(created_fields, ["Priority", "Owner Type"])

        # Reuse existing project idempotently
        def fake_reuse(method: str, url: str, *, token=None, data=None, api_base="", timeout=20):
            return 200, {
                "data": {
                    "organization": {
                        "id": "ORG1",
                        "projectsV2": {
                            "nodes": [
                                {
                                    "id": "PROJ1",
                                    "number": 3,
                                    "title": "Engineering & AI Delivery",
                                    "url": "https://github.com/orgs/acme/projects/3",
                                    "fields": {"nodes": [{"name": "Status"}, {"name": "Priority"}, {"name": "Owner Type"}]},
                                }
                            ]
                        },
                    }
                }
            }

        with mock.patch("dark_factory.projects.github_request", side_effect=fake_reuse):
            reused = bootstrap_org_project_v2(org="acme", token="tok")
        self.assertEqual(reused["status"], "pass")
        self.assertFalse(reused["created"])

        # Graceful warn on 403
        def forbidden(*args, **kwargs):
            raise GitHubAPIError(403, "Resource not accessible by integration")

        with mock.patch("dark_factory.projects.github_request", side_effect=forbidden):
            warn = bootstrap_org_project_v2(org="acme", token="tok")
        self.assertEqual(warn["status"], "warn")

    def test_audit_org_security_posture_flags_and_passes(self) -> None:
        from dark_factory.projects import audit_org_security_posture

        with mock.patch(
            "dark_factory.projects.github_request",
            return_value=(200, {
                "two_factor_requirement_enabled": False,
                "default_repository_permission": "write",
                "members_can_create_public_repositories": True,
            }),
        ):
            bad = audit_org_security_posture(org="acme", token="tok")
        statuses = {i["id"]: i["status"] for i in bad["items"]}
        self.assertEqual(statuses["org-2fa"], "warn")
        self.assertEqual(statuses["org-default-perm"], "warn")
        self.assertEqual(statuses["org-public-repo-creation"], "warn")

        with mock.patch(
            "dark_factory.projects.github_request",
            return_value=(200, {
                "two_factor_requirement_enabled": True,
                "default_repository_permission": "read",
                "members_can_create_public_repositories": False,
            }),
        ):
            good = audit_org_security_posture(org="acme", token="tok")
        self.assertTrue(all(i["status"] == "pass" for i in good["items"]))

    def test_project_sync_caller_and_uninstall_parity(self) -> None:
        from dark_factory.uninstall import DARK_FACTORY_MANAGED_FILES

        sha = "e" * 40
        spec = StarterRepoSpec(name="svc", tier="2", visibility="public", template="node-ts")
        files = render_starter_app_files(
            org="acme",
            spec=spec,
            codeowners=["@alice", "@bob"],
            central_gate_repo="acme/platform-gates",
            central_gate_ref=sha,
            project_url="https://github.com/orgs/acme/projects/1",
        )
        self.assertIn(".github/workflows/project-sync.yml", files)
        wf = files[".github/workflows/project-sync.yml"]
        self.assertIn(f"project-sync.yml@{sha}", wf)
        self.assertNotIn("secrets: inherit", wf)
        self.assertNotIn("pull_request_target", wf)
        self.assertIn(".github/workflows/project-sync.yml", DARK_FACTORY_MANAGED_FILES)


class TestAuditHardeningRegressions(unittest.TestCase):
    def test_vendored_platform_gates_tests_pass_and_holdout_caller_generated(self) -> None:
        tpl_dir = Path(__file__).resolve().parent.parent / "dark_factory" / "templates" / "platform_gates"
        test_file = tpl_dir / "tests" / "test_platform_gates.py"
        self.assertTrue(test_file.is_file(), f"Missing vendored test file: {test_file}")

        sha = "f" * 40
        spec = StarterRepoSpec(name="api", tier="1", visibility="public", create_holdout=True, template="nextjs-app")
        files = render_starter_app_files(
            org="acme-org",
            spec=spec,
            codeowners=["@alice", "@bob"],
            central_gate_repo="acme-org/platform-gates",
            central_gate_ref=sha,
        )
        self.assertIn(".github/workflows/holdout.yml", files)
        self.assertIn("app/api/health/route.js", files)
        self.assertIn('CMD ["node", ".next/standalone/server.js"]', files["Dockerfile"])
        self.assertIn("PORT=8000", files["Dockerfile"])

    def test_verify_coder_scope_blocks_dot_github_repo(self) -> None:
        bp = OrgBlueprint(org_name="acme-corp", create_org_dot_github=True)
        prof = CompanyProfile(
            slug="acme",
            owner="acme-corp",
            repositories=["acme-corp/api", "acme-corp/.github"],
            permissions={"contents": "write", "pull_requests": "write"},
        )
        res = verify_coder_scope(profile=prof, blueprint=bp, repository_selection="selected")
        self.assertFalse(res["passed"])
        self.assertTrue(any(".github" in issue for issue in res["issues"]))

    def test_audit_repository_accepts_central_tier_checks_and_rejects_empty_full_prot(self) -> None:
        from dark_factory.onboard import TIERS, audit_repository

        central_checks = TIERS["2"]["central_required_checks"]

        def fake_central(method, path, **kwargs):
            if path == "/repos/acme/svc":
                return 200, {"delete_branch_on_merge": True, "private": False}
            if path == "/repos/acme/svc/branches/main":
                return 200, {"protected": True, "protection": {"required_status_checks": {"contexts": central_checks}}}
            if path == "/repos/acme/svc/branches/main/protection":
                return 200, {
                    "required_status_checks": {"strict": True, "contexts": central_checks},
                    "required_pull_request_reviews": {"require_code_owner_reviews": True, "required_approving_review_count": 1},
                }
            if path == "/repos/acme/svc/actions/permissions/fork-pr-contributor-approval":
                return 200, {"approval_policy": "all_external_contributors"}
            if path == "/repos/acme/svc/contents/.github/workflows":
                return 200, [{"name": "dark-factory-security.yml"}]
            if path == "/repos/acme/svc/labels?per_page=100":
                return 200, [{"name": "ai/ready"}, {"name": "type/security"}, {"name": "override/allow-large-pr"}]
            return 200, {}

        with mock.patch("dark_factory.onboard.github_request", side_effect=fake_central):
            rep = audit_repository(repo="acme/svc", token="tok", tier="2", central_gate_repo="acme/platform-gates")
        bp_item = next(i for i in rep.items if i.id == "branch-protection")
        self.assertEqual(bp_item.status, "pass", bp_item.detail)

        def fake_empty_prot(method, path, **kwargs):
            if path == "/repos/acme/svc/branches/main":
                return 200, {"protected": True, "protection": {}}
            if path == "/repos/acme/svc/branches/main/protection":
                return 200, {"required_status_checks": None, "required_pull_request_reviews": {}}
            return fake_central(method, path, **kwargs)

        with mock.patch("dark_factory.onboard.github_request", side_effect=fake_empty_prot):
            rep2 = audit_repository(repo="acme/svc", token="tok", tier="2")
        bp_item2 = next(i for i in rep2.items if i.id == "branch-protection")
        self.assertEqual(bp_item2.status, "fail", bp_item2.detail)

    def test_proof_uses_unscoped_token_blocks_issues_write_and_all_repos(self) -> None:
        from dark_factory.github_app import GitHubAPIError, MintedToken
        from dark_factory.proof import run_security_proof

        def fake_mint(*, repositories=None, **kwargs):
            tok = "scoped-tok" if repositories else "unscoped-tok"
            return MintedToken(
                token=tok,
                expires_at="2099-01-01T00:00:00Z",
                permissions={"contents": "write", "pull_requests": "write", "issues": "write"},
                repository_selection="all",
                repositories=[],
            )

        def fake_gh(method, path, *, token=None, **kwargs):
            if path == "/repos/acme/api-holdout":
                # Only the unscoped token exposes the holdout repo!
                if token == "unscoped-tok":
                    return 200, {"full_name": "acme/api-holdout"}
                raise GitHubAPIError(404, "Not Found")
            return 200, {}

        with mock.patch("dark_factory.proof.mint_installation_token", side_effect=fake_mint), \
             mock.patch("dark_factory.proof.list_installation_repositories", return_value=[{"full_name": "acme/api"}]), \
             mock.patch("dark_factory.proof.github_request", side_effect=fake_gh):
            report = run_security_proof(
                company="acme",
                app_id=1,
                private_key_path=Path("/dev/null"),
                installation_id=2,
                repo="acme/api",
                holdout_repo="acme/api-holdout",
                run_write_probes=False,
            )
        self.assertFalse(report.passed)
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["token-mint-and-scope"].status, "fail")
        self.assertEqual(by_id["repo-selection-isolated"].status, "warn")
        self.assertEqual(by_id["holdout-isolation"].status, "fail")

    def test_uninstall_preserves_apps_and_keys_when_repo_revert_fails(self) -> None:
        from dark_factory.config import ConfigStore
        from dark_factory.github_app import GitHubAPIError, MintedToken
        from dark_factory.uninstall import execute_uninstall

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = ConfigStore(root=root / "cfg", admin_root=root / "sealed")
            pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
            store.save_private_key("acme", pem)
            store.save_admin_private_key("acme", pem)
            store.save_profile(
                CompanyProfile(
                    slug="acme",
                    owner="AcmeOrg",
                    account_type="organization",
                    app_id=11,
                    app_slug="acme-df-coder",
                    installation_id=12,
                    admin_app_id=21,
                    admin_app_slug="acme-df-admin",
                    admin_installation_id=22,
                    repositories=["AcmeOrg/app"],
                )
            )
            fake_mint = MintedToken(token="t", expires_at="", permissions={}, repository_selection="all", repositories=[])
            with mock.patch("dark_factory.uninstall.mint_installation_token", return_value=fake_mint), \
                 mock.patch("dark_factory.uninstall.list_installation_repositories", return_value=[{"full_name": "AcmeOrg/app", "private": False, "default_branch": "main"}]), \
                 mock.patch("dark_factory.uninstall.github_request", side_effect=GitHubAPIError(500, "boom")), \
                 mock.patch("dark_factory.uninstall.delete_app_installation") as mock_del_app:
                receipt = execute_uninstall(store=store, slug="acme", confirm_slug="acme", mode="full")
            self.assertFalse(receipt["passed"])
            mock_del_app.assert_not_called()
            self.assertTrue(store.company_dir("acme").exists())
            self.assertTrue(any(s["id"] == "apps-preserved" for s in receipt["steps"]))

    def test_wizard_host_header_and_secrets_error_key(self) -> None:
        import http.client
        import threading
        import urllib.error
        import urllib.request

        from dark_factory.config import ConfigStore
        from dark_factory.wizard import create_server

        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp) / "cfg", admin_root=Path(tmp) / "sealed")
            store.save_profile(CompanyProfile(slug="acme", owner="AcmeOrg", account_type="organization"))
            server, state = create_server(store, port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/api/state", headers={"Host": "evil.example.com"})
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
                conn.close()

                with mock.patch("dark_factory.wizard.push_repo_secret", return_value=(False, "gh auth missing")):
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/secrets/push",
                        data=json.dumps({
                            "company": "acme",
                            "repo": "AcmeOrg/app",
                            "name": "HOLDOUT_TOKEN",
                            "value": "placeholder",
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-DF-CSRF": state.csrf_token},
                        method="POST",
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        urllib.request.urlopen(req)
                    self.assertEqual(ctx.exception.code, 400)
                    body = json.loads(ctx.exception.read().decode("utf-8"))
                    self.assertEqual(body.get("error"), "gh auth missing")
            finally:
                server.shutdown()
                server.server_close()

    def test_resolve_admin_key_path_multi_company_isolation(self) -> None:
        from dark_factory.config import ConfigStore

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sealed_root = root / "sealed"
            store = ConfigStore(root=root / "cfg", admin_root=sealed_root)
            pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"

            store.save_profile(CompanyProfile(slug="company-a", owner="OrgA", account_type="organization", admin_key_sealed=True))
            store.save_admin_private_key("company-b", pem)
            store.save_profile(CompanyProfile(slug="company-b", owner="OrgB", account_type="organization", admin_key_sealed=False))

            # Simulate an unreadable sealed directory (e.g., owned by root).
            with mock.patch("pathlib.Path.is_file", side_effect=PermissionError("denied")):
                _pa, loc_a = store.resolve_admin_key_path("company-a")
            pb, loc_b = store.resolve_admin_key_path("company-b")
            self.assertEqual(loc_a, "sealed_unreadable")
            self.assertEqual(loc_b, "home_unsealed")
            self.assertIsNotNone(pb)


class TestUserOrgDiscovery(unittest.TestCase):
    def test_discover_user_organizations_dedupes_and_handles_missing_gh(self) -> None:
        from dark_factory.secrets_helper import discover_user_organizations

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value=None):
            missing = discover_user_organizations()
        self.assertFalse(missing["gh_authenticated"])
        self.assertEqual(missing["organizations"], [])
        self.assertEqual(missing["existing_orgs_url"], "https://github.com/settings/organizations")
        self.assertEqual(missing["create_org_url"], "https://github.com/organizations/plan")

        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["gh", "auth", "status"]:
                return mock.Mock(
                    returncode=0,
                    stdout="Logged in to github.com account alice\nLogged in to github.com account bob\n",
                    stderr="",
                )
            if cmd[:3] == ["gh", "auth", "token"]:
                return mock.Mock(returncode=0, stdout="tok-placeholder\n", stderr="")
            if "user/orgs" in cmd:
                if (kwargs.get("env") or {}).get("GH_TOKEN") == "tok-placeholder":
                    return mock.Mock(returncode=0, stdout="AcmeOrg\nBetaLabs\n", stderr="")
                return mock.Mock(returncode=0, stdout="acmeorg\n", stderr="")
            return mock.Mock(returncode=1, stdout="", stderr="")

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch("dark_factory.secrets_helper.subprocess.run", side_effect=fake_run):
            res = discover_user_organizations()
        self.assertTrue(res["gh_authenticated"])
        self.assertEqual(res["organizations"], ["acmeorg", "BetaLabs"])
        self.assertEqual(res["personal_accounts"], ["alice", "bob"])

    def test_wizard_github_orgs_endpoint_and_step1_ui(self) -> None:
        import threading
        import urllib.request

        from dark_factory.config import ConfigStore
        from dark_factory.wizard import create_server

        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp) / "cfg", admin_root=Path(tmp) / "sealed")
            server, state = create_server(store, port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                fake_payload = {
                    "gh_authenticated": True,
                    "organizations": ["AcmeOrg"],
                    "personal_accounts": ["alice"],
                    "existing_orgs_url": "https://github.com/settings/organizations",
                    "create_org_url": "https://github.com/organizations/plan",
                    "detail": "Found 1 GitHub organization(s).",
                }
                with mock.patch("dark_factory.wizard.discover_user_organizations", return_value=fake_payload):
                    with urllib.request.urlopen(f"{state.base_url}/api/github/orgs", timeout=5) as r:
                        self.assertEqual(r.status, 200)
                        data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(data["organizations"], ["AcmeOrg"])
                self.assertEqual(data["existing_orgs_url"], "https://github.com/settings/organizations")
                self.assertEqual(data["create_org_url"], "https://github.com/organizations/plan")

                with urllib.request.urlopen(f"{state.base_url}/", timeout=5) as r:
                    html = r.read().decode("utf-8")
                self.assertIn("https://github.com/settings/organizations", html)
                self.assertIn("Use Existing Organization", html)
                self.assertIn("setOrgSetupMode", html)
                self.assertIn("existingOrgChips", html)
                self.assertIn("pickExistingOrg", html)
            finally:
                server.shutdown()
                server.server_close()

    def test_discover_org_profile_and_org_info_endpoint(self) -> None:
        import threading
        import urllib.request

        from dark_factory.config import ConfigStore
        from dark_factory.secrets_helper import discover_org_profile
        from dark_factory.wizard import create_server

        def fake_run(cmd, **kwargs):
            if cmd[:3] == ["gh", "auth", "status"]:
                return mock.Mock(returncode=0, stdout="Logged in to github.com account alice\n", stderr="")
            if "orgs/AhmedNGalal/members" in cmd:
                return mock.Mock(returncode=0, stdout="qbizns\n", stderr="")
            if "orgs/AhmedNGalal/teams" in cmd:
                return mock.Mock(returncode=0, stdout="", stderr="")
            if cmd[:3] == ["gh", "api", "orgs/AhmedNGalal"]:
                return mock.Mock(
                    returncode=0,
                    stdout=json.dumps({"plan": {"name": "team"}, "two_factor_requirement_enabled": True}),
                    stderr="",
                )
            return mock.Mock(returncode=1, stdout="", stderr="")

        with mock.patch("dark_factory.secrets_helper.shutil.which", return_value="/usr/bin/gh"), \
             mock.patch("dark_factory.secrets_helper.subprocess.run", side_effect=fake_run):
            info = discover_org_profile("AhmedNGalal", account_type="organization")
        self.assertEqual(info["slug"], "ahmedngalal")
        self.assertEqual(info["github_plan"], "team")
        self.assertTrue(info["two_factor_enabled"])
        self.assertEqual(info["suggested"], ["@qbizns"])

        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp) / "cfg", admin_root=Path(tmp) / "sealed")
            server, state = create_server(store, port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with mock.patch("dark_factory.wizard.discover_org_profile", return_value=info):
                    with urllib.request.urlopen(
                        f"{state.base_url}/api/github/org-info?org=AhmedNGalal&account_type=organization", timeout=5
                    ) as r:
                        self.assertEqual(r.status, 200)
                        body = json.loads(r.read().decode("utf-8"))
                self.assertEqual(body["slug"], "ahmedngalal")
                self.assertEqual(body["github_plan"], "team")
                self.assertEqual(body["suggested"], ["@qbizns"])
            finally:
                server.shutdown()
                server.server_close()


class TestLiveProgressAndPrivateGates(unittest.TestCase):
    def test_caller_examples_include_actions_read_and_private_gates_warning(self) -> None:
        files = render_platform_gates_files(
            org="acme-corp",
            repo_name="platform-gates",
            codeowners=["@alice", "@bob"],
        )
        for tier in ("1", "2", "3"):
            self.assertIn("actions: read", files[f"examples/caller-tier-{tier}.yml"])

        bp = OrgBlueprint(org_name="acme-corp", github_plan="team", central_gate_visibility="private")
        warns = bp.validate()
        self.assertTrue(any("GATES_READ_TOKEN" in w for w in warns))
        self.assertTrue(bp.needs_secrets_step())

        from dark_factory.onboard import build_scaffold_files
        from dark_factory.org_bootstrap import _render_pr_governance_caller

        pub_files = build_scaffold_files(
            repo="acme-corp/app",
            tier="1",
            codeowners=["@alice"],
            central_gate_repo="acme-corp/platform-gates",
            central_gate_ref="a" * 40,
            central_gate_private=False,
        )
        self.assertNotIn("GATES_READ_TOKEN", pub_files[".github/workflows/dark-factory-security.yml"])
        priv_files = build_scaffold_files(
            repo="acme-corp/app",
            tier="1",
            codeowners=["@alice"],
            central_gate_repo="acme-corp/platform-gates",
            central_gate_ref="a" * 40,
            central_gate_private=True,
        )
        self.assertIn("GATES_READ_TOKEN", priv_files[".github/workflows/dark-factory-security.yml"])

        pub_gov = _render_pr_governance_caller(
            central_gate_repo="acme-corp/platform-gates",
            central_gate_ref="a" * 40,
            central_gate_private=False,
        )
        self.assertNotIn("GATES_READ_TOKEN", pub_gov)
        priv_gov = _render_pr_governance_caller(
            central_gate_repo="acme-corp/platform-gates",
            central_gate_ref="a" * 40,
            central_gate_private=True,
        )
        self.assertIn("GATES_READ_TOKEN", priv_gov)

    def test_bootstrap_progress_callback_and_async_wizard_endpoints(self) -> None:
        import threading
        import time
        import urllib.request

        from dark_factory.config import ConfigStore
        from dark_factory.wizard import create_server

        mock_gh = _MockOrgGitHub()
        events: list[tuple[str, str, int]] = []
        bp = OrgBlueprint(
            org_name="acme-corp",
            github_plan="free",
            codeowners=["@alice", "@bob"],
            enable_project_board=False,
            create_org_dot_github=False,
        )
        with mock.patch("dark_factory.org_bootstrap.github_request", side_effect=mock_gh.request), \
             mock.patch("dark_factory.provision.github_request", side_effect=mock_gh.request), \
             mock.patch("dark_factory.labels.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})), \
             mock.patch("dark_factory.projects.github_request", side_effect=lambda m, p, **kw: (200, [] if m == "GET" else {})):
            rep = bootstrap_organization(
                blueprint=bp,
                token="tok",
                progress_cb=lambda stage, msg, pct: events.append((stage, msg, pct)),
            )
        self.assertTrue(rep["passed"])
        pcts = [e[2] for e in events]
        self.assertEqual(pcts, sorted(pcts))
        self.assertEqual(pcts[-1], 100)

        with tempfile.TemporaryDirectory() as tmp:
            store = ConfigStore(root=Path(tmp) / "cfg", admin_root=Path(tmp) / "sealed")
            pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n"
            store.save_admin_private_key("acme", pem)
            store.save_profile(
                CompanyProfile(
                    slug="acme",
                    owner="acme-corp",
                    account_type="organization",
                    admin_app_id=1,
                    admin_installation_id=2,
                    blueprint=bp.to_dict(),
                )
            )
            server, state = create_server(store, port=0)
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                fake_report = {
                    "passed": True,
                    "org": "acme-corp",
                    "central_gate_repo": "acme-corp/platform-gates",
                    "central_gate_ref": "a" * 40,
                    "platform_gates": {"passed": True},
                    "repos": [],
                    "steps": [],
                }

                def fake_bootstrap(*, progress_cb=None, **kwargs):
                    if progress_cb:
                        progress_cb("platform-gates", "Creating platform-gates...", 20)
                        progress_cb("done", "Complete!", 100)
                    return fake_report

                from dark_factory.github_app import MintedToken

                fake_mint = MintedToken(token="t", expires_at="", permissions={}, repository_selection="all", repositories=[])
                with mock.patch("dark_factory.wizard.mint_installation_token", return_value=fake_mint), \
                     mock.patch("dark_factory.wizard.bootstrap_organization", side_effect=fake_bootstrap):
                    req = urllib.request.Request(
                        f"{state.base_url}/api/bootstrap-org/start",
                        data=json.dumps({"company": "acme"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-DF-CSRF": state.csrf_token},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=5) as r:
                        started = json.loads(r.read().decode("utf-8"))
                    job_id = started["job_id"]
                    job = None
                    for _ in range(30):
                        with urllib.request.urlopen(f"{state.base_url}/api/bootstrap-org/status?job={job_id}", timeout=5) as r:
                            job = json.loads(r.read().decode("utf-8"))
                        if job["status"] in ("done", "error"):
                            break
                        time.sleep(0.05)
                    self.assertIsNotNone(job)
                    self.assertEqual(job["status"], "done", job)
                    self.assertEqual(job["pct"], 100)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
