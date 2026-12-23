"""Localhost-only 'Windows 11'-style setup wizard server for Dark Factory.

Security properties:
- Binds strictly to 127.0.0.1 (never exposed to LAN).
- Enforces CSRF tokens on all POST API endpoints and OAuth-style state nonces
  on the GitHub App Manifest callback.
- Never returns PEM private keys or raw installation tokens over HTTP.
"""

from __future__ import annotations

import html as _html
import json
import secrets
import subprocess
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .config import (
    DEPLOY_PROVIDER_CATALOG,
    VALID_CONTROL_MODES,
    CompanyProfile,
    ConfigStore,
    OrgBlueprint,
    compute_next_step,
    export_blueprint,
    validate_slug,
)
from .github_app import (
    GITHUB_API_BASE,
    GitHubAPIError,
    build_app_manifest,
    build_provisioner_app_manifest,
    convert_manifest_code,
    list_installation_repositories,
    list_installations,
    manifest_registration_url,
    mint_installation_token,
)
from .migrate import diagnose_repo_migration, migrate_repository
from .onboard import (
    TIERS,
    audit_repository,
    build_scaffold_files,
    required_checks_for_tier,
    write_scaffold_to_directory,
)
from .org_bootstrap import (
    PR_GOVERNANCE_REQUIRED_CHECK,
    _render_pr_governance_caller,
    _render_project_sync_caller,
    bootstrap_holdout_repo,
    bootstrap_organization,
    verify_coder_scope,
)
from .projects import audit_org_security_posture, sync_repo_milestones
from .proof import run_security_proof
from .provision import provision_repository, resolve_central_gate_sha
from .repos_coverage import scan_org_repo_coverage, sync_control_mode_for_org
from .secrets_helper import (
    check_gh_auth,
    discover_org_profile,
    discover_org_reviewers,
    discover_user_organizations,
    push_org_secret,
    push_repo_secret,
    push_repo_variable,
)
from .uninstall import build_uninstall_preview, execute_uninstall, verify_clean_uninstall

TEMPLATE_PATH = Path(__file__).parent / "templates" / "wizard.html"


class WizardState:
    """Thread-safe in-memory state for a running local wizard session."""

    def __init__(
        self,
        store: ConfigStore,
        *,
        port: int = 4199,
        api_base: str = GITHUB_API_BASE,
    ) -> None:
        self.store = store
        self.port = port
        self.api_base = api_base
        self.csrf_token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()
        self.pending_manifests: dict[str, dict[str, str]] = {}
        self.bootstrap_jobs: dict[str, dict[str, Any]] = {}
        self.last_company: str | None = None

    def create_bootstrap_job(self, slug: str) -> str:
        job_id = secrets.token_urlsafe(12)
        with self._lock:
            # Cap stored job history cleanly
            if len(self.bootstrap_jobs) >= 20:
                oldest = next(iter(self.bootstrap_jobs))
                self.bootstrap_jobs.pop(oldest, None)
            self.bootstrap_jobs[job_id] = {
                "job_id": job_id,
                "company": slug,
                "status": "running",
                "pct": 2,
                "stage": "starting",
                "current_step": "Preparing Owner Provisioner token...",
                "events": [],
                "report": None,
                "error": None,
            }
        return job_id

    def update_bootstrap_job(self, job_id: str, *, stage: str, message: str, pct: int) -> None:
        with self._lock:
            job = self.bootstrap_jobs.get(job_id)
            if not job:
                return
            job["stage"] = stage
            job["current_step"] = message
            job["pct"] = max(int(job.get("pct", 0)), max(0, min(100, int(pct))))
            events = job["events"]
            if not events or events[-1].get("message") != message:
                events.append({"stage": stage, "message": message, "pct": job["pct"]})

    def finish_bootstrap_job(
        self, job_id: str, *, report: dict[str, Any] | None = None, error: str | None = None
    ) -> None:
        with self._lock:
            job = self.bootstrap_jobs.get(job_id)
            if not job:
                return
            if error:
                job["status"] = "error"
                job["error"] = error
                job["current_step"] = f"Failed: {error}"
                job["events"].append({"stage": "error", "message": error, "pct": job["pct"]})
            else:
                job["status"] = "done"
                job["pct"] = 100
                job["stage"] = "done"
                job["current_step"] = "Organization bootstrap complete!"
                job["report"] = report

    def get_bootstrap_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self.bootstrap_jobs.get(job_id)
            if not job:
                return None
            return {
                "job_id": job["job_id"],
                "company": job["company"],
                "status": job["status"],
                "pct": job["pct"],
                "stage": job["stage"],
                "current_step": job["current_step"],
                "events": list(job["events"]),
                "report": job["report"],
                "error": job["error"],
            }

    def run_bootstrap_for_company(
        self, slug: str, *, progress_cb: Any = None
    ) -> dict[str, Any]:
        profile = self.store.load_profile(slug)
        if not profile.blueprint:
            raise ValueError("Save an Organization Blueprint in Step 1 first.")
        bp = OrgBlueprint.from_dict(profile.blueprint)
        bp.validate()
        admin_key, key_loc = self.store.resolve_admin_key_path(slug)
        if key_loc == "sealed_unreadable":
            raise ValueError(
                f"Owner Provisioner key is sealed under {self.store.sealed_admin_key_path(slug)}. "
                f"Run `sudo ./dark-factory bootstrap-org --company {slug}` in your terminal."
            )
        if not profile.admin_app_id or admin_key is None:
            raise ValueError(
                f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
            )
        if not profile.admin_installation_id:
            profile = self.sync_admin_installation(slug)
        if not profile.admin_installation_id:
            raise ValueError("Owner Provisioner App is not installed yet.")

        minted = mint_installation_token(
            profile.admin_app_id,
            admin_key,
            profile.admin_installation_id,
            api_base=self.api_base,
        )
        report = bootstrap_organization(
            blueprint=bp,
            token=minted.token,
            api_base=self.api_base,
            progress_cb=progress_cb,
        )
        profile.central_gate_repo = report["central_gate_repo"]
        profile.central_gate_ref = report["central_gate_ref"]
        profile.admin_repository_selection = minted.repository_selection
        st = dict(profile.bootstrap_state or {})
        st["platform_gates_bootstrapped"] = bool(report["platform_gates"]["passed"])
        st["starter_repos_bootstrapped"] = bool(
            all(r["passed"] for r in report["repos"])
        )
        proj_board = report.get("project_board") or {}
        if proj_board.get("status") == "pass" and proj_board.get("project_id"):
            if proj_board.get("project_url"):
                st["project_url"] = proj_board["project_url"]
            if proj_board.get("project_number") is not None:
                st["project_number"] = proj_board["project_number"]
        if isinstance(report.get("showcase"), dict):
            st["showcase"] = report["showcase"]
        profile.bootstrap_state = st
        self.store.save_profile(profile)
        report["companies"] = self.serialize_companies()
        report["next_step"] = compute_next_step(profile)
        return report

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def register_pending(
        self, slug: str, owner: str, account_type: str, *, role: str = "coder"
    ) -> str:
        state = secrets.token_urlsafe(20)
        with self._lock:
            self.pending_manifests[state] = {
                "slug": slug,
                "owner": owner,
                "account_type": account_type,
                "role": role,
            }
            self.last_company = slug
        return state

    def pop_pending(self, state: str) -> dict[str, str] | None:
        with self._lock:
            return self.pending_manifests.pop(state, None)

    def sync_company_installation(
        self, slug: str, installation_id: int | None = None
    ) -> CompanyProfile:
        profile = self.store.load_profile(slug)
        key_path = self.store.key_path(slug)
        if not profile.app_id or not key_path.is_file():
            raise RuntimeError(f"Company {slug!r} does not have a registered App + key yet.")

        if installation_id is not None:
            profile.installation_id = int(installation_id)
        else:
            installs = list_installations(
                profile.app_id, key_path, api_base=self.api_base
            )
            if installs:
                # Prefer an installation whose account matches profile.owner.
                matched = next(
                    (
                        i
                        for i in installs
                        if (i.get("account") or {}).get("login", "").lower()
                        == profile.owner.lower()
                    ),
                    installs[0],
                )
                profile.installation_id = int(matched["id"])

        if profile.installation_id:
            minted = mint_installation_token(
                profile.app_id,
                key_path,
                profile.installation_id,
                api_base=self.api_base,
            )
            repos = list_installation_repositories(minted.token, api_base=self.api_base)
            profile.repositories = sorted(
                r.get("full_name", "") for r in repos if isinstance(r, dict) and r.get("full_name")
            )
            profile.permissions = dict(minted.permissions)
            profile.coder_repository_selection = minted.repository_selection
            bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
            scope = verify_coder_scope(
                profile=profile,
                blueprint=bp,
                repository_selection=minted.repository_selection,
            )
            st = dict(profile.bootstrap_state or {})
            st["coder_ready"] = True
            st["coder_scope_verified"] = bool(scope["passed"])
            profile.bootstrap_state = st

        self.store.save_profile(profile)
        return profile

    def sync_admin_installation(
        self, slug: str, installation_id: int | None = None
    ) -> CompanyProfile:
        profile = self.store.load_profile(slug)
        key_path, loc = self.store.resolve_admin_key_path(slug)
        if loc == "sealed_unreadable":
            raise RuntimeError(
                f"Owner Provisioner key for {slug!r} is sealed under {self.store.sealed_admin_key_path(slug)}. "
                "Run `sudo ./dark-factory provision ...` from the terminal."
            )
        if not profile.admin_app_id or key_path is None:
            raise RuntimeError(
                f"Company {slug!r} does not have a registered Owner Provisioner App + key yet."
            )

        if installation_id is not None:
            profile.admin_installation_id = int(installation_id)
        else:
            installs = list_installations(
                profile.admin_app_id, key_path, api_base=self.api_base
            )
            if installs:
                matched = next(
                    (
                        i
                        for i in installs
                        if (i.get("account") or {}).get("login", "").lower()
                        == profile.owner.lower()
                    ),
                    installs[0],
                )
                profile.admin_installation_id = int(matched["id"])

        if profile.admin_installation_id:
            minted = mint_installation_token(
                profile.admin_app_id,
                key_path,
                profile.admin_installation_id,
                api_base=self.api_base,
            )
            repos = list_installation_repositories(minted.token, api_base=self.api_base)
            profile.admin_repositories = sorted(
                r.get("full_name", "")
                for r in repos
                if isinstance(r, dict) and r.get("full_name")
            )
            profile.admin_permissions = dict(minted.permissions)
            profile.admin_repository_selection = minted.repository_selection
            st = dict(profile.bootstrap_state or {})
            st["admin_ready"] = True
            st["admin_repo_selection"] = minted.repository_selection
            profile.bootstrap_state = st

        self.store.save_profile(profile)
        return profile

    @staticmethod
    def _manage_installation_url(
        owner: str, account_type: str, installation_id: int | None
    ) -> str | None:
        if not installation_id:
            return None
        if account_type == "organization":
            safe_org = urllib.parse.quote(owner.strip(), safe="")
            return f"https://github.com/organizations/{safe_org}/settings/installations/{int(installation_id)}"
        return f"https://github.com/settings/installations/{int(installation_id)}"

    def serialize_companies(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for p in self.store.list_companies():
            d = p.to_dict()
            d["has_private_key"] = self.store.has_private_key(p.slug)
            d["install_url"] = (
                f"https://github.com/apps/{p.app_slug}/installations/new"
                if p.app_slug
                else None
            )
            d["manage_install_url"] = WizardState._manage_installation_url(
                p.owner, p.account_type, p.installation_id
            )
            d["has_admin_private_key"] = self.store.has_admin_private_key(p.slug)
            d["admin_key_status"] = self.store.admin_key_status(p.slug)
            d["admin_key_exposed_in_home"] = self.store.is_admin_key_exposed_in_home(p.slug)
            d["sealed_admin_key_path"] = str(self.store.sealed_admin_key_path(p.slug))
            d["admin_install_url"] = (
                f"https://github.com/apps/{p.admin_app_slug}/installations/new"
                if p.admin_app_slug
                else None
            )
            d["admin_manage_install_url"] = WizardState._manage_installation_url(
                p.owner, p.account_type, p.admin_installation_id
            )
            d["next_step"] = compute_next_step(p)
            if p.blueprint:
                try:
                    bp = OrgBlueprint.from_dict(p.blueprint)
                    d["blueprint_warnings"] = bp.validate()
                    d["needs_secrets_step"] = bp.needs_secrets_step()
                    d["coder_scope"] = (
                        verify_coder_scope(
                            profile=p,
                            blueprint=bp,
                            repository_selection=p.coder_repository_selection,
                        )
                        if p.app_id and p.installation_id
                        else None
                    )
                except ValueError as exc:
                    d["blueprint_warnings"] = [str(exc)]
                    d["needs_secrets_step"] = False
                    d["coder_scope"] = None
            else:
                d["blueprint_warnings"] = []
                d["needs_secrets_step"] = False
                d["coder_scope"] = (
                    verify_coder_scope(
                        profile=p,
                        blueprint=None,
                        repository_selection=p.coder_repository_selection,
                    )
                    if p.app_id and p.installation_id
                    else None
                )
            out.append(d)
        return out


def make_handler(wizard_state: WizardState):
    class WizardHandler(BaseHTTPRequestHandler):
        server_version = "DarkFactoryWizard/0.1"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep terminal quiet and avoid leaking query parameters.
            return

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_html(self, html: str, status: int = 200) -> None:
            raw = html.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _redirect(self, location: str) -> None:
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", location)
            self.end_headers()

        def _check_host(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            if not host_hdr:
                return True
            # Strip optional port (handling bracketed IPv6 like [::1]:4199).
            if host_hdr.startswith("["):
                host_only = host_hdr.split("]", 1)[0].lstrip("[")
            else:
                host_only = host_hdr.split(":", 1)[0]
            return host_only in ("127.0.0.1", "localhost", "::1")

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                raise ValueError("Invalid Content-Length.")
            if length > 256_000:
                raise ValueError("Request body too large.")
            raw = self.rfile.read(length) if length else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON object expected.")
            return data

        def _check_csrf(self) -> bool:
            header_tok = self.headers.get("X-DF-CSRF", "")
            return secrets.compare_digest(header_tok, wizard_state.csrf_token)

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json({"error": "Invalid Host header (localhost only)."}, status=403)
                return
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path == "/":
                html = TEMPLATE_PATH.read_text(encoding="utf-8")
                html = html.replace("__CSRF_TOKEN__", wizard_state.csrf_token)
                html = html.replace("__CONFIG_ROOT__", _html.escape(str(wizard_state.store.root)))
                self._send_html(html)
                return

            if parsed.path == "/api/state":
                self._send_json(
                    {
                        "companies": wizard_state.serialize_companies(),
                        "tiers": TIERS,
                        "deploy_providers": DEPLOY_PROVIDER_CATALOG,
                        "config_root": str(wizard_state.store.root),
                    }
                )
                return

            if parsed.path == "/api/blueprint/export":
                slug_raw = (qs.get("company") or [""])[0]
                if not slug_raw:
                    self._send_json({"error": "company query parameter is required"}, status=400)
                    return
                try:
                    profile = wizard_state.store.load_profile(validate_slug(slug_raw))
                    self._send_json(export_blueprint(profile))
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/bootstrap-org/status":
                job_id = (qs.get("job") or [""])[0].strip()
                job = wizard_state.get_bootstrap_job(job_id)
                if not job:
                    self._send_json({"error": "Bootstrap job not found."}, status=404)
                    return
                self._send_json(job)
                return

            if parsed.path == "/api/org/repos/diagnose":
                slug_raw = (qs.get("company") or [""])[0]
                repo = (qs.get("repo") or [""])[0].strip()
                if not slug_raw or not repo:
                    self._send_json(
                        {"error": "company and repo query parameters are required"}, status=400
                    )
                    return
                try:
                    slug = validate_slug(slug_raw)
                    profile = wizard_state.store.load_profile(slug)
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)}."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError("Owner Provisioner App is not installed yet.")
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        repositories=[repo],
                        api_base=wizard_state.api_base,
                    )
                    diag = diagnose_repo_migration(
                        repo=repo,
                        profile=profile,
                        token=minted.token,
                        api_base=wizard_state.api_base,
                    )
                    diag.pop("_raw_workflows", None)
                    diag["coder_manage_url"] = (
                        WizardState._manage_installation_url(
                            profile.owner, profile.account_type, profile.installation_id
                        )
                        or (
                            f"https://github.com/apps/{profile.app_slug}/installations/new"
                            if profile.app_slug
                            else None
                        )
                    )
                    self._send_json(diag)
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/org/repos":
                slug_raw = (qs.get("company") or [""])[0]
                if not slug_raw:
                    self._send_json({"error": "company query parameter is required"}, status=400)
                    return
                try:
                    slug = validate_slug(slug_raw)
                    profile = wizard_state.store.load_profile(slug)
                    # Best-effort refresh of AI Coder App repos so violation badges stay fresh.
                    if (
                        profile.app_id
                        and profile.installation_id
                        and wizard_state.store.has_private_key(slug)
                    ):
                        try:
                            profile = wizard_state.sync_company_installation(slug)
                        except Exception:
                            pass
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)}. "
                            "Cannot scan org repos from unprivileged Wizard."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError("Owner Provisioner App is not installed yet.")
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        api_base=wizard_state.api_base,
                    )
                    profile.admin_repository_selection = minted.repository_selection
                    coverage = scan_org_repo_coverage(
                        profile=profile,
                        token=minted.token,
                        api_base=wizard_state.api_base,
                    )
                    coverage["coder_manage_url"] = (
                        WizardState._manage_installation_url(
                            profile.owner, profile.account_type, profile.installation_id
                        )
                        or (
                            f"https://github.com/apps/{profile.app_slug}/installations/new"
                            if profile.app_slug
                            else None
                        )
                    )
                    coverage["admin_manage_url"] = WizardState._manage_installation_url(
                        profile.owner, profile.account_type, profile.admin_installation_id
                    )
                    self._send_json(coverage)
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/secrets/status":
                self._send_json(check_gh_auth())
                return

            if parsed.path == "/api/github/org-info":
                org = (qs.get("org") or [""])[0]
                acct_type = (qs.get("account_type") or ["organization"])[0]
                try:
                    self._send_json(discover_org_profile(org, account_type=acct_type))
                except subprocess.TimeoutExpired:
                    self._send_json({"error": "Timed out querying GitHub CLI for organization details."}, status=504)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/github/orgs":
                try:
                    self._send_json(discover_user_organizations())
                except subprocess.TimeoutExpired:
                    self._send_json({"error": "Timed out querying GitHub CLI for organizations."}, status=504)
                return

            if parsed.path == "/api/github/reviewers":
                org = (qs.get("org") or [""])[0]
                acct_type = (qs.get("account_type") or ["organization"])[0]
                try:
                    self._send_json(discover_org_reviewers(org, account_type=acct_type))
                except subprocess.TimeoutExpired:
                    self._send_json({"error": "Timed out querying GitHub CLI for reviewers."}, status=504)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/callback/manifest":
                code = (qs.get("code") or [""])[0]
                state = (qs.get("state") or [""])[0]
                pending = wizard_state.pop_pending(state)
                if not code or not pending:
                    self._redirect("/?error=Invalid+or+expired+GitHub+manifest+callback+state")
                    return
                try:
                    converted = convert_manifest_code(
                        code, api_base=wizard_state.api_base
                    )
                    slug = pending["slug"]
                    role = pending.get("role", "coder")
                    if role == "admin":
                        wizard_state.store.save_admin_private_key(slug, converted["pem"])
                        try:
                            profile = wizard_state.store.load_profile(slug)
                        except FileNotFoundError:
                            profile = CompanyProfile(
                                slug=slug,
                                owner=pending["owner"],
                                account_type=pending["account_type"],
                            )
                        profile.admin_app_id = int(converted["id"])
                        profile.admin_app_slug = converted.get("slug")
                        profile.admin_app_name = converted.get("name")
                        profile.admin_app_html_url = converted.get("html_url")
                        profile.admin_permissions = converted.get("permissions") or {}
                        wizard_state.store.save_profile(profile)
                        next_step = "admin" if profile.blueprint else "onboard"
                        self._redirect(
                            f"/?step={next_step}&company={urllib.parse.quote(slug)}&admin_created=1"
                        )
                    else:
                        wizard_state.store.save_private_key(slug, converted["pem"])
                        try:
                            profile = wizard_state.store.load_profile(slug)
                        except FileNotFoundError:
                            profile = CompanyProfile(
                                slug=slug,
                                owner=pending["owner"],
                                account_type=pending["account_type"],
                            )
                        profile.owner = pending["owner"]
                        profile.account_type = pending["account_type"]
                        profile.app_id = int(converted["id"])
                        profile.app_slug = converted.get("slug")
                        profile.app_name = converted.get("name")
                        profile.app_html_url = converted.get("html_url")
                        profile.permissions = converted.get("permissions") or {}
                        wizard_state.store.save_profile(profile)
                        next_step = "coder" if profile.blueprint else "install"
                        self._redirect(
                            f"/?step={next_step}&company={urllib.parse.quote(slug)}&created=1"
                        )
                except Exception as exc:
                    msg = urllib.parse.quote(f"Manifest conversion failed: {exc}")
                    self._redirect(f"/?error={msg}")
                return

            if parsed.path == "/callback/installed":
                inst_raw = (qs.get("installation_id") or [""])[0]
                raw_slug = (qs.get("company") or [""])[0] or wizard_state.last_company
                if not raw_slug:
                    companies = wizard_state.store.list_companies()
                    if companies:
                        raw_slug = companies[-1].slug
                if not raw_slug:
                    self._redirect("/?error=No+company+profile+found+for+installation")
                    return
                try:
                    slug = validate_slug(raw_slug)
                    inst_id = int(inst_raw) if inst_raw.isdigit() else None
                    profile = wizard_state.sync_company_installation(slug, installation_id=inst_id)
                    next_step = "coder" if profile.blueprint else "verify"
                    self._redirect(
                        f"/?step={next_step}&company={urllib.parse.quote(slug)}&installed=1"
                    )
                except Exception as exc:
                    msg = urllib.parse.quote(f"Installation sync failed: {exc}")
                    self._redirect(
                        f"/?step=install&company={urllib.parse.quote(raw_slug)}&error={msg}"
                    )
                return

            if parsed.path == "/callback/admin-installed":
                inst_raw = (qs.get("installation_id") or [""])[0]
                raw_slug = (qs.get("company") or [""])[0] or wizard_state.last_company
                if not raw_slug:
                    companies = wizard_state.store.list_companies()
                    if companies:
                        raw_slug = companies[-1].slug
                if not raw_slug:
                    self._redirect("/?error=No+company+profile+found+for+provisioner+installation")
                    return
                try:
                    slug = validate_slug(raw_slug)
                    inst_id = int(inst_raw) if inst_raw.isdigit() else None
                    profile = wizard_state.sync_admin_installation(slug, installation_id=inst_id)
                    next_step = "bootstrap" if profile.blueprint else "onboard"
                    self._redirect(
                        f"/?step={next_step}&company={urllib.parse.quote(slug)}&admin_installed=1"
                    )
                except Exception as exc:
                    msg = urllib.parse.quote(f"Provisioner sync failed: {exc}")
                    self._redirect(
                        f"/?step=onboard&company={urllib.parse.quote(raw_slug)}&error={msg}"
                    )
                return

            self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            if not self._check_host():
                self._send_json({"error": "Invalid Host header (localhost only)."}, status=403)
                return
            if not self._check_csrf():
                self._send_json({"error": "Invalid CSRF token"}, status=403)
                return

            parsed = urllib.parse.urlparse(self.path)
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/blueprint":
                try:
                    slug = validate_slug(str(body.get("slug") or body.get("org_name") or ""))
                    bp_raw = body.get("blueprint") if isinstance(body.get("blueprint"), dict) else body
                    bp = OrgBlueprint.from_dict(bp_raw)
                    warnings = bp.validate()
                    try:
                        profile = wizard_state.store.load_profile(slug)
                    except FileNotFoundError:
                        profile = CompanyProfile(
                            slug=slug,
                            owner=bp.org_name,
                            account_type=bp.account_type,
                        )
                    profile.owner = bp.org_name
                    profile.account_type = bp.account_type
                    profile.github_plan = bp.github_plan
                    profile.control_mode = bp.control_mode
                    profile.required_approvals = bp.required_approvals
                    profile.default_codeowners = list(bp.codeowners)
                    profile.central_gate_repo = f"{bp.org_name}/{bp.central_gate_repo_name}"
                    profile.blueprint = bp.to_dict()
                    st = dict(profile.bootstrap_state or {})
                    st["blueprint_saved"] = True
                    profile.bootstrap_state = st
                    wizard_state.store.save_profile(profile)
                    wizard_state.last_company = slug
                    self._send_json(
                        {
                            "company": profile.to_dict(),
                            "companies": wizard_state.serialize_companies(),
                            "warnings": warnings,
                            "next_step": compute_next_step(profile),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/bootstrap-org/start":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    # Fail fast before spawning a thread if Blueprint or App is missing
                    profile = wizard_state.store.load_profile(slug)
                    if not profile.blueprint:
                        raise ValueError("Save an Organization Blueprint in Step 1 first.")
                    job_id = wizard_state.create_bootstrap_job(slug)

                    def _worker() -> None:
                        try:
                            report = wizard_state.run_bootstrap_for_company(
                                slug,
                                progress_cb=lambda stage, msg, pct: wizard_state.update_bootstrap_job(
                                    job_id, stage=stage, message=msg, pct=pct
                                ),
                            )
                            wizard_state.finish_bootstrap_job(job_id, report=report)
                        except Exception as exc:
                            wizard_state.finish_bootstrap_job(job_id, error=str(exc))

                    threading.Thread(target=_worker, daemon=True).start()
                    self._send_json({"job_id": job_id, "status": "running"})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/bootstrap-org":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    report = wizard_state.run_bootstrap_for_company(slug)
                    self._send_json(report)
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/verify-coder-scope":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    profile = wizard_state.sync_company_installation(slug)
                    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
                    scope = verify_coder_scope(
                        profile=profile,
                        blueprint=bp,
                        repository_selection=profile.coder_repository_selection,
                    )
                    st = dict(profile.bootstrap_state or {})
                    st["coder_scope_verified"] = bool(scope["passed"])
                    profile.bootstrap_state = st
                    wizard_state.store.save_profile(profile)
                    scope["companies"] = wizard_state.serialize_companies()
                    scope["next_step"] = compute_next_step(profile)
                    self._send_json(scope)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/secrets/push":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    profile = wizard_state.store.load_profile(slug)
                    if bool(body.get("mark_done")):
                        st = dict(profile.bootstrap_state or {})
                        st["secrets_done"] = True
                        profile.bootstrap_state = st
                        wizard_state.store.save_profile(profile)
                        self._send_json(
                            {
                                "passed": True,
                                "detail": "Marked Secrets step complete.",
                                "companies": wizard_state.serialize_companies(),
                                "next_step": compute_next_step(profile),
                            }
                        )
                        return
                    scope = str(body.get("scope", "repo")).strip().lower()
                    kind = str(body.get("kind", "secret")).strip().lower()
                    repo = str(body.get("repo", "")).strip()
                    name = str(body.get("name", "")).strip()
                    value = str(body.get("value", ""))
                    env_name = str(body.get("env_name", "")).strip() or None
                    if scope == "org" or kind == "org_secret":
                        org = str(body.get("org") or profile.owner).strip()
                        visibility = str(body.get("visibility") or "all").strip().lower()
                        ok, detail = push_org_secret(
                            org=org, name=name, value=value, visibility=visibility
                        )
                    elif kind == "variable":
                        ok, detail = push_repo_variable(
                            repo=repo, name=name, value=value, env_name=env_name
                        )
                    else:
                        ok, detail = push_repo_secret(
                            repo=repo, name=name, value=value, env_name=env_name
                        )
                    if ok:
                        st = dict(profile.bootstrap_state or {})
                        st["secrets_done"] = True
                        profile.bootstrap_state = st
                        wizard_state.store.save_profile(profile)
                    payload_out: dict[str, Any] = {
                        "passed": ok,
                        "detail": detail,
                        "companies": wizard_state.serialize_companies(),
                        "next_step": compute_next_step(profile),
                    }
                    if not ok:
                        payload_out["error"] = detail
                    self._send_json(payload_out, status=200 if ok else 400)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/uninstall/preview":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    mode = str(body.get("mode", "full")).strip().lower()
                    selected = body.get("selected_repos")
                    delete_list = body.get("delete_repos")
                    preview = build_uninstall_preview(
                        store=wizard_state.store,
                        slug=slug,
                        mode=mode,
                        selected_repos=list(selected) if isinstance(selected, list) else None,
                        delete_repos=list(delete_list) if isinstance(delete_list, list) else None,
                        remove_files=bool(body.get("remove_files", True)),
                        revert_settings=bool(body.get("revert_settings", True)),
                        delete_local_profile=bool(body.get("delete_local_profile", True)),
                        api_base=wizard_state.api_base,
                    )
                    self._send_json(preview)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/uninstall/execute":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    confirm_slug = str(body.get("confirm_slug", ""))
                    mode = str(body.get("mode", "full")).strip().lower()
                    selected = body.get("selected_repos")
                    delete_list = body.get("delete_repos")
                    report = execute_uninstall(
                        store=wizard_state.store,
                        slug=slug,
                        confirm_slug=confirm_slug,
                        mode=mode,
                        selected_repos=list(selected) if isinstance(selected, list) else None,
                        delete_repos=list(delete_list) if isinstance(delete_list, list) else None,
                        remove_files=bool(body.get("remove_files", True)),
                        revert_settings=bool(body.get("revert_settings", True)),
                        delete_local_profile=bool(body.get("delete_local_profile", True)),
                        api_base=wizard_state.api_base,
                    )
                    report["companies"] = wizard_state.serialize_companies()
                    self._send_json(report)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/uninstall/verify":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    report = verify_clean_uninstall(
                        store=wizard_state.store,
                        slug=slug,
                        deleted_repos=list(body.get("deleted_repos") or []),
                        reverted_repos=list(body.get("reverted_repos") or []),
                        expect_local_removed=bool(body.get("expect_local_removed", True)),
                        cleared_app_slugs=list(body.get("cleared_app_slugs") or []),
                        api_base=wizard_state.api_base,
                    )
                    report["companies"] = wizard_state.serialize_companies()
                    self._send_json(report)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/verify-fleet":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    profile = wizard_state.store.load_profile(slug)
                    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
                    audits: list[dict[str, Any]] = []
                    proofs: list[dict[str, Any]] = []
                    org_posture: dict[str, Any] | None = None
                    scope_res: dict[str, Any] | None = None
                    passed = True

                    if profile.app_id and profile.installation_id and wizard_state.store.has_private_key(slug):
                        profile = wizard_state.sync_company_installation(slug)
                        scope_res = verify_coder_scope(
                            profile=profile,
                            blueprint=bp,
                            repository_selection=profile.coder_repository_selection,
                        )
                        if not scope_res["passed"]:
                            passed = False
                        targets: list[tuple[str, str | None]] = []
                        if bp and bp.starter_repos:
                            targets.extend(
                                (
                                    f"{bp.org_name}/{s.name}",
                                    f"{bp.org_name}/{s.name}-holdout" if s.create_holdout else None,
                                )
                                for s in bp.starter_repos
                            )
                        if bp and bp.enable_showcase_repo:
                            sc_full = f"{bp.org_name}/{bp.showcase_repo_name}"
                            if sc_full.lower() not in {t[0].lower() for t in targets}:
                                targets.append((sc_full, f"{sc_full}-holdout"))
                        if not targets:
                            targets = [(r, None) for r in profile.repositories[:1]]
                        for repo, holdout in targets:
                            pr = run_security_proof(
                                company=slug,
                                app_id=profile.app_id,
                                private_key_path=wizard_state.store.key_path(slug),
                                installation_id=profile.installation_id,
                                repo=repo,
                                holdout_repo=holdout,
                                default_branch=bp.default_branch if bp else "main",
                                api_base=wizard_state.api_base,
                            )
                            proofs.append(pr.to_dict())
                            if not pr.passed:
                                passed = False

                    admin_key, loc = wizard_state.store.resolve_admin_key_path(slug)
                    if (
                        profile.admin_app_id
                        and profile.admin_installation_id
                        and admin_key is not None
                        and loc != "sealed_unreadable"
                    ):
                        admin_tok = mint_installation_token(
                            profile.admin_app_id,
                            admin_key,
                            profile.admin_installation_id,
                            api_base=wizard_state.api_base,
                        ).token
                        audit_targets: list[tuple[str, str]] = []
                        if bp and bp.starter_repos:
                            audit_targets.extend(
                                (f"{bp.org_name}/{s.name}", s.tier) for s in bp.starter_repos
                            )
                        if bp and bp.enable_showcase_repo:
                            sc_full = f"{bp.org_name}/{bp.showcase_repo_name}"
                            if sc_full.lower() not in {t[0].lower() for t in audit_targets}:
                                audit_targets.append((sc_full, "1"))
                        if not audit_targets:
                            audit_targets = [(r, "1") for r in profile.repositories]
                        for repo, tier in audit_targets:
                            rep = audit_repository(
                                repo=repo,
                                token=admin_tok,
                                tier=tier,
                                branch=bp.default_branch if bp else "main",
                                central_gate_repo=profile.central_gate_repo,
                                api_base=wizard_state.api_base,
                            )
                            audits.append(rep.to_dict())
                            if rep.total == 0 or rep.score < rep.total:
                                passed = False
                        org_posture = audit_org_security_posture(
                            org=profile.owner,
                            token=admin_tok,
                            account_type=profile.account_type,
                            api_base=wizard_state.api_base,
                        )

                    if not proofs and not audits and scope_res is None:
                        passed = False

                    st = dict(profile.bootstrap_state or {})
                    st["fleet_verified"] = passed
                    profile.bootstrap_state = st
                    profile.last_proof_passed = bool(proofs and all(p["passed"] for p in proofs))
                    profile.last_audit_passed = bool(audits and all(a["score"] == a["total"] for a in audits))
                    wizard_state.store.save_profile(profile)
                    self._send_json(
                        {
                            "passed": passed,
                            "coder_scope": scope_res,
                            "audits": audits,
                            "proofs": proofs,
                            "org_posture": org_posture,
                            "project_url": (profile.bootstrap_state or {}).get("project_url"),
                            "showcase": (profile.bootstrap_state or {}).get("showcase"),
                            "companies": wizard_state.serialize_companies(),
                            "next_step": compute_next_step(profile),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/manifest/prepare":
                try:
                    slug = validate_slug(str(body.get("slug", "")))
                    owner = str(body.get("owner", "")).strip()
                    account_type = str(body.get("account_type", "personal")).strip().lower()
                    role = str(body.get("role", "coder")).strip().lower()
                    if role not in ("coder", "admin"):
                        raise ValueError("role must be 'coder' or 'admin'.")
                    if not owner:
                        raise ValueError("GitHub owner / organization name is required.")
                    if account_type not in ("personal", "organization"):
                        raise ValueError("account_type must be 'personal' or 'organization'.")
                    default_suffix = "df-admin" if role == "admin" else "df-coder"
                    default_name = f"{slug}-{default_suffix}"
                    requested_name = str(body.get("app_name", "")).strip()
                    auto_unique = bool(body.get("auto_unique", True))
                    if not requested_name or (auto_unique and requested_name.lower() == default_name.lower()):
                        app_name = wizard_state.store.choose_available_app_name(requested_name or default_name)
                    else:
                        app_name = requested_name
                    homepage = (
                        str(body.get("homepage_url", "")).strip()
                        or f"https://github.com/{owner}"
                    )
                    state = wizard_state.register_pending(
                        slug, owner, account_type, role=role
                    )
                    q_slug = urllib.parse.quote(slug, safe="")
                    if role == "admin":
                        manifest = build_provisioner_app_manifest(
                            app_name=app_name,
                            homepage_url=homepage,
                            redirect_url=f"{wizard_state.base_url}/callback/manifest",
                            setup_url=f"{wizard_state.base_url}/callback/admin-installed?company={q_slug}",
                            public=False,
                        )
                    else:
                        manifest = build_app_manifest(
                            app_name=app_name,
                            homepage_url=homepage,
                            redirect_url=f"{wizard_state.base_url}/callback/manifest",
                            setup_url=f"{wizard_state.base_url}/callback/installed?company={q_slug}",
                            public=False,
                        )
                    action_url = manifest_registration_url(owner, account_type, state)
                    self._send_json(
                        {
                            "action_url": action_url,
                            "manifest_json": json.dumps(manifest),
                            "state": state,
                            "role": role,
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/company/sync":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    inst_val = body.get("installation_id")
                    inst_id = int(inst_val) if inst_val else None
                    profile = wizard_state.sync_company_installation(slug, installation_id=inst_id)
                    self._send_json(
                        {
                            "company": profile.to_dict(),
                            "companies": wizard_state.serialize_companies(),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/company/sync-admin":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    inst_val = body.get("installation_id")
                    inst_id = int(inst_val) if inst_val else None
                    profile = wizard_state.sync_admin_installation(slug, installation_id=inst_id)
                    self._send_json(
                        {
                            "company": profile.to_dict(),
                            "companies": wizard_state.serialize_companies(),
                        }
                    )
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/prove":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    repo = str(body.get("repo", "")).strip()
                    holdout = str(body.get("holdout_repo", "")).strip() or None
                    write_probes = bool(body.get("run_write_probes", True))
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")
                    profile = wizard_state.store.load_profile(slug)
                    if not profile.app_id or not profile.installation_id:
                        raise ValueError(
                            f"Company {slug!r} must complete App creation and installation first."
                        )
                    report = run_security_proof(
                        company=slug,
                        app_id=profile.app_id,
                        private_key_path=wizard_state.store.key_path(slug),
                        installation_id=profile.installation_id,
                        repo=repo,
                        holdout_repo=holdout,
                        run_write_probes=write_probes,
                        api_base=wizard_state.api_base,
                    )
                    profile.last_proof_passed = bool(report.passed)
                    profile.last_proof_at = report.ran_at
                    wizard_state.store.save_profile(profile)
                    self._send_json(report.to_dict())
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/audit":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    repo = str(body.get("repo", "")).strip()
                    tier = str(body.get("tier", "1")).strip()
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")
                    profile = wizard_state.store.load_profile(slug)
                    admin_key, loc = wizard_state.store.resolve_admin_key_path(slug)
                    if (
                        profile.admin_app_id
                        and profile.admin_installation_id
                        and admin_key is not None
                        and loc != "sealed_unreadable"
                    ):
                        minted = mint_installation_token(
                            profile.admin_app_id,
                            admin_key,
                            profile.admin_installation_id,
                            repositories=[repo],
                            api_base=wizard_state.api_base,
                        )
                    elif profile.app_id and profile.installation_id:
                        minted = mint_installation_token(
                            profile.app_id,
                            wizard_state.store.key_path(slug),
                            profile.installation_id,
                            repositories=[repo],
                            api_base=wizard_state.api_base,
                        )
                    else:
                        raise ValueError(f"Company {slug!r} is not installed yet.")
                    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
                    report = audit_repository(
                        repo=repo,
                        token=minted.token,
                        tier=tier,
                        branch=bp.default_branch if bp else "main",
                        central_gate_repo=profile.central_gate_repo,
                        api_base=wizard_state.api_base,
                    )
                    profile.last_audit_passed = bool(report.total > 0 and report.score == report.total)
                    profile.last_audit_at = report.audited_at
                    wizard_state.store.save_profile(profile)
                    self._send_json(report.to_dict())
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/org/repos/migrate":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    repo = str(body.get("repo", "")).strip()
                    tier_raw = str(body.get("tier", "")).strip() or None
                    create_holdout = bool(body.get("create_holdout", False))
                    keep_custom = bool(body.get("keep_custom_workflows", True))
                    include_quality_ci = bool(body.get("include_quality_ci", True))
                    sync_labels_flag = bool(body.get("sync_labels", True))
                    overwrite_files = bool(body.get("overwrite_files", False))
                    dry_run = bool(body.get("dry_run", False))
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")

                    profile = wizard_state.store.load_profile(slug)
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)}."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError("Owner Provisioner App is not installed yet.")

                    mint_repos = None if create_holdout else [repo]
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        repositories=mint_repos,
                        api_base=wizard_state.api_base,
                    )
                    result = migrate_repository(
                        repo=repo,
                        profile=profile,
                        token=minted.token,
                        tier=tier_raw,
                        create_holdout=create_holdout,
                        keep_custom_workflows=keep_custom,
                        include_quality_ci=include_quality_ci,
                        sync_labels=sync_labels_flag,
                        overwrite_files=overwrite_files,
                        dry_run=dry_run,
                        api_base=wizard_state.api_base,
                    )
                    result["coder_manage_url"] = (
                        WizardState._manage_installation_url(
                            profile.owner, profile.account_type, profile.installation_id
                        )
                        or (
                            f"https://github.com/apps/{profile.app_slug}/installations/new"
                            if profile.app_slug
                            else None
                        )
                    )
                    self._send_json(result)
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/org/repos/onboard":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    repo = str(body.get("repo", "")).strip()
                    tier = str(body.get("tier", "2")).strip()
                    create_holdout = bool(body.get("create_holdout", False))
                    sync_labels_flag = bool(body.get("sync_labels", True))
                    lock_only = bool(body.get("lock_only", False))
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")
                    if tier not in TIERS:
                        raise ValueError(f"Unknown tier {tier!r}; expected one of {sorted(TIERS)}.")

                    profile = wizard_state.store.load_profile(slug)
                    bp = (
                        OrgBlueprint.from_dict(profile.blueprint)
                        if profile.blueprint
                        else OrgBlueprint(
                            org_name=profile.owner,
                            account_type=profile.account_type,
                            github_plan=profile.github_plan,
                            control_mode=profile.control_mode,
                            codeowners=list(profile.default_codeowners or [f"@{profile.owner}"]),
                            required_approvals=profile.required_approvals,
                        )
                    )
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)}."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError("Owner Provisioner App is not installed yet.")

                    mint_repos = None if create_holdout else [repo]
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        repositories=mint_repos,
                        api_base=wizard_state.api_base,
                    )
                    repo_owner, repo_name = repo.split("/", 1)
                    holdout_result: dict[str, Any] | None = None
                    holdout_repo_full: str | None = None
                    if create_holdout:
                        holdout_result = bootstrap_holdout_repo(
                            org=repo_owner,
                            app_name=repo_name,
                            blueprint=bp,
                            token=minted.token,
                            api_base=wizard_state.api_base,
                        )
                        holdout_repo_full = holdout_result["repo"]

                    central_gate_repo = (
                        profile.central_gate_repo
                        or f"{bp.org_name}/{bp.central_gate_repo_name}"
                    )
                    resolved_ref = resolve_central_gate_sha(
                        central_gate_repo,
                        requested_ref=profile.central_gate_ref or "main",
                        token=minted.token,
                        api_base=wizard_state.api_base,
                    )
                    extra_files: dict[str, str] = {}
                    if not lock_only:
                        if bp.enable_pr_governance:
                            extra_files[".github/workflows/pr-governance.yml"] = (
                                _render_pr_governance_caller(
                                    central_gate_repo=central_gate_repo,
                                    central_gate_ref=resolved_ref,
                                    max_lines=int(bp.max_pr_lines),
                                    max_files=int(bp.max_pr_files),
                                    central_gate_private=(bp.central_gate_visibility == "private"),
                                )
                            )
                        proj_url = (profile.bootstrap_state or {}).get("project_url")
                        if proj_url and str(proj_url).strip():
                            extra_files[".github/workflows/project-sync.yml"] = (
                                _render_project_sync_caller(
                                    central_gate_repo=central_gate_repo,
                                    central_gate_ref=resolved_ref,
                                    project_url=str(proj_url).strip(),
                                )
                            )

                    checks = required_checks_for_tier(tier, central_gate_repo=central_gate_repo)
                    if bp.enable_pr_governance and tier in ("1", "2"):
                        checks.append(PR_GOVERNANCE_REQUIRED_CHECK)

                    report = provision_repository(
                        repo=repo,
                        token=minted.token,
                        tier=tier,
                        codeowners=list(bp.codeowners or profile.default_codeowners or [f"@{repo_owner}"]),
                        central_gate_repo=central_gate_repo,
                        central_gate_ref=resolved_ref,
                        central_gate_private=(bp.central_gate_visibility == "private"),
                        holdout_repo=holdout_repo_full,
                        required_checks=checks,
                        required_approvals=bp.required_approvals,
                        enforce_admins=bp.enforce_admins,
                        github_plan=bp.github_plan,
                        scaffold_mode="skip" if lock_only else "pr",
                        sync_labels=sync_labels_flag,
                        extra_scaffold_files=extra_files or None,
                        api_base=wizard_state.api_base,
                    )
                    milestones_res: dict[str, Any] | None = None
                    if bp.enable_milestones:
                        milestones_res = sync_repo_milestones(
                            repo=repo, token=minted.token, api_base=wizard_state.api_base
                        )
                    coder_manage_url = (
                        WizardState._manage_installation_url(
                            profile.owner, profile.account_type, profile.installation_id
                        )
                        or (
                            f"https://github.com/apps/{profile.app_slug}/installations/new"
                            if profile.app_slug
                            else None
                        )
                    )
                    self._send_json(
                        {
                            "passed": bool(report.passed),
                            "repo": repo,
                            "tier": tier,
                            "pull_request_url": report.pull_request_url,
                            "holdout": holdout_result,
                            "milestones": milestones_res,
                            "steps": [s.to_dict() for s in report.steps],
                            "coder_manage_url": coder_manage_url,
                        }
                    )
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/org/repos/sync-control-mode":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    control_mode = str(body.get("control_mode", "")).strip().lower()
                    if control_mode not in VALID_CONTROL_MODES:
                        raise ValueError(f"control_mode must be one of {VALID_CONTROL_MODES}.")
                    profile = wizard_state.store.load_profile(slug)
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)}."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App yet. Complete Step 2 first."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError("Owner Provisioner App is not installed yet.")
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        api_base=wizard_state.api_base,
                    )
                    profile.control_mode = control_mode
                    if isinstance(profile.blueprint, dict):
                        bp_dict = dict(profile.blueprint)
                        bp_dict["control_mode"] = control_mode
                        profile.blueprint = bp_dict
                    wizard_state.store.save_profile(profile)
                    result = sync_control_mode_for_org(
                        profile=profile,
                        token=minted.token,
                        control_mode=control_mode,
                        api_base=wizard_state.api_base,
                    )
                    result["companies"] = wizard_state.serialize_companies()
                    self._send_json(result)
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/provision":
                try:
                    slug = validate_slug(str(body.get("company", "")))
                    repo = str(body.get("repo", "")).strip()
                    tier = str(body.get("tier", "3")).strip()
                    owners_raw = str(body.get("codeowners", "")).strip()
                    codeowners = [
                        o.strip() for o in owners_raw.replace(",", " ").split() if o.strip()
                    ]
                    central = str(body.get("central_gate_repo", "")).strip() or None
                    central_ref = str(body.get("central_gate_ref", "")).strip() or None
                    holdout = str(body.get("holdout_repo", "")).strip() or None
                    branch = str(body.get("branch", "")).strip() or None
                    lock_only = bool(body.get("lock_only", False))
                    overwrite = bool(body.get("overwrite_files", False))
                    custom_checks_raw = body.get("required_checks")
                    custom_checks = (
                        [str(c).strip() for c in custom_checks_raw if str(c).strip()]
                        if isinstance(custom_checks_raw, list) and custom_checks_raw
                        else None
                    )
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")

                    profile = wizard_state.store.load_profile(slug)
                    admin_key, key_loc = wizard_state.store.resolve_admin_key_path(slug)
                    if key_loc == "sealed_unreadable":
                        raise ValueError(
                            f"Owner Provisioner key is sealed under {wizard_state.store.sealed_admin_key_path(slug)} "
                            "(isolated from unprivileged processes). Run `sudo ./dark-factory provision "
                            f"--company {slug} --repo {repo} --tier {tier}` in your terminal."
                        )
                    if not profile.admin_app_id or admin_key is None:
                        raise ValueError(
                            f"Company {slug!r} has no Owner Provisioner App (<company>-df-admin) yet. "
                            "Register it first in Step 4."
                        )
                    if not profile.admin_installation_id:
                        profile = wizard_state.sync_admin_installation(slug)
                    if not profile.admin_installation_id:
                        raise ValueError(
                            f"Owner Provisioner App ({profile.admin_app_slug}) is not installed yet."
                        )

                    token_repos = [repo]
                    if holdout and "/" in holdout:
                        token_repos.append(holdout)
                    minted = mint_installation_token(
                        profile.admin_app_id,
                        admin_key,
                        profile.admin_installation_id,
                        repositories=token_repos,
                        api_base=wizard_state.api_base,
                    )
                    enforce_admins_raw = body.get("enforce_admins")
                    if isinstance(enforce_admins_raw, bool):
                        eff_enforce_admins = enforce_admins_raw
                    else:
                        bp_cm = (
                            (profile.blueprint or {}).get("control_mode")
                            if isinstance(profile.blueprint, dict)
                            else None
                        )
                        eff_cm = str(bp_cm or profile.control_mode or "enterprise_strict").strip().lower()
                        eff_enforce_admins = eff_cm != "solo_owner"
                    bp_gate_private = bool(
                        isinstance(profile.blueprint, dict)
                        and profile.blueprint.get("central_gate_visibility") == "private"
                    )
                    report = provision_repository(
                        repo=repo,
                        token=minted.token,
                        tier=tier,
                        codeowners=codeowners or None,
                        central_gate_repo=central,
                        central_gate_ref=central_ref,
                        central_gate_private=bp_gate_private,
                        branch=branch,
                        holdout_repo=holdout,
                        required_checks=custom_checks,
                        required_approvals=profile.required_approvals,
                        enforce_admins=eff_enforce_admins,
                        github_plan=profile.github_plan,
                        scaffold_mode="skip" if lock_only else "pr",
                        overwrite_files=overwrite,
                        api_base=wizard_state.api_base,
                    )
                    if central:
                        profile.central_gate_repo = central
                    if report.central_gate_ref:
                        profile.central_gate_ref = report.central_gate_ref
                    if codeowners:
                        profile.default_codeowners = codeowners
                    if report.passed:
                        profile.last_audit_passed = True
                        profile.last_audit_at = report.provisioned_at
                    wizard_state.store.save_profile(profile)
                    self._send_json(report.to_dict())
                except GitHubAPIError as exc:
                    self._send_json({"error": str(exc)}, status=exc.status)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            if parsed.path == "/api/onboard/generate":
                try:
                    repo = str(body.get("repo", "")).strip()
                    tier = str(body.get("tier", "1")).strip()
                    owners_raw = str(body.get("codeowners", "")).strip()
                    codeowners = [o.strip() for o in owners_raw.replace(",", " ").split() if o.strip()]
                    central = str(body.get("central_gate_repo", "")).strip() or None
                    central_ref = str(body.get("central_gate_ref", "")).strip() or None
                    holdout = str(body.get("holdout_repo", "")).strip() or None
                    target_dir = str(body.get("target_dir", "")).strip() or None
                    if "/" not in repo:
                        raise ValueError("repo must be in owner/name format.")
                    if central:
                        central_ref = resolve_central_gate_sha(
                            central,
                            requested_ref=central_ref,
                            api_base=wizard_state.api_base,
                        )
                    files = build_scaffold_files(
                        repo=repo,
                        tier=tier,
                        codeowners=codeowners,
                        central_gate_repo=central,
                        central_gate_ref=central_ref,
                        holdout_repo=holdout,
                    )
                    written: list[str] = []
                    if target_dir:
                        dest = Path(target_dir).expanduser().resolve()
                        written = [str(p) for p in write_scaffold_to_directory(files, dest)]
                    self._send_json({"files": files, "written": written})
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
                return

            self._send_json({"error": "Not found"}, status=404)

    return WizardHandler


def create_server(
    store: ConfigStore, *, port: int = 4199, api_base: str = GITHUB_API_BASE
) -> tuple[ThreadingHTTPServer, WizardState]:
    state = WizardState(store, port=port, api_base=api_base)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    # Update actual port if caller passed port=0 (ephemeral test port).
    state.port = server.server_address[1]
    return server, state
