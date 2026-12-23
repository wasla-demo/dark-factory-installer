"""GitHub App Manifest, RS256 JWT signing, and short-lived token minting.

Zero external Python packages required: uses Python stdlib + system ``openssl``
for RS256 signing and ``urllib.request`` for GitHub REST API calls.
"""

from __future__ import annotations

import base64
import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
USER_AGENT = "dark-factory-installer/0.1.0"

# Least-privilege permissions for coding agents:
# - contents:write + pull_requests:write so the agent can branch, push code, and open PRs
# - issues:read so the agent can read authorized `ai/ready` specs (zero write/close/label power)
# - checks:read + metadata:read so the agent can see CI status
# - NO workflows, NO administration, NO secrets, NO environments, NO actions:write
DEFAULT_AGENT_PERMISSIONS: dict[str, str] = {
    "contents": "write",
    "pull_requests": "write",
    "issues": "read",
    "checks": "read",
    "metadata": "read",
}

FORBIDDEN_PERMISSIONS: tuple[str, ...] = (
    "workflows",
    "administration",
    "secrets",
    "environments",
    "actions",
    "organization_administration",
    "organization_secrets",
)

# Separate Owner-Only Provisioner App permissions (<company>-df-admin):
# Used ONLY by the human owner running `./dark-factory provision` or Step 4 Wizard
# to onboard and lock repositories with zero manual GitHub UI clicking.
# Strictly NEVER given to AI coding agents; still excludes secrets & environments.
DEFAULT_PROVISIONER_PERMISSIONS: dict[str, str] = {
    "administration": "write",
    "contents": "write",
    "workflows": "write",
    "pull_requests": "write",
    "issues": "write",
    "organization_projects": "write",
    "vulnerability_alerts": "write",
    "metadata": "read",
}

PROVISIONER_FORBIDDEN_PERMISSIONS: tuple[str, ...] = (
    "secrets",
    "environments",
    "organization_secrets",
)


class GitHubAPIError(RuntimeError):
    """Structured error from the GitHub REST API."""

    def __init__(
        self,
        status: int,
        message: str,
        body: Any = None,
        url: str = "",
    ) -> None:
        super().__init__(f"GitHub API HTTP {status} ({url}): {message}")
        self.status = status
        self.message = message
        self.body = body
        self.url = url


@dataclass
class MintedToken:
    token: str
    expires_at: str
    permissions: dict[str, str]
    repository_selection: str
    repositories: list[str]

    def masked(self) -> str:
        if len(self.token) <= 10:
            return "••••"
        return f"{self.token[:4]}••••{self.token[-4:]}"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_app_manifest(
    *,
    app_name: str,
    homepage_url: str,
    redirect_url: str,
    setup_url: str,
    public: bool = False,
    permissions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build the official GitHub App Manifest payload."""
    perms = dict(permissions or DEFAULT_AGENT_PERMISSIONS)
    # Guardrail: never allow forbidden permissions through the manifest builder.
    for forbidden in FORBIDDEN_PERMISSIONS:
        if forbidden in perms:
            raise ValueError(
                f"Refusing to include forbidden permission {forbidden!r} in agent App manifest."
            )
    return {
        "name": app_name,
        "url": homepage_url,
        "hook_attributes": {
            "url": "https://example.com/webhook",
            "active": False,
        },
        "redirect_url": redirect_url,
        "setup_url": setup_url,
        "public": public,
        "default_permissions": perms,
        "default_events": [],
    }


def build_provisioner_app_manifest(
    *,
    app_name: str,
    homepage_url: str,
    redirect_url: str,
    setup_url: str,
    public: bool = False,
    permissions: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build the GitHub App Manifest for the separate Owner-Only Provisioner App.

    This App is strictly separate from the AI coding agent App and is never exposed
    through `token` or `git-credential`. It still blocks secrets/environments access.
    """
    perms = dict(permissions or DEFAULT_PROVISIONER_PERMISSIONS)
    for forbidden in PROVISIONER_FORBIDDEN_PERMISSIONS:
        if forbidden in perms:
            raise ValueError(
                f"Refusing to include forbidden permission {forbidden!r} in Provisioner App manifest."
            )
    return {
        "name": app_name,
        "url": homepage_url,
        "hook_attributes": {
            "url": "https://example.com/webhook",
            "active": False,
        },
        "redirect_url": redirect_url,
        "setup_url": setup_url,
        "public": public,
        "default_permissions": perms,
        "default_events": [],
    }


def manifest_registration_url(owner: str, account_type: str, state: str) -> str:
    """Return the GitHub URL to POST the App Manifest form to."""
    qs = urllib.parse.urlencode({"state": state})
    if account_type == "organization":
        safe_org = urllib.parse.quote(owner.strip(), safe="")
        return f"https://github.com/organizations/{safe_org}/settings/apps/new?{qs}"
    return f"https://github.com/settings/apps/new?{qs}"


def create_app_jwt(
    app_id: int | str,
    private_key_path: Path,
    *,
    now: int | None = None,
    ttl_seconds: int = 540,
) -> str:
    """Mint a short-lived RS256 JWT (max 10 min) signed with the App's private key."""
    if not private_key_path.is_file():
        raise FileNotFoundError(f"App private key not found: {private_key_path}")
    issued = int(now if now is not None else time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {
        "iat": issued - 60,  # 60s clock-drift leeway per GitHub docs
        "exp": issued + min(ttl_seconds, 540),
        "iss": str(app_id),
    }
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    ).encode("ascii")

    proc = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(private_key_path), "-passin", "pass:"],
        input=signing_input,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"openssl failed to sign JWT: {err}")

    return f"{signing_input.decode('ascii')}.{_b64url(proc.stdout)}"


def github_request(
    method: str,
    path_or_url: str,
    *,
    token: str | None = None,
    data: dict[str, Any] | None = None,
    api_base: str = GITHUB_API_BASE,
    timeout: int = 20,
) -> tuple[int, Any]:
    """Perform a JSON request against the GitHub REST API."""
    if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
        url = path_or_url
    else:
        url = f"{api_base.rstrip('/')}/{path_or_url.lstrip('/')}"

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    body_bytes: bytes | None = None
    if data is not None:
        body_bytes = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            if not raw:
                parsed = None
            else:
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    parsed = {"raw": raw.decode("utf-8", errors="replace")}
            return resp.status, parsed
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read()
        finally:
            exc.close()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw.decode("utf-8", errors="replace")}
        msg = (
            parsed.get("message", str(exc))
            if isinstance(parsed, dict)
            else str(exc)
        )
        raise GitHubAPIError(exc.code, msg, body=parsed, url=url) from exc


def convert_manifest_code(
    code: str, *, api_base: str = GITHUB_API_BASE
) -> dict[str, Any]:
    """Exchange the one-time manifest code for App ID, slug, and PEM private key."""
    safe_code = urllib.parse.quote(code.strip(), safe="")
    _, payload = github_request(
        "POST",
        f"/app-manifests/{safe_code}/conversions",
        api_base=api_base,
    )
    if not isinstance(payload, dict) or "id" not in payload or "pem" not in payload:
        raise RuntimeError("Unexpected GitHub manifest conversion response.")
    return payload


def list_installations(
    app_id: int | str,
    private_key_path: Path,
    *,
    api_base: str = GITHUB_API_BASE,
) -> list[dict[str, Any]]:
    """List installations for this GitHub App using an App JWT."""
    jwt_token = create_app_jwt(app_id, private_key_path)
    _, payload = github_request(
        "GET", "/app/installations", token=jwt_token, api_base=api_base
    )
    return payload if isinstance(payload, list) else []


def mint_installation_token(
    app_id: int | str,
    private_key_path: Path,
    installation_id: int | str,
    *,
    repositories: list[str] | None = None,
    permissions: dict[str, str] | None = None,
    api_base: str = GITHUB_API_BASE,
) -> MintedToken:
    """Mint a short-lived (~1 hour) GitHub App installation token.

    Optionally narrow the token to a single repository (or list of repo names,
    without the owner prefix) for strict least-privilege per agent session.
    """
    jwt_token = create_app_jwt(app_id, private_key_path)
    body: dict[str, Any] = {}
    if repositories:
        # GitHub expects bare repository names (not owner/repo) here.
        body["repositories"] = [r.split("/")[-1] for r in repositories]
    if permissions:
        body["permissions"] = permissions

    inst_id = int(installation_id)
    _, payload = github_request(
        "POST",
        f"/app/installations/{inst_id}/access_tokens",
        token=jwt_token,
        data=body if body else None,
        api_base=api_base,
    )
    repos = [
        r.get("full_name", r.get("name", ""))
        for r in (payload.get("repositories") or [])
        if isinstance(r, dict)
    ]
    return MintedToken(
        token=payload["token"],
        expires_at=payload.get("expires_at", ""),
        permissions=payload.get("permissions") or {},
        repository_selection=payload.get("repository_selection", "selected"),
        repositories=repos,
    )


def list_installation_repositories(
    installation_token: str, *, api_base: str = GITHUB_API_BASE, max_pages: int = 5
) -> list[dict[str, Any]]:
    """List repositories accessible to a minted installation token (paginated up to max_pages*100)."""
    all_repos: list[dict[str, Any]] = []
    for page in range(1, max(1, int(max_pages)) + 1):
        path = (
            "/installation/repositories?per_page=100"
            if page == 1
            else f"/installation/repositories?per_page=100&page={page}"
        )
        _, payload = github_request(
            "GET",
            path,
            token=installation_token,
            api_base=api_base,
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("repositories"), list):
            break
        page_repos = payload["repositories"]
        all_repos.extend(page_repos)
        total_count = payload.get("total_count")
        if len(page_repos) < 100:
            break
        if isinstance(total_count, int) and len(all_repos) >= total_count:
            break
    return all_repos


def delete_app_installation(
    app_id: int | str,
    private_key_path: Path,
    installation_id: int | str,
    *,
    api_base: str = GITHUB_API_BASE,
) -> tuple[bool, str]:
    """Uninstall a GitHub App installation using an App JWT (idempotent on 404)."""
    jwt_token = create_app_jwt(app_id, private_key_path)
    try:
        github_request(
            "DELETE",
            f"/app/installations/{int(installation_id)}",
            token=jwt_token,
            api_base=api_base,
        )
        return True, f"Uninstalled GitHub App installation {int(installation_id)}."
    except GitHubAPIError as exc:
        if exc.status == 404:
            return True, f"GitHub App installation {int(installation_id)} was already uninstalled (HTTP 404)."
        return False, f"HTTP {exc.status}: {exc.message}"
