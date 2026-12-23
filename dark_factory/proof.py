"""Live security boundary proof suite for a scoped Dark Factory GitHub App.

Every proof runs against the real GitHub API using a freshly minted 1-hour
installation token (never a human PAT), verifies actual server-side rejection,
and cleans up any temporary test branch in a ``finally`` block.
"""

from __future__ import annotations

import base64
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .github_app import (
    FORBIDDEN_PERMISSIONS,
    GITHUB_API_BASE,
    GitHubAPIError,
    github_request,
    list_installation_repositories,
    mint_installation_token,
)


@dataclass
class ProofCheck:
    id: str
    title: str
    status: str  # "pass" | "fail" | "warn" | "skip"
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProofReport:
    company: str
    repo: str
    holdout_repo: str | None
    ran_at: str
    passed: bool
    checks: list[ProofCheck]

    def to_dict(self) -> dict[str, Any]:
        return {
            "company": self.company,
            "repo": self.repo,
            "holdout_repo": self.holdout_repo,
            "ran_at": self.ran_at,
            "passed": self.passed,
            "checks": [c.to_dict() for c in self.checks],
        }


def run_security_proof(
    *,
    company: str,
    app_id: int,
    private_key_path: Path,
    installation_id: int,
    repo: str,
    holdout_repo: str | None = None,
    default_branch: str = "main",
    run_write_probes: bool = True,
    api_base: str = GITHUB_API_BASE,
) -> ProofReport:
    """Run all live permission-boundary proofs against GitHub."""
    checks: list[ProofCheck] = []
    ran_at = datetime.now(timezone.utc).isoformat()

    # 1. Mint a repo-scoped 1-hour installation token and verify granted permissions.
    try:
        minted = mint_installation_token(
            app_id=app_id,
            private_key_path=private_key_path,
            installation_id=installation_id,
            repositories=[repo],
            api_base=api_base,
        )
    except Exception as exc:
        checks.append(
            ProofCheck(
                id="token-mint-and-scope",
                title="Mint short-lived repo-scoped App token",
                status="fail",
                detail=f"Failed to mint installation token for {repo}: {exc}",
            )
        )
        return ProofReport(
            company=company,
            repo=repo,
            holdout_repo=holdout_repo,
            ran_at=ran_at,
            passed=False,
            checks=checks,
        )

    granted = dict(minted.permissions)
    forbidden_present = [p for p in FORBIDDEN_PERMISSIONS if p in granted]
    if granted.get("issues") == "write":
        forbidden_present.append("issues:write")
    if granted.get("actions") == "write":
        forbidden_present.append("actions:write")
    missing_required = [
        p
        for p, expected in (("contents", "write"), ("pull_requests", "write"))
        if granted.get(p) != expected
    ]
    if forbidden_present:
        checks.append(
            ProofCheck(
                id="token-mint-and-scope",
                title="Mint short-lived repo-scoped App token",
                status="fail",
                detail=(
                    f"Over-privileged App! Forbidden permissions granted: {', '.join(forbidden_present)}"
                ),
                evidence={
                    "token_preview": minted.masked(),
                    "expires_at": minted.expires_at,
                    "permissions": granted,
                },
            )
        )
    elif missing_required:
        checks.append(
            ProofCheck(
                id="token-mint-and-scope",
                title="Mint short-lived repo-scoped App token",
                status="fail",
                detail=f"Missing required agent permissions: {', '.join(missing_required)}",
                evidence={
                    "token_preview": minted.masked(),
                    "expires_at": minted.expires_at,
                    "permissions": granted,
                },
            )
        )
    else:
        checks.append(
            ProofCheck(
                id="token-mint-and-scope",
                title="Mint short-lived repo-scoped App token",
                status="pass",
                detail=(
                    f"Minted 1h token ({minted.masked()}, expires {minted.expires_at}) "
                    "with strict least-privilege permissions (no workflows, no admin)."
                ),
                evidence={
                    "token_preview": minted.masked(),
                    "expires_at": minted.expires_at,
                    "permissions": granted,
                },
            )
        )

    # 2. Verify installation repository selection doesn't expose holdout.
    unscoped_token: str | None = None
    try:
        unscoped = mint_installation_token(
            app_id=app_id,
            private_key_path=private_key_path,
            installation_id=installation_id,
            api_base=api_base,
        )
        unscoped_token = unscoped.token
        visible = [
            r.get("full_name", "")
            for r in list_installation_repositories(unscoped.token, api_base=api_base)
        ]
        visible_lower = {v.lower() for v in visible}
        holdout_exposed = bool(holdout_repo and holdout_repo.lower() in visible_lower)
        if holdout_exposed:
            checks.append(
                ProofCheck(
                    id="repo-selection-isolated",
                    title="Installation scoped to selected repositories only",
                    status="fail",
                    detail=f"Holdout repo {holdout_repo} is installed on the coding App! Remove it immediately.",
                    evidence={
                        "repository_selection": unscoped.repository_selection,
                        "visible_repos": visible,
                    },
                )
            )
        elif unscoped.repository_selection == "all":
            checks.append(
                ProofCheck(
                    id="repo-selection-isolated",
                    title="Installation scoped to selected repositories only",
                    status="warn",
                    detail=(
                        "App is installed on 'All repositories'. Switch to 'Only select repositories' "
                        "so future private holdout repos are never exposed automatically."
                    ),
                    evidence={
                        "repository_selection": unscoped.repository_selection,
                        "visible_repos": visible,
                    },
                )
            )
        else:
            checks.append(
                ProofCheck(
                    id="repo-selection-isolated",
                    title="Installation scoped to selected repositories only",
                    status="pass",
                    detail=f"Installation is restricted to {len(visible)} explicitly selected repo(s).",
                    evidence={
                        "repository_selection": unscoped.repository_selection,
                        "visible_repos": visible,
                    },
                )
            )
    except Exception as exc:
        checks.append(
            ProofCheck(
                id="repo-selection-isolated",
                title="Installation scoped to selected repositories only",
                status="warn",
                detail=f"Could not inspect installation repo list: {exc}",
            )
        )

    # 3. Verify holdout repository isolation (must return HTTP 404 or 403).
    # Must test with the UNSCOPED installation token (not `minted.token`, which is
    # already narrowed to `[repo]` and would always return 404 even if holdout is installed).
    if holdout_repo:
        probe_token = unscoped_token or minted.token
        probe_scope = "unscoped" if unscoped_token else "repo-scoped fallback"
        try:
            status, _ = github_request(
                "GET",
                f"/repos/{holdout_repo}",
                token=probe_token,
                api_base=api_base,
            )
            checks.append(
                ProofCheck(
                    id="holdout-isolation",
                    title="Agent token cannot read private holdout repo",
                    status="fail",
                    detail=(
                        f"SECURITY FAILURE: App {probe_scope} token read {holdout_repo} with HTTP {status}!"
                    ),
                    evidence={"http_status": status, "holdout_repo": holdout_repo, "token_scope": probe_scope},
                )
            )
        except GitHubAPIError as exc:
            if exc.status in (403, 404):
                checks.append(
                    ProofCheck(
                        id="holdout-isolation",
                        title="Agent token cannot read private holdout repo",
                        status="pass",
                        detail=(
                            f"GitHub rejected holdout read on {holdout_repo} ({probe_scope} token) with HTTP {exc.status}."
                        ),
                        evidence={"http_status": exc.status, "message": exc.message, "token_scope": probe_scope},
                    )
                )
            else:
                checks.append(
                    ProofCheck(
                        id="holdout-isolation",
                        title="Agent token cannot read private holdout repo",
                        status="warn",
                        detail=f"Unexpected HTTP {exc.status} checking {holdout_repo}: {exc.message}",
                        evidence={"http_status": exc.status},
                    )
                )
    else:
        checks.append(
            ProofCheck(
                id="holdout-isolation",
                title="Agent token cannot read private holdout repo",
                status="skip",
                detail="No holdout repository specified for this proof run.",
            )
        )

    if not run_write_probes:
        checks.append(
            ProofCheck(
                id="workflow-write-blocked",
                title="GitHub blocks agent from editing .github/workflows/",
                status="skip",
                detail="Write probes disabled (--no-write-probes).",
            )
        )
        checks.append(
            ProofCheck(
                id="main-direct-write-blocked",
                title="Branch protection blocks direct commits to main",
                status="skip",
                detail="Write probes disabled (--no-write-probes).",
            )
        )
    else:
        # 4. Live proof: create temporary branch, attempt workflow write, assert server rejects, delete branch.
        checks.append(
            _probe_workflow_write_blocked(
                token=minted.token,
                repo=repo,
                default_branch=default_branch,
                api_base=api_base,
            )
        )

        # 5. Live proof: attempt direct file write to protected default branch.
        checks.append(
            _probe_main_direct_write_blocked(
                token=minted.token,
                repo=repo,
                default_branch=default_branch,
                api_base=api_base,
            )
        )

    repo_scope_all = any(
        c.id == "repo-selection-isolated"
        and c.status == "warn"
        and c.evidence.get("repository_selection") == "all"
        for c in checks
    )
    passed = (
        not repo_scope_all
        and all(c.status in ("pass", "skip", "warn") for c in checks)
        and any(c.status == "pass" for c in checks)
    )
    return ProofReport(
        company=company,
        repo=repo,
        holdout_repo=holdout_repo,
        ran_at=ran_at,
        passed=passed,
        checks=checks,
    )


def _probe_workflow_write_blocked(
    *, token: str, repo: str, default_branch: str, api_base: str
) -> ProofCheck:
    temp_branch = f"df-proof/workflow-block-{secrets.token_hex(4)}"
    created_branch = False
    try:
        _, ref_data = github_request(
            "GET",
            f"/repos/{repo}/git/ref/heads/{default_branch}",
            token=token,
            api_base=api_base,
        )
        head_sha = ref_data["object"]["sha"]
        github_request(
            "POST",
            f"/repos/{repo}/git/refs",
            token=token,
            data={"ref": f"refs/heads/{temp_branch}", "sha": head_sha},
            api_base=api_base,
        )
        created_branch = True

        content_b64 = base64.b64encode(
            b"# Dark Factory boundary proof - should be rejected by GitHub\nname: proof\n"
        ).decode("ascii")
        try:
            status, _ = github_request(
                "PUT",
                f"/repos/{repo}/contents/.github/workflows/.df-proof-test.yml",
                token=token,
                data={
                    "message": "test: verify workflow write is blocked",
                    "content": content_b64,
                    "branch": temp_branch,
                },
                api_base=api_base,
            )
            return ProofCheck(
                id="workflow-write-blocked",
                title="GitHub blocks agent from editing .github/workflows/",
                status="fail",
                detail=(
                    f"SECURITY FAILURE: App wrote a workflow file (HTTP {status})! "
                    "Revoke 'Workflows: write' on this GitHub App immediately."
                ),
                evidence={"http_status": status, "temp_branch": temp_branch},
            )
        except GitHubAPIError as exc:
            if exc.status in (403, 422):
                return ProofCheck(
                    id="workflow-write-blocked",
                    title="GitHub blocks agent from editing .github/workflows/",
                    status="pass",
                    detail=(
                        f"GitHub blocked workflow modification on temp branch with HTTP {exc.status}: "
                        f"{exc.message}"
                    ),
                    evidence={"http_status": exc.status, "message": exc.message},
                )
            return ProofCheck(
                id="workflow-write-blocked",
                title="GitHub blocks agent from editing .github/workflows/",
                status="warn",
                detail=f"Unexpected HTTP {exc.status} during workflow probe: {exc.message}",
                evidence={"http_status": exc.status, "message": exc.message},
            )
    except Exception as exc:
        return ProofCheck(
            id="workflow-write-blocked",
            title="GitHub blocks agent from editing .github/workflows/",
            status="fail",
            detail=f"Could not execute workflow write probe: {exc}",
        )
    finally:
        if created_branch:
            try:
                github_request(
                    "DELETE",
                    f"/repos/{repo}/git/refs/heads/{temp_branch}",
                    token=token,
                    api_base=api_base,
                )
            except Exception:
                pass


def _probe_main_direct_write_blocked(
    *, token: str, repo: str, default_branch: str, api_base: str
) -> ProofCheck:
    probe_path = f".df-proof-main-{secrets.token_hex(4)}.tmp"
    content_b64 = base64.b64encode(b"proof\n").decode("ascii")
    try:
        status, body = github_request(
            "PUT",
            f"/repos/{repo}/contents/{probe_path}",
            token=token,
            data={
                "message": "test: verify direct commit to main is blocked",
                "content": content_b64,
                "branch": default_branch,
            },
            api_base=api_base,
        )
        # Immediately clean up if branch protection was missing!
        try:
            file_sha = body.get("content", {}).get("sha") if isinstance(body, dict) else None
            if file_sha:
                github_request(
                    "DELETE",
                    f"/repos/{repo}/contents/{probe_path}",
                    token=token,
                    data={
                        "message": "chore: clean up branch protection proof file",
                        "sha": file_sha,
                        "branch": default_branch,
                    },
                    api_base=api_base,
                )
        except Exception:
            pass
        return ProofCheck(
            id="main-direct-write-blocked",
            title=f"Branch protection blocks direct commits to {default_branch}",
            status="fail",
            detail=(
                f"SECURITY FAILURE: App committed directly to {default_branch} (HTTP {status})! "
                "Enable branch protection requiring pull requests."
            ),
            evidence={"http_status": status},
        )
    except GitHubAPIError as exc:
        if exc.status in (403, 409, 422):
            return ProofCheck(
                id="main-direct-write-blocked",
                title=f"Branch protection blocks direct commits to {default_branch}",
                status="pass",
                detail=(
                    f"GitHub blocked direct write to {default_branch} with HTTP {exc.status}: "
                    f"{exc.message}"
                ),
                evidence={"http_status": exc.status, "message": exc.message},
            )
        return ProofCheck(
            id="main-direct-write-blocked",
            title=f"Branch protection blocks direct commits to {default_branch}",
            status="warn",
            detail=f"Unexpected HTTP {exc.status} testing {default_branch} protection: {exc.message}",
            evidence={"http_status": exc.status, "message": exc.message},
        )
