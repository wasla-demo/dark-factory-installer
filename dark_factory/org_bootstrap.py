"""Zero-headache GitHub Organization bootstrap engine for Dark Factory Wizard v2.

Handles:
1. Rendering parameterized `platform-gates`, holdout, and starter repo files (zero hardcoded org names).
2. Idempotently creating repositories via `POST /orgs/{org}/repos` (or `/user/repos`).
3. Committing multiple files atomically in a single commit via the Git Data API.
4. Hardening and locking `platform-gates`, starter repos, and private `*-holdout` repos.
5. Verifying strict least-privilege scope for the AI Coder App.
"""

from __future__ import annotations

import base64
import time
from pathlib import Path
from typing import Any

from .config import CompanyProfile, OrgBlueprint, StarterRepoSpec
from .github_app import FORBIDDEN_PERMISSIONS, GITHUB_API_BASE, GitHubAPIError, github_request
from .onboard import build_scaffold_files
from .provision import provision_repository

PLATFORM_GATES_TEMPLATE_DIR = Path(__file__).parent / "templates" / "platform_gates"
PLATFORM_GATES_REQUIRED_CHECKS: tuple[str, ...] = (
    "engine tests & pins check",
    "workflows (zizmor, actionlint)",
)
# Pinned non-root Python 3.12 slim base image digest used for python-fastapi-tier1 starter repos.
PINNED_PYTHON_312_SLIM = (
    "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
)
PLACEHOLDER_SHA40 = "0" * 40


def _format_owners(codeowners: list[str], fallback_org: str) -> str:
    cleaned = [
        h.strip() if h.strip().startswith("@") else f"@{h.strip()}"
        for h in codeowners
        if h and h.strip()
    ]
    return " ".join(cleaned) if cleaned else f"@{fallback_org}"


def _render_caller_example(*, full_gate_repo: str, tier: str, ref: str) -> str:
    docker_secrets = (
        "    secrets:\n"
        "      DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}\n"
        "      DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}\n"
        if tier in ("1", "2")
        else ""
    )
    return (
        f"name: dark-factory-security\n\n"
        f"# Tier {tier} caller workflow — pin the exact 40-char commit SHA of {full_gate_repo}.\n"
        f"# Never use floating branch refs or inherit all repository secrets.\n"
        f"on:\n"
        f"  pull_request:\n"
        f"  push:\n"
        f"    branches: [main]\n\n"
        f"permissions:\n"
        f"  contents: read\n"
        f"  security-events: write\n"
        f"  pull-requests: read\n\n"
        f"jobs:\n"
        f"  tier-{tier}:\n"
        f"    uses: {full_gate_repo}/.github/workflows/tier-{tier}.yml@{ref}\n"
        f"    with:\n"
        f"      gates_repo: {full_gate_repo}\n"
        f"      gates_ref: {ref}\n"
        f"{docker_secrets}"
    )


def render_platform_gates_files(
    *,
    org: str,
    repo_name: str,
    codeowners: list[str],
    pinned_sha: str | None = None,
) -> dict[str, str]:
    """Load bundled central engine files and render org-specific CODEOWNERS, README, and examples."""
    if not PLATFORM_GATES_TEMPLATE_DIR.is_dir():
        raise FileNotFoundError(
            f"Bundled platform-gates template directory missing: {PLATFORM_GATES_TEMPLATE_DIR}"
        )
    full_repo = f"{org}/{repo_name}"
    owners_line = _format_owners(codeowners, org)
    ref = pinned_sha if (pinned_sha and len(pinned_sha) == 40) else PLACEHOLDER_SHA40

    files: dict[str, str] = {}
    for path in sorted(PLATFORM_GATES_TEMPLATE_DIR.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(PLATFORM_GATES_TEMPLATE_DIR).as_posix()
        files[rel] = path.read_text(encoding="utf-8")

    files["CODEOWNERS"] = (
        f"# Central Dark Factory gates engine — protected by human Code Owners.\n"
        f"* {owners_line}\n"
    )
    files["README.md"] = (
        f"# {repo_name} (`{full_repo}`)\n\n"
        f"Centralized, SHA-pinned **Dark Factory** reusable security gates (Tier 1, 2, and 3) "
        f"for the `{org}` organization.\n\n"
        f"## Caller Setup\n"
        f"Copy the matching workflow from `examples/caller-tier-<1|2|3>.yml` and replace the "
        f"pinned 40-character commit SHA with the latest commit on `main`.\n\n"
        f"Never use floating branch refs or inherit all repository secrets.\n"
    )
    for tier in ("1", "2", "3"):
        files[f"examples/caller-tier-{tier}.yml"] = _render_caller_example(
            full_gate_repo=full_repo, tier=tier, ref=ref
        )
    return files


def render_holdout_starter_files(
    *,
    org: str,
    app_name: str,
    codeowners: list[str],
) -> dict[str, str]:
    """Render minimal private holdout acceptance repository starter files."""
    owners_line = _format_owners(codeowners, org)
    return {
        "CODEOWNERS": f"* {owners_line}\n",
        "README.md": (
            f"# {app_name}-holdout\n\n"
            f"Private black-box acceptance test suite for `{org}/{app_name}`.\n\n"
            f"- **GitHub Actions:** intentionally disabled.\n"
            f"- **AI Coder App:** NEVER install on this repository.\n"
            f"- **CI access:** read-only Fine-Grained PAT stored as `HOLDOUT_TOKEN` in `{org}/{app_name}`.\n"
        ),
        "requirements.txt": "pytest>=8.0.0\n",
        "tests/test_smoke_holdout.py": (
            '"""Black-box smoke acceptance test executed against the built container."""\n\n'
            "import json\n"
            "import os\n"
            "import urllib.request\n\n\n"
            "def test_health_endpoint_ok() -> None:\n"
            '    base = os.environ.get("BASE_URL", "http://127.0.0.1:8000").rstrip("/")\n'
            '    with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:\n'
            "        assert resp.status == 200\n"
            '        payload = json.loads(resp.read().decode("utf-8"))\n'
            '        assert payload.get("status") == "ok"\n'
        ),
    }


def render_starter_app_files(
    *,
    org: str,
    spec: StarterRepoSpec,
    codeowners: list[str],
    central_gate_repo: str,
    central_gate_ref: str,
) -> dict[str, str]:
    """Render Dark Factory control-plane scaffold plus optional starter template files."""
    full_repo = f"{org}/{spec.name}"
    holdout_repo = f"{org}/{spec.name}-holdout" if spec.create_holdout else None
    files = build_scaffold_files(
        repo=full_repo,
        tier=spec.tier,
        codeowners=codeowners,
        central_gate_repo=central_gate_repo,
        central_gate_ref=central_gate_ref,
        holdout_repo=holdout_repo,
        include_lockdown_script=False,
    )
    files.setdefault(
        ".gitignore",
        ".venv/\n__pycache__/\n*.pyc\n.pytest_cache/\n.env\n*.pem\n",
    )

    if spec.template == "static-site-tier3":
        files.setdefault(
            "index.html",
            (
                "<!DOCTYPE html>\n"
                '<html lang="en">\n'
                f"<head><meta charset=\"UTF-8\"><title>{spec.name}</title></head>\n"
                f"<body><h1>{spec.name}</h1><p>Protected by Dark Factory ({central_gate_repo}).</p></body>\n"
                "</html>\n"
            ),
        )
        files.setdefault(
            "README.md",
            f"# {spec.name}\n\nStatic site protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n",
        )
    elif spec.template == "python-fastapi-tier1":
        files["app/__init__.py"] = ""
        files["app/main.py"] = (
            '"""Minimal FastAPI starter service protected by Dark Factory."""\n\n'
            "from fastapi import FastAPI\n\n"
            f'app = FastAPI(title="{spec.name}")\n\n\n'
            '@app.get("/health")\n'
            "def health() -> dict[str, str]:\n"
            '    return {"status": "ok"}\n'
        )
        files["requirements.txt"] = "fastapi>=0.115.0\nuvicorn>=0.32.0\n"
        files["Dockerfile"] = (
            f"FROM {PINNED_PYTHON_312_SLIM}\n\n"
            "ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1\n"
            "WORKDIR /srv\n"
            "COPY requirements.txt ./\n"
            "RUN pip install --no-cache-dir -r requirements.txt\n"
            "COPY app ./app\n"
            "RUN groupadd --gid 10001 app \\\n"
            "    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \\\n"
            "    && chown -R app:app /srv\n"
            "USER app\n"
            "EXPOSE 8000\n"
            'CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]\n'
        )
        files["tests/test_health.py"] = (
            "from app.main import health\n\n\n"
            "def test_health_returns_ok() -> None:\n"
            '    assert health() == {"status": "ok"}\n'
        )
        files["README.md"] = (
            f"# {spec.name}\n\n"
            f"FastAPI starter service protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n"
        )
    else:
        files.setdefault(
            "README.md",
            f"# {spec.name}\n\nHardened repository protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n",
        )
    return files


def create_org_repository(
    *,
    org: str,
    name: str,
    account_type: str,
    private: bool,
    description: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> tuple[dict[str, Any], bool]:
    """Idempotently create a GitHub repository in an organization or personal account."""
    endpoint = f"/orgs/{org}/repos" if account_type == "organization" else "/user/repos"
    payload = {
        "name": name,
        "private": bool(private),
        "auto_init": True,
        "description": description or f"Managed by Dark Factory ({org})",
        "delete_branch_on_merge": True,
    }
    try:
        _, created = github_request(
            "POST", endpoint, token=token, data=payload, api_base=api_base
        )
        return (created if isinstance(created, dict) else {}), True
    except GitHubAPIError as exc:
        if exc.status == 422:
            _, existing = github_request(
                "GET", f"/repos/{org}/{name}", token=token, api_base=api_base
            )
            return (existing if isinstance(existing, dict) else {}), False
        raise


def commit_files_atomic(
    *,
    repo: str,
    branch: str,
    files: dict[str, str],
    message: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
    skip_if_present: bool = True,
) -> tuple[str, bool]:
    """Commit multiple files atomically via the Git Data API (single commit on branch)."""
    if not files:
        raise ValueError("files must not be empty.")

    # Brief retry right after auto_init repo creation for GitHub ref propagation.
    ref_data: Any = None
    for attempt in range(4):
        try:
            _, ref_data = github_request(
                "GET",
                f"/repos/{repo}/git/ref/heads/{branch}",
                token=token,
                api_base=api_base,
            )
            break
        except GitHubAPIError as exc:
            if exc.status in (404, 409) and attempt < 3:
                time.sleep(1.0)
                continue
            raise

    head_sha = (ref_data.get("object") or {}).get("sha", "") if isinstance(ref_data, dict) else ""
    if not head_sha:
        raise RuntimeError(f"Could not determine HEAD commit for {repo}@{branch}")

    _, commit_data = github_request(
        "GET", f"/repos/{repo}/git/commits/{head_sha}", token=token, api_base=api_base
    )
    base_tree_sha = (
        (commit_data.get("tree") or {}).get("sha", "") if isinstance(commit_data, dict) else ""
    )

    if skip_if_present and base_tree_sha:
        try:
            _, existing_tree = github_request(
                "GET",
                f"/repos/{repo}/git/trees/{base_tree_sha}?recursive=1",
                token=token,
                api_base=api_base,
            )
            present_paths = {
                item.get("path")
                for item in (existing_tree.get("tree") or [])
                if isinstance(item, dict) and item.get("type") == "blob"
            }
            if all(p in present_paths for p in files):
                return head_sha, False
        except GitHubAPIError:
            pass

    tree_items: list[dict[str, str]] = []
    for rel_path, content in sorted(files.items()):
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        _, blob = github_request(
            "POST",
            f"/repos/{repo}/git/blobs",
            token=token,
            data={"content": encoded, "encoding": "base64"},
            api_base=api_base,
        )
        blob_sha = blob.get("sha", "") if isinstance(blob, dict) else ""
        mode = "100755" if rel_path.endswith(".sh") else "100644"
        tree_items.append(
            {"path": rel_path, "mode": mode, "type": "blob", "sha": blob_sha}
        )

    tree_body: dict[str, Any] = {"tree": tree_items}
    if base_tree_sha:
        tree_body["base_tree"] = base_tree_sha
    _, new_tree = github_request(
        "POST",
        f"/repos/{repo}/git/trees",
        token=token,
        data=tree_body,
        api_base=api_base,
    )
    new_tree_sha = new_tree.get("sha", "") if isinstance(new_tree, dict) else ""

    _, new_commit = github_request(
        "POST",
        f"/repos/{repo}/git/commits",
        token=token,
        data={"message": message, "tree": new_tree_sha, "parents": [head_sha]},
        api_base=api_base,
    )
    new_commit_sha = new_commit.get("sha", "") if isinstance(new_commit, dict) else ""

    github_request(
        "PATCH",
        f"/repos/{repo}/git/refs/heads/{branch}",
        token=token,
        data={"sha": new_commit_sha, "force": False},
        api_base=api_base,
    )
    return new_commit_sha, True


def bootstrap_platform_gates(
    *,
    blueprint: OrgBlueprint,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Create, atomically seed, harden, and lock the central platform-gates repository."""
    full_repo = f"{blueprint.org_name}/{blueprint.central_gate_repo_name}"
    repo_data, created = create_org_repository(
        org=blueprint.org_name,
        name=blueprint.central_gate_repo_name,
        account_type=blueprint.account_type,
        private=(blueprint.central_gate_visibility == "private"),
        description="Central Dark Factory reusable security gates (Tier 1/2/3)",
        token=token,
        api_base=api_base,
    )
    branch = str(repo_data.get("default_branch") or blueprint.default_branch or "main")
    files = render_platform_gates_files(
        org=blueprint.org_name,
        repo_name=blueprint.central_gate_repo_name,
        codeowners=blueprint.codeowners,
    )
    commit_sha, committed = commit_files_atomic(
        repo=full_repo,
        branch=branch,
        files=files,
        message="chore(dark-factory): bootstrap central platform-gates engine",
        token=token,
        api_base=api_base,
    )
    prov = provision_repository(
        repo=full_repo,
        token=token,
        tier="3",
        codeowners=blueprint.codeowners,
        branch=branch,
        required_checks=list(PLATFORM_GATES_REQUIRED_CHECKS),
        required_approvals=blueprint.required_approvals,
        github_plan=blueprint.github_plan,
        scaffold_mode="skip",
        api_base=api_base,
    )
    access_level_warning: str | None = None
    if blueprint.account_type == "organization" and blueprint.central_gate_visibility == "private":
        try:
            github_request(
                "PUT",
                f"/repos/{full_repo}/actions/permissions/access",
                token=token,
                data={"access_level": "organization"},
                api_base=api_base,
            )
        except GitHubAPIError as exc:
            access_level_warning = (
                f"Could not set Actions access_level=organization on {full_repo}: HTTP {exc.status} ({exc.message})"
            )
    return {
        "repo": full_repo,
        "branch": branch,
        "created": created,
        "committed": committed,
        "commit_sha": commit_sha,
        "access_level_warning": access_level_warning,
        "passed": bool(prov.passed),
        "provision": prov.to_dict(),
    }


def bootstrap_holdout_repo(
    *,
    org: str,
    app_name: str,
    blueprint: OrgBlueprint,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Create and harden a private `<app>-holdout` acceptance test repository."""
    holdout_name = f"{app_name}-holdout"
    full_repo = f"{org}/{holdout_name}"
    repo_data, created = create_org_repository(
        org=org,
        name=holdout_name,
        account_type=blueprint.account_type,
        private=True,
        description=f"Private holdout acceptance tests for {org}/{app_name} (AI agents blocked)",
        token=token,
        api_base=api_base,
    )
    branch = str(repo_data.get("default_branch") or blueprint.default_branch or "main")
    files = render_holdout_starter_files(
        org=org, app_name=app_name, codeowners=blueprint.codeowners
    )
    commit_sha, committed = commit_files_atomic(
        repo=full_repo,
        branch=branch,
        files=files,
        message=f"chore(dark-factory): bootstrap private holdout suite for {app_name}",
        token=token,
        api_base=api_base,
    )
    actions_disabled = False
    dependabot_enabled = False
    warnings: list[str] = []
    try:
        github_request(
            "PUT",
            f"/repos/{full_repo}/actions/permissions",
            token=token,
            data={"enabled": False},
            api_base=api_base,
        )
        actions_disabled = True
    except GitHubAPIError as exc:
        warnings.append(f"disable Actions HTTP {exc.status}: {exc.message}")
    try:
        github_request(
            "PUT",
            f"/repos/{full_repo}/vulnerability-alerts",
            token=token,
            api_base=api_base,
        )
        dependabot_enabled = True
    except GitHubAPIError as exc:
        warnings.append(f"enable Dependabot HTTP {exc.status}: {exc.message}")

    return {
        "repo": full_repo,
        "branch": branch,
        "private": True,
        "created": created,
        "committed": committed,
        "commit_sha": commit_sha,
        "actions_disabled": actions_disabled,
        "dependabot_enabled": dependabot_enabled,
        "warnings": warnings,
        "passed": True,
    }


def bootstrap_starter_repo(
    *,
    spec: StarterRepoSpec,
    blueprint: OrgBlueprint,
    central_gate_ref: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Create, seed, optionally pair with private holdout, harden, and lock a starter repo."""
    org = blueprint.org_name
    full_repo = f"{org}/{spec.name}"
    central_full = f"{org}/{blueprint.central_gate_repo_name}"

    holdout_result: dict[str, Any] | None = None
    holdout_full: str | None = None
    if spec.create_holdout:
        holdout_result = bootstrap_holdout_repo(
            org=org, app_name=spec.name, blueprint=blueprint, token=token, api_base=api_base
        )
        holdout_full = holdout_result["repo"]

    repo_data, created = create_org_repository(
        org=org,
        name=spec.name,
        account_type=blueprint.account_type,
        private=(spec.visibility == "private"),
        description=spec.description or f"Dark Factory Tier {spec.tier} repository",
        token=token,
        api_base=api_base,
    )
    branch = str(repo_data.get("default_branch") or blueprint.default_branch or "main")
    files = render_starter_app_files(
        org=org,
        spec=spec,
        codeowners=blueprint.codeowners,
        central_gate_repo=central_full,
        central_gate_ref=central_gate_ref,
    )
    commit_sha, committed = commit_files_atomic(
        repo=full_repo,
        branch=branch,
        files=files,
        message=f"chore(dark-factory): bootstrap Tier {spec.tier} starter repository",
        token=token,
        api_base=api_base,
    )
    prov = provision_repository(
        repo=full_repo,
        token=token,
        tier=spec.tier,
        codeowners=blueprint.codeowners,
        central_gate_repo=central_full,
        central_gate_ref=central_gate_ref,
        branch=branch,
        holdout_repo=holdout_full,
        required_approvals=blueprint.required_approvals,
        github_plan=blueprint.github_plan,
        scaffold_mode="skip",
        api_base=api_base,
    )
    return {
        "repo": full_repo,
        "tier": spec.tier,
        "visibility": spec.visibility,
        "branch": branch,
        "created": created,
        "committed": committed,
        "commit_sha": commit_sha,
        "holdout": holdout_result,
        "passed": bool(prov.passed),
        "provision": prov.to_dict(),
    }


def bootstrap_organization(
    *,
    blueprint: OrgBlueprint,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Bootstrap central platform-gates + all starter repos + private holdout repos."""
    warnings = blueprint.validate()
    steps: list[dict[str, Any]] = []

    gate_res = bootstrap_platform_gates(blueprint=blueprint, token=token, api_base=api_base)
    central_gate_ref = gate_res["commit_sha"]
    steps.append(
        {
            "id": f"gates:{gate_res['repo']}",
            "title": f"Bootstrap central {gate_res['repo']}",
            "status": "pass" if gate_res["passed"] else "fail",
            "detail": (
                f"{'Created' if gate_res['created'] else 'Reused'} {gate_res['repo']} @ {central_gate_ref[:12]} "
                f"({'committed files' if gate_res['committed'] else 'already initialized'})."
            ),
        }
    )

    repo_results: list[dict[str, Any]] = []
    holdout_results: list[dict[str, Any]] = []
    for spec in blueprint.starter_repos:
        res = bootstrap_starter_repo(
            spec=spec,
            blueprint=blueprint,
            central_gate_ref=central_gate_ref,
            token=token,
            api_base=api_base,
        )
        repo_results.append(res)
        if res.get("holdout"):
            holdout_results.append(res["holdout"])
        steps.append(
            {
                "id": f"repo:{res['repo']}",
                "title": f"Bootstrap {res['repo']} (Tier {spec.tier}, {spec.visibility})",
                "status": "pass" if res["passed"] else "fail",
                "detail": (
                    f"{'Created' if res['created'] else 'Reused'} {res['repo']} @ {res['commit_sha'][:12]}"
                    + (f" + private {res['holdout']['repo']}" if res.get("holdout") else "")
                    + "."
                ),
            }
        )

    passed = bool(gate_res["passed"] and all(r["passed"] for r in repo_results))
    return {
        "passed": passed,
        "org": blueprint.org_name,
        "central_gate_repo": gate_res["repo"],
        "central_gate_ref": central_gate_ref,
        "platform_gates": gate_res,
        "repos": repo_results,
        "holdouts": holdout_results,
        "warnings": warnings,
        "steps": steps,
    }


def verify_coder_scope(
    *,
    profile: CompanyProfile,
    blueprint: OrgBlueprint | None,
    repository_selection: str | None,
) -> dict[str, Any]:
    """Fail-closed scope verification for the AI Coding Agent GitHub App."""
    issues: list[str] = []
    warnings: list[str] = []
    selected = sorted(profile.repositories or [])
    perms = profile.permissions or {}

    if repository_selection == "all":
        issues.append(
            "AI Coder App is installed on ALL repositories! Change it to 'Only select repositories' "
            "and exclude platform-gates and every *-holdout repo."
        )

    gate_full = (
        f"{blueprint.org_name}/{blueprint.central_gate_repo_name}".lower()
        if blueprint
        else (profile.central_gate_repo or "").lower()
    )
    for r in selected:
        rl = r.lower()
        if gate_full and rl == gate_full:
            issues.append(f"AI Coder App must NOT have access to central gates repo '{r}'.")
        if rl.endswith("-holdout") or rl.endswith("_holdout"):
            issues.append(f"AI Coder App must NOT have access to private holdout repo '{r}'.")

    forbidden_detected = sorted(k for k in FORBIDDEN_PERMISSIONS if k in perms)
    if forbidden_detected:
        issues.append(
            f"Forbidden permission(s) detected on AI Coder App: {', '.join(forbidden_detected)}"
        )

    if blueprint and blueprint.starter_repos:
        selected_lower = {r.lower() for r in selected}
        missing = [
            f"{blueprint.org_name}/{s.name}"
            for s in blueprint.starter_repos
            if f"{blueprint.org_name}/{s.name}".lower() not in selected_lower
        ]
        if missing:
            warnings.append(
                f"Starter repo(s) not yet granted to AI Coder App: {', '.join(missing)}"
            )

    if not selected:
        warnings.append("AI Coder App currently has 0 selected repositories.")

    return {
        "passed": len(issues) == 0,
        "issues": issues,
        "warnings": warnings,
        "repository_selection": repository_selection,
        "selected_repos": selected,
        "forbidden_detected": forbidden_detected,
    }
