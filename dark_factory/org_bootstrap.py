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
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .config import DEPLOY_PROVIDER_CATALOG, CompanyProfile, OrgBlueprint, StarterRepoSpec
from .github_app import FORBIDDEN_PERMISSIONS, GITHUB_API_BASE, GitHubAPIError, github_request
from .onboard import build_scaffold_files, required_checks_for_tier
from .projects import audit_org_security_posture, bootstrap_org_project_v2, sync_repo_milestones
from .provision import provision_repository
from .showcase import render_showcase_walkthrough, seed_showcase_repository

PLATFORM_GATES_TEMPLATE_DIR = Path(__file__).parent / "templates" / "platform_gates"
PLATFORM_GATES_REQUIRED_CHECKS: tuple[str, ...] = (
    "engine tests & pins check",
    "workflows (zizmor, actionlint)",
)
PR_GOVERNANCE_REQUIRED_CHECK = "pr-governance / pr-governance (ai & commit policy)"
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
        f"  actions: read\n"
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
    for rel_key in list(files.keys()):
        if rel_key.startswith("examples/") and rel_key.endswith(".yml"):
            ex_txt = files[rel_key].replace("ORG_NAME/platform-gates", full_repo)
            ex_txt = ex_txt.replace("ORG_NAME", org)
            ex_txt = re.sub(r"@[0-9a-f]{40}", f"@{ref}", ex_txt)
            ex_txt = re.sub(r"(gates_ref:\s*)[0-9a-f]{40}", rf"\g<1>{ref}", ex_txt)
            files[rel_key] = ex_txt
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
            f"Private **language-agnostic** black-box acceptance test suite for `{org}/{app_name}`.\n\n"
            f"Works identically against **Rust, NestJS, Next.js, Node.js, Python, Go**, or any containerized HTTP service.\n\n"
            f"- **GitHub Actions:** intentionally disabled.\n"
            f"- **AI Coder App:** NEVER install on this repository.\n"
            f"- **CI access:** read-only Fine-Grained PAT stored as `HOLDOUT_TOKEN` in `{org}/{app_name}`.\n"
            f"- **Runners supported:** `run-holdout.sh` (executable), `package.json` (`npm test`), or `tests/` (`pytest`).\n"
        ),
        "requirements.txt": "pytest>=8.0.0\n",
        "tests/test_smoke_holdout.py": (
            '"""Language-agnostic black-box HTTP smoke test executed against the built container."""\n\n'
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


def _render_quality_caller(*, central_gate_repo: str, central_gate_ref: str, stack: str) -> str:
    return (
        "name: quality\n\n"
        f"# Reusable polyglot quality gate pinned to {central_gate_repo}.\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  quality:\n"
        f"    uses: {central_gate_repo}/.github/workflows/quality-gate.yml@{central_gate_ref}\n"
        "    with:\n"
        f"      stack: {stack}\n"
    )


def _render_holdout_caller(
    *,
    central_gate_repo: str,
    central_gate_ref: str,
    holdout_repo: str,
    port: int = 8000,
    health_path: str = "/health",
) -> str:
    return (
        "name: holdout\n\n"
        f"# Black-box private holdout gate pinned to {central_gate_repo}.\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main]\n\n"
        "permissions:\n"
        "  contents: read\n\n"
        "jobs:\n"
        "  holdout:\n"
        f"    uses: {central_gate_repo}/.github/workflows/holdout-gate.yml@{central_gate_ref}\n"
        "    with:\n"
        f"      holdout_repo: {holdout_repo}\n"
        f"      port: \"{int(port)}\"\n"
        f"      health_path: {health_path}\n"
        "    secrets:\n"
        "      HOLDOUT_TOKEN: ${{ secrets.HOLDOUT_TOKEN }}\n"
    )


def _render_deploy_caller(
    *,
    central_gate_repo: str,
    central_gate_ref: str,
    provider: str,
    environment: str = "production",
    endpoint: str | None = None,
    region: str | None = None,
    health_url: str | None = None,
) -> str:
    """Render a SHA-pinned provider-agnostic `.github/workflows/deploy.yml` caller workflow."""
    meta = DEPLOY_PROVIDER_CATALOG.get(provider)
    if not meta or provider == "none":
        return ""
    uses_container = bool(meta.get("uses_container", True))

    perm_lines = ["  contents: read"]
    if uses_container:
        perm_lines.extend(["  packages: write", "  id-token: write", "  attestations: write"])
    elif provider in ("aws", "gcp"):
        perm_lines.append("  id-token: write")

    with_lines = [
        f"      provider: {provider}",
        f"      environment: {environment or 'production'}",
    ]
    if not uses_container:
        with_lines.append("      build_image: false")
    if provider == "ssh-docker":
        host = (endpoint or "").strip()
        with_lines.append(f"      deploy_host: {host}" if host else "      deploy_host: ${{ vars.DEPLOY_HOST }}")
        with_lines.append("      deploy_user: ${{ vars.DEPLOY_USER || 'deploy' }}")
        with_lines.append("      deploy_app_dir: ${{ vars.DEPLOY_APP_DIR || '/srv/app' }}")
    elif provider == "aws":
        with_lines.append(f"      aws_region: {(region or '').strip() or 'us-east-1'}")
        with_lines.append("      aws_ecs_cluster: ${{ vars.AWS_ECS_CLUSTER }}")
        with_lines.append("      aws_ecs_service: ${{ vars.AWS_ECS_SERVICE }}")
    elif provider == "gcp":
        with_lines.append(f"      gcp_region: {(region or '').strip() or 'us-central1'}")
        if endpoint and endpoint.strip():
            with_lines.append(f"      gcp_service_name: {endpoint.strip()}")
        else:
            with_lines.append("      gcp_service_name: ${{ vars.GCP_SERVICE_NAME }}")
    elif provider == "kubernetes":
        with_lines.append(f"      k8s_namespace: {(region or '').strip() or 'default'}")
        with_lines.append("      k8s_deployment: ${{ vars.K8S_DEPLOYMENT }}")
        with_lines.append("      k8s_container: ${{ vars.K8S_CONTAINER || 'app' }}")
    elif provider == "cloudflare":
        with_lines.append("      cloudflare_command: npx --yes wrangler deploy")
    if health_url and health_url.strip():
        with_lines.append(f"      health_url: {health_url.strip()}")

    secret_names = [s["name"] for s in meta.get("secrets") or []]
    secret_names.append("ALERT_WEBHOOK_URL")
    secret_lines = [f"      {name}: ${{{{ secrets.{name} }}}}" for name in secret_names]

    return (
        "name: deploy\n\n"
        f"# Provider-agnostic post-merge delivery ({provider}) pinned to {central_gate_repo}.\n"
        "# Passes only provider-specific secrets explicitly (never inherits all secrets).\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  workflow_dispatch:\n\n"
        "permissions:\n"
        + "\n".join(perm_lines)
        + "\n\njobs:\n"
        "  deploy:\n"
        f"    uses: {central_gate_repo}/.github/workflows/deploy-gate.yml@{central_gate_ref}\n"
        "    with:\n"
        + "\n".join(with_lines)
        + "\n    secrets:\n"
        + "\n".join(secret_lines)
        + "\n"
    )


def _render_pr_governance_caller(
    *,
    central_gate_repo: str,
    central_gate_ref: str,
    max_lines: int = 800,
    max_files: int = 25,
    central_gate_private: bool = False,
) -> str:
    secrets_block = (
        "    secrets:\n"
        "      GATES_READ_TOKEN: ${{ secrets.GATES_READ_TOKEN }}\n"
        if central_gate_private
        else ""
    )
    return (
        "name: pr-governance\n\n"
        f"# AI PR & Commit Governance gate pinned to {central_gate_repo}.\n"
        "on:\n"
        "  pull_request:\n"
        "    types: [opened, edited, synchronize, reopened, labeled, unlabeled]\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  pull-requests: write\n"
        "  issues: write\n\n"
        "jobs:\n"
        "  pr-governance:\n"
        f"    uses: {central_gate_repo}/.github/workflows/pr-governance-gate.yml@{central_gate_ref}\n"
        "    with:\n"
        f"      gates_repo: {central_gate_repo}\n"
        f"      gates_ref: {central_gate_ref}\n"
        "      require_issue: true\n"
        f"      max_lines: {int(max_lines)}\n"
        f"      max_files: {int(max_files)}\n"
        "      block_suppressions: true\n"
        + secrets_block
    )


def _render_project_sync_caller(
    *,
    central_gate_repo: str,
    central_gate_ref: str,
    project_url: str,
) -> str:
    return (
        "name: project-sync\n\n"
        f"# GitHub Projects v2 board automation pinned to {central_gate_repo}.\n"
        "# Gracefully no-ops if PROJECT_TOKEN is not configured yet.\n"
        "on:\n"
        "  issues:\n"
        "    types: [opened, labeled, closed]\n"
        "  pull_request:\n"
        "    types: [opened, reopened, closed]\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  issues: read\n"
        "  pull-requests: read\n\n"
        "jobs:\n"
        "  project-sync:\n"
        f"    uses: {central_gate_repo}/.github/workflows/project-sync.yml@{central_gate_ref}\n"
        "    with:\n"
        f"      project_url: {project_url}\n"
        "    secrets:\n"
        "      PROJECT_TOKEN: ${{ secrets.PROJECT_TOKEN }}\n"
    )


def _render_dependabot_yml(template: str, *, has_dockerfile: bool) -> str:
    tpl = (template or "empty-hardened").strip().lower()
    ecosystems: list[tuple[str, str]] = [("github-actions", "/")]
    if tpl == "rust-axum":
        ecosystems.append(("cargo", "/"))
    elif tpl in ("nestjs-api", "nextjs-app", "node-ts"):
        ecosystems.append(("npm", "/"))
    elif tpl in ("python-fastapi", "python-fastapi-tier1"):
        ecosystems.append(("pip", "/"))
    if has_dockerfile:
        ecosystems.append(("docker", "/"))

    lines = ["version: 2", "updates:"]
    for eco, directory in ecosystems:
        lines.extend(
            [
                f'  - package-ecosystem: "{eco}"',
                f'    directory: "{directory}"',
                "    schedule:",
                '      interval: "weekly"',
                "    open-pull-requests-limit: 5",
                "    labels:",
                '      - "area/deps"',
                '      - "type/chore"',
            ]
        )
    return "\n".join(lines) + "\n"


def render_org_dot_github_files(*, org: str, codeowners: list[str]) -> dict[str, str]:
    """Render org-wide `<org>/.github` community health & project management templates."""
    owners_line = _format_owners(codeowners, org)
    return {
        "CODEOWNERS": (
            "# Org-wide templates & policies — protected by human Code Owners.\n"
            f"* {owners_line}\n"
        ),
        "SECURITY.md": (
            f"# Security Policy — {org}\n\n"
            "Please report security vulnerabilities privately to the repository owners "
            "instead of opening a public issue.\n\n"
            "- Use GitHub Private Vulnerability Reporting on the affected repository when available.\n"
            "- Do not attach live secrets, tokens, or customer data to public issues or PRs.\n"
        ),
        "CONTRIBUTING.md": (
            f"# Contributing to {org}\n\n"
            "Every repository in this organization follows **Dark Factory** engineering standards:\n\n"
            "1. Start from a GitHub Issue (AI agents may only pick up issues labeled `ai/ready`).\n"
            "2. Branch from `main` using `feat/`, `fix/`, `ai/`, `chore/`, `docs/`, or `refactor/`.\n"
            "3. Use **Conventional PR Titles** (`type(scope): description`) and link `Closes #<issue>`.\n"
            "4. Keep PRs focused (<= 800 lines / <= 25 files) and never silence security checks or skip tests.\n"
            "5. All changes merge via **squash merge** after automated gates and human Code Owner approval.\n"
        ),
        "profile/README.md": (
            f"# {org}\n\n"
            "Protected by **Dark Factory** — deterministic security gates, least-privilege AI GitHub Apps, "
            "standardized Issue/PR templates, and human-approved merges.\n"
        ),
        ".github/release.yml": (
            "changelog:\n"
            "  categories:\n"
            '    - title: "Security & Hardening"\n'
            "      labels: [type/security, area/security]\n"
            '    - title: "Features"\n'
            "      labels: [type/feature]\n"
            '    - title: "Bug Fixes & Hotfixes"\n'
            "      labels: [type/bug, type/hotfix]\n"
            '    - title: "Dependencies"\n'
            "      labels: [area/deps]\n"
            '    - title: "Maintenance & Refactors"\n'
            "      labels: [type/chore, type/refactor, type/infra, type/docs]\n"
        ),
        ".github/PULL_REQUEST_TEMPLATE.md": (
            "## Summary\n"
            "<!-- Describe what changed and why. -->\n\n"
            "## Linked Issue\n"
            "Closes #\n\n"
            "## Author Type\n"
            "- [ ] Human\n"
            "- [ ] AI Agent (branch from `ai/ready` issue)\n\n"
            "## Verification Evidence\n"
            "<!-- Paste test results, commands run, or screenshots. -->\n\n"
            "## Security & Safety Checklist\n"
            "- [ ] No secrets, tokens, or `.env` values added\n"
            "- [ ] No silent suppressions (`nosemgrep`, `@ts-ignore`, `# noqa`, etc.) or deleted/skipped tests\n"
            "- [ ] Database migrations / breaking changes noted with rollback plan (if applicable)\n"
        ),
        ".github/ISSUE_TEMPLATE/config.yml": (
            "blank_issues_enabled: false\n"
        ),
        ".github/ISSUE_TEMPLATE/ai-task.yml": (
            "name: AI Engineering Task\n"
            "description: Structured specification safe for AI agent pickup once labeled ai/ready\n"
            'title: "[AI Task] "\n'
            "labels: [type/feature, status/triage]\n"
            "body:\n"
            "  - type: textarea\n"
            "    id: goal\n"
            "    attributes:\n"
            "      label: Goal & Context\n"
            "      description: Clear problem statement and expected outcome.\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: scope\n"
            "    attributes:\n"
            "      label: Allowed & Forbidden Paths\n"
            "      placeholder: |\n"
            "        Allowed: src/feature/, tests/test_feature.py\n"
            "        Forbidden: .github/workflows/, .gates/, CODEOWNERS\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: acceptance\n"
            "    attributes:\n"
            "      label: Acceptance Criteria & Verification\n"
            "      placeholder: |\n"
            "        - [ ] Unit tests cover happy path and edge cases\n"
            "        - [ ] No new lint/security suppressions\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: dropdown\n"
            "    id: priority\n"
            "    attributes:\n"
            "      label: Priority\n"
            "      options:\n"
            "        - priority/P2-medium\n"
            "        - priority/P1-high\n"
            "        - priority/P0-critical\n"
            "        - priority/P3-low\n"
        ),
        ".github/ISSUE_TEMPLATE/bug-report.yml": (
            "name: Bug Report\n"
            "description: Report a defect or unexpected behavior\n"
            'title: "[Bug] "\n'
            "labels: [type/bug, status/triage]\n"
            "body:\n"
            "  - type: textarea\n"
            "    id: summary\n"
            "    attributes:\n"
            "      label: What happened?\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: repro\n"
            "    attributes:\n"
            "      label: Steps to Reproduce\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: expected\n"
            "    attributes:\n"
            "      label: Expected Behavior\n"
            "    validations:\n"
            "      required: true\n"
        ),
        ".github/ISSUE_TEMPLATE/feature-request.yml": (
            "name: Feature Request\n"
            "description: Propose a new capability or enhancement\n"
            'title: "[Feature] "\n'
            "labels: [type/feature, status/triage]\n"
            "body:\n"
            "  - type: textarea\n"
            "    id: problem\n"
            "    attributes:\n"
            "      label: Problem Statement\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: proposal\n"
            "    attributes:\n"
            "      label: Proposed Solution\n"
            "    validations:\n"
            "      required: true\n"
        ),
        ".github/ISSUE_TEMPLATE/security-incident.yml": (
            "name: Security / Hardening Task\n"
            "description: Track a non-sensitive security hardening task (never paste live secrets)\n"
            'title: "[Security] "\n'
            "labels: [type/security, area/security, priority/P1-high]\n"
            "body:\n"
            "  - type: textarea\n"
            "    id: risk\n"
            "    attributes:\n"
            "      label: Risk Description (No Secrets!)\n"
            "    validations:\n"
            "      required: true\n"
            "  - type: textarea\n"
            "    id: remediation\n"
            "    attributes:\n"
            "      label: Proposed Remediation & Verification\n"
            "    validations:\n"
            "      required: true\n"
        ),
    }


def render_starter_app_files(
    *,
    org: str,
    spec: StarterRepoSpec,
    codeowners: list[str],
    central_gate_repo: str,
    central_gate_ref: str,
    central_gate_private: bool = False,
    deploy_provider: str = "none",
    deploy_environment: str = "production",
    deploy_endpoint: str | None = None,
    deploy_region: str | None = None,
    deploy_health_url: str | None = None,
    enable_pr_governance: bool = True,
    max_pr_lines: int = 800,
    max_pr_files: int = 25,
    project_url: str | None = None,
) -> dict[str, str]:
    """Render Dark Factory control-plane scaffold plus polyglot starter template files."""
    full_repo = f"{org}/{spec.name}"
    holdout_repo = f"{org}/{spec.name}-holdout" if spec.create_holdout else None
    files = build_scaffold_files(
        repo=full_repo,
        tier=spec.tier,
        codeowners=codeowners,
        central_gate_repo=central_gate_repo,
        central_gate_ref=central_gate_ref,
        central_gate_private=central_gate_private,
        holdout_repo=holdout_repo,
        include_lockdown_script=False,
    )
    tpl = spec.template
    if tpl == "static-site-tier3":
        tpl = "static-site"
    elif tpl == "python-fastapi-tier1":
        tpl = "python-fastapi"

    files.setdefault(".gitignore", ".env\n*.pem\n.DS_Store\n")

    if tpl == "static-site":
        files.setdefault(
            "index.html",
            (
                "<!DOCTYPE html>\n"
                '<html lang="en">\n'
                f'<head><meta charset="UTF-8"><title>{spec.name}</title></head>\n'
                f"<body><h1>{spec.name}</h1><p>Protected by Dark Factory ({central_gate_repo}).</p></body>\n"
                "</html>\n"
            ),
        )
        files.setdefault(
            "README.md",
            f"# {spec.name}\n\nStatic site protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n",
        )
    elif tpl == "rust-axum":
        files[".gitignore"] = "target/\n.env\n*.pem\n"
        files["Cargo.toml"] = (
            "[package]\n"
            f'name = "{spec.name.lower().replace(".", "-")}"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n'
        )
        files["src/main.rs"] = (
            "use std::io::{Read, Write};\n"
            "use std::net::TcpListener;\n\n"
            'pub fn health_json() -> &\'static str {\n    "{\\"status\\":\\"ok\\"}"\n}\n\n'
            "fn main() {\n"
            '    let port = std::env::var("PORT").unwrap_or_else(|_| "8000".to_string());\n'
            '    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind failed");\n'
            "    for mut stream in listener.incoming().flatten() {\n"
            "        let mut buf = [0u8; 512];\n"
            "        let _ = stream.read(&mut buf);\n"
            "        let body = health_json();\n"
            "        let resp = format!(\n"
            '            "HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nContent-Length: {}\\r\\n\\r\\n{}",\n'
            "            body.len(),\n"
            "            body\n"
            "        );\n"
            "        let _ = stream.write_all(resp.as_bytes());\n"
            "    }\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n"
            "    #[test]\n"
            "    fn health_is_ok() {\n"
            '        assert!(health_json().contains("ok"));\n'
            "    }\n"
            "}\n"
        )
        files["Dockerfile"] = (
            "FROM rust:1.83-slim AS builder\n"
            "WORKDIR /app\n"
            "COPY Cargo.toml ./\n"
            "COPY src ./src\n"
            "RUN cargo build --release\n\n"
            "FROM debian:bookworm-slim\n"
            "RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app\n"
            f"COPY --from=builder /app/target/release/{spec.name.lower().replace('.', '-')} /usr/local/bin/service\n"
            "USER app\n"
            "EXPOSE 8000\n"
            'CMD ["/usr/local/bin/service"]\n'
        )
        files[".github/workflows/ci.yml"] = _render_quality_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            stack="rust",
        )
        files["README.md"] = (
            f"# {spec.name}\n\nRust service protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n"
        )
    elif tpl in ("nestjs-api", "node-ts"):
        label = "NestJS / TypeScript API" if tpl == "nestjs-api" else "Node.js / TypeScript Service"
        files[".gitignore"] = "node_modules/\ndist/\n.env\n*.pem\n"
        files["package.json"] = (
            "{\n"
            f'  "name": "{spec.name.lower()}",\n'
            '  "version": "0.1.0",\n'
            '  "private": true,\n'
            '  "type": "module",\n'
            '  "scripts": {\n'
            '    "test": "node --test test/health.test.mjs",\n'
            '    "build": "node --check src/main.mjs"\n'
            "  }\n"
            "}\n"
        )
        files["src/main.mjs"] = (
            'import http from "node:http";\n\n'
            'export const healthPayload = () => ({ status: "ok" });\n\n'
            "if (import.meta.url === `file://${process.argv[1]}`) {\n"
            "  const port = Number(process.env.PORT || 8000);\n"
            "  http.createServer((req, res) => {\n"
            '    res.writeHead(200, { "Content-Type": "application/json" });\n'
            "    res.end(JSON.stringify(healthPayload()));\n"
            "  }).listen(port, '0.0.0.0');\n"
            "}\n"
        )
        files["test/health.test.mjs"] = (
            'import assert from "node:assert/strict";\n'
            'import test from "node:test";\n'
            'import { healthPayload } from "../src/main.mjs";\n\n'
            'test("health returns ok", () => {\n'
            '  assert.deepEqual(healthPayload(), { status: "ok" });\n'
            "});\n"
        )
        files["Dockerfile"] = (
            "FROM node:22-slim\n"
            "WORKDIR /srv\n"
            "COPY package.json ./\n"
            "COPY src ./src\n"
            "USER node\n"
            "EXPOSE 8000\n"
            'CMD ["node", "src/main.mjs"]\n'
        )
        files[".github/workflows/ci.yml"] = _render_quality_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            stack="node",
        )
        files["README.md"] = (
            f"# {spec.name}\n\n{label} protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n"
        )
    elif tpl == "nextjs-app":
        files[".gitignore"] = "node_modules/\n.next/\n.env\n*.pem\n"
        files["package.json"] = (
            "{\n"
            f'  "name": "{spec.name.lower()}",\n'
            '  "version": "0.1.0",\n'
            '  "private": true,\n'
            '  "scripts": {\n'
            '    "dev": "next dev",\n'
            '    "build": "next build",\n'
            '    "start": "next start",\n'
            '    "test": "node --test test/health.test.mjs"\n'
            "  },\n"
            '  "dependencies": {\n'
            '    "next": "^15.0.0",\n'
            '    "react": "^19.0.0",\n'
            '    "react-dom": "^19.0.0"\n'
            "  }\n"
            "}\n"
        )
        files["next.config.mjs"] = (
            "/** @type {import('next').NextConfig} */\n"
            'const nextConfig = { output: "standalone" };\n'
            "export default nextConfig;\n"
        )
        files["app/api/health/route.js"] = (
            "export async function GET() {\n"
            '  return Response.json({ status: "ok" });\n'
            "}\n"
        )
        files["app/layout.js"] = (
            "export default function RootLayout({ children }) {\n"
            '  return <html lang="en"><body>{children}</body></html>;\n'
            "}\n"
        )
        files["app/page.js"] = (
            "export default function HomePage() {\n"
            f'  return <main><h1>{spec.name}</h1><p>Protected by Dark Factory.</p></main>;\n'
            "}\n"
        )
        files["test/health.test.mjs"] = (
            'import assert from "node:assert/strict";\n'
            'import test from "node:test";\n'
            'test("placeholder nextjs health check", () => { assert.equal(true, true); });\n'
        )
        files["Dockerfile"] = (
            "FROM node:22-slim AS base\n"
            "WORKDIR /app\n"
            "COPY package.json ./\n"
            "RUN npm install --no-audit --no-fund\n"
            "COPY . .\n"
            "RUN npm run build \\\n"
            "    && cp -r .next/static .next/standalone/.next/static \\\n"
            "    && chown -R node:node /app\n"
            "ENV PORT=8000 HOSTNAME=0.0.0.0 NODE_ENV=production\n"
            "USER node\n"
            "EXPOSE 8000\n"
            'CMD ["node", ".next/standalone/server.js"]\n'
        )
        files[".github/workflows/ci.yml"] = _render_quality_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            stack="node",
        )
        files["README.md"] = (
            f"# {spec.name}\n\nNext.js application protected by Dark Factory Tier {spec.tier} (`{central_gate_repo}`).\n"
        )
    elif tpl == "python-fastapi":
        files[".gitignore"] = ".venv/\n__pycache__/\n*.pyc\n.pytest_cache/\n.env\n*.pem\n"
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
            "import unittest\n\n"
            "from app.main import health\n\n\n"
            "class TestHealth(unittest.TestCase):\n"
            "    def test_health_returns_ok(self) -> None:\n"
            '        self.assertEqual(health(), {"status": "ok"})\n'
        )
        files[".github/workflows/ci.yml"] = _render_quality_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            stack="python",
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
    if deploy_provider and deploy_provider != "none":
        deploy_yaml = _render_deploy_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            provider=deploy_provider,
            environment=deploy_environment,
            endpoint=deploy_endpoint,
            region=deploy_region,
            health_url=deploy_health_url,
        )
        if deploy_yaml:
            files[".github/workflows/deploy.yml"] = deploy_yaml

    if enable_pr_governance:
        files[".github/workflows/pr-governance.yml"] = _render_pr_governance_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            max_lines=max_pr_lines,
            max_files=max_pr_files,
            central_gate_private=central_gate_private,
        )

    if project_url and project_url.strip():
        files[".github/workflows/project-sync.yml"] = _render_project_sync_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            project_url=project_url.strip(),
        )

    if holdout_repo and "Dockerfile" in files:
        h_port = 8000
        h_path = "/api/health" if tpl == "nextjs-app" else "/health"
        files[".github/workflows/holdout.yml"] = _render_holdout_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=central_gate_ref,
            holdout_repo=holdout_repo,
            port=h_port,
            health_path=h_path,
        )

    files[".github/dependabot.yml"] = _render_dependabot_yml(
        tpl, has_dockerfile=("Dockerfile" in files)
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
        enforce_admins=blueprint.enforce_admins,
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


def bootstrap_org_dot_github(
    *,
    blueprint: OrgBlueprint,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Create, atomically seed, and harden the org-wide `<org>/.github` community health repo."""
    full_repo = f"{blueprint.org_name}/.github"
    repo_data, created = create_org_repository(
        org=blueprint.org_name,
        name=".github",
        account_type=blueprint.account_type,
        private=False,
        description=f"Org-wide Dark Factory Issue/PR templates, security policy, and profile for {blueprint.org_name}",
        token=token,
        api_base=api_base,
    )
    branch = str(repo_data.get("default_branch") or blueprint.default_branch or "main")
    files = render_org_dot_github_files(org=blueprint.org_name, codeowners=blueprint.codeowners)
    commit_sha, committed = commit_files_atomic(
        repo=full_repo,
        branch=branch,
        files=files,
        message="chore(dark-factory): bootstrap org-wide Issue/PR templates & governance docs",
        token=token,
        api_base=api_base,
    )
    prov = provision_repository(
        repo=full_repo,
        token=token,
        tier="3",
        codeowners=blueprint.codeowners,
        branch=branch,
        required_checks=[],
        required_approvals=blueprint.required_approvals,
        enforce_admins=blueprint.enforce_admins,
        github_plan=blueprint.github_plan,
        scaffold_mode="skip",
        sync_labels=bool(blueprint.enable_enterprise_labels),
        api_base=api_base,
    )
    return {
        "repo": full_repo,
        "branch": branch,
        "created": created,
        "committed": committed,
        "commit_sha": commit_sha,
        "passed": bool(prov.passed),
        "provision": prov.to_dict(),
    }


def bootstrap_starter_repo(
    *,
    spec: StarterRepoSpec,
    blueprint: OrgBlueprint,
    central_gate_ref: str,
    token: str,
    project_url: str | None = None,
    extra_files: dict[str, str] | None = None,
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
    effective_provider = blueprint.effective_deploy_provider(spec)
    files = render_starter_app_files(
        org=org,
        spec=spec,
        codeowners=blueprint.codeowners,
        central_gate_repo=central_full,
        central_gate_ref=central_gate_ref,
        central_gate_private=(blueprint.central_gate_visibility == "private"),
        deploy_provider=effective_provider,
        deploy_environment=blueprint.deploy_environment,
        deploy_endpoint=blueprint.deploy_endpoint,
        deploy_region=blueprint.deploy_region,
        deploy_health_url=blueprint.deploy_health_url,
        enable_pr_governance=bool(blueprint.enable_pr_governance),
        max_pr_lines=int(blueprint.max_pr_lines),
        max_pr_files=int(blueprint.max_pr_files),
        project_url=project_url,
    )
    if extra_files:
        files.update(extra_files)
    commit_sha, committed = commit_files_atomic(
        repo=full_repo,
        branch=branch,
        files=files,
        message=f"chore(dark-factory): bootstrap Tier {spec.tier} starter repository",
        token=token,
        api_base=api_base,
    )
    checks = required_checks_for_tier(spec.tier, central_gate_repo=central_full)
    if blueprint.enable_pr_governance and spec.tier in ("1", "2"):
        checks.append(PR_GOVERNANCE_REQUIRED_CHECK)
    prov = provision_repository(
        repo=full_repo,
        token=token,
        tier=spec.tier,
        codeowners=blueprint.codeowners,
        central_gate_repo=central_full,
        central_gate_ref=central_gate_ref,
        branch=branch,
        holdout_repo=holdout_full,
        required_checks=checks,
        required_approvals=blueprint.required_approvals,
        enforce_admins=blueprint.enforce_admins,
        github_plan=blueprint.github_plan,
        scaffold_mode="skip",
        sync_labels=bool(blueprint.enable_enterprise_labels),
        api_base=api_base,
    )
    milestones_res: dict[str, Any] | None = None
    if blueprint.enable_milestones:
        milestones_res = sync_repo_milestones(repo=full_repo, token=token, api_base=api_base)

    return {
        "repo": full_repo,
        "tier": spec.tier,
        "visibility": spec.visibility,
        "branch": branch,
        "created": created,
        "committed": committed,
        "commit_sha": commit_sha,
        "holdout": holdout_result,
        "milestones": milestones_res,
        "passed": bool(prov.passed),
        "provision": prov.to_dict(),
    }


def bootstrap_organization(
    *,
    blueprint: OrgBlueprint,
    token: str,
    api_base: str = GITHUB_API_BASE,
    progress_cb: Callable[[str, str, int], None] | None = None,
) -> dict[str, Any]:
    """Bootstrap central platform-gates + all starter repos + private holdout repos."""
    def _emit(stage: str, message: str, pct: int) -> None:
        if progress_cb is None:
            return
        try:
            progress_cb(stage, message, max(0, min(100, int(pct))))
        except Exception:
            pass

    _emit("validate", "Validating Organization Blueprint...", 5)
    warnings = blueprint.validate()
    steps: list[dict[str, Any]] = []

    _emit("platform-gates", f"Creating & locking central {blueprint.org_name}/{blueprint.central_gate_repo_name}...", 15)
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

    project_res: dict[str, Any] | None = None
    project_url: str | None = None
    if blueprint.account_type == "organization" and blueprint.enable_project_board:
        _emit("project-v2", f"Setting up GitHub Project v2 board '{blueprint.project_board_title}'...", 30)
        project_res = bootstrap_org_project_v2(
            org=blueprint.org_name,
            title=blueprint.project_board_title or "Engineering & AI Delivery",
            token=token,
            account_type=blueprint.account_type,
            api_base=api_base,
        )
        project_url = project_res.get("project_url")
        steps.append(
            {
                "id": "project-v2",
                "title": f"Bootstrap Org Project v2 board ({blueprint.project_board_title})",
                "status": str(project_res.get("status", "info")),
                "detail": str(project_res.get("detail", "")),
            }
        )

    repo_results: list[dict[str, Any]] = []
    holdout_results: list[dict[str, Any]] = []
    total_starters = len(blueprint.starter_repos)
    for idx, spec in enumerate(blueprint.starter_repos):
        pct = 40 + int((idx / max(total_starters, 1)) * 20)
        _emit("starter-repo", f"Creating & locking {blueprint.org_name}/{spec.name} ({idx + 1}/{total_starters})...", pct)
        res = bootstrap_starter_repo(
            spec=spec,
            blueprint=blueprint,
            central_gate_ref=central_gate_ref,
            token=token,
            project_url=project_url,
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

    showcase_res: dict[str, Any] | None = None
    showcase_seed: dict[str, Any] | None = None
    showcase_spec = blueprint.showcase_spec()
    if showcase_spec is not None:
        _emit("showcase", f"Creating Role-Model Showcase {blueprint.org_name}/{showcase_spec.name} + private holdout...", 65)
        walkthrough_md = render_showcase_walkthrough(
            org=blueprint.org_name,
            repo_name=showcase_spec.name,
            stack=showcase_spec.template,
            project_url=project_url,
        )
        showcase_res = bootstrap_starter_repo(
            spec=showcase_spec,
            blueprint=blueprint,
            central_gate_ref=central_gate_ref,
            token=token,
            project_url=project_url,
            extra_files={"WALKTHROUGH.md": walkthrough_md},
            api_base=api_base,
        )
        repo_results.append(showcase_res)
        if showcase_res.get("holdout"):
            holdout_results.append(showcase_res["holdout"])
        steps.append(
            {
                "id": f"showcase:{showcase_res['repo']}",
                "title": f"Bootstrap Role-Model Showcase {showcase_res['repo']} (Tier 1, {showcase_spec.visibility})",
                "status": "pass" if showcase_res["passed"] else "fail",
                "detail": (
                    f"{'Created' if showcase_res['created'] else 'Reused'} {showcase_res['repo']} @ {showcase_res['commit_sha'][:12]}"
                    + (f" + private {showcase_res['holdout']['repo']}" if showcase_res.get("holdout") else "")
                    + " (with WALKTHROUGH.md)."
                ),
            }
        )
        _emit("showcase-seed", "Seeding 5 demo Issues, Clean/Blocked PRs & Project v2 Kanban cards...", 78)
        showcase_seed = seed_showcase_repository(
            org=blueprint.org_name,
            repo_name=showcase_spec.name,
            stack=showcase_spec.template,
            branch=showcase_res["branch"],
            token=token,
            project_id=(project_res or {}).get("project_id") if project_res else None,
            project_url=project_url,
            api_base=api_base,
        )
        seed_status = "pass" if showcase_seed["passed"] and not showcase_seed.get("warnings") else ("warn" if showcase_seed["passed"] else "fail")
        steps.append(
            {
                "id": "showcase-seed",
                "title": "Seed mid-sprint Issues, Clean/Blocked PRs & Kanban cards",
                "status": seed_status,
                "detail": str(showcase_seed.get("detail", "")),
            }
        )

    dot_github_res: dict[str, Any] | None = None
    if blueprint.account_type == "organization" and blueprint.create_org_dot_github:
        _emit("org-health", f"Bootstrapping org-wide {blueprint.org_name}/.github templates...", 90)
        dot_github_res = bootstrap_org_dot_github(blueprint=blueprint, token=token, api_base=api_base)
        steps.append(
            {
                "id": f"org-health:{dot_github_res['repo']}",
                "title": f"Bootstrap org-wide {dot_github_res['repo']} templates",
                "status": "pass" if dot_github_res["passed"] else "fail",
                "detail": (
                    f"{'Created' if dot_github_res['created'] else 'Reused'} {dot_github_res['repo']} "
                    f"@ {dot_github_res['commit_sha'][:12]} (Issue forms, PR template, SECURITY.md)."
                ),
            }
        )

    _emit("org-posture", f"Auditing organization security posture for {blueprint.org_name}...", 96)
    org_posture = audit_org_security_posture(
        org=blueprint.org_name,
        token=token,
        account_type=blueprint.account_type,
        api_base=api_base,
    )
    _emit("done", "Organization bootstrap complete!", 100)

    passed = bool(
        gate_res["passed"]
        and (dot_github_res["passed"] if dot_github_res else True)
        and all(r["passed"] for r in repo_results)
    )
    return {
        "passed": passed,
        "org": blueprint.org_name,
        "central_gate_repo": gate_res["repo"],
        "central_gate_ref": central_gate_ref,
        "platform_gates": gate_res,
        "org_dot_github": dot_github_res,
        "project_board": project_res,
        "org_posture": org_posture,
        "repos": repo_results,
        "holdouts": holdout_results,
        "showcase": showcase_seed,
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
        if rl.endswith("/.github"):
            issues.append(f"AI Coder App must NOT have access to org-wide health/template repo '{r}'.")

    forbidden_detected = sorted(k for k in FORBIDDEN_PERMISSIONS if k in perms)
    if forbidden_detected:
        issues.append(
            f"Forbidden permission(s) detected on AI Coder App: {', '.join(forbidden_detected)}"
        )

    if blueprint and (blueprint.starter_repos or blueprint.enable_showcase_repo):
        selected_lower = {r.lower() for r in selected}
        expected_apps = [f"{blueprint.org_name}/{s.name}" for s in blueprint.starter_repos]
        if blueprint.enable_showcase_repo:
            sc_full = f"{blueprint.org_name}/{blueprint.showcase_repo_name}"
            if sc_full.lower() not in {e.lower() for e in expected_apps}:
                expected_apps.append(sc_full)
        missing = [r for r in expected_apps if r.lower() not in selected_lower]
        if missing:
            warnings.append(
                f"App/showcase repo(s) not yet granted to AI Coder App: {', '.join(missing)}"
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
