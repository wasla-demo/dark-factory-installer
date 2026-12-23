"""Repository onboarding scaffolding, Tier templates, lockdown script, and live audit."""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")

TIERS: dict[str, dict[str, Any]] = {
    "1": {
        "id": "tier-1",
        "name": "Tier 1 — Production Critical",
        "description": (
            "Full 7-stage deterministic gate (secrets, lint, types, unit, Docker build, "
            "mutation testing, private holdout suite) + 6 security scanners + Cosign signed digest deploy."
        ),
        "required_checks": [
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
        ],
        "central_required_checks": [
            "tier-1 / security / code (semgrep)",
            "tier-1 / security / dependencies (trivy)",
            "tier-1 / security / image (trivy)",
            "tier-1 / security / secrets (gitleaks)",
            "tier-1 / security / secrets-verified (trufflehog)",
            "tier-1 / security / workflows (zizmor, actionlint)",
            "tier-1 / security / pins (expiry)",
            "tier-1 / security / policy (pass, warn, block)",
            "tier-1 / security / publish findings (SARIF)",
        ],
        "needs_holdout": True,
        "mutation_floor": 70,
    },
    "2": {
        "id": "tier-2",
        "name": "Tier 2 — Standard Service / API",
        "description": (
            "Fast deterministic checks (secrets, lint, types, unit) + Semgrep, Trivy, "
            "Gitleaks, TruffleHog, Zizmor/Actionlint, and policy enforcement."
        ),
        "required_checks": [
            "gates",
            "code (semgrep)",
            "dependencies (trivy)",
            "secrets (gitleaks)",
            "secrets-verified (trufflehog)",
            "workflows (zizmor, actionlint)",
            "policy (pass, warn, block)",
        ],
        "central_required_checks": [
            "tier-2 / security / code (semgrep)",
            "tier-2 / security / dependencies (trivy)",
            "tier-2 / security / secrets (gitleaks)",
            "tier-2 / security / secrets-verified (trufflehog)",
            "tier-2 / security / workflows (zizmor, actionlint)",
            "tier-2 / security / pins (expiry)",
            "tier-2 / security / policy (pass, warn, block)",
            "tier-2 / security / publish findings (SARIF)",
        ],
        "needs_holdout": False,
        "mutation_floor": 0,
    },
    "3": {
        "id": "tier-3",
        "name": "Tier 3 — Static Site / Docs / Lightweight",
        "description": (
            "Fast <60s security floor: verified secret scanning, workflow hardening "
            "(zizmor + actionlint), policy enforcement, CODEOWNERS, and locked main branch."
        ),
        "required_checks": [
            "secrets (gitleaks)",
            "secrets-verified (trufflehog)",
            "workflows (zizmor, actionlint)",
        ],
        "central_required_checks": [
            "tier-3 / security / secrets (gitleaks)",
            "tier-3 / security / secrets-verified (trufflehog)",
            "tier-3 / security / workflows (zizmor, actionlint)",
            "tier-3 / security / policy (pass, warn, block)",
            "tier-3 / security / publish findings (SARIF)",
        ],
        "needs_holdout": False,
        "mutation_floor": 0,
    },
}


def required_checks_for_tier(
    tier: str, *, central_gate_repo: str | None = None
) -> list[str]:
    """Return exact required status check contexts for a tier (standalone or central platform-gates)."""
    if tier not in TIERS:
        raise ValueError(f"Unknown tier {tier!r}; expected one of {sorted(TIERS)}")
    tier_cfg = TIERS[tier]
    if central_gate_repo:
        return list(tier_cfg["central_required_checks"])
    return list(tier_cfg["required_checks"])


def detect_repo_stack(
    repo: str,
    token: str,
    *,
    branch: str = "main",
    api_base: str = GITHUB_API_BASE,
) -> str:
    """Detect a repository's primary language/stack from its root directory via GitHub API."""
    try:
        _, items = github_request(
            "GET",
            f"/repos/{repo}/contents?ref={branch}",
            token=token,
            api_base=api_base,
        )
    except GitHubAPIError:
        return "auto"
    if not isinstance(items, list):
        return "auto"
    names = {
        str(entry.get("name", "")).lower()
        for entry in items
        if isinstance(entry, dict)
    }
    if "cargo.toml" in names:
        return "rust"
    if any(n.startswith("next.config.") for n in names):
        return "nextjs"
    if "nest-cli.json" in names:
        return "nestjs"
    if "package.json" in names:
        return "node"
    if any(n in names for n in ("pyproject.toml", "requirements.txt", "requirements-dev.txt")):
        return "python"
    return "auto"


@dataclass
class AuditItem:
    id: str
    title: str
    status: str  # "pass" | "fail" | "warn" | "info"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RepoAuditReport:
    repo: str
    tier: str
    audited_at: str
    score: int
    total: int
    items: list[AuditItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "tier": self.tier,
            "audited_at": self.audited_at,
            "score": self.score,
            "total": self.total,
            "items": [i.to_dict() for i in self.items],
        }


def build_scaffold_files(
    *,
    repo: str,
    tier: str,
    codeowners: list[str],
    central_gate_repo: str | None = None,
    central_gate_ref: str | None = None,
    central_gate_private: bool = False,
    holdout_repo: str | None = None,
    include_lockdown_script: bool = True,
) -> dict[str, str]:
    """Return a map of relative path -> file contents to onboard a repository."""
    if tier not in TIERS:
        raise ValueError(f"Unknown tier {tier!r}; expected one of {sorted(TIERS)}")
    tier_cfg = TIERS[tier]
    owners_line = " ".join(
        handle if handle.startswith("@") else f"@{handle}" for handle in codeowners
    ) or "@OWNER_HANDLE"

    expiry_date = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%d")
    policy = {
        "version": 1,
        "tier": tier_cfg["id"],
        "repo": repo,
        "verdict": {
            "block_at_or_above": "high",
            "warn_at_or_above": "medium",
            "os_packages_at_most": "warn",
        },
        "actionlint": {
            "default": "medium",
            "severity": {
                "syntax-check": "high",
                "expression": "high",
                "credentials": "high",
                "action": "medium",
                "workflow-call": "medium",
                "job-needs": "medium",
                "matrix": "medium",
                "events": "medium",
                "env-var": "medium",
                "id": "medium",
                "glob": "medium",
                "runner-label": "medium",
                "shellcheck": "low",
                "pyflakes": "low",
                "deprecated-commands": "low",
            },
        },
        "secrets": {"unverified_at_most": "warn"},
        "mutation": {"floor_percent": tier_cfg["mutation_floor"]},
        "suppressions": {
            "max_days": 90,
            "reasons": [
                "false-positive",
                "test-fixture",
                "accepted-risk",
                "not-applicable",
                "upstream-fix-pending",
            ],
        },
    }

    pins = {
        "schema_version": 1,
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "review_by": expiry_date,
        "pins": {},
    }

    codeowners_content = f"""# Protected Dark Factory control-plane paths.
# Changes to any path below require review from a human Code Owner.
/.gates/              {owners_line}
/.github/workflows/   {owners_line}
/.semgrep/            {owners_line}
/CODEOWNERS           {owners_line}
/.dockerignore        {owners_line}
"""

    holdout_note = (
        f"- Private holdout acceptance repo: `{holdout_repo}` (your credentials intentionally cannot read it).\n"
        if holdout_repo
        else ""
    )
    agents_md = f"""# AGENTS.md — Enterprise AI Operating Contract

This repository is protected by the **Dark Factory** deterministic gate ({tier_cfg['name']}).
Every pull request is verified automatically without relying on an AI model to self-grade.

## 1. Authorized Work ("No Ticket, No Merge")
- Only pick up GitHub Issues labeled **`ai/ready`** by a human owner.
- Use your scoped GitHub App token (`contents: write`, `pull_requests: write`, `issues: read`, `checks: read`).
- Read the linked Issue carefully (acceptance criteria, allowed paths, forbidden paths).

## 2. Branches, Commits & Pull Requests
- Always branch from `main` using a structured name: `ai/<issue>-<short-slug>`, `feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>`, or `refactor/<slug>`.
- Use **Conventional Commits & PR Titles**: `type(scope): description` (squash-merge uses `PR_TITLE`).
- Every PR description must explain **Summary + Verification Evidence** and link its ticket (`Closes #<issue>` or `Refs #<issue>`).
- Never attempt direct pushes or force-pushes to `main`.

## 3. Blast-Radius & Anti-Tamper Rules (Strictly Enforced)
- Keep PRs small and focused (default cap: **<= 800 changed lines** and **<= 25 files**).
- **Never** add silent suppressions (`nosemgrep`, `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `# noqa`, `# type: ignore`, `#[allow(unsafe_code)]`) or delete/skip tests to turn a red check green.
- If a rule truly needs an exception, pause, explain why, and ask a human reviewer to apply an `override/*` label.
{holdout_note}
## 4. Protected Control-Plane Paths (Human Code Owner Required)
- `.gates/`
- `.github/workflows/`
- `.semgrep/`
- `CODEOWNERS`
- `.dockerignore`

Your GitHub App intentionally does **not** have `workflows: write`, `administration`, `secrets`, or `issues: write` permission — GitHub enforces these boundaries at the server level.
"""

    claude_md = (
        "# CLAUDE.md\n\n"
        "Read and strictly follow [AGENTS.md](./AGENTS.md) before making any changes, "
        "creating branches, or opening pull requests.\n"
    )
    copilot_md = (
        "# GitHub Copilot Instructions\n\n"
        "Follow every rule in [AGENTS.md](../AGENTS.md): only work on `ai/ready` issues, "
        "use Conventional PR Titles, link `Closes #<issue>`, stay within PR size caps, "
        "and never add silent suppressions or delete/skip tests.\n"
    )
    release_yml = """changelog:
  exclude:
    labels:
      - ignore-for-release
  categories:
    - title: "Security & Hardening"
      labels:
        - type/security
        - area/security
    - title: "Features"
      labels:
        - type/feature
    - title: "Bug Fixes & Hotfixes"
      labels:
        - type/bug
        - type/hotfix
    - title: "Dependencies"
      labels:
        - area/deps
    - title: "Maintenance & Refactors"
      labels:
        - type/chore
        - type/refactor
        - type/infra
        - type/docs
    - title: "Other Changes"
      labels:
        - "*"
"""

    files: dict[str, str] = {
        "CODEOWNERS": codeowners_content,
        "AGENTS.md": agents_md,
        "CLAUDE.md": claude_md,
        ".github/copilot-instructions.md": copilot_md,
        ".github/release.yml": release_yml,
    }
    if not (central_gate_repo and tier == "3"):
        files[".gates/security-policy.json"] = json.dumps(policy, indent=2) + "\n"
    if not central_gate_repo:
        # Central platform-gates owns engine/pins.json as the single source of truth.
        files[".gates/pins.json"] = json.dumps(pins, indent=2) + "\n"

    if central_gate_repo:
        # Thin ~20-line caller pointing to a central platform-gates reusable workflow repo.
        # Floating refs like "main" are forbidden — always require an immutable 40-char commit SHA.
        gate_ref = (central_gate_ref or "").strip()
        if not SHA40_RE.match(gate_ref):
            raise ValueError(
                "central_gate_ref must be a full 40-character commit SHA when central_gate_repo "
                f"is set (got {central_gate_ref!r}; floating refs like 'main' are forbidden)."
            )
        policy_line = (
            ""
            if tier == "3"
            else "      policy_path: .gates/security-policy.json\n"
        )
        secrets_block = (
            "    secrets:\n"
            "      GATES_READ_TOKEN: ${{ secrets.GATES_READ_TOKEN }}\n"
            if central_gate_private
            else ""
        )
        files[".github/workflows/dark-factory-security.yml"] = f"""name: dark-factory-security

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read
  actions: read
  security-events: write

jobs:
  {tier_cfg['id']}:
    uses: {central_gate_repo}/.github/workflows/{tier_cfg['id']}.yml@{gate_ref}
    with:
      gates_repo: {central_gate_repo}
      gates_ref: {gate_ref}
{policy_line}{secrets_block}"""
    else:
        # Standalone Tier-appropriate starter security workflow (all actions pinned by SHA).
        files[".github/workflows/dark-factory-security.yml"] = """name: Dark Factory Security Gate

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions: {}

jobs:
  secrets-gitleaks:
    name: secrets (gitleaks)
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: gitleaks/gitleaks-action@ff98106e4c7b2bc287b24eaf42907196329070c7 # v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

  secrets-trufflehog:
    name: secrets-verified (trufflehog)
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: trufflesecurity/trufflehog@5d93524455d621963117357b39f49e8a9a690497 # v3
        with:
          extra_args: --only-verified

  workflows-audit:
    name: workflows (zizmor, actionlint)
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6
        with:
          persist-credentials: false
      - name: Run actionlint
        run: |
          docker run --rm -v "$PWD:/repo" -w /repo \
            rhysd/actionlint@sha256:b1934ee5f1c509618f2508e6eb47ee0d3520686341fec936f3b79331f9315667
"""

    if include_lockdown_script:
        files["scripts/lockdown-repo.sh"] = generate_lockdown_script(
            repo=repo,
            tier=tier,
            central_gate_repo=central_gate_repo,
            holdout_repo=holdout_repo,
        )
    return files


def generate_lockdown_script(
    *,
    repo: str,
    tier: str,
    branch: str = "main",
    central_gate_repo: str | None = None,
    holdout_repo: str | None = None,
    enforce_admins: bool = True,
) -> str:
    """Generate an idempotent owner lockdown script with read-back verification."""
    tier_cfg = TIERS[tier]
    enforce_py = "True" if enforce_admins else "False"
    enforce_assert = (
        'assert actual.get("enforce_admins", {}).get("enabled") is True, "enforce_admins not enabled"'
        if enforce_admins
        else 'assert actual.get("enforce_admins", {}).get("enabled") is False, "enforce_admins still enabled"'
    )
    enforce_summary = "enforce_admins=true" if enforce_admins else "enforce_admins=false (solo_owner)"
    checks_json = json.dumps(
        required_checks_for_tier(tier, central_gate_repo=central_gate_repo)
    )
    holdout_block = ""
    if holdout_repo:
        q_holdout = shlex.quote(holdout_repo)
        holdout_block = f"""
HOLDOUT_REPO={q_holdout}
echo "→ Locking down private holdout repo $HOLDOUT_REPO (Actions off, Dependabot on)..."
gh api -X PUT "/repos/$HOLDOUT_REPO/actions/permissions" --input - <<< '{{"enabled":false}}' >/dev/null
gh api -X PUT "/repos/$HOLDOUT_REPO/vulnerability-alerts" >/dev/null
echo "  ✓ Holdout hardened"
"""
    return f"""#!/usr/bin/env bash
# Dark Factory Repo Lockdown — generated by dark-factory-installer ({tier_cfg['name']})
# Run as the repository OWNER (not the coding agent App):
#   bash scripts/lockdown-repo.sh
set -euo pipefail

REPO={shlex.quote(repo)}
BRANCH={shlex.quote(branch)}
CONTEXTS_JSON={shlex.quote(checks_json)}

echo "→ Hardening repository settings on $REPO..."
gh api -X PATCH "/repos/$REPO" --input - <<< '{{"delete_branch_on_merge":true}}' >/dev/null
gh api -X PUT "/repos/$REPO/vulnerability-alerts" >/dev/null || true
gh api -X PUT "/repos/$REPO/automated-security-fixes" >/dev/null || true
gh api -X PUT "/repos/$REPO/actions/permissions" --input - <<< '{{"enabled":true,"allowed_actions":"all","sha_pinning_required":true}}' >/dev/null || true
gh api -X PUT "/repos/$REPO/actions/permissions/workflow" --input - <<< '{{"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}}' >/dev/null || true
gh api -X PUT "/repos/$REPO/actions/permissions/fork-pr-contributor-approval" --input - <<< '{{"approval_policy":"all_external_contributors"}}' >/dev/null || true

echo "→ Applying branch protection on $REPO ($BRANCH)..."
BODY=$(python3 - "$CONTEXTS_JSON" <<'PY'
import json, sys
print(json.dumps({{
    "required_status_checks": {{"strict": True, "contexts": json.loads(sys.argv[1])}},
    "enforce_admins": {enforce_py},
    "required_pull_request_reviews": {{
        "required_approving_review_count": 1,
        "dismiss_stale_reviews": True,
        "require_code_owner_reviews": True,
        "require_last_push_approval": False,
    }},
    "restrictions": None,
    "allow_force_pushes": False,
    "allow_deletions": False,
    "required_conversation_resolution": True,
}}))
PY
)
gh api -X PUT "/repos/$REPO/branches/$BRANCH/protection" --input - <<< "$BODY" >/dev/null

echo "→ Reading back branch protection to verify..."
READBACK=$(gh api "/repos/$REPO/branches/$BRANCH/protection")
python3 - "$CONTEXTS_JSON" "$READBACK" <<'PY'
import json, sys
expected = sorted(json.loads(sys.argv[1]))
actual = json.loads(sys.argv[2])
got = sorted(actual.get("required_status_checks", {{}}).get("contexts", []))
pr_reviews = actual.get("required_pull_request_reviews", {{}})
{enforce_assert}
assert pr_reviews.get("require_code_owner_reviews") is True, "CODEOWNERS review not required"
assert int(pr_reviews.get("required_approving_review_count") or 0) >= 1, "required_approving_review_count must be >= 1 (CODEOWNERS is inert at 0)"
assert actual.get("required_status_checks", {{}}).get("strict") is True, "strict status checks not enabled"
assert got == expected, f"required checks mismatch: expected {{expected}}, got {{got}}"
print(f"  ✓ Verified {{len(got)}}/{{len(expected)}} required checks + {enforce_summary} + CODEOWNERS + approvals>=1")
PY
{holdout_block}
echo "✓ Dark Factory lockdown verified on $REPO."
"""


def write_scaffold_to_directory(
    files: dict[str, str], target_dir: Path, *, overwrite: bool = False
) -> list[Path]:
    """Write scaffold files into a local directory (for dry-run preview or local repo)."""
    written: list[Path] = []
    for rel, content in files.items():
        dest = target_dir / rel
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        if rel.endswith(".sh"):
            dest.chmod(0o755)
        written.append(dest)
    return written


def audit_repository(
    *,
    repo: str,
    token: str,
    tier: str = "1",
    branch: str = "main",
    central_gate_repo: str | None = None,
    api_base: str = GITHUB_API_BASE,
) -> RepoAuditReport:
    """Audit a GitHub repository's live Dark Factory posture."""
    items: list[AuditItem] = []
    audited_at = datetime.now(timezone.utc).isoformat()
    tier_cfg = TIERS.get(tier, TIERS["1"])

    # 1. Repo metadata & delete_branch_on_merge
    try:
        _, repo_data = github_request("GET", f"/repos/{repo}", token=token, api_base=api_base)
        del_branch = repo_data.get("delete_branch_on_merge")
        if del_branch is True:
            items.append(
                AuditItem(
                    "delete-head-branches",
                    "Auto-delete head branches on merge",
                    "pass",
                    "delete_branch_on_merge is enabled.",
                )
            )
        elif del_branch is False:
            items.append(
                AuditItem(
                    "delete-head-branches",
                    "Auto-delete head branches on merge",
                    "fail",
                    "delete_branch_on_merge is disabled (stale branches accumulate).",
                )
            )
        else:
            items.append(
                AuditItem(
                    "delete-head-branches",
                    "Auto-delete head branches on merge",
                    "info",
                    "Field hidden from non-admin token (expected for scoped App token).",
                )
            )

        # Security & analysis block (visible to admin tokens)
        sec = repo_data.get("security_and_analysis") or {}
        if sec:
            ss = (sec.get("secret_scanning") or {}).get("status")
            pp = (sec.get("secret_scanning_push_protection") or {}).get("status")
            sec_ok = ss == "enabled" and pp == "enabled"
            sec_status = "pass" if sec_ok else ("warn" if repo_data.get("private") is True else "fail")
            items.append(
                AuditItem(
                    "secret-scanning",
                    "GitHub Secret Scanning & Push Protection",
                    sec_status,
                    f"secret_scanning={ss}, push_protection={pp}"
                    + (" (private repos on Free/Team may require GHAS)" if not sec_ok and repo_data.get("private") is True else ""),
                )
            )
    except GitHubAPIError as exc:
        items.append(
            AuditItem("repo-access", "Repository reachable", "fail", str(exc))
        )
        return RepoAuditReport(repo, tier, audited_at, 0, len(items), items)

    # 2. Required control-plane files
    for file_path, item_id, label in (
        ("CODEOWNERS", "file-codeowners", "CODEOWNERS present"),
        ("AGENTS.md", "file-agents", "AGENTS.md guardrails present"),
        (".gates/security-policy.json", "file-policy", ".gates/security-policy.json present"),
    ):
        try:
            github_request(
                "GET", f"/repos/{repo}/contents/{file_path}", token=token, api_base=api_base
            )
            items.append(AuditItem(item_id, label, "pass", f"Found {file_path}"))
        except GitHubAPIError as exc:
            if exc.status == 404:
                if file_path == ".gates/security-policy.json" and tier == "3":
                    items.append(
                        AuditItem(
                            item_id,
                            label,
                            "info",
                            "Optional for tier-3 when inheriting central platform-gates default policy.",
                        )
                    )
                else:
                    items.append(AuditItem(item_id, label, "fail", f"Missing {file_path}"))
            else:
                items.append(AuditItem(item_id, label, "warn", f"HTTP {exc.status}: {exc.message}"))

    # 3. Workflows directory present
    try:
        _, wf_list = github_request(
            "GET", f"/repos/{repo}/contents/.github/workflows", token=token, api_base=api_base
        )
        wf_names = [w.get("name", "") for w in wf_list if isinstance(w, dict)] if isinstance(wf_list, list) else []
        items.append(
            AuditItem(
                "workflows-present",
                "CI gate workflows present",
                "pass" if wf_names else "fail",
                f"Found {len(wf_names)} workflow(s): {', '.join(wf_names)}" if wf_names else "No workflows found",
            )
        )
    except GitHubAPIError as exc:
        items.append(
            AuditItem(
                "workflows-present",
                "CI gate workflows present",
                "fail" if exc.status == 404 else "warn",
                "No .github/workflows directory" if exc.status == 404 else f"HTTP {exc.status}",
            )
        )

    # 4. Branch protection check (readable on public repos or with admin token)
    try:
        _, branch_data = github_request(
            "GET", f"/repos/{repo}/branches/{branch}", token=token, api_base=api_base
        )
        protected = bool(branch_data.get("protected"))
        prot = branch_data.get("protection") or {}
        req_checks = (prot.get("required_status_checks") or {}).get("contexts") or []
        if not protected:
            items.append(
                AuditItem(
                    "branch-protection",
                    f"Branch protection on {branch}",
                    "fail",
                    f"{branch} is NOT protected!",
                )
            )
        else:
            # Inspect full protection details when token allows so we never mistake an
            # empty required_status_checks list for a hidden non-admin field.
            full_prot: dict[str, Any] | None = None
            try:
                _, raw_fp = github_request(
                    "GET", f"/repos/{repo}/branches/{branch}/protection", token=token, api_base=api_base
                )
                if isinstance(raw_fp, dict):
                    full_prot = raw_fp
            except GitHubAPIError:
                full_prot = None

            if full_prot is not None:
                req_checks = (full_prot.get("required_status_checks") or {}).get("contexts") or req_checks

            is_central = bool(central_gate_repo) or any(
                str(fc).startswith(f"{tier_cfg['id']} / ") for fc in req_checks
            )
            expected_checks = set(
                tier_cfg["central_required_checks"] if is_central else tier_cfg["required_checks"]
            )
            found_checks = set(req_checks)

            def _check_satisfied(expected: str) -> bool:
                return expected in found_checks or any(
                    fc.endswith(f" / {expected}") for fc in found_checks
                )

            missing = sorted(c for c in expected_checks if not _check_satisfied(c))
            if not req_checks and full_prot is not None:
                items.append(
                    AuditItem(
                        "branch-protection",
                        f"Branch protection on {branch}",
                        "fail",
                        f"{branch} is protected, but 0 required status checks are configured.",
                    )
                )
            elif not req_checks:
                items.append(
                    AuditItem(
                        "branch-protection",
                        f"Branch protection on {branch}",
                        "pass",
                        f"{branch} is protected (detailed check list requires owner token to inspect).",
                    )
                )
            elif missing:
                items.append(
                    AuditItem(
                        "branch-protection",
                        f"Branch protection on {branch}",
                        "warn",
                        f"{branch} protected with {len(req_checks)} check(s); missing for {tier_cfg['id']}: {', '.join(missing)}",
                    )
                )
            else:
                items.append(
                    AuditItem(
                        "branch-protection",
                        f"Branch protection on {branch}",
                        "pass",
                        f"{branch} protected with {len(req_checks)} check(s) covering all {len(expected_checks)} {tier_cfg['id']} requirements.",
                    )
                )

            # 4b. When token can read full protection details, verify CODEOWNERS is actually enforced
            # (GitHub ignores require_code_owner_reviews when required_approving_review_count == 0).
            if full_prot is not None:
                pr_rev = full_prot.get("required_pull_request_reviews") or {}
                co_req = pr_rev.get("require_code_owner_reviews") is True
                app_cnt = int(pr_rev.get("required_approving_review_count") or 0)
                if co_req and app_cnt >= 1:
                    items.append(
                        AuditItem(
                            "codeowner-enforcement",
                            "CODEOWNERS review enforced (approvals >= 1)",
                            "pass",
                            f"require_code_owner_reviews=true and required_approving_review_count={app_cnt}.",
                        )
                    )
                else:
                    items.append(
                        AuditItem(
                            "codeowner-enforcement",
                            "CODEOWNERS review enforced (approvals >= 1)",
                            "fail",
                            (
                                f"require_code_owner_reviews={co_req}, required_approving_review_count={app_cnt} "
                                "(GitHub ignores CODEOWNERS when required approvals is 0)."
                            ),
                        )
                    )

            # 4c. On public repos, verify fork PR workflows require approval for all external contributors.
            if repo_data.get("private") is not True:
                try:
                    _, fork_pol = github_request(
                        "GET",
                        f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
                        token=token,
                        api_base=api_base,
                    )
                    if isinstance(fork_pol, dict) and fork_pol.get("approval_policy"):
                        pol = str(fork_pol["approval_policy"])
                        items.append(
                            AuditItem(
                                "fork-pr-approval",
                                "Fork PR workflow approval policy",
                                "pass" if pol == "all_external_contributors" else "fail",
                                f"approval_policy={pol} (expected all_external_contributors on public repos).",
                            )
                        )
                except GitHubAPIError:
                    pass
    except GitHubAPIError as exc:
        items.append(
            AuditItem(
                "branch-protection",
                f"Branch protection on {branch}",
                "warn",
                f"Could not read branch info: HTTP {exc.status}",
            )
        )

    # 4d. Non-breaking enterprise governance checks (squash-only merges & labels)
    if "allow_squash_merge" in repo_data and "allow_merge_commit" in repo_data:
        sq_ok = repo_data.get("allow_squash_merge") is True and repo_data.get("allow_merge_commit") is False
        items.append(
            AuditItem(
                "squash-only-merges",
                "Squash-only merge policy",
                "pass" if sq_ok else "info",
                (
                    "allow_squash_merge=true, allow_merge_commit=false."
                    if sq_ok
                    else "Merge commits still enabled — re-run provision to enforce squash-only linear history."
                ),
            )
        )
    try:
        _, lbl_data = github_request(
            "GET", f"/repos/{repo}/labels?per_page=100", token=token, api_base=api_base
        )
        if isinstance(lbl_data, list):
            names = {str(lb.get("name", "")).lower() for lb in lbl_data if isinstance(lb, dict)}
            sentinels = {"ai/ready", "type/security", "override/allow-large-pr"}
            if sentinels.issubset(names):
                items.append(
                    AuditItem(
                        "enterprise-labels",
                        "Enterprise label taxonomy",
                        "pass",
                        f"Enterprise labels present ({len(names)} total labels).",
                    )
                )
            else:
                items.append(
                    AuditItem(
                        "enterprise-labels",
                        "Enterprise label taxonomy",
                        "info",
                        f"Missing sentinel labels: {', '.join(sorted(sentinels - names))}.",
                    )
                )
    except GitHubAPIError:
        pass

    scorable = [i for i in items if i.status != "info"]
    score = sum(1 for i in scorable if i.status == "pass")
    return RepoAuditReport(
        repo=repo,
        tier=tier_cfg["id"],
        audited_at=audited_at,
        score=score,
        total=len(scorable),
        items=items,
    )
