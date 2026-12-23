"""Smart Repo Migrator — pre-flight diagnosis & 1-PR safe migration into Dark Factory.

Automatically inspects existing/legacy repositories to catch:
1. Branch-protection deadlocks (required status checks whose workflow has no `pull_request` trigger).
2. Orphan required checks not produced by any PR-triggered workflow.
3. Self-hosted runners (`runs-on: [self-hosted, ...]`) when 0 runners are registered.
4. Paid `gitleaks/gitleaks-action` on GitHub Organizations (missing `GITLEAKS_LICENSE`).
5. Duplicate legacy security workflows (`security-scan.yml`, `npm-audit.yml`, `codeql.yml`, etc.).
6. Unpinned GitHub Actions refs (`@v4`, `@main`) that break under `sha_pinning_required=true`.

Migrates everything in ONE atomic pull request:
- Safely archives conflicting legacy workflows to `.github/workflows-legacy/` (never deleted!).
- Optionally preserves clean, SHA-pinned, GitHub-hosted custom workflows (e.g., E2E / Lighthouse).
- Adds SHA-pinned Dark Factory security, PR governance, polyglot quality CI, CODEOWNERS, and AGENTS.md.
- Hardens repo settings & aligns branch protection to the organization's Control Mode.
"""

from __future__ import annotations

import base64
import re
import time
from typing import Any

from .config import CompanyProfile, OrgBlueprint
from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request
from .onboard import TIERS, build_scaffold_files, required_checks_for_tier
from .org_bootstrap import (
    PR_GOVERNANCE_REQUIRED_CHECK,
    _render_holdout_caller,
    _render_pr_governance_caller,
    _render_project_sync_caller,
    _render_quality_caller,
    bootstrap_holdout_repo,
)
from .projects import sync_repo_milestones
from .provision import provision_repository, resolve_central_gate_sha

DF_MANAGED_WORKFLOWS = frozenset(
    {
        "dark-factory-security.yml",
        "pr-governance.yml",
        "project-sync.yml",
        "holdout.yml",
        "deploy.yml",
    }
)
DUPLICATE_SECURITY_FILENAMES = frozenset(
    {
        "security-scan.yml",
        "security-scan.yaml",
        "npm-audit.yml",
        "npm-audit.yaml",
        "codeql.yml",
        "codeql.yaml",
        "trivy.yml",
        "trivy.yaml",
        "semgrep.yml",
        "semgrep.yaml",
        "gitleaks.yml",
        "gitleaks.yaml",
        "secrets.yml",
        "secrets.yaml",
    }
)
DUPLICATE_SECURITY_MARKERS = (
    "gitleaks/gitleaks-action",
    "trufflesecurity/trufflehog",
    "aquasecurity/trivy-action",
    "semgrep",
    "github/codeql-action",
    "npm-audit-gate",
)
USES_RE = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^@\s'\"]+)@([^#\s'\"]+)")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_WORKFLOWS_SCANNED = 25
MAX_WORKFLOW_BYTES = 128 * 1024


def _detect_stack_from_names(names: set[str]) -> str:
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


def _strip_comments(content: str) -> list[str]:
    return [line for line in content.splitlines() if not line.lstrip().startswith("#")]


def _extract_job_names(non_comment_lines: list[str]) -> list[str]:
    """Extract top-level job IDs and their `name:` values from a workflow YAML."""
    names: list[str] = []
    in_jobs = False
    jobs_indent = -1
    job_key_indent = -1
    for line in non_comment_lines:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if not in_jobs:
            if re.match(r"^jobs\s*:\s*$", stripped):
                in_jobs = True
                jobs_indent = indent
            continue
        if indent <= jobs_indent and not stripped.startswith("-"):
            break
        if job_key_indent == -1 and indent > jobs_indent:
            job_key_indent = indent
        if indent == job_key_indent:
            m_key = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*$", stripped)
            if m_key:
                names.append(m_key.group(1))
        elif indent > job_key_indent:
            m_name = re.match(r"^name\s*:\s*['\"]?(.+?)['\"]?\s*$", stripped)
            if m_name and indent <= job_key_indent + 4:
                val = m_name.group(1).strip()
                if val and "${{" not in val:
                    names.append(val)
    return list(dict.fromkeys(names))


def _analyze_workflow(
    name: str,
    content: str,
    *,
    is_org: bool,
    repo_runner_count: int,
) -> dict[str, Any]:
    lines = _strip_comments(content)
    text = "\n".join(lines)
    low_name = name.lower()
    low_text = text.lower()

    is_df_managed = low_name in DF_MANAGED_WORKFLOWS or (
        low_name == "ci.yml" and "quality-gate.yml@" in low_text
    )
    has_pr_trigger = bool(
        re.search(r"^\s*pull_request(_target)?\s*:", text, re.M)
        or re.search(r"^\s*on\s*:\s*\[[^\]]*\bpull_request(_target)?\b", text, re.M)
    )
    uses_self_hosted = bool(re.search(r"^\s*runs-on\s*:.*self-hosted", text, re.M | re.I))
    paid_gitleaks = bool(is_org and "gitleaks/gitleaks-action" in low_text)
    is_dup_sec = low_name in DUPLICATE_SECURITY_FILENAMES or any(
        marker in low_text for marker in DUPLICATE_SECURITY_MARKERS
    )

    unpinned: list[str] = []
    seen_unpinned: set[str] = set()
    for line in lines:
        m = USES_RE.match(line)
        if not m:
            continue
        action, ref = m.group(1).strip(), m.group(2).strip()
        if action.startswith("./") or action.startswith("docker://"):
            continue
        if not SHA40_RE.match(ref):
            sig = f"{action}@{ref}"
            if sig not in seen_unpinned:
                seen_unpinned.add(sig)
                unpinned.append(sig)

    job_names = _extract_job_names(lines)
    reasons: list[str] = []
    if uses_self_hosted:
        reasons.append(
            f"Uses self-hosted runner (repo has {repo_runner_count} runner(s) registered)."
        )
    if paid_gitleaks:
        reasons.append(
            "Uses gitleaks/gitleaks-action on a GitHub Organization (fails without paid GITLEAKS_LICENSE)."
        )
    if is_dup_sec and not paid_gitleaks:
        reasons.append("Overlaps with Dark Factory central platform-gates security scanning.")
    if unpinned:
        reasons.append(
            f"{len(unpinned)} unpinned action(s): {', '.join(unpinned[:3])}"
            + ("…" if len(unpinned) > 3 else "")
        )
    if low_name == "ci.yml" and not has_pr_trigger and not is_df_managed:
        reasons.append("Legacy ci.yml has no pull_request trigger.")

    if is_df_managed:
        category = "df_managed"
    elif uses_self_hosted or paid_gitleaks or is_dup_sec or unpinned or (
        low_name == "ci.yml" and not has_pr_trigger
    ):
        category = "conflict"
    else:
        category = "custom_non_security"

    return {
        "name": name,
        "path": f".github/workflows/{name}",
        "legacy_path": f".github/workflows-legacy/{name}",
        "category": category,
        "is_df_managed": is_df_managed,
        "has_pr_trigger": has_pr_trigger,
        "uses_self_hosted": uses_self_hosted,
        "paid_gitleaks_action": paid_gitleaks,
        "is_duplicate_security": is_dup_sec,
        "unpinned_actions": unpinned,
        "job_names": job_names,
        "reasons": reasons,
        "content": content,
    }


def _blueprint_for_profile(profile: CompanyProfile) -> OrgBlueprint:
    if profile.blueprint:
        return OrgBlueprint.from_dict(profile.blueprint)
    return OrgBlueprint(
        org_name=profile.owner,
        account_type=profile.account_type,
        github_plan=profile.github_plan,
        control_mode=profile.control_mode,
        codeowners=list(profile.default_codeowners or [f"@{profile.owner}"]),
        required_approvals=profile.required_approvals,
    )


def _fetch_workflow_content(
    repo: str, name: str, branch: str, token: str, api_base: str
) -> str | None:
    try:
        _, payload = github_request(
            "GET",
            f"/repos/{repo}/contents/.github/workflows/{name}?ref={branch}",
            token=token,
            api_base=api_base,
        )
        if not isinstance(payload, dict):
            return None
        size = int(payload.get("size") or 0)
        if size > MAX_WORKFLOW_BYTES:
            return None
        raw_b64 = payload.get("content")
        if not isinstance(raw_b64, str):
            return None
        return base64.b64decode(raw_b64.replace("\n", "")).decode("utf-8", errors="replace")
    except (GitHubAPIError, ValueError):
        return None


def _public_workflow_summary(wf: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in wf.items() if k != "content"}


def diagnose_repo_migration(
    *,
    repo: str,
    profile: CompanyProfile,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Run read-only pre-flight migration diagnosis against a single GitHub repository."""
    if "/" not in repo:
        raise ValueError("repo must be in owner/name format.")
    bp = _blueprint_for_profile(profile)
    is_org = profile.account_type == "organization"

    _, repo_data = github_request("GET", f"/repos/{repo}", token=token, api_base=api_base)
    default_branch = str((repo_data or {}).get("default_branch") or "main")
    is_private = bool((repo_data or {}).get("private"))
    is_archived = bool((repo_data or {}).get("archived"))

    repo_runner_count = 0
    try:
        _, runners_data = github_request(
            "GET", f"/repos/{repo}/actions/runners", token=token, api_base=api_base
        )
        if isinstance(runners_data, dict):
            repo_runner_count = int(runners_data.get("total_count") or 0)
    except GitHubAPIError:
        repo_runner_count = 0

    existing_required_checks: list[str] = []
    branch_protected = False
    existing_enforce_admins: bool | None = None
    try:
        _, prot = github_request(
            "GET",
            f"/repos/{repo}/branches/{default_branch}/protection",
            token=token,
            api_base=api_base,
        )
        if isinstance(prot, dict):
            branch_protected = True
            rsc = prot.get("required_status_checks") or {}
            if isinstance(rsc, dict) and isinstance(rsc.get("contexts"), list):
                existing_required_checks = [str(c) for c in rsc["contexts"] if c]
            ea = prot.get("enforce_admins") or {}
            if isinstance(ea, dict) and isinstance(ea.get("enabled"), bool):
                existing_enforce_admins = ea["enabled"]
    except GitHubAPIError:
        pass

    root_names: set[str] = set()
    is_empty = False
    try:
        _, root_items = github_request(
            "GET",
            f"/repos/{repo}/contents?ref={default_branch}",
            token=token,
            api_base=api_base,
        )
        if isinstance(root_items, list):
            root_names = {
                str(entry.get("name", "")).lower()
                for entry in root_items
                if isinstance(entry, dict)
            }
    except GitHubAPIError as exc:
        if exc.status == 404:
            is_empty = True

    has_codeowners = "codeowners" in root_names
    has_agents_md = "agents.md" in root_names
    has_claude_md = "claude.md" in root_names
    has_dockerfile = "dockerfile" in root_names
    detected_stack = _detect_stack_from_names(root_names)
    recommended_tier = (
        "2" if detected_stack in ("rust", "nextjs", "nestjs", "node", "python") else "3"
    )

    analyzed: list[dict[str, Any]] = []
    if not is_empty:
        try:
            _, wf_listing = github_request(
                "GET",
                f"/repos/{repo}/contents/.github/workflows?ref={default_branch}",
                token=token,
                api_base=api_base,
            )
            if isinstance(wf_listing, list):
                yaml_files = [
                    str(item.get("name"))
                    for item in wf_listing
                    if isinstance(item, dict)
                    and item.get("type") == "file"
                    and str(item.get("name", "")).lower().endswith((".yml", ".yaml"))
                ][:MAX_WORKFLOWS_SCANNED]
                for wf_name in sorted(yaml_files):
                    content = _fetch_workflow_content(
                        repo, wf_name, default_branch, token, api_base
                    )
                    if content is None:
                        continue
                    analyzed.append(
                        _analyze_workflow(
                            wf_name,
                            content,
                            is_org=is_org,
                            repo_runner_count=repo_runner_count,
                        )
                    )
        except GitHubAPIError:
            pass

    issues: list[dict[str, str]] = []
    # Cross-check branch protection required checks against analyzed workflows.
    for chk in existing_required_checks:
        cl = chk.lower()
        if re.match(r"^tier-[123]\s*/", cl) or cl.startswith("pr-governance /"):
            continue
        matching = [
            wf
            for wf in analyzed
            if any(jn.lower() == cl for jn in wf["job_names"])
        ]
        pr_matching = [wf for wf in matching if wf["has_pr_trigger"]]
        if matching and not pr_matching:
            for wf in matching:
                if wf["category"] != "df_managed":
                    wf["category"] = "conflict"
                msg = f"Produces required check '{chk}' but has no pull_request trigger."
                if msg not in wf["reasons"]:
                    wf["reasons"].append(msg)
            issues.append(
                {
                    "code": "branch_protection_deadlock",
                    "severity": "critical",
                    "title": f"Branch protection deadlock: '{chk}'",
                    "detail": (
                        f"Required check '{chk}' comes from {', '.join(w['name'] for w in matching)}, "
                        "which never runs on pull_request — PRs can never merge."
                    ),
                }
            )
        elif not matching:
            issues.append(
                {
                    "code": "orphan_required_check",
                    "severity": "high",
                    "title": f"Orphan required check: '{chk}'",
                    "detail": f"No workflow in .github/workflows/ produces required check '{chk}'.",
                }
            )

    for wf in analyzed:
        if wf["uses_self_hosted"]:
            issues.append(
                {
                    "code": "self_hosted_runner",
                    "severity": "high",
                    "title": f"Self-hosted runner in {wf['name']}",
                    "detail": (
                        f"{wf['name']} targets a self-hosted runner, and {repo_runner_count} runner(s) "
                        "are registered on this repo."
                    ),
                }
            )
        if wf["paid_gitleaks_action"]:
            issues.append(
                {
                    "code": "paid_gitleaks_action",
                    "severity": "critical",
                    "title": f"Paid gitleaks-action trap in {wf['name']}",
                    "detail": (
                        "gitleaks/gitleaks-action fails on GitHub Organizations unless a paid "
                        "GITLEAKS_LICENSE secret is configured. Dark Factory uses the free CLI."
                    ),
                }
            )
        if wf["is_duplicate_security"] and not wf["is_df_managed"]:
            issues.append(
                {
                    "code": "duplicate_security",
                    "severity": "warn",
                    "title": f"Duplicate security workflow: {wf['name']}",
                    "detail": (
                        f"{wf['name']} duplicates scanners already enforced by central platform-gates."
                    ),
                }
            )
        if wf["unpinned_actions"]:
            issues.append(
                {
                    "code": "unpinned_actions",
                    "severity": "high",
                    "title": f"Unpinned GitHub Actions in {wf['name']}",
                    "detail": (
                        f"Found {len(wf['unpinned_actions'])} unpinned action ref(s) that will fail "
                        "once sha_pinning_required=true is enabled."
                    ),
                }
            )

    has_df_security = any(w["name"].lower() == "dark-factory-security.yml" for w in analyzed)
    if not has_codeowners:
        issues.append(
            {
                "code": "missing_codeowners",
                "severity": "info",
                "title": "Missing CODEOWNERS",
                "detail": "Will add CODEOWNERS protecting .gates/, .github/workflows/, and CODEOWNERS.",
            }
        )
    if not has_df_security:
        issues.append(
            {
                "code": "missing_df_workflow",
                "severity": "info",
                "title": "Missing dark-factory-security.yml",
                "detail": "Will add SHA-pinned Dark Factory reusable security gate caller.",
            }
        )

    requires_gates_read_token = bp.central_gate_visibility == "private"
    if requires_gates_read_token:
        issues.append(
            {
                "code": "private_platform_gates",
                "severity": "info",
                "title": "Private platform-gates requires GATES_READ_TOKEN",
                "detail": (
                    f"{bp.org_name}/{bp.central_gate_repo_name} is private — push read-only "
                    "GATES_READ_TOKEN in Step 5 after merging the migration PR (or make it Public)."
                ),
            }
        )

    conflict_workflows = [_public_workflow_summary(w) for w in analyzed if w["category"] == "conflict"]
    custom_workflows = [
        _public_workflow_summary(w) for w in analyzed if w["category"] == "custom_non_security"
    ]
    df_workflows = [_public_workflow_summary(w) for w in analyzed if w["category"] == "df_managed"]

    central_gate_repo = (
        profile.central_gate_repo or f"{bp.org_name}/{bp.central_gate_repo_name}"
    )

    return {
        "repo": repo,
        "default_branch": default_branch,
        "private": is_private,
        "archived": is_archived,
        "is_empty": is_empty,
        "detected_stack": detected_stack,
        "recommended_tier": recommended_tier,
        "has_codeowners": has_codeowners,
        "has_agents_md": has_agents_md,
        "has_claude_md": has_claude_md,
        "has_dockerfile": has_dockerfile,
        "branch_protected": branch_protected,
        "existing_enforce_admins": existing_enforce_admins,
        "existing_required_checks": existing_required_checks,
        "repo_runner_count": repo_runner_count,
        "central_gate_repo": central_gate_repo,
        "target_control_mode": bp.control_mode,
        "target_enforce_admins": bp.enforce_admins,
        "requires_gates_read_token": requires_gates_read_token,
        "ready_to_migrate": not is_archived and not is_empty,
        "issues": issues,
        "conflict_workflows": conflict_workflows,
        "custom_workflows": custom_workflows,
        "df_workflows": df_workflows,
        "_raw_workflows": analyzed,
    }


def _public_diagnosis(diag: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in diag.items() if k != "_raw_workflows"}


def migrate_repository(
    *,
    repo: str,
    profile: CompanyProfile,
    token: str,
    tier: str | None = None,
    create_holdout: bool = False,
    keep_custom_workflows: bool = True,
    include_quality_ci: bool = True,
    sync_labels: bool = True,
    overwrite_files: bool = False,
    dry_run: bool = False,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Diagnose and migrate an existing repo into Dark Factory via a single atomic PR."""
    if "/" not in repo:
        raise ValueError("repo must be in owner/name format.")
    bp = _blueprint_for_profile(profile)
    diag = diagnose_repo_migration(
        repo=repo, profile=profile, token=token, api_base=api_base
    )
    chosen_tier = (tier or diag["recommended_tier"] or "2").strip()
    if chosen_tier not in TIERS:
        raise ValueError(f"Unknown tier {chosen_tier!r}; expected one of {sorted(TIERS)}.")
    if diag["archived"]:
        raise ValueError(f"Cannot migrate archived repository '{repo}'.")
    if diag["is_empty"]:
        raise ValueError(f"Cannot migrate empty repository '{repo}' — push an initial commit first.")

    raw_workflows: list[dict[str, Any]] = diag["_raw_workflows"]
    to_archive: list[dict[str, Any]] = []
    kept_workflows: list[str] = []
    for wf in raw_workflows:
        if wf["category"] == "conflict":
            to_archive.append(wf)
        elif wf["category"] == "custom_non_security":
            if keep_custom_workflows:
                kept_workflows.append(wf["path"])
            else:
                to_archive.append(wf)
        elif wf["category"] == "df_managed":
            kept_workflows.append(wf["path"])

    central_gate_repo = diag["central_gate_repo"]
    resolved_ref = resolve_central_gate_sha(
        central_gate_repo,
        requested_ref=profile.central_gate_ref or "main",
        token=token,
        api_base=api_base,
    )
    repo_owner, repo_name = repo.split("/", 1)
    holdout_full = (
        f"{repo_owner}/{repo_name}-holdout" if create_holdout else None
    )

    scaffold = build_scaffold_files(
        repo=repo,
        tier=chosen_tier,
        codeowners=list(bp.codeowners or profile.default_codeowners or [f"@{repo_owner}"]),
        central_gate_repo=central_gate_repo,
        central_gate_ref=resolved_ref,
        central_gate_private=(bp.central_gate_visibility == "private"),
        holdout_repo=holdout_full,
        include_lockdown_script=False,
    )
    # Preserve pre-existing non-security repo docs unless overwrite_files=True.
    if not overwrite_files:
        if diag["has_agents_md"]:
            scaffold.pop("AGENTS.md", None)
        if diag["has_claude_md"]:
            scaffold.pop("CLAUDE.md", None)

    if bp.enable_pr_governance:
        scaffold[".github/workflows/pr-governance.yml"] = _render_pr_governance_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=resolved_ref,
            max_lines=int(bp.max_pr_lines),
            max_files=int(bp.max_pr_files),
            central_gate_private=(bp.central_gate_visibility == "private"),
        )
    proj_url = (profile.bootstrap_state or {}).get("project_url")
    if proj_url and str(proj_url).strip():
        scaffold[".github/workflows/project-sync.yml"] = _render_project_sync_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=resolved_ref,
            project_url=str(proj_url).strip(),
        )

    archiving_ci = any(w["name"].lower() == "ci.yml" for w in to_archive)
    has_active_ci = any(
        w["name"].lower() == "ci.yml" and w not in to_archive for w in raw_workflows
    )
    if include_quality_ci and (archiving_ci or not has_active_ci):
        scaffold[".github/workflows/ci.yml"] = _render_quality_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=resolved_ref,
            stack=diag["detected_stack"] or "auto",
        )
    if holdout_full and diag["has_dockerfile"]:
        h_path = "/api/health" if diag["detected_stack"] == "nextjs" else "/health"
        scaffold[".github/workflows/holdout.yml"] = _render_holdout_caller(
            central_gate_repo=central_gate_repo,
            central_gate_ref=resolved_ref,
            holdout_repo=holdout_full,
            port=8000,
            health_path=h_path,
        )

    checks = required_checks_for_tier(chosen_tier, central_gate_repo=central_gate_repo)
    if bp.enable_pr_governance and chosen_tier in ("1", "2"):
        checks.append(PR_GOVERNANCE_REQUIRED_CHECK)

    archived_summary = [
        {"from": w["path"], "to": w["legacy_path"], "reasons": w["reasons"]}
        for w in to_archive
    ]
    pub_diag = _public_diagnosis(diag)

    if dry_run:
        return {
            "dry_run": True,
            "passed": True,
            "repo": repo,
            "tier": chosen_tier,
            "central_gate_repo": central_gate_repo,
            "central_gate_ref": resolved_ref,
            "archived_workflows": archived_summary,
            "kept_workflows": sorted(kept_workflows),
            "added_files": sorted(scaffold.keys()),
            "required_checks": checks,
            "will_create_holdout": bool(create_holdout),
            "requires_gates_read_token": bool(diag["requires_gates_read_token"]),
            "diagnosis": pub_diag,
            "steps": [],
        }

    steps: list[dict[str, Any]] = []
    holdout_result: dict[str, Any] | None = None
    if create_holdout:
        holdout_result = bootstrap_holdout_repo(
            org=repo_owner,
            app_name=repo_name,
            blueprint=bp,
            token=token,
            api_base=api_base,
        )
        steps.append(
            {
                "id": "holdout-repo",
                "title": f"Bootstrap private holdout ({holdout_full})",
                "status": "pass" if holdout_result.get("passed") else "warn",
                "detail": f"Created/verified {holdout_full} with Actions disabled.",
            }
        )

    default_branch = diag["default_branch"]
    pr_url: str | None = None
    branch_name = f"df/migrate-tier-{chosen_tier}-{int(time.time())}"
    _, ref_data = github_request(
        "GET",
        f"/repos/{repo}/git/ref/heads/{default_branch}",
        token=token,
        api_base=api_base,
    )
    head_sha = (ref_data.get("object") or {}).get("sha", "") if isinstance(ref_data, dict) else ""
    if not head_sha:
        raise RuntimeError(f"Could not read HEAD SHA for {repo}@{default_branch}.")

    _, commit_data = github_request(
        "GET", f"/repos/{repo}/git/commits/{head_sha}", token=token, api_base=api_base
    )
    base_tree_sha = (
        (commit_data.get("tree") or {}).get("sha", "") if isinstance(commit_data, dict) else ""
    )

    github_request(
        "POST",
        f"/repos/{repo}/git/refs",
        token=token,
        data={"ref": f"refs/heads/{branch_name}", "sha": head_sha},
        api_base=api_base,
    )

    tree_entries: list[dict[str, Any]] = []
    # 1. Add/update Dark Factory scaffold files
    for rel_path, content in sorted(scaffold.items()):
        b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")
        _, blob = github_request(
            "POST",
            f"/repos/{repo}/git/blobs",
            token=token,
            data={"content": b64, "encoding": "base64"},
            api_base=api_base,
        )
        blob_sha = blob.get("sha", "") if isinstance(blob, dict) else ""
        tree_entries.append(
            {"path": rel_path, "mode": "100644", "type": "blob", "sha": blob_sha}
        )

    # 2. Archive conflicting/selected legacy workflows cleanly (copy + delete in 1 commit)
    replaced_paths = set(scaffold.keys())
    for wf in to_archive:
        b64 = base64.b64encode(wf["content"].encode("utf-8")).decode("ascii")
        _, arch_blob = github_request(
            "POST",
            f"/repos/{repo}/git/blobs",
            token=token,
            data={"content": b64, "encoding": "base64"},
            api_base=api_base,
        )
        arch_sha = arch_blob.get("sha", "") if isinstance(arch_blob, dict) else ""
        tree_entries.append(
            {"path": wf["legacy_path"], "mode": "100644", "type": "blob", "sha": arch_sha}
        )
        if wf["path"] not in replaced_paths:
            tree_entries.append(
                {"path": wf["path"], "mode": "100644", "type": "blob", "sha": None}
            )

    tree_body: dict[str, Any] = {"tree": tree_entries}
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
        data={
            "message": f"chore(dark-factory): migrate to Tier {chosen_tier} security & governance gates",
            "tree": new_tree_sha,
            "parents": [head_sha],
        },
        api_base=api_base,
    )
    new_commit_sha = new_commit.get("sha", "") if isinstance(new_commit, dict) else ""

    github_request(
        "PATCH",
        f"/repos/{repo}/git/refs/heads/{branch_name}",
        token=token,
        data={"sha": new_commit_sha, "force": False},
        api_base=api_base,
    )

    body_lines = [
        f"Automated **Dark Factory Smart Migration (Tier {chosen_tier})** for `{repo}`.",
        "",
        "### Summary",
        f"- **Control Mode:** `{bp.control_mode}` (`enforce_admins={'true' if bp.enforce_admins else 'false'}`)",
        f"- **Central Gates:** `{central_gate_repo}@{resolved_ref[:12]}`",
        f"- **Archived Legacy Workflows:** {len(archived_summary)} (preserved under `.github/workflows-legacy/`)",
        f"- **Added / Updated Files:** {len(scaffold)}",
        "",
    ]
    if archived_summary:
        body_lines.append("### Archived Legacy Workflows")
        for a in archived_summary:
            why = "; ".join(a["reasons"]) if a["reasons"] else "Archived per migration options."
            body_lines.append(f"- `{a['from']}` → `{a['to']}` ({why})")
        body_lines.append("")
    if kept_workflows:
        body_lines.append("### Kept Workflows")
        for kp in sorted(kept_workflows):
            body_lines.append(f"- `{kp}`")
        body_lines.append("")
    body_lines.append("### Added / Updated Control-Plane Files")
    for fp in sorted(scaffold.keys()):
        body_lines.append(f"- `{fp}`")
    body_lines.append("")
    body_lines.append("### Post-Merge Checklist")
    if diag["requires_gates_read_token"]:
        body_lines.append(
            f"- [ ] Push read-only `GATES_READ_TOKEN` (Contents: Read-only on `{central_gate_repo}`) in Wizard Step 5."
        )
    if holdout_full:
        body_lines.append(
            f"- [ ] Push read-only `HOLDOUT_TOKEN` (Contents: Read-only on `{holdout_full}`) in Wizard Step 5."
        )
    body_lines.append("- [ ] Grant AI Coder App access to this repo ONLY (never holdout/gates).")

    _, pr_data = github_request(
        "POST",
        f"/repos/{repo}/pulls",
        token=token,
        data={
            "title": f"chore(dark-factory): migrate to Tier {chosen_tier} security & governance gates",
            "head": branch_name,
            "base": default_branch,
            "body": "\n".join(body_lines) + "\n",
        },
        api_base=api_base,
    )
    pr_url = pr_data.get("html_url") if isinstance(pr_data, dict) else None
    steps.append(
        {
            "id": "migration-pr",
            "title": "Open atomic migration PR",
            "status": "pass",
            "detail": (
                f"Archived {len(archived_summary)} legacy workflow(s), added {len(scaffold)} file(s): "
                f"{pr_url or branch_name}"
            ),
        }
    )

    prov = provision_repository(
        repo=repo,
        token=token,
        tier=chosen_tier,
        codeowners=list(bp.codeowners or profile.default_codeowners or [f"@{repo_owner}"]),
        central_gate_repo=central_gate_repo,
        central_gate_ref=resolved_ref,
        branch=default_branch,
        holdout_repo=holdout_full,
        required_checks=checks,
        required_approvals=bp.required_approvals,
        enforce_admins=bp.enforce_admins,
        github_plan=bp.github_plan,
        scaffold_mode="skip",
        sync_labels=sync_labels,
        api_base=api_base,
    )
    steps.extend(s.to_dict() for s in prov.steps)

    milestones_res: dict[str, Any] | None = None
    if bp.enable_milestones:
        milestones_res = sync_repo_milestones(repo=repo, token=token, api_base=api_base)

    passed = bool(prov.passed)
    return {
        "dry_run": False,
        "passed": passed,
        "repo": repo,
        "tier": chosen_tier,
        "branch": branch_name,
        "pull_request_url": pr_url,
        "central_gate_repo": central_gate_repo,
        "central_gate_ref": resolved_ref,
        "archived_workflows": archived_summary,
        "kept_workflows": sorted(kept_workflows),
        "added_files": sorted(scaffold.keys()),
        "required_checks": checks,
        "holdout": holdout_result,
        "milestones": milestones_res,
        "requires_gates_read_token": bool(diag["requires_gates_read_token"]),
        "diagnosis": pub_diag,
        "steps": steps,
    }
