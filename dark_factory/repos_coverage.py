"""Organization-wide repository protection coverage scanner & control-mode sync.

Provides post-setup visibility across every repository in a GitHub organization or
personal account:
- Classifies each repo's role (`central_gates`, `org_health`, `holdout`, `showcase`, `app`).
- Detects whether it is `protected`, `partial` (needs sync / policy drift / missing files),
  `unprotected` (including newly added repos created after initial setup), `violation`
  (AI Coder App granted access to control-plane/holdout repo), or `archived`.
- Supports 1-click Control Mode (`solo_owner` vs `enterprise_strict`) synchronization
  across every branch-protected repo via the `enforce_admins` sub-resource without
  disturbing existing status checks or review rules.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from .config import VALID_CONTROL_MODES, CompanyProfile, OrgBlueprint
from .github_app import (
    GITHUB_API_BASE,
    GitHubAPIError,
    github_request,
    list_installation_repositories,
)


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = str(ts).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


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


def _detect_tier_from_checks(checks: list[str]) -> str | None:
    for c in checks:
        cl = c.lower()
        if cl.startswith("tier-1 / ") or "image (trivy)" in cl:
            return "1"
    for c in checks:
        cl = c.lower()
        if cl.startswith("tier-2 / ") or "code (semgrep)" in cl:
            return "2"
    for c in checks:
        cl = c.lower()
        if cl.startswith("tier-3 / ") or "secrets (gitleaks)" in cl:
            return "3"
    return None


def _effective_control_mode(profile: CompanyProfile) -> str:
    if isinstance(profile.blueprint, dict):
        cm = str(profile.blueprint.get("control_mode") or "").strip().lower()
        if cm in VALID_CONTROL_MODES:
            return cm
    cm_p = str(profile.control_mode or "").strip().lower()
    if cm_p in VALID_CONTROL_MODES:
        return cm_p
    return "enterprise_strict"


def _classify_role(
    *,
    full_name: str,
    central_gate_repo: str,
    showcase_repo: str | None,
) -> str:
    rl = full_name.lower()
    if central_gate_repo and rl == central_gate_repo.lower():
        return "central_gates"
    if rl.endswith("/.github"):
        return "org_health"
    if rl.endswith("-holdout") or rl.endswith("_holdout"):
        return "holdout"
    if showcase_repo and rl == showcase_repo.lower():
        return "showcase"
    return "app"


def _fetch_all_org_repos(
    *,
    profile: CompanyProfile,
    token: str,
    api_base: str,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Fetch repos accessible to the Admin App and (when org-selected) try org listing too."""
    admin_repos = list_installation_repositories(token, api_base=api_base)
    by_lower: dict[str, dict[str, Any]] = {}
    admin_accessible: set[str] = set()
    for r in admin_repos:
        if not isinstance(r, dict) or not r.get("full_name"):
            continue
        fn = str(r["full_name"])
        by_lower[fn.lower()] = r
        admin_accessible.add(fn.lower())

    if (
        profile.account_type == "organization"
        and profile.admin_repository_selection == "selected"
    ):
        try:
            _, org_items = github_request(
                "GET",
                f"/orgs/{profile.owner}/repos?per_page=100&type=all",
                token=token,
                api_base=api_base,
            )
            if isinstance(org_items, list):
                for r in org_items:
                    if not isinstance(r, dict) or not r.get("full_name"):
                        continue
                    fn = str(r["full_name"])
                    if fn.lower() not in by_lower:
                        by_lower[fn.lower()] = r
        except GitHubAPIError:
            pass

    return list(by_lower.values()), admin_accessible


def _inspect_single_repo(
    *,
    repo_obj: dict[str, Any],
    admin_accessible: bool,
    coder_repos_lower: set[str],
    all_repo_names_lower: set[str],
    central_gate_repo: str,
    showcase_repo: str | None,
    expected_enforce_admins: bool,
    profile_created_dt: datetime | None,
    token: str,
    api_base: str,
) -> dict[str, Any]:
    full_name = str(repo_obj.get("full_name", ""))
    name = str(repo_obj.get("name") or full_name.split("/")[-1])
    default_branch = str(repo_obj.get("default_branch") or "main")
    is_private = bool(repo_obj.get("private"))
    is_archived = bool(repo_obj.get("archived"))
    html_url = str(repo_obj.get("html_url") or f"https://github.com/{full_name}")
    created_at = repo_obj.get("created_at")
    updated_at = repo_obj.get("updated_at") or repo_obj.get("pushed_at")

    role = _classify_role(
        full_name=full_name,
        central_gate_repo=central_gate_repo,
        showcase_repo=showcase_repo,
    )
    coder_has_access = full_name.lower() in coder_repos_lower
    has_holdout_repo = f"{full_name}-holdout".lower() in all_repo_names_lower

    has_codeowners = False
    has_agents_md = False
    has_gates_dir = False
    has_dockerfile = False
    is_empty = False
    detected_stack = "auto"
    workflows: list[str] = []
    has_df_workflow = False
    has_pr_governance = False
    has_holdout_workflow = False
    branch_protected = False
    enforce_admins: bool | None = None
    required_approvals: int | None = None
    codeowners_required = False
    required_checks: list[str] = []
    free_plan_private_blocked = False
    actions_disabled: bool | None = None
    inspect_error: str | None = None

    if admin_accessible and not is_archived:
        # 1. Root contents listing (1 call detects CODEOWNERS, AGENTS.md, .gates, Dockerfile, stack)
        try:
            _, items = github_request(
                "GET",
                f"/repos/{full_name}/contents?ref={default_branch}",
                token=token,
                api_base=api_base,
            )
            if isinstance(items, list):
                names = {
                    str(entry.get("name", "")).lower()
                    for entry in items
                    if isinstance(entry, dict)
                }
                has_codeowners = "codeowners" in names
                has_agents_md = "agents.md" in names
                has_gates_dir = ".gates" in names
                has_dockerfile = "dockerfile" in names
                detected_stack = _detect_stack_from_names(names)
        except GitHubAPIError as exc:
            if exc.status == 404:
                is_empty = True
            else:
                inspect_error = f"contents HTTP {exc.status}"

        # 2. Workflows listing
        if not is_empty:
            try:
                _, wf_items = github_request(
                    "GET",
                    f"/repos/{full_name}/contents/.github/workflows?ref={default_branch}",
                    token=token,
                    api_base=api_base,
                )
                if isinstance(wf_items, list):
                    workflows = sorted(
                        str(entry.get("name", ""))
                        for entry in wf_items
                        if isinstance(entry, dict) and entry.get("name")
                    )
                    wf_lower = {w.lower() for w in workflows}
                    if role == "central_gates":
                        has_df_workflow = "self-check.yml" in wf_lower or bool(wf_lower)
                    else:
                        has_df_workflow = "dark-factory-security.yml" in wf_lower
                    has_pr_governance = "pr-governance.yml" in wf_lower
                    has_holdout_workflow = "holdout.yml" in wf_lower
            except GitHubAPIError as exc:
                if exc.status != 404 and not inspect_error:
                    inspect_error = f"workflows HTTP {exc.status}"

        # 3. Branch protection (for non-holdout repos)
        if role != "holdout" and not is_empty:
            try:
                _, prot = github_request(
                    "GET",
                    f"/repos/{full_name}/branches/{default_branch}/protection",
                    token=token,
                    api_base=api_base,
                )
                if isinstance(prot, dict):
                    branch_protected = True
                    ea_obj = prot.get("enforce_admins")
                    if isinstance(ea_obj, dict) and isinstance(ea_obj.get("enabled"), bool):
                        enforce_admins = ea_obj["enabled"]
                    rev_obj = prot.get("required_pull_request_reviews")
                    if isinstance(rev_obj, dict):
                        cnt = rev_obj.get("required_approving_review_count")
                        if isinstance(cnt, int):
                            required_approvals = cnt
                        codeowners_required = rev_obj.get("require_code_owner_reviews") is True
                    rsc_obj = prot.get("required_status_checks")
                    if isinstance(rsc_obj, dict) and isinstance(rsc_obj.get("contexts"), list):
                        required_checks = [str(c) for c in rsc_obj["contexts"] if c]
            except GitHubAPIError as exc:
                if exc.status == 404:
                    branch_protected = False
                elif exc.status == 403 and is_private:
                    free_plan_private_blocked = True
                elif not inspect_error:
                    inspect_error = f"protection HTTP {exc.status}"

        # 4. Holdout Actions disabled check
        if role == "holdout":
            try:
                _, ap = github_request(
                    "GET",
                    f"/repos/{full_name}/actions/permissions",
                    token=token,
                    api_base=api_base,
                )
                if isinstance(ap, dict) and isinstance(ap.get("enabled"), bool):
                    actions_disabled = not ap["enabled"]
            except GitHubAPIError as exc:
                if not inspect_error:
                    inspect_error = f"actions HTTP {exc.status}"

    policy_drift = bool(
        branch_protected
        and enforce_admins is not None
        and enforce_admins != expected_enforce_admins
    )
    detected_tier = _detect_tier_from_checks(required_checks)
    recommended_tier = (
        "2" if detected_stack in ("rust", "nextjs", "nestjs", "node", "python") else "3"
    )

    reasons: list[str] = []
    status = "unprotected"
    status_label = "Unprotected"

    if is_archived:
        status = "archived"
        status_label = "Archived"
        reasons.append("Repository is archived (read-only).")
    elif role in ("central_gates", "org_health", "holdout") and coder_has_access:
        status = "violation"
        status_label = "Scope Violation"
        reasons.append(
            f"AI Coder App has access to {role.replace('_', ' ')} repo — remove immediately."
        )
    elif not admin_accessible:
        status = "partial"
        status_label = "No Admin Access"
        reasons.append("Owner Provisioner App is not installed on this repo yet.")
    elif role == "holdout":
        if is_private and actions_disabled is True:
            status = "protected"
            status_label = "Protected"
            reasons.append("Private holdout with Actions disabled and AI Coder blocked.")
        else:
            status = "partial"
            status_label = "Needs Sync"
            if not is_private:
                reasons.append("Holdout repo is public — make it private!")
            if actions_disabled is not True:
                reasons.append("GitHub Actions is still enabled on holdout repo.")
    elif role in ("central_gates", "org_health"):
        if branch_protected and has_codeowners and not policy_drift:
            status = "protected"
            status_label = "Protected"
            reasons.append(
                f"Locked {default_branch} + CODEOWNERS"
                + (" (Solo Owner mode)" if enforce_admins is False else " (Enterprise Strict)")
            )
        else:
            status = "partial"
            status_label = "Needs Sync"
            if not has_codeowners:
                reasons.append("Missing CODEOWNERS.")
            if free_plan_private_blocked:
                reasons.append("GitHub Free cannot protect private repos.")
            elif not branch_protected:
                reasons.append(f"Branch '{default_branch}' is not protected.")
            if policy_drift:
                reasons.append(
                    f"enforce_admins is {str(enforce_admins).lower()}, expected {str(expected_enforce_admins).lower()}."
                )
    else:
        # app or showcase
        if has_df_workflow and has_codeowners and branch_protected and not policy_drift:
            status = "protected"
            status_label = "Protected"
            tier_txt = f"Tier {detected_tier}" if detected_tier else "Custom checks"
            reasons.append(
                f"{tier_txt} · {len(required_checks)} check(s) · "
                + ("Solo Owner" if enforce_admins is False else "Strict")
            )
        elif has_df_workflow or has_codeowners or branch_protected or free_plan_private_blocked:
            status = "partial"
            status_label = "Needs Sync"
            if not has_df_workflow:
                reasons.append("Missing dark-factory-security.yml workflow.")
            if not has_codeowners:
                reasons.append("Missing CODEOWNERS.")
            if free_plan_private_blocked:
                reasons.append("GitHub Free cannot enforce branch protection on private repos.")
            elif not branch_protected:
                reasons.append(f"Branch '{default_branch}' is not protected.")
            if policy_drift:
                reasons.append(
                    f"enforce_admins is {str(enforce_admins).lower()}, expected {str(expected_enforce_admins).lower()}."
                )
        else:
            status = "unprotected"
            status_label = "Unprotected"
            if is_empty:
                reasons.append("Empty repository — initialize or onboard when ready.")
            else:
                reasons.append("Not yet onboarded under Dark Factory.")

    if inspect_error:
        reasons.append(f"Warning: {inspect_error}")

    repo_created_dt = _parse_iso(created_at)
    is_new = bool(
        status == "unprotected"
        and repo_created_dt is not None
        and profile_created_dt is not None
        and repo_created_dt >= profile_created_dt
    )
    if is_new and status == "unprotected":
        status_label = "New · Unprotected"

    return {
        "repo": full_name,
        "name": name,
        "role": role,
        "private": is_private,
        "archived": is_archived,
        "is_empty": is_empty,
        "is_new": is_new,
        "admin_access": admin_accessible,
        "default_branch": default_branch,
        "detected_stack": detected_stack,
        "detected_tier": detected_tier,
        "recommended_tier": recommended_tier,
        "status": status,
        "status_label": status_label,
        "reasons": reasons,
        "has_codeowners": has_codeowners,
        "has_agents_md": has_agents_md,
        "has_gates_dir": has_gates_dir,
        "has_dockerfile": has_dockerfile,
        "has_df_workflow": has_df_workflow,
        "has_pr_governance": has_pr_governance,
        "has_holdout_workflow": has_holdout_workflow,
        "has_holdout_repo": has_holdout_repo,
        "workflows": workflows,
        "branch_protected": branch_protected,
        "enforce_admins": enforce_admins,
        "policy_drift": policy_drift,
        "required_approvals": required_approvals,
        "codeowners_required": codeowners_required,
        "required_checks_count": len(required_checks),
        "free_plan_private_blocked": free_plan_private_blocked,
        "actions_disabled": actions_disabled,
        "coder_has_access": coder_has_access,
        "created_at": created_at,
        "updated_at": updated_at,
        "html_url": html_url,
        "settings_branches_url": f"{html_url}/settings/branches",
        "pulls_url": f"{html_url}/pulls",
    }


def scan_org_repo_coverage(
    *,
    profile: CompanyProfile,
    token: str,
    api_base: str = GITHUB_API_BASE,
    max_workers: int = 6,
) -> dict[str, Any]:
    """Scan every repository in the org and classify its Dark Factory protection coverage."""
    control_mode = _effective_control_mode(profile)
    expected_enforce_admins = control_mode != "solo_owner"
    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
    central_gate_repo = (
        f"{bp.org_name}/{bp.central_gate_repo_name}"
        if bp
        else (profile.central_gate_repo or "")
    )
    showcase_repo = (
        f"{bp.org_name}/{bp.showcase_repo_name}"
        if (bp and bp.enable_showcase_repo)
        else None
    )
    coder_repos_lower = {r.lower() for r in (profile.repositories or []) if r}
    profile_created_dt = _parse_iso(profile.created_at)

    raw_repos, admin_accessible = _fetch_all_org_repos(
        profile=profile, token=token, api_base=api_base
    )
    all_names_lower = {
        str(r.get("full_name", "")).lower() for r in raw_repos if isinstance(r, dict)
    }

    def _run(r_obj: dict[str, Any]) -> dict[str, Any]:
        fn = str(r_obj.get("full_name", "")).lower()
        return _inspect_single_repo(
            repo_obj=r_obj,
            admin_accessible=fn in admin_accessible,
            coder_repos_lower=coder_repos_lower,
            all_repo_names_lower=all_names_lower,
            central_gate_repo=central_gate_repo,
            showcase_repo=showcase_repo,
            expected_enforce_admins=expected_enforce_admins,
            profile_created_dt=profile_created_dt,
            token=token,
            api_base=api_base,
        )

    if len(raw_repos) <= 1:
        results = [_run(r) for r in raw_repos]
    else:
        workers = max(1, min(int(max_workers), len(raw_repos)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run, raw_repos))

    sort_order = {
        "violation": 0,
        "unprotected": 1,
        "partial": 2,
        "protected": 3,
        "archived": 4,
    }
    results.sort(key=lambda item: (sort_order.get(item["status"], 9), item["repo"].lower()))

    summary = {
        "total": len(results),
        "protected": sum(1 for r in results if r["status"] == "protected"),
        "partial": sum(1 for r in results if r["status"] == "partial"),
        "unprotected": sum(1 for r in results if r["status"] == "unprotected"),
        "violation": sum(1 for r in results if r["status"] == "violation"),
        "archived": sum(1 for r in results if r["status"] == "archived"),
    }

    return {
        "org": profile.owner,
        "company": profile.slug,
        "control_mode": control_mode,
        "expected_enforce_admins": expected_enforce_admins,
        "central_gate_repo": central_gate_repo,
        "central_gate_ref": profile.central_gate_ref,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "summary": summary,
        "repos": results,
    }


def sync_control_mode_for_org(
    *,
    profile: CompanyProfile,
    token: str,
    control_mode: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Update `enforce_admins` on every branch-protected repo in the org to match control_mode.

    Uses GitHub's dedicated `/branches/{branch}/protection/enforce_admins` sub-resource
    (`POST` to enable, `DELETE` to disable) so existing required checks and review rules
    are left completely untouched.
    """
    mode = (control_mode or "").strip().lower()
    if mode not in VALID_CONTROL_MODES:
        raise ValueError(f"control_mode must be one of {VALID_CONTROL_MODES}.")
    target_enforce = mode != "solo_owner"

    repos = list_installation_repositories(token, api_base=api_base)
    updated: list[str] = []
    unchanged: list[str] = []
    skipped: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []

    for r in repos:
        if not isinstance(r, dict) or not r.get("full_name"):
            continue
        full_name = str(r["full_name"])
        if r.get("archived"):
            skipped.append({"repo": full_name, "reason": "archived"})
            continue
        branch = str(r.get("default_branch") or "main")
        try:
            _, prot = github_request(
                "GET",
                f"/repos/{full_name}/branches/{branch}/protection",
                token=token,
                api_base=api_base,
            )
        except GitHubAPIError as exc:
            if exc.status in (403, 404):
                skipped.append({"repo": full_name, "reason": "unprotected"})
                continue
            errors.append({"repo": full_name, "error": f"GET protection HTTP {exc.status}: {exc.message}"})
            continue

        current_enforce = (
            (prot.get("enforce_admins") or {}).get("enabled")
            if isinstance(prot, dict)
            else None
        )
        if current_enforce is target_enforce:
            unchanged.append(full_name)
            continue

        try:
            method = "POST" if target_enforce else "DELETE"
            github_request(
                method,
                f"/repos/{full_name}/branches/{branch}/protection/enforce_admins",
                token=token,
                api_base=api_base,
            )
            updated.append(full_name)
        except GitHubAPIError as exc:
            errors.append(
                {
                    "repo": full_name,
                    "error": f"{method} enforce_admins HTTP {exc.status}: {exc.message}",
                }
            )

    return {
        "passed": len(errors) == 0,
        "control_mode": mode,
        "enforce_admins": target_enforce,
        "updated": updated,
        "unchanged": unchanged,
        "skipped": skipped,
        "errors": errors,
        "detail": (
            f"Synced {mode} (enforce_admins={'true' if target_enforce else 'false'}): "
            f"{len(updated)} updated, {len(unchanged)} already matching, {len(skipped)} skipped"
            + (f", {len(errors)} error(s)" if errors else "")
            + "."
        ),
    }
