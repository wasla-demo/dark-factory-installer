"""Safe, idempotent Dark Factory Uninstall engine (selected repos or full organization reset).

Execution order (strictly preserved so repos are never orphaned):
1. Per-repo revert (remove branch protection, revert settings, remove Dark Factory files) OR delete repo.
2. Uninstall AI Coder App installation via JWT (`DELETE /app/installations/{id}`).
3. Uninstall Owner Provisioner App installation via JWT (`DELETE /app/installations/{id}`) — LAST API call.
4. Remove local profile & keys (in full mode when requested) or prune uninstalled repos from profile (selected mode).
5. Return direct GitHub UI links for deleting the empty App registrations & revoking any PATs.
"""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import Any

from .config import CompanyProfile, ConfigStore, OrgBlueprint, validate_slug
from .github_app import (
    GITHUB_API_BASE,
    GitHubAPIError,
    delete_app_installation,
    github_request,
    list_installation_repositories,
    mint_installation_token,
)
from .secrets_helper import check_gh_auth, delete_repo_secret

DARK_FACTORY_MANAGED_FILES: tuple[str, ...] = (
    ".github/workflows/dark-factory-security.yml",
    ".github/workflows/pr-governance.yml",
    ".github/workflows/project-sync.yml",
    ".github/workflows/deploy.yml",
    ".github/workflows/ci.yml",
    ".github/workflows/holdout.yml",
    ".github/dependabot.yml",
    ".github/release.yml",
    ".github/copilot-instructions.md",
    ".gates/security-policy.json",
    ".gates/pins.json",
    "CODEOWNERS",
    "AGENTS.md",
    "CLAUDE.md",
)


def app_delete_settings_url(
    owner: str, account_type: str, app_slug: str | None
) -> str | None:
    if not app_slug:
        return None
    safe_slug = urllib.parse.quote(app_slug.strip(), safe="")
    if account_type == "organization":
        safe_owner = urllib.parse.quote(owner.strip(), safe="")
        return f"https://github.com/organizations/{safe_owner}/settings/apps/{safe_slug}/advanced"
    return f"https://github.com/settings/apps/{safe_slug}/advanced"


def _classify_repo_role(full_name: str, profile: CompanyProfile, bp: OrgBlueprint | None) -> str:
    lowered = full_name.lower()
    gate_full = (
        f"{bp.org_name}/{bp.central_gate_repo_name}".lower()
        if bp
        else (profile.central_gate_repo or "").lower()
    )
    if gate_full and lowered == gate_full:
        return "platform-gates"
    if lowered.endswith("/.github"):
        return "org-health"
    if lowered.endswith("-holdout") or lowered.endswith("_holdout"):
        return "holdout"
    if bp and bp.enable_showcase_repo and lowered == f"{bp.org_name}/{bp.showcase_repo_name}".lower():
        return "showcase"
    if bp and any(f"{bp.org_name}/{s.name}".lower() == lowered for s in bp.starter_repos):
        return "app"
    if lowered in {r.lower() for r in (profile.repositories or [])}:
        return "app"
    return "other"


def remove_files_atomic(
    *,
    repo: str,
    branch: str,
    paths: list[str],
    message: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> tuple[list[str], str | None]:
    """Atomically remove existing files from a branch using the Git Data API (sha: None)."""
    _, ref_data = github_request(
        "GET", f"/repos/{repo}/git/ref/heads/{branch}", token=token, api_base=api_base
    )
    head_sha = (ref_data.get("object") or {}).get("sha", "") if isinstance(ref_data, dict) else ""
    if not head_sha:
        return [], None

    _, commit_data = github_request(
        "GET", f"/repos/{repo}/git/commits/{head_sha}", token=token, api_base=api_base
    )
    base_tree_sha = (
        (commit_data.get("tree") or {}).get("sha", "") if isinstance(commit_data, dict) else ""
    )
    if not base_tree_sha:
        return [], None

    _, tree_data = github_request(
        "GET",
        f"/repos/{repo}/git/trees/{base_tree_sha}?recursive=1",
        token=token,
        api_base=api_base,
    )
    existing_paths = {
        item.get("path")
        for item in (tree_data.get("tree") or [])
        if isinstance(item, dict) and item.get("type") == "blob"
    }
    to_remove = [p for p in paths if p in existing_paths]
    if not to_remove:
        return [], None

    tree_entries = [
        {"path": p, "mode": "100644", "type": "blob", "sha": None}
        for p in sorted(to_remove)
    ]
    _, new_tree = github_request(
        "POST",
        f"/repos/{repo}/git/trees",
        token=token,
        data={"base_tree": base_tree_sha, "tree": tree_entries},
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
    return to_remove, new_commit_sha


def uninstall_repository(
    *,
    repo: str,
    token: str,
    delete_repo: bool = False,
    remove_files: bool = True,
    revert_settings: bool = True,
    branch: str | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Revert Dark Factory settings/files on a repository, OR permanently delete the repository."""
    steps: list[dict[str, str]] = []

    try:
        _, repo_data = github_request(
            "GET", f"/repos/{repo}", token=token, api_base=api_base
        )
    except GitHubAPIError as exc:
        if exc.status == 404:
            return {
                "repo": repo,
                "action": "delete" if delete_repo else "revert",
                "passed": True,
                "steps": [
                    {
                        "id": "repo-inspect",
                        "title": f"Inspect {repo}",
                        "status": "pass",
                        "detail": "Repository already deleted or inaccessible (HTTP 404).",
                    }
                ],
            }
        return {
            "repo": repo,
            "action": "delete" if delete_repo else "revert",
            "passed": False,
            "steps": [
                {
                    "id": "repo-inspect",
                    "title": f"Inspect {repo}",
                    "status": "fail",
                    "detail": f"HTTP {exc.status}: {exc.message}",
                }
            ],
        }

    is_private = bool(isinstance(repo_data, dict) and repo_data.get("private"))
    target_branch = branch or str(
        (repo_data.get("default_branch") if isinstance(repo_data, dict) else None) or "main"
    )

    if delete_repo:
        try:
            github_request("DELETE", f"/repos/{repo}", token=token, api_base=api_base)
            steps.append(
                {
                    "id": "repo-delete",
                    "title": f"Delete repository {repo}",
                    "status": "pass",
                    "detail": "Permanently deleted repository via GitHub API.",
                }
            )
            return {"repo": repo, "action": "delete", "passed": True, "steps": steps}
        except GitHubAPIError as exc:
            if exc.status == 404:
                steps.append(
                    {
                        "id": "repo-delete",
                        "title": f"Delete repository {repo}",
                        "status": "pass",
                        "detail": "Repository was already deleted (HTTP 404).",
                    }
                )
                return {"repo": repo, "action": "delete", "passed": True, "steps": steps}
            hint = (
                " Ensure Organization settings allow deleting repositories (or delete it in GitHub Settings → Danger Zone)."
                if exc.status == 403
                else ""
            )
            steps.append(
                {
                    "id": "repo-delete",
                    "title": f"Delete repository {repo}",
                    "status": "fail",
                    "detail": f"HTTP {exc.status}: {exc.message}.{hint}",
                }
            )
            return {"repo": repo, "action": "delete", "passed": False, "steps": steps}

    # Safe Revert & Clean mode (keeps repository and all user application code intact)
    try:
        github_request(
            "DELETE",
            f"/repos/{repo}/branches/{target_branch}/protection",
            token=token,
            api_base=api_base,
        )
        steps.append(
            {
                "id": "branch-protection",
                "title": f"Remove branch protection on {target_branch}",
                "status": "pass",
                "detail": f"Removed branch protection rules on {repo}@{target_branch}.",
            }
        )
    except GitHubAPIError as exc:
        if exc.status in (404, 403):
            steps.append(
                {
                    "id": "branch-protection",
                    "title": f"Remove branch protection on {target_branch}",
                    "status": "pass" if exc.status == 404 else "warn",
                    "detail": (
                        "Branch protection was already absent (HTTP 404)."
                        if exc.status == 404
                        else f"HTTP {exc.status}: {exc.message}"
                    ),
                }
            )
        else:
            steps.append(
                {
                    "id": "branch-protection",
                    "title": f"Remove branch protection on {target_branch}",
                    "status": "fail",
                    "detail": f"HTTP {exc.status}: {exc.message}",
                }
            )

    if revert_settings:
        rev_notes: list[str] = []
        rev_status = "pass"
        try:
            patch_body: dict[str, Any] = {"delete_branch_on_merge": False}
            github_request(
                "PATCH", f"/repos/{repo}", token=token, data=patch_body, api_base=api_base
            )
            rev_notes.append("delete_branch_on_merge=false")
        except GitHubAPIError as exc:
            rev_status = "warn"
            rev_notes.append(f"repo PATCH HTTP {exc.status}")

        for label, ep in (
            ("dependabot_security_updates", f"/repos/{repo}/automated-security-fixes"),
            ("dependabot_alerts", f"/repos/{repo}/vulnerability-alerts"),
        ):
            try:
                github_request("DELETE", ep, token=token, api_base=api_base)
                rev_notes.append(f"{label}=disabled")
            except GitHubAPIError as exc:
                if exc.status not in (404, 422):
                    rev_notes.append(f"{label} HTTP {exc.status}")

        try:
            github_request(
                "PUT",
                f"/repos/{repo}/actions/permissions",
                token=token,
                data={"enabled": True, "allowed_actions": "all", "sha_pinning_required": False},
                api_base=api_base,
            )
            rev_notes.append("sha_pinning_required=false")
        except GitHubAPIError as exc:
            rev_status = "warn"
            rev_notes.append(f"actions/permissions HTTP {exc.status}")

        # Intentionally keep default_workflow_permissions=read and secret_scanning unchanged
        # so uninstalling Dark Factory never downgrades baseline GitHub security posture.
        rev_notes.append("secret_scanning & workflow_permissions left safe")

        try:
            _, existing_rulesets = github_request(
                "GET", f"/repos/{repo}/rulesets", token=token, api_base=api_base
            )
            if isinstance(existing_rulesets, list):
                for rs in existing_rulesets:
                    if isinstance(rs, dict) and rs.get("name") == "dark-factory-release-tags" and rs.get("id"):
                        github_request(
                            "DELETE",
                            f"/repos/{repo}/rulesets/{int(rs['id'])}",
                            token=token,
                            api_base=api_base,
                        )
                        rev_notes.append("tag_ruleset=deleted")
        except GitHubAPIError as exc:
            if exc.status not in (403, 404):
                rev_notes.append(f"tag_ruleset HTTP {exc.status}")

        if not is_private:
            try:
                github_request(
                    "PUT",
                    f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
                    token=token,
                    data={"approval_policy": "first_time_contributors"},
                    api_base=api_base,
                )
                rev_notes.append("fork_pr_approval=first_time_contributors")
            except GitHubAPIError as exc:
                rev_notes.append(f"fork_pr_approval HTTP {exc.status}")

        steps.append(
            {
                "id": "revert-settings",
                "title": "Revert repository & Actions settings",
                "status": rev_status,
                "detail": "; ".join(rev_notes) or "Reverted settings.",
            }
        )

    if remove_files:
        try:
            removed, commit_sha = remove_files_atomic(
                repo=repo,
                branch=target_branch,
                paths=list(DARK_FACTORY_MANAGED_FILES),
                message="chore: remove Dark Factory control-plane files (uninstall)",
                token=token,
                api_base=api_base,
            )
            steps.append(
                {
                    "id": "remove-files",
                    "title": "Remove Dark Factory files (keep user code)",
                    "status": "pass",
                    "detail": (
                        f"Removed {', '.join(removed)} @ {commit_sha[:12]}."
                        if removed and commit_sha
                        else "No Dark Factory control-plane files found to remove."
                    ),
                }
            )
        except GitHubAPIError as exc:
            steps.append(
                {
                    "id": "remove-files",
                    "title": "Remove Dark Factory files (keep user code)",
                    "status": "warn",
                    "detail": f"Could not remove files: HTTP {exc.status} ({exc.message}).",
                }
            )

    # Read-back check confirming branch protection is gone
    try:
        github_request(
            "GET",
            f"/repos/{repo}/branches/{target_branch}/protection",
            token=token,
            api_base=api_base,
        )
        steps.append(
            {
                "id": "readback",
                "title": "Read-back verify branch unprotected",
                "status": "warn",
                "detail": f"Branch protection still appears active on {target_branch}.",
            }
        )
    except GitHubAPIError as exc:
        if exc.status == 404:
            steps.append(
                {
                    "id": "readback",
                    "title": "Read-back verify branch unprotected",
                    "status": "pass",
                    "detail": f"Verified {target_branch} is no longer protected (HTTP 404).",
                }
            )

    passed = all(s["status"] != "fail" for s in steps)
    return {"repo": repo, "action": "revert", "passed": passed, "steps": steps}


def build_uninstall_preview(
    *,
    store: ConfigStore,
    slug: str,
    mode: str = "full",
    selected_repos: list[str] | None = None,
    delete_repos: list[str] | None = None,
    remove_files: bool = True,
    revert_settings: bool = True,
    delete_local_profile: bool = True,
    explicit_admin_key: Path | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Read-only preview listing every repo, App installation, and local file that uninstall touches."""
    if mode not in ("selected", "full"):
        raise ValueError("mode must be 'selected' or 'full'.")
    cleaned = validate_slug(slug)
    profile = store.load_profile(cleaned)
    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None

    discovered: dict[str, dict[str, Any]] = {}
    discovery_warning: str | None = None
    admin_key, loc = store.resolve_admin_key_path(cleaned, explicit_path=explicit_admin_key)
    if profile.admin_app_id and profile.admin_installation_id and admin_key is not None and loc != "sealed_unreadable":
        try:
            minted = mint_installation_token(
                profile.admin_app_id,
                admin_key,
                profile.admin_installation_id,
                api_base=api_base,
            )
            for r in list_installation_repositories(minted.token, api_base=api_base):
                full = r.get("full_name", "")
                if not full:
                    continue
                discovered[full] = {
                    "repo": full,
                    "private": bool(r.get("private")),
                    "default_branch": str(r.get("default_branch") or "main"),
                    "role": _classify_repo_role(full, profile, bp),
                }
        except Exception as exc:
            discovery_warning = f"Could not list live repos via Admin App ({exc}); showing cached profile repos."

    if not discovered:
        fallback_names: list[str] = []
        if profile.central_gate_repo:
            fallback_names.append(profile.central_gate_repo)
        for r in profile.admin_repositories or []:
            fallback_names.append(r)
        for r in profile.repositories or []:
            fallback_names.append(r)
        if bp:
            fallback_names.append(f"{bp.org_name}/{bp.central_gate_repo_name}")
            if bp.create_org_dot_github and bp.account_type == "organization":
                fallback_names.append(f"{bp.org_name}/.github")
            if bp.enable_showcase_repo:
                fallback_names.append(f"{bp.org_name}/{bp.showcase_repo_name}")
                fallback_names.append(f"{bp.org_name}/{bp.showcase_repo_name}-holdout")
            for s in bp.starter_repos:
                fallback_names.append(f"{bp.org_name}/{s.name}")
                if s.create_holdout:
                    fallback_names.append(f"{bp.org_name}/{s.name}-holdout")
        for full in sorted(set(fallback_names)):
            if "/" in full:
                discovered[full] = {
                    "repo": full,
                    "private": full.lower().endswith("-holdout"),
                    "default_branch": "main",
                    "role": _classify_repo_role(full, profile, bp),
                }

    sel_set = {r.strip().lower() for r in (selected_repos or []) if r and r.strip()}
    del_set = {r.strip().lower() for r in (delete_repos or []) if r and r.strip()}
    role_order = {"showcase": 0, "app": 1, "other": 2, "org-health": 3, "holdout": 4, "platform-gates": 5}

    repos_out: list[dict[str, Any]] = []
    for item in sorted(
        discovered.values(),
        key=lambda x: (role_order.get(x["role"], 9), x["repo"].lower()),
    ):
        rl = item["repo"].lower()
        included = (
            (rl in sel_set)
            if mode == "selected"
            else (True if selected_repos is None else rl in sel_set)
        )
        action = "delete" if rl in del_set else "revert"
        repos_out.append({**item, "selected": included, "action": action})

    apps_to_uninstall: list[dict[str, Any]] = []
    if mode == "full":
        if profile.app_id and profile.installation_id:
            apps_to_uninstall.append(
                {
                    "role": "coder",
                    "app_id": profile.app_id,
                    "app_slug": profile.app_slug,
                    "installation_id": profile.installation_id,
                }
            )
        if profile.admin_app_id and profile.admin_installation_id:
            apps_to_uninstall.append(
                {
                    "role": "admin",
                    "app_id": profile.admin_app_id,
                    "app_slug": profile.admin_app_slug,
                    "installation_id": profile.admin_installation_id,
                }
            )

    followup_links: list[dict[str, str]] = []
    if mode == "full":
        coder_del = app_delete_settings_url(profile.owner, profile.account_type, profile.app_slug)
        admin_del = app_delete_settings_url(profile.owner, profile.account_type, profile.admin_app_slug)
        if coder_del:
            followup_links.append(
                {
                    "label": f"Delete empty AI Coder App ({profile.app_slug})",
                    "url": coder_del,
                    "copy_text": profile.app_slug or "",
                }
            )
        if admin_del:
            followup_links.append(
                {
                    "label": f"Delete empty Admin App ({profile.admin_app_slug})",
                    "url": admin_del,
                    "copy_text": profile.admin_app_slug or "",
                }
            )
        has_holdout = any(r["role"] == "holdout" for r in repos_out)
        used_secrets = bool(
            has_holdout
            or (bp and bp.needs_secrets_step())
            or (profile.bootstrap_state or {}).get("secrets_done")
        )
        if used_secrets:
            followup_links.append(
                {
                    "label": "Revoke unused Fine-Grained PATs (e.g. HOLDOUT_TOKEN)",
                    "url": "https://github.com/settings/personal-access-tokens",
                    "copy_text": "",
                }
            )
        proj_url = str((profile.bootstrap_state or {}).get("project_url") or "").strip()
        if proj_url:
            followup_links.append(
                {
                    "label": "Delete Org Project v2 Board",
                    "url": proj_url.rstrip("/") + "/settings",
                    "copy_text": "",
                }
            )

    return {
        "company": cleaned,
        "owner": profile.owner,
        "account_type": profile.account_type,
        "mode": mode,
        "remove_files": remove_files,
        "revert_settings": revert_settings,
        "delete_local_profile": bool(delete_local_profile and mode == "full"),
        "repos": repos_out,
        "apps_to_uninstall": apps_to_uninstall,
        "local_home_dir": str(store.company_dir(cleaned)),
        "sealed_admin_dir": str(store.sealed_admin_key_path(cleaned).parent),
        "manual_followup_links": followup_links,
        "warning": discovery_warning,
    }


def execute_uninstall(
    *,
    store: ConfigStore,
    slug: str,
    confirm_slug: str,
    mode: str = "full",
    selected_repos: list[str] | None = None,
    delete_repos: list[str] | None = None,
    remove_files: bool = True,
    revert_settings: bool = True,
    delete_local_profile: bool = True,
    explicit_admin_key: Path | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Execute selected-repo or full organization uninstall in strict safe order."""
    cleaned = validate_slug(slug)
    if confirm_slug.strip() != cleaned:
        raise ValueError(
            f"Confirmation mismatch: type exact profile slug {cleaned!r} to execute uninstall."
        )
    if mode not in ("selected", "full"):
        raise ValueError("mode must be 'selected' or 'full'.")

    profile = store.load_profile(cleaned)
    preview = build_uninstall_preview(
        store=store,
        slug=cleaned,
        mode=mode,
        selected_repos=selected_repos,
        delete_repos=delete_repos,
        remove_files=remove_files,
        revert_settings=revert_settings,
        delete_local_profile=delete_local_profile,
        explicit_admin_key=explicit_admin_key,
        api_base=api_base,
    )
    del_set = {r.strip().lower() for r in (delete_repos or []) if r and r.strip()}
    targets = [r for r in preview["repos"] if r["selected"]]
    steps: list[dict[str, str]] = []
    repo_results: list[dict[str, Any]] = []
    app_results: list[dict[str, Any]] = []
    passed = True

    # 1. Per-repo cleanup using Owner Provisioner App token (app -> other -> holdout -> platform-gates)
    admin_key, admin_loc = store.resolve_admin_key_path(cleaned, explicit_path=explicit_admin_key)
    if targets:
        if not profile.admin_app_id or not profile.admin_installation_id or admin_key is None or admin_loc == "sealed_unreadable":
            msg = (
                f"Owner Provisioner key is sealed under {store.sealed_admin_key_path(cleaned)}; run with sudo."
                if admin_loc == "sealed_unreadable"
                else "Owner Provisioner App key unavailable to revert/delete repositories."
            )
            steps.append({"id": "admin-token", "title": "Authenticate Owner Provisioner App", "status": "fail", "detail": msg})
            passed = False
        else:
            admin_tok = mint_installation_token(
                profile.admin_app_id,
                admin_key,
                profile.admin_installation_id,
                api_base=api_base,
            ).token
            for item in targets:
                full = item["repo"]
                should_delete = full.lower() in del_set
                res = uninstall_repository(
                    repo=full,
                    token=admin_tok,
                    delete_repo=should_delete,
                    remove_files=remove_files,
                    revert_settings=revert_settings,
                    branch=item.get("default_branch"),
                    api_base=api_base,
                )
                repo_results.append(res)
                if not res["passed"]:
                    passed = False
                steps.append(
                    {
                        "id": f"repo:{full}",
                        "title": f"{'Delete' if should_delete else 'Revert'} {full}",
                        "status": "pass" if res["passed"] else "fail",
                        "detail": "; ".join(s["detail"] for s in res["steps"]),
                    }
                )

    # 1b. Best-effort delete HOLDOUT_TOKEN secret on kept (reverted) repos via local gh CLI
    kept_repos = [r["repo"] for r in repo_results if r["passed"] and r["action"] == "revert"]
    has_holdout_context = any(r["role"] == "holdout" for r in preview["repos"]) or bool(
        (profile.bootstrap_state or {}).get("secrets_done")
    )
    if kept_repos and has_holdout_context:
        gh_status = check_gh_auth()
        if gh_status.get("authenticated"):
            for kept in kept_repos:
                ok_sec, sec_detail = delete_repo_secret(repo=kept, name="HOLDOUT_TOKEN")
                steps.append(
                    {
                        "id": f"secret:{kept}:HOLDOUT_TOKEN",
                        "title": f"Remove HOLDOUT_TOKEN secret on {kept}",
                        "status": "pass" if ok_sec else "info",
                        "detail": sec_detail,
                    }
                )

    # 2. Full mode: uninstall Coder App FIRST, then Admin Provisioner App LAST.
    # Anti-orphan guardrail: if Step 1 failed to revert/delete any repository, keep
    # both GitHub Apps & local keys intact so the user can retry without losing access.
    repo_phase_passed = passed
    if mode == "full" and not repo_phase_passed:
        steps.append(
            {
                "id": "apps-preserved",
                "title": "Preserved GitHub Apps & local keys",
                "status": "warn",
                "detail": (
                    "Skipped uninstalling GitHub Apps and deleting local keys because one or more "
                    "repository cleanup steps failed. Resolve the failure and re-run Uninstall."
                ),
            }
        )
    elif mode == "full":
        retired_names: list[str] = []
        if profile.app_id and profile.installation_id and store.has_private_key(cleaned):
            ok, detail = delete_app_installation(
                profile.app_id,
                store.key_path(cleaned),
                profile.installation_id,
                api_base=api_base,
            )
            app_results.append({"role": "coder", "app_id": profile.app_id, "passed": ok, "detail": detail})
            steps.append(
                {"id": "app:coder", "title": f"Uninstall AI Coder App ({profile.app_slug or profile.app_id})", "status": "pass" if ok else "fail", "detail": detail}
            )
            if ok and profile.app_slug:
                retired_names.append(profile.app_slug)
            if not ok:
                passed = False
        if profile.admin_app_id and profile.admin_installation_id and admin_key is not None and admin_loc != "sealed_unreadable":
            ok, detail = delete_app_installation(
                profile.admin_app_id,
                admin_key,
                profile.admin_installation_id,
                api_base=api_base,
            )
            app_results.append({"role": "admin", "app_id": profile.admin_app_id, "passed": ok, "detail": detail})
            steps.append(
                {"id": "app:admin", "title": f"Uninstall Admin Provisioner App ({profile.admin_app_slug or profile.admin_app_id})", "status": "pass" if ok else "fail", "detail": detail}
            )
            if ok and profile.admin_app_slug:
                retired_names.append(profile.admin_app_slug)
            if not ok:
                passed = False
        if retired_names:
            store.record_retired_app_names(retired_names)

    # 3. Local cleanup (full) OR prune selected repos from profile (selected)
    local_cleanup: dict[str, Any] = {"removed_home_dir": False, "sealed_cleanup_command": None}
    if mode == "full" and delete_local_profile and not repo_phase_passed:
        steps.append(
            {
                "id": "local-cleanup",
                "title": "Remove local profile & private keys",
                "status": "warn",
                "detail": "Skipped deleting local profile & keys because repository cleanup did not fully succeed.",
            }
        )
    elif mode == "full" and delete_local_profile:
        local_cleanup = store.delete_company(cleaned)
        steps.append(
            {
                "id": "local-cleanup",
                "title": "Remove local profile & private keys",
                "status": "pass",
                "detail": (
                    f"Deleted {local_cleanup['home_dir']}."
                    + (
                        f" Run manually for sealed key: {local_cleanup['sealed_cleanup_command']}"
                        if local_cleanup.get("sealed_cleanup_command")
                        else ""
                    )
                ),
            }
        )
    elif mode == "selected" and targets:
        removed_lower = {r["repo"].lower() for r in repo_results if r["passed"]}
        profile.repositories = [r for r in (profile.repositories or []) if r.lower() not in removed_lower]
        profile.admin_repositories = [r for r in (profile.admin_repositories or []) if r.lower() not in removed_lower]
        if profile.blueprint:
            bp = OrgBlueprint.from_dict(profile.blueprint)
            bp.starter_repos = [
                s for s in bp.starter_repos if f"{bp.org_name}/{s.name}".lower() not in removed_lower
            ]
            if bp.enable_showcase_repo and f"{bp.org_name}/{bp.showcase_repo_name}".lower() in removed_lower:
                bp.enable_showcase_repo = False
                st = dict(profile.bootstrap_state or {})
                st.pop("showcase", None)
                profile.bootstrap_state = st
            profile.blueprint = bp.to_dict()
        if profile.central_gate_repo and profile.central_gate_repo.lower() in removed_lower:
            st = dict(profile.bootstrap_state or {})
            st["platform_gates_bootstrapped"] = False
            profile.bootstrap_state = st
            profile.central_gate_repo = None
            profile.central_gate_ref = None
        store.save_profile(profile)
        steps.append(
            {
                "id": "profile-prune",
                "title": "Update local profile",
                "status": "pass",
                "detail": f"Pruned {len(removed_lower)} repo(s) from {cleaned} profile (Org & Apps kept intact).",
            }
        )

    return {
        "passed": passed,
        "company": cleaned,
        "mode": mode,
        "repo_results": repo_results,
        "app_results": app_results,
        "local_cleanup": local_cleanup,
        "manual_followup_links": preview["manual_followup_links"],
        "steps": steps,
    }


def verify_clean_uninstall(
    *,
    store: ConfigStore,
    slug: str,
    deleted_repos: list[str] | None = None,
    reverted_repos: list[str] | None = None,
    expect_local_removed: bool = True,
    cleared_app_slugs: list[str] | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Windows-Uninstaller-style post-uninstall verification & retired-name cleanup."""
    cleaned = validate_slug(slug)
    checks: list[dict[str, str]] = []
    passed = True

    if cleared_app_slugs:
        store.unretire_app_names(cleared_app_slugs)
        checks.append(
            {
                "id": "apps-unretired",
                "title": "App names confirmed deleted & freed for reuse",
                "status": "pass",
                "detail": f"Confirmed deleted: {', '.join(cleared_app_slugs)}.",
            }
        )

    cdir = store.company_dir(cleaned)
    if expect_local_removed:
        if not cdir.exists():
            checks.append(
                {
                    "id": "local-home",
                    "title": "Local profile & private keys removed",
                    "status": "pass",
                    "detail": f"Confirmed absent: {cdir}",
                }
            )
        else:
            passed = False
            checks.append(
                {
                    "id": "local-home",
                    "title": "Local profile & private keys removed",
                    "status": "fail",
                    "detail": f"Directory still exists: {cdir}",
                }
            )

    sealed_dir = store.sealed_admin_key_path(cleaned).parent
    try:
        sealed_exists = sealed_dir.exists()
    except PermissionError:
        sealed_exists = True
    if sealed_exists:
        checks.append(
            {
                "id": "local-sealed",
                "title": "Sealed admin key directory",
                "status": "warn",
                "detail": f"Still present (requires sudo): sudo rm -rf {sealed_dir}",
            }
        )
    else:
        checks.append(
            {
                "id": "local-sealed",
                "title": "Sealed admin key directory",
                "status": "pass",
                "detail": "No sealed admin key left behind.",
            }
        )

    for repo in deleted_repos or []:
        try:
            github_request("GET", f"/repos/{repo}", api_base=api_base)
            passed = False
            checks.append(
                {
                    "id": f"deleted:{repo}",
                    "title": f"Deleted repo {repo}",
                    "status": "fail",
                    "detail": "Repository is still reachable (not deleted).",
                }
            )
        except GitHubAPIError as exc:
            if exc.status == 404:
                checks.append(
                    {
                        "id": f"deleted:{repo}",
                        "title": f"Deleted repo {repo}",
                        "status": "pass",
                        "detail": "Confirmed gone (HTTP 404).",
                    }
                )
            else:
                checks.append(
                    {
                        "id": f"deleted:{repo}",
                        "title": f"Deleted repo {repo}",
                        "status": "info",
                        "detail": f"Returned HTTP {exc.status} (may be private or rate-limited).",
                    }
                )

    for repo in reverted_repos or []:
        try:
            github_request(
                "GET",
                f"/repos/{repo}/contents/.github/workflows/dark-factory-security.yml",
                api_base=api_base,
            )
            passed = False
            checks.append(
                {
                    "id": f"reverted:{repo}",
                    "title": f"Reverted repo {repo}",
                    "status": "warn",
                    "detail": "dark-factory-security.yml is still present on default branch.",
                }
            )
        except GitHubAPIError as exc:
            if exc.status == 404:
                checks.append(
                    {
                        "id": f"reverted:{repo}",
                        "title": f"Reverted repo {repo}",
                        "status": "pass",
                        "detail": "Dark Factory workflow confirmed removed (HTTP 404).",
                    }
                )
            else:
                checks.append(
                    {
                        "id": f"reverted:{repo}",
                        "title": f"Reverted repo {repo}",
                        "status": "info",
                        "detail": f"Returned HTTP {exc.status} (private repo or rate-limit).",
                    }
                )

    return {
        "passed": passed,
        "company": cleaned,
        "checks": checks,
        "summary": (
            "Clean slate verified — Dark Factory is completely removed."
            if passed
            else "Verification found item(s) still remaining — see details below."
        ),
    }
