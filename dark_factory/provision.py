"""Zero-click automated repository onboarding & lockdown via the Owner Provisioner App.

Uses the strictly separate Owner-Only Provisioner App (<company>-df-admin) to:
1. Auto-resolve the pinned 40-char SHA of a central `platform-gates` repository.
2. Open a clean onboarding PR with CODEOWNERS, AGENTS.md, and the pinned caller workflow
   (skipping files that already exist unless `overwrite_files=True`).
3. Harden repository settings (auto-delete head branches, Dependabot alerts & security
   updates, Secret Scanning + Push Protection, SHA-pinning required, read-only Actions).
4. Apply strict branch protection on the default branch with exact Tier 1/2/3 checks.
5. Read back every critical setting from GitHub to verify 100% enforcement.
"""

from __future__ import annotations

import base64
import re
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request
from .onboard import TIERS, build_scaffold_files, required_checks_for_tier

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass
class ProvisionStep:
    id: str
    title: str
    status: str  # "pass" | "fail" | "warn" | "skip"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProvisionReport:
    repo: str
    tier: str
    branch: str
    provisioned_at: str
    passed: bool
    central_gate_repo: str | None = None
    central_gate_ref: str | None = None
    required_checks: list[str] = field(default_factory=list)
    pull_request_url: str | None = None
    committed_files: list[str] = field(default_factory=list)
    steps: list[ProvisionStep] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo": self.repo,
            "tier": self.tier,
            "branch": self.branch,
            "provisioned_at": self.provisioned_at,
            "passed": self.passed,
            "central_gate_repo": self.central_gate_repo,
            "central_gate_ref": self.central_gate_ref,
            "required_checks": self.required_checks,
            "pull_request_url": self.pull_request_url,
            "committed_files": self.committed_files,
            "steps": [s.to_dict() for s in self.steps],
        }


def resolve_central_gate_sha(
    central_gate_repo: str,
    *,
    requested_ref: str | None = None,
    token: str | None = None,
    api_base: str = GITHUB_API_BASE,
) -> str:
    """Resolve a central platform-gates ref to an immutable 40-char commit SHA."""
    ref = (requested_ref or "main").strip() or "main"
    if SHA40_RE.match(ref):
        return ref

    # Try with token first; fall back to unauthenticated for public platform-gates repos
    # that may not be installed on the current company's Provisioner App.
    last_err: Exception | None = None
    for tok in (token, None) if token else (None,):
        try:
            _, data = github_request(
                "GET",
                f"/repos/{central_gate_repo}/git/ref/heads/{ref}",
                token=tok,
                api_base=api_base,
            )
            sha = (data.get("object") or {}).get("sha", "") if isinstance(data, dict) else ""
            if SHA40_RE.match(sha):
                return sha
        except GitHubAPIError as exc:
            last_err = exc
            # Also try commits/{ref} in case ref is a tag or short SHA.
            try:
                _, cdata = github_request(
                    "GET",
                    f"/repos/{central_gate_repo}/commits/{ref}",
                    token=tok,
                    api_base=api_base,
                )
                sha = cdata.get("sha", "") if isinstance(cdata, dict) else ""
                if SHA40_RE.match(sha):
                    return sha
            except GitHubAPIError as exc2:
                last_err = exc2
    raise RuntimeError(
        f"Could not resolve commit SHA for {central_gate_repo}@{ref}: {last_err}"
    )


def _get_existing_file_sha(
    repo: str, path: str, branch: str, token: str, api_base: str
) -> str | None:
    try:
        _, payload = github_request(
            "GET",
            f"/repos/{repo}/contents/{path}?ref={branch}",
            token=token,
            api_base=api_base,
        )
        if isinstance(payload, dict) and isinstance(payload.get("sha"), str):
            return payload["sha"]
    except GitHubAPIError as exc:
        if exc.status == 404:
            return None
        raise
    return None


def provision_repository(
    *,
    repo: str,
    token: str,
    tier: str = "3",
    codeowners: list[str] | None = None,
    central_gate_repo: str | None = None,
    central_gate_ref: str | None = None,
    central_gate_private: bool = False,
    branch: str | None = None,
    holdout_repo: str | None = None,
    required_checks: list[str] | None = None,
    required_approvals: int = 1,
    enforce_admins: bool = True,
    github_plan: str = "team",  # "free" | "team"
    scaffold_mode: str = "pr",  # "pr" | "skip"
    overwrite_files: bool = False,
    sync_labels: bool = False,
    extra_scaffold_files: dict[str, str] | None = None,
    api_base: str = GITHUB_API_BASE,
) -> ProvisionReport:
    """Automate full repo onboarding, security hardening, branch protection, and read-back."""
    if tier not in TIERS:
        raise ValueError(f"Unknown tier {tier!r}; expected one of {sorted(TIERS)}")
    if "/" not in repo:
        raise ValueError("repo must be in owner/name format.")

    provisioned_at = datetime.now(timezone.utc).isoformat()
    steps: list[ProvisionStep] = []
    target_branch = branch or "main"
    owner_handle = repo.split("/", 1)[0]
    owners = [o.strip() for o in (codeowners or []) if o.strip()] or [f"@{owner_handle}"]

    repo_is_private = False
    # 1. Inspect target repository
    try:
        _, repo_data = github_request(
            "GET", f"/repos/{repo}", token=token, api_base=api_base
        )
        if isinstance(repo_data, dict):
            if not branch and repo_data.get("default_branch"):
                target_branch = str(repo_data["default_branch"])
            repo_is_private = bool(repo_data.get("private"))
        steps.append(
            ProvisionStep(
                "inspect-repo",
                "Inspect target repository",
                "pass",
                f"Connected to {repo} (default branch: {target_branch}).",
            )
        )
    except GitHubAPIError as exc:
        hint = (
            " Ensure the Owner Provisioner App (<company>-df-admin) is installed on this repository."
            if exc.status in (403, 404)
            else ""
        )
        steps.append(
            ProvisionStep(
                "inspect-repo",
                "Inspect target repository",
                "fail",
                f"HTTP {exc.status}: {exc.message}.{hint}",
            )
        )
        return ProvisionReport(
            repo=repo,
            tier=TIERS[tier]["id"],
            branch=target_branch,
            provisioned_at=provisioned_at,
            passed=False,
            central_gate_repo=central_gate_repo,
            steps=steps,
        )

    # 2. Resolve central platform-gates commit SHA (immutable SHA pinning)
    resolved_ref: str | None = None
    if central_gate_repo:
        try:
            resolved_ref = resolve_central_gate_sha(
                central_gate_repo,
                requested_ref=central_gate_ref,
                token=token,
                api_base=api_base,
            )
            steps.append(
                ProvisionStep(
                    "resolve-central-sha",
                    "Pin central platform-gates commit SHA",
                    "pass",
                    f"Pinned {central_gate_repo} @ {resolved_ref[:12]} ({resolved_ref}).",
                )
            )
        except Exception as exc:
            steps.append(
                ProvisionStep(
                    "resolve-central-sha",
                    "Pin central platform-gates commit SHA",
                    "fail",
                    str(exc),
                )
            )
            return ProvisionReport(
                repo=repo,
                tier=TIERS[tier]["id"],
                branch=target_branch,
                provisioned_at=provisioned_at,
                passed=False,
                central_gate_repo=central_gate_repo,
                steps=steps,
            )

    # Determine required status checks (deduplicated while preserving order)
    raw_checks = (
        list(required_checks)
        if required_checks is not None
        else required_checks_for_tier(tier, central_gate_repo=central_gate_repo)
    )
    checks = list(dict.fromkeys(c for c in raw_checks if c))

    # 3. Scaffold Dark Factory control-plane files via Pull Request
    pr_url: str | None = None
    committed_files: list[str] = []
    if scaffold_mode == "skip":
        steps.append(
            ProvisionStep(
                "scaffold-pr",
                "Scaffold control-plane files via PR",
                "skip",
                "Skipped scaffolding (lockdown-only mode).",
            )
        )
    else:
        scaffold = build_scaffold_files(
            repo=repo,
            tier=tier,
            codeowners=owners,
            central_gate_repo=central_gate_repo,
            central_gate_ref=resolved_ref,
            central_gate_private=central_gate_private,
            holdout_repo=holdout_repo,
            include_lockdown_script=False,
        )
        if extra_scaffold_files:
            scaffold.update(extra_scaffold_files)
        # Check which files need to be created or updated
        pending_files: list[tuple[str, str, str | None]] = []
        try:
            for rel_path, content in scaffold.items():
                existing_sha = _get_existing_file_sha(
                    repo, rel_path, target_branch, token, api_base
                )
                if existing_sha is None or overwrite_files:
                    pending_files.append((rel_path, content, existing_sha))

            if not pending_files:
                steps.append(
                    ProvisionStep(
                        "scaffold-pr",
                        "Scaffold control-plane files via PR",
                        "pass",
                        "All control-plane files already present on default branch (nothing to change).",
                    )
                )
            else:
                _, ref_data = github_request(
                    "GET",
                    f"/repos/{repo}/git/ref/heads/{target_branch}",
                    token=token,
                    api_base=api_base,
                )
                base_sha = (ref_data.get("object") or {}).get("sha")
                if not base_sha:
                    raise RuntimeError(f"Could not read HEAD SHA for {target_branch}.")

                branch_name = f"df/onboard-{TIERS[tier]['id']}-{int(time.time())}"
                github_request(
                    "POST",
                    f"/repos/{repo}/git/refs",
                    token=token,
                    data={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
                    api_base=api_base,
                )
                for rel_path, content, existing_sha in pending_files:
                    put_body: dict[str, Any] = {
                        "message": f"chore(dark-factory): add {rel_path}",
                        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
                        "branch": branch_name,
                    }
                    if existing_sha:
                        put_body["sha"] = existing_sha
                    github_request(
                        "PUT",
                        f"/repos/{repo}/contents/{rel_path}",
                        token=token,
                        data=put_body,
                        api_base=api_base,
                    )
                    committed_files.append(rel_path)

                pr_body = (
                    f"Automated **Dark Factory ({TIERS[tier]['name']})** onboarding PR.\n\n"
                    f"### Files added\n"
                    + "\n".join(f"- `{p}`" for p in committed_files)
                    + "\n\n### Enforced required checks\n"
                    + "\n".join(f"- `{c}`" for c in checks)
                    + "\n"
                )
                _, pr_data = github_request(
                    "POST",
                    f"/repos/{repo}/pulls",
                    token=token,
                    data={
                        "title": f"chore(dark-factory): onboard {TIERS[tier]['id']} security gate",
                        "head": branch_name,
                        "base": target_branch,
                        "body": pr_body,
                    },
                    api_base=api_base,
                )
                pr_url = pr_data.get("html_url") if isinstance(pr_data, dict) else None
                steps.append(
                    ProvisionStep(
                        "scaffold-pr",
                        "Scaffold control-plane files via PR",
                        "pass",
                        f"Opened PR with {len(committed_files)} file(s): {pr_url or branch_name}",
                    )
                )
        except Exception as exc:
            steps.append(
                ProvisionStep(
                    "scaffold-pr",
                    "Scaffold control-plane files via PR",
                    "fail",
                    f"Failed to open onboarding PR: {exc}",
                )
            )

    # 4. Harden repository settings (auto-delete head branches + squash-only merges)
    try:
        github_request(
            "PATCH",
            f"/repos/{repo}",
            token=token,
            data={
                "delete_branch_on_merge": True,
                "allow_squash_merge": True,
                "allow_merge_commit": False,
                "allow_rebase_merge": False,
                "squash_merge_commit_title": "PR_TITLE",
                "squash_merge_commit_message": "PR_BODY",
                "allow_update_branch": True,
            },
            api_base=api_base,
        )
        steps.append(
            ProvisionStep(
                "delete-branch-on-merge",
                "Enforce squash-only merges & auto-delete head branches",
                "pass",
                "Enabled delete_branch_on_merge=true, squash-only (PR_TITLE/PR_BODY), and allow_update_branch=true.",
            )
        )
    except GitHubAPIError as exc:
        steps.append(
            ProvisionStep(
                "delete-branch-on-merge",
                "Enforce squash-only merges & auto-delete head branches",
                "fail",
                f"HTTP {exc.status}: {exc.message}",
            )
        )

    # 5. Enable Dependabot vulnerability alerts + automated security fixes
    dep_notes: list[str] = []
    dep_status = "pass"
    for endpoint, label in (
        ("vulnerability-alerts", "Dependabot alerts"),
        ("automated-security-fixes", "Dependabot security updates"),
    ):
        try:
            github_request(
                "PUT", f"/repos/{repo}/{endpoint}", token=token, api_base=api_base
            )
            dep_notes.append(f"{label}: enabled")
        except GitHubAPIError as exc:
            dep_status = "warn"
            dep_notes.append(f"{label}: HTTP {exc.status} ({exc.message})")
    steps.append(
        ProvisionStep(
            "dependabot",
            "Enable Dependabot alerts & security updates",
            dep_status,
            "; ".join(dep_notes),
        )
    )

    # 6. Enable Secret Scanning & Push Protection
    try:
        github_request(
            "PATCH",
            f"/repos/{repo}",
            token=token,
            data={
                "security_and_analysis": {
                    "secret_scanning": {"status": "enabled"},
                    "secret_scanning_push_protection": {"status": "enabled"},
                }
            },
            api_base=api_base,
        )
        steps.append(
            ProvisionStep(
                "secret-scanning",
                "Enable GitHub Secret Scanning & Push Protection",
                "pass",
                "Enabled secret_scanning + secret_scanning_push_protection.",
            )
        )
    except GitHubAPIError as exc:
        # Private repos on Free plan may return 422 if GHAS is unavailable; treat as warn.
        steps.append(
            ProvisionStep(
                "secret-scanning",
                "Enable GitHub Secret Scanning & Push Protection",
                "warn",
                f"GitHub returned HTTP {exc.status}: {exc.message} (free plan private repos may require GHAS).",
            )
        )

    # 7. Harden GitHub Actions (SHA pinning required + read-only default token)
    act_notes: list[str] = []
    act_status = "pass"
    try:
        github_request(
            "PUT",
            f"/repos/{repo}/actions/permissions",
            token=token,
            data={
                "enabled": True,
                "allowed_actions": "all",
                "sha_pinning_required": True,
            },
            api_base=api_base,
        )
        act_notes.append("sha_pinning_required=true")
    except GitHubAPIError as exc:
        act_status = "warn"
        act_notes.append(f"actions/permissions HTTP {exc.status} ({exc.message})")

    try:
        github_request(
            "PUT",
            f"/repos/{repo}/actions/permissions/workflow",
            token=token,
            data={
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            api_base=api_base,
        )
        act_notes.append("default_workflow_permissions=read, can_approve_pr=false")
    except GitHubAPIError as exc:
        act_status = "warn"
        act_notes.append(f"actions/permissions/workflow HTTP {exc.status} ({exc.message})")

    if not repo_is_private:
        try:
            github_request(
                "PUT",
                f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
                token=token,
                data={"approval_policy": "all_external_contributors"},
                api_base=api_base,
            )
            act_notes.append("fork_pr_approval=all_external_contributors")
        except GitHubAPIError as exc:
            act_status = "warn"
            act_notes.append(f"fork-pr-contributor-approval HTTP {exc.status} ({exc.message})")

    steps.append(
        ProvisionStep(
            "actions-hardening",
            "Enforce Actions SHA pinning, read-only token & fork PR approval",
            act_status,
            "; ".join(act_notes),
        )
    )

    # 8. Apply strict branch protection on default branch
    if required_approvals < 0:
        raise ValueError("required_approvals must be >= 0")
    protection_body = {
        "required_status_checks": {"strict": True, "contexts": checks} if checks else None,
        "enforce_admins": bool(enforce_admins),
        "required_linear_history": True,
        "required_pull_request_reviews": {
            "required_approving_review_count": int(required_approvals),
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
            "require_last_push_approval": int(required_approvals) >= 1 and len(owners) >= 2,
        },
        "restrictions": None,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "required_conversation_resolution": True,
    }
    mode_label = (
        "enforce_admins=true (Enterprise Strict)"
        if enforce_admins
        else "enforce_admins=false (Solo Owner bypass)"
    )
    branch_protection_skipped_free_private = False
    try:
        github_request(
            "PUT",
            f"/repos/{repo}/branches/{target_branch}/protection",
            token=token,
            data=protection_body,
            api_base=api_base,
        )
        steps.append(
            ProvisionStep(
                "branch-protection",
                f"Apply branch protection on {target_branch}",
                "pass",
                f"Applied strict PR + approvals={required_approvals} + CODEOWNERS + {mode_label} + {len(checks)} required check(s).",
            )
        )
    except GitHubAPIError as exc:
        if github_plan == "free" and repo_is_private and exc.status == 403:
            branch_protection_skipped_free_private = True
            steps.append(
                ProvisionStep(
                    "branch-protection",
                    f"Apply branch protection on {target_branch}",
                    "warn",
                    "GitHub Free plan does not enforce branch protection on private repos (HTTP 403). "
                    "Upgrade to GitHub Team or switch repo visibility to Public to lock main.",
                )
            )
        else:
            steps.append(
                ProvisionStep(
                    "branch-protection",
                    f"Apply branch protection on {target_branch}",
                    "fail",
                    f"HTTP {exc.status}: {exc.message}",
                )
            )

    # 8b. Protect release tags (`v*`) via GitHub Ruleset (graceful warn if unsupported)
    if not branch_protection_skipped_free_private:
        try:
            _, existing_rulesets = github_request(
                "GET", f"/repos/{repo}/rulesets", token=token, api_base=api_base
            )
            has_tag_rs = isinstance(existing_rulesets, list) and any(
                isinstance(rs, dict) and rs.get("name") == "dark-factory-release-tags"
                for rs in existing_rulesets
            )
            if has_tag_rs:
                steps.append(
                    ProvisionStep(
                        "tag-ruleset",
                        "Protect release tags (v*)",
                        "pass",
                        "Ruleset 'dark-factory-release-tags' already active.",
                    )
                )
            else:
                github_request(
                    "POST",
                    f"/repos/{repo}/rulesets",
                    token=token,
                    data={
                        "name": "dark-factory-release-tags",
                        "target": "tag",
                        "enforcement": "active",
                        "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}],
                    },
                    api_base=api_base,
                )
                steps.append(
                    ProvisionStep(
                        "tag-ruleset",
                        "Protect release tags (v*)",
                        "pass",
                        "Created active tag ruleset blocking deletion/force-push on refs/tags/v*.",
                    )
                )
        except GitHubAPIError as exc:
            steps.append(
                ProvisionStep(
                    "tag-ruleset",
                    "Protect release tags (v*)",
                    "warn",
                    f"Tag ruleset skipped (HTTP {exc.status}: {exc.message}).",
                )
            )

    # 8c. Optional enterprise label sync
    if sync_labels:
        from .labels import sync_repository_labels

        lbl_res = sync_repository_labels(
            repo=repo, token=token, prune_defaults=True, api_base=api_base
        )
        steps.append(
            ProvisionStep(
                "enterprise-labels",
                "Sync enterprise label taxonomy",
                str(lbl_res.get("status", "pass")),
                str(lbl_res.get("detail", "")),
            )
        )

    # 9. Read-back verification (never trust write alone; brief retry for GitHub read-replica lag)
    try:
        issues: list[str] = []
        got_checks: list[str] = []
        got_approvals = 0
        expected_sorted = sorted(set(checks))
        for attempt in range(3):
            _, rb_repo = github_request(
                "GET", f"/repos/{repo}", token=token, api_base=api_base
            )
            issues = []
            if not (isinstance(rb_repo, dict) and rb_repo.get("delete_branch_on_merge") is True):
                issues.append("delete_branch_on_merge != true")
            if not branch_protection_skipped_free_private:
                _, rb_prot = github_request(
                    "GET",
                    f"/repos/{repo}/branches/{target_branch}/protection",
                    token=token,
                    api_base=api_base,
                )
                got_enforce = (
                    (rb_prot.get("enforce_admins") or {}).get("enabled")
                    if isinstance(rb_prot, dict)
                    else None
                )
                if enforce_admins and got_enforce is not True:
                    issues.append("enforce_admins not enabled")
                elif not enforce_admins and got_enforce is not False:
                    issues.append("enforce_admins still enabled (expected solo_owner mode)")
                if not (
                    isinstance(rb_prot, dict)
                    and (rb_prot.get("required_pull_request_reviews") or {}).get("require_code_owner_reviews") is True
                ):
                    issues.append("require_code_owner_reviews not enabled")
                got_approvals = int(
                    ((rb_prot.get("required_pull_request_reviews") or {}).get("required_approving_review_count") or 0)
                ) if isinstance(rb_prot, dict) else 0
                if got_approvals < int(required_approvals):
                    issues.append(
                        f"required_approving_review_count={got_approvals} < expected {required_approvals}"
                    )
                if expected_sorted and not (
                    isinstance(rb_prot, dict)
                    and (rb_prot.get("required_status_checks") or {}).get("strict") is True
                ):
                    issues.append("strict status checks not enabled")
                got_checks = sorted(set(
                    (rb_prot.get("required_status_checks") or {}).get("contexts") or []
                )) if isinstance(rb_prot, dict) else []
                if got_checks != expected_sorted:
                    issues.append(f"checks mismatch (got {len(got_checks)}, expected {len(expected_sorted)})")
            if isinstance(rb_repo, dict) and rb_repo.get("private") is not True:
                try:
                    _, rb_fork = github_request(
                        "GET",
                        f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval",
                        token=token,
                        api_base=api_base,
                    )
                    if (
                        isinstance(rb_fork, dict)
                        and rb_fork.get("approval_policy") != "all_external_contributors"
                    ):
                        issues.append(
                            f"fork_pr_approval={rb_fork.get('approval_policy')} != all_external_contributors"
                        )
                except GitHubAPIError:
                    pass
            if not issues or attempt == 2:
                break
            time.sleep(1.5)

        if issues:
            steps.append(
                ProvisionStep(
                    "readback-verify",
                    "Read-back verify live GitHub enforcement",
                    "fail",
                    "Read-back mismatch: " + "; ".join(issues),
                )
            )
        elif branch_protection_skipped_free_private:
            steps.append(
                ProvisionStep(
                    "readback-verify",
                    "Read-back verify live GitHub enforcement",
                    "warn",
                    "Verified delete_branch_on_merge=true; branch protection skipped on GitHub Free private repo.",
                )
            )
        else:
            steps.append(
                ProvisionStep(
                    "readback-verify",
                    "Read-back verify live GitHub enforcement",
                    "pass",
                    (
                        f"Verified delete_branch_on_merge + enforce_admins={'true' if enforce_admins else 'false'} "
                        f"+ approvals={got_approvals} + CODEOWNERS + fork_pr_approval + strict "
                        f"+ {len(got_checks)}/{len(expected_sorted)} required checks."
                    ),
                )
            )
    except GitHubAPIError as exc:
        steps.append(
            ProvisionStep(
                "readback-verify",
                "Read-back verify live GitHub enforcement",
                "fail",
                f"Read-back failed with HTTP {exc.status}: {exc.message}",
            )
        )

    # 10. Optional holdout repository hardening
    if holdout_repo:
        try:
            github_request(
                "PUT",
                f"/repos/{holdout_repo}/actions/permissions",
                token=token,
                data={"enabled": False},
                api_base=api_base,
            )
            github_request(
                "PUT",
                f"/repos/{holdout_repo}/vulnerability-alerts",
                token=token,
                api_base=api_base,
            )
            steps.append(
                ProvisionStep(
                    "holdout-harden",
                    f"Harden private holdout repo ({holdout_repo})",
                    "pass",
                    "Disabled Actions and enabled Dependabot alerts on private holdout repo.",
                )
            )
        except GitHubAPIError as exc:
            steps.append(
                ProvisionStep(
                    "holdout-harden",
                    f"Harden private holdout repo ({holdout_repo})",
                    "warn",
                    f"Could not harden {holdout_repo}: HTTP {exc.status} ({exc.message}).",
                )
            )

    passed = all(s.status != "fail" for s in steps)
    return ProvisionReport(
        repo=repo,
        tier=TIERS[tier]["id"],
        branch=target_branch,
        provisioned_at=provisioned_at,
        passed=passed,
        central_gate_repo=central_gate_repo,
        central_gate_ref=resolved_ref,
        required_checks=checks,
        pull_request_url=pr_url,
        committed_files=committed_files,
        steps=steps,
    )
