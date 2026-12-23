"""Enterprise GitHub label taxonomy and idempotent sync helper."""

from __future__ import annotations

import urllib.parse
from typing import Any

from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request

ENTERPRISE_LABELS: tuple[dict[str, str], ...] = (
    # AI Control
    {"name": "ai/ready", "color": "0e8a16", "description": "Human-approved task ready for AI agent pickup"},
    {"name": "ai/in-progress", "color": "1d76db", "description": "Actively being worked on by an AI agent"},
    {"name": "ai/generated", "color": "5319e7", "description": "Pull request authored by an AI coding agent"},
    {"name": "ai/needs-human", "color": "d93f0b", "description": "AI agent paused and requires human decision"},
    {"name": "ai/blocked", "color": "b60205", "description": "AI agent blocked by failing gate or missing spec"},
    # Type
    {"name": "type/feature", "color": "0075ca", "description": "New feature or user-facing capability"},
    {"name": "type/bug", "color": "d73a4a", "description": "Something is broken or behaving unexpectedly"},
    {"name": "type/chore", "color": "cfd3d7", "description": "Maintenance, cleanup, or tooling task"},
    {"name": "type/refactor", "color": "a2eeef", "description": "Internal code restructuring with no behavior change"},
    {"name": "type/security", "color": "b60205", "description": "Security fix, hardening, or vulnerability response"},
    {"name": "type/docs", "color": "0075ca", "description": "Documentation improvements"},
    {"name": "type/infra", "color": "5319e7", "description": "CI/CD, containers, cloud, or deployment infrastructure"},
    {"name": "type/hotfix", "color": "e11d48", "description": "Urgent production fix"},
    # Priority
    {"name": "priority/P0-critical", "color": "b60205", "description": "Drop everything — outage or active security risk"},
    {"name": "priority/P1-high", "color": "d93f0b", "description": "Must ship in the current sprint"},
    {"name": "priority/P2-medium", "color": "fbca04", "description": "Normal planned work"},
    {"name": "priority/P3-low", "color": "0e8a16", "description": "Nice-to-have or backlog item"},
    # Workflow Status
    {"name": "status/triage", "color": "ededed", "description": "Needs owner review and prioritization"},
    {"name": "status/blocked", "color": "b60205", "description": "Waiting on external dependency or decision"},
    {"name": "status/needs-review", "color": "fbca04", "description": "Ready for human code review"},
    {"name": "status/ready-to-merge", "color": "0e8a16", "description": "All gates green and approved — ready to merge"},
    # PR Size (auto-applied by pr-governance-gate)
    {"name": "size/XS", "color": "c2e0c6", "description": "PR under 50 changed lines"},
    {"name": "size/S", "color": "7ee787", "description": "PR 50–199 changed lines"},
    {"name": "size/M", "color": "fbca04", "description": "PR 200–499 changed lines"},
    {"name": "size/L", "color": "d93f0b", "description": "PR 500–800 changed lines"},
    {"name": "size/XL", "color": "b60205", "description": "PR exceeds size cap — split or override"},
    # Area (auto-applied by pr-governance-gate)
    {"name": "area/backend", "color": "1d76db", "description": "Backend API / service code"},
    {"name": "area/frontend", "color": "006b75", "description": "Frontend UI / web application"},
    {"name": "area/database", "color": "5319e7", "description": "Database schema, migrations, or SQL"},
    {"name": "area/security", "color": "b60205", "description": "Security policies, CODEOWNERS, or gate rules"},
    {"name": "area/ci-cd", "color": "0e8a16", "description": "GitHub Actions workflows, Docker, or deploy config"},
    {"name": "area/deps", "color": "0366d6", "description": "Dependency updates and lockfiles"},
    # Human Overrides (for pr-governance-gate)
    {"name": "override/allow-large-pr", "color": "f9d0c4", "description": "Human override allowing PR over blast-radius cap"},
    {"name": "override/allow-suppression", "color": "f9d0c4", "description": "Human override allowing reviewed suppression or test removal"},
    {"name": "override/no-issue", "color": "f9d0c4", "description": "Human override waiving linked Issue requirement"},
)

LEGACY_DEFAULT_LABELS: frozenset[str] = frozenset(
    {
        "bug",
        "documentation",
        "duplicate",
        "enhancement",
        "good first issue",
        "help wanted",
        "invalid",
        "question",
        "wontfix",
    }
)


def sync_repository_labels(
    *,
    repo: str,
    token: str,
    prune_defaults: bool = True,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Idempotently sync the enterprise label taxonomy to a GitHub repository."""
    existing_items: list[dict[str, Any]] = []
    try:
        for page in range(1, 11):
            _, batch = github_request(
                "GET",
                f"/repos/{repo}/labels?per_page=100&page={page}",
                token=token,
                api_base=api_base,
            )
            if not isinstance(batch, list):
                break
            existing_items.extend(item for item in batch if isinstance(item, dict))
            if len(batch) < 100:
                break
    except GitHubAPIError as exc:
        if exc.status in (403, 404):
            return {
                "status": "warn",
                "created": 0,
                "updated": 0,
                "pruned": 0,
                "detail": (
                    f"Could not sync labels on {repo} (HTTP {exc.status}: {exc.message}). "
                    "Ensure Admin Provisioner App has `issues: write` permission."
                ),
            }
        raise

    existing: dict[str, dict[str, Any]] = {}
    for item in existing_items:
        if item.get("name"):
            existing[str(item["name"]).lower()] = item

    created = 0
    updated = 0
    pruned = 0
    errors: list[str] = []

    for label in ENTERPRISE_LABELS:
        name = label["name"]
        color = label["color"].lower().lstrip("#")
        desc = label["description"]
        current = existing.get(name.lower())
        try:
            if current is None:
                github_request(
                    "POST",
                    f"/repos/{repo}/labels",
                    token=token,
                    data={"name": name, "color": color, "description": desc},
                    api_base=api_base,
                )
                created += 1
            else:
                cur_name = str(current["name"])
                cur_color = str(current.get("color") or "").lower().lstrip("#")
                cur_desc = str(current.get("description") or "")
                if cur_color != color or cur_desc != desc or cur_name != name:
                    encoded = urllib.parse.quote(cur_name, safe="")
                    github_request(
                        "PATCH",
                        f"/repos/{repo}/labels/{encoded}",
                        token=token,
                        data={"new_name": name, "color": color, "description": desc},
                        api_base=api_base,
                    )
                    updated += 1
        except GitHubAPIError as exc:
            if exc.status in (403, 404, 422):
                errors.append(f"{name}: HTTP {exc.status}")
                continue
            raise

    if prune_defaults:
        desired_lower = {lb["name"].lower() for lb in ENTERPRISE_LABELS}
        for lower_name, current in existing.items():
            if lower_name in LEGACY_DEFAULT_LABELS and lower_name not in desired_lower:
                encoded = urllib.parse.quote(str(current["name"]), safe="")
                try:
                    github_request(
                        "DELETE",
                        f"/repos/{repo}/labels/{encoded}",
                        token=token,
                        api_base=api_base,
                    )
                    pruned += 1
                except GitHubAPIError:
                    pass

    return {
        "status": "warn" if errors else "pass",
        "created": created,
        "updated": updated,
        "pruned": pruned,
        "total": len(ENTERPRISE_LABELS),
        "detail": (
            f"Synced {len(ENTERPRISE_LABELS)} enterprise labels "
            f"(created={created}, updated={updated}, pruned={pruned})"
            + (f"; warnings: {', '.join(errors[:5])}." if errors else ".")
        ),
    }
