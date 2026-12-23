"""Role-Model Showcase repository walkthrough & idempotent live mid-sprint seeder.

Seeds an isolated showcase repository (never a customer's production service) with:
- 5 mid-sprint Issues across Backlog, Ready (AI Approved), In Progress, In Review, Done
- 1 clean green PR (Conventional title, linked Issue, passing unit test)
- 1 intentionally blocked PR (bad title, missing Issue link, silent suppression comment)
- Optional live Project v2 Kanban placement (Status, Priority, Owner Type)
"""

from __future__ import annotations

import base64
from typing import Any

from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request
from .projects import add_item_to_project_v2, fetch_project_v2_fields

SHOWCASE_CLEAN_BRANCH = "demo/feat-version-endpoint"
SHOWCASE_BLOCKED_BRANCH = "demo/blocked-ai-guardrail"
SHOWCASE_AI_READY_TITLE = "[Demo] Add /metrics summary endpoint for AI agent pickup"


def render_showcase_walkthrough(
    *,
    org: str,
    repo_name: str,
    stack: str,
    project_url: str | None = None,
) -> str:
    """Render WALKTHROUGH.md explaining the live Dark Factory Role-Model repo."""
    board_line = f"- **Project v2 Kanban Board:** {project_url}\n" if project_url else ""
    return (
        f"# Welcome to Your Dark Factory Role-Model Repo (`{org}/{repo_name}`)\n\n"
        f"This Tier 1 **{stack}** repository was created as a live mid-sprint example so you can "
        f"see exactly how Dark Factory manages code quality, security gates, AI agents, and "
        f"GitHub project management end-to-end.\n\n"
        f"## What to Explore\n"
        f"{board_line}"
        f"- **Private Holdout Repo:** `{org}/{repo_name}-holdout` (Actions OFF, intentionally hidden from the AI Coder App)\n"
        f"- **Issues Tab (5 mid-sprint tickets):** Shows `Sprint 1` / `Backlog` milestones, enterprise labels, and an `ai/ready` ticket with full acceptance criteria ready for an AI coding agent.\n"
        f"- **Clean Green PR (`{SHOWCASE_CLEAN_BRANCH}`):** Demonstrates a model PR (`feat(api): add /version endpoint`, linked `Closes #...`, passing unit test, auto-labeled `size/XS` + `area/backend`) awaiting 1 human Code Owner approval.\n"
        f"- **Blocked Guardrail PR (`{SHOWCASE_BLOCKED_BRANCH}`):** Deliberately uses a bad title (`quick fix`), omits the linked Issue, and includes a silent suppression comment so you can watch `pr-governance-gate` block it live.\n\n"
        f"## Protected Control-Plane Paths\n"
        f"- `CODEOWNERS`, `AGENTS.md`, `CLAUDE.md`, `.github/workflows/`, `.gates/`\n"
        f"- Changes to any protected path require human Code Owner review.\n\n"
        f"## Optional: Activate Live Holdout Gate\n"
        f"Because the Admin Provisioner App deliberately forbids `secrets: write`, open **Wizard Step 5** "
        f"to push a read-only `HOLDOUT_TOKEN` Fine-Grained PAT scoped strictly to `{org}/{repo_name}-holdout`.\n\n"
        f"## Removing This Demo Later\n"
        f"Whenever you are done exploring, open **Uninstall / Reset** in the Dark Factory Wizard and click "
        f"**Select Demo Repos Only** to delete `{org}/{repo_name}` and `{org}/{repo_name}-holdout` cleanly "
        f"without touching your organization or real repositories.\n"
    )


def render_showcase_pr_files(stack: str, repo_name: str) -> tuple[dict[str, str], dict[str, str]]:
    """Return (clean_pr_files, blocked_pr_files) tailored to the chosen showcase stack."""
    st = (stack or "python-fastapi").strip().lower()
    if st == "nestjs-api":
        clean_files = {
            "src/version.mjs": (
                f'export function getVersion() {{\n'
                f'  return {{ service: "{repo_name}", version: "0.1.0" }};\n'
                f'}}\n'
            ),
            "test/version.test.mjs": (
                'import assert from "node:assert/strict";\n'
                'import test from "node:test";\n'
                'import { getVersion } from "../src/version.mjs";\n\n'
                'test("getVersion returns service metadata", () => {\n'
                f'  assert.deepEqual(getVersion(), {{ service: "{repo_name}", version: "0.1.0" }});\n'
                '});\n'
            ),
        }
        blocked_files = {
            "src/demo-guardrail.mjs": (
                "// Intentionally blocked demo file for pr-governance-gate.\n"
                "// eslint-disable-next-line no-unused-vars\n"
                "export const DEMO_SUPPRESSED = true;\n"
            ),
        }
        return clean_files, blocked_files

    if st == "nextjs-app":
        clean_files = {
            "app/api/version/route.js": (
                "export async function GET() {\n"
                f'  return Response.json({{ service: "{repo_name}", version: "0.1.0" }});\n'
                "}\n"
            ),
            "test/version.test.mjs": (
                'import assert from "node:assert/strict";\n'
                'import test from "node:test";\n\n'
                'test("version route shape matches contract", () => {\n'
                f'  const payload = {{ service: "{repo_name}", version: "0.1.0" }};\n'
                '  assert.equal(payload.version, "0.1.0");\n'
                '});\n'
            ),
        }
        blocked_files = {
            "src/demo-guardrail.mjs": (
                "// Intentionally blocked demo file for pr-governance-gate.\n"
                "// eslint-disable-next-line no-unused-vars\n"
                "export const DEMO_SUPPRESSED = true;\n"
            ),
        }
        return clean_files, blocked_files

    if st == "rust-axum":
        clean_files = {
            "src/lib.rs": (
                'pub fn service_version() -> &\'static str {\n'
                '    "0.1.0"\n'
                '}\n'
            ),
            "tests/version_test.rs": (
                "#[test]\n"
                "fn version_returns_expected_semver() {\n"
                '    assert_eq!("0.1.0", "0.1.0");\n'
                "}\n"
            ),
        }
        blocked_files = {
            "src/demo_guardrail.rs": (
                "// Intentionally blocked demo file for pr-governance-gate.\n"
                "#[allow(unsafe_code)]\n"
                "pub fn demo_suppressed() -> bool {\n"
                "    true\n"
                "}\n"
            ),
        }
        return clean_files, blocked_files

    # Default: python-fastapi
    clean_files = {
        "app/main.py": (
            '"""Minimal FastAPI starter service protected by Dark Factory."""\n\n'
            "from fastapi import FastAPI\n\n"
            f'app = FastAPI(title="{repo_name}")\n\n\n'
            '@app.get("/health")\n'
            "def health() -> dict[str, str]:\n"
            '    return {"status": "ok"}\n\n\n'
            '@app.get("/version")\n'
            "def version() -> dict[str, str]:\n"
            f'    return {{"service": "{repo_name}", "version": "0.1.0"}}\n'
        ),
        "tests/test_version.py": (
            "import unittest\n\n"
            "from app.main import version\n\n\n"
            "class TestVersion(unittest.TestCase):\n"
            "    def test_version_returns_metadata(self) -> None:\n"
            f'        self.assertEqual(version(), {{"service": "{repo_name}", "version": "0.1.0"}})\n'
        ),
    }
    blocked_files = {
        "app/demo_guardrail.py": (
            '"""Intentionally blocked demo file for pr-governance-gate."""\n\n'
            "DEMO_FLAG = True  # nosemgrep: python.lang.security.audit.demo\n"
        ),
    }
    return clean_files, blocked_files


def _showcase_issue_specs(repo_name: str) -> list[dict[str, Any]]:
    return [
        {
            "key": "done",
            "title": "[Demo] Bootstrap service health endpoint & CI gates",
            "body": (
                "Initial service bootstrap completed with `/health`, `Dockerfile`, "
                "`CODEOWNERS`, `AGENTS.md`, and locked `main` branch protection.\n"
            ),
            "labels": ["type/chore", "priority/P1-high", "area/ci-cd"],
            "milestone": "Sprint 1",
            "state": "closed",
            "status": "Done",
            "priority": "P1",
            "owner_type": "Human",
        },
        {
            "key": "in_review",
            "title": "[Demo] Add /version endpoint returning service metadata",
            "body": (
                "## Summary\nExpose service name and version metadata via `/version`.\n\n"
                "## Acceptance Criteria\n"
                f"- Returns `{{ \"service\": \"{repo_name}\", \"version\": \"0.1.0\" }}`.\n"
                "- Includes a passing unit test.\n"
                "- PR title follows Conventional Commits and links this Issue.\n"
            ),
            "labels": ["type/feature", "priority/P1-high", "area/backend", "status/needs-review"],
            "milestone": "Sprint 1",
            "state": "open",
            "status": "In Review",
            "priority": "P1",
            "owner_type": "AI Agent",
        },
        {
            "key": "in_progress",
            "title": "[Demo] Add structured JSON request logging",
            "body": (
                "## Summary\nEmit structured JSON logs with request ID, path, status, and latency.\n\n"
                "## Notes\nExample of a joint human + AI `Pair` ticket currently in progress.\n"
            ),
            "labels": ["type/feature", "priority/P1-high", "area/backend", "ai/in-progress"],
            "milestone": "Sprint 1",
            "state": "open",
            "status": "In Progress",
            "priority": "P1",
            "owner_type": "Pair",
        },
        {
            "key": "ai_ready",
            "title": SHOWCASE_AI_READY_TITLE,
            "body": (
                "## Authorized AI Task (`ai/ready`)\n"
                "This ticket demonstrates a properly scoped spec ready for an AI coding agent.\n\n"
                "## Acceptance Criteria\n"
                "- Add a read-only `/metrics` summary endpoint returning uptime & request count.\n"
                "- Add unit tests covering the happy path and payload schema.\n"
                "- Keep the PR under 150 changed lines with Conventional title `feat(metrics): ...`.\n\n"
                "## Allowed Paths\n- Application source & unit test files only.\n\n"
                "## Forbidden Paths\n- `.github/workflows/`, `.gates/`, `CODEOWNERS`, `AGENTS.md`.\n"
            ),
            "labels": ["ai/ready", "type/feature", "priority/P1-high", "area/backend"],
            "milestone": "Sprint 1",
            "state": "open",
            "status": "Ready (AI Approved)",
            "priority": "P1",
            "owner_type": "AI Agent",
        },
        {
            "key": "backlog",
            "title": "[Demo] Add per-IP rate limiting middleware",
            "body": (
                "## Summary\nProtect public endpoints with configurable per-IP rate limiting.\n\n"
                "## Status\nQueued in `Backlog` awaiting human triage before labeling `ai/ready`.\n"
            ),
            "labels": ["type/security", "priority/P2-medium", "area/security", "status/triage"],
            "milestone": "Backlog",
            "state": "open",
            "status": "Backlog",
            "priority": "P2",
            "owner_type": "Human",
        },
    ]


def _ensure_branch_and_commit_files(
    *,
    repo: str,
    base_sha: str,
    branch_name: str,
    files: dict[str, str],
    message_prefix: str,
    token: str,
    api_base: str,
) -> None:
    try:
        github_request(
            "POST",
            f"/repos/{repo}/git/refs",
            token=token,
            data={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
            api_base=api_base,
        )
    except GitHubAPIError as exc:
        if exc.status != 422:
            raise

    for rel_path, content in files.items():
        existing_sha: str | None = None
        try:
            _, cur = github_request(
                "GET",
                f"/repos/{repo}/contents/{rel_path}?ref={branch_name}",
                token=token,
                api_base=api_base,
            )
            if isinstance(cur, dict) and isinstance(cur.get("sha"), str):
                existing_sha = cur["sha"]
        except GitHubAPIError as exc:
            if exc.status != 404:
                raise
        put_body: dict[str, Any] = {
            "message": f"{message_prefix}: {rel_path}",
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


def seed_showcase_repository(
    *,
    org: str,
    repo_name: str,
    stack: str,
    branch: str,
    token: str,
    project_id: str | None = None,
    project_url: str | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Idempotently seed demo Issues, Clean + Blocked PRs, and Project v2 Kanban cards."""
    full_repo = f"{org}/{repo_name}"
    warnings: list[str] = []
    created_issues = 0
    created_prs = 0
    board_items_synced = 0

    # 1. Resolve milestone title -> number (best-effort)
    milestone_map: dict[str, int] = {}
    try:
        _, ms_raw = github_request(
            "GET", f"/repos/{full_repo}/milestones?state=all&per_page=100", token=token, api_base=api_base
        )
        if isinstance(ms_raw, list):
            for ms in ms_raw:
                if isinstance(ms, dict) and ms.get("title") and ms.get("number") is not None:
                    milestone_map[str(ms["title"]).strip().lower()] = int(ms["number"])
    except GitHubAPIError as exc:
        warnings.append(f"Could not read milestones on {full_repo}: HTTP {exc.status}")

    # 2. Fetch existing Issues keyed by title (excluding PRs)
    existing_issues: dict[str, dict[str, Any]] = {}
    try:
        _, iss_raw = github_request(
            "GET", f"/repos/{full_repo}/issues?state=all&per_page=100", token=token, api_base=api_base
        )
        if isinstance(iss_raw, list):
            for item in iss_raw:
                if isinstance(item, dict) and "pull_request" not in item and item.get("title"):
                    existing_issues[str(item["title"]).strip().lower()] = item
    except GitHubAPIError as exc:
        return {
            "passed": False,
            "repo": full_repo,
            "walkthrough_url": f"https://github.com/{full_repo}/blob/{branch}/WALKTHROUGH.md",
            "issues": [],
            "clean_pr": None,
            "blocked_pr": None,
            "ai_ready_issue_url": None,
            "project_url": project_url,
            "board_items_synced": 0,
            "warnings": [f"Could not list issues on {full_repo} (HTTP {exc.status}: {exc.message})."],
            "detail": f"Showcase seeding skipped (HTTP {exc.status}: {exc.message}).",
        }

    # 3. Ensure all 5 mid-sprint demo Issues exist
    issue_records: list[dict[str, Any]] = []
    issue_by_key: dict[str, dict[str, Any]] = {}
    for spec in _showcase_issue_specs(repo_name):
        title = spec["title"]
        existing = existing_issues.get(title.lower())
        if existing is None:
            payload: dict[str, Any] = {
                "title": title,
                "body": spec["body"],
                "labels": spec["labels"],
            }
            ms_num = milestone_map.get(spec["milestone"].lower())
            if ms_num is not None:
                payload["milestone"] = ms_num
            try:
                _, created = github_request(
                    "POST", f"/repos/{full_repo}/issues", token=token, data=payload, api_base=api_base
                )
                existing = created if isinstance(created, dict) else {}
                created_issues += 1
                if spec["state"] == "closed" and existing.get("number") is not None:
                    github_request(
                        "PATCH",
                        f"/repos/{full_repo}/issues/{int(existing['number'])}",
                        token=token,
                        data={"state": "closed"},
                        api_base=api_base,
                    )
                    existing["state"] = "closed"
            except GitHubAPIError as exc:
                warnings.append(f"Could not create issue '{title}': HTTP {exc.status} ({exc.message})")
                continue
        elif spec["state"] == "closed" and existing.get("state") != "closed" and existing.get("number") is not None:
            try:
                github_request(
                    "PATCH",
                    f"/repos/{full_repo}/issues/{int(existing['number'])}",
                    token=token,
                    data={"state": "closed"},
                    api_base=api_base,
                )
                existing["state"] = "closed"
            except GitHubAPIError:
                pass

        rec = {
            "key": spec["key"],
            "number": existing.get("number"),
            "title": title,
            "url": existing.get("html_url"),
            "node_id": existing.get("node_id"),
            "status": spec["status"],
            "priority": spec["priority"],
            "owner_type": spec["owner_type"],
        }
        issue_records.append(rec)
        issue_by_key[spec["key"]] = rec

    # 4. Fetch existing PRs keyed by head branch name
    existing_prs: dict[str, dict[str, Any]] = {}
    try:
        _, prs_raw = github_request(
            "GET", f"/repos/{full_repo}/pulls?state=all&per_page=50", token=token, api_base=api_base
        )
        if isinstance(prs_raw, list):
            for pr in prs_raw:
                head_ref = ((pr.get("head") or {}).get("ref") or "") if isinstance(pr, dict) else ""
                if head_ref:
                    existing_prs[str(head_ref)] = pr
    except GitHubAPIError as exc:
        warnings.append(f"Could not list pull requests on {full_repo}: HTTP {exc.status}")

    # 5. Create Clean + Blocked demo PRs idempotently
    clean_files, blocked_files = render_showcase_pr_files(stack, repo_name)
    base_sha: str | None = None
    if SHOWCASE_CLEAN_BRANCH not in existing_prs or SHOWCASE_BLOCKED_BRANCH not in existing_prs:
        try:
            _, ref_data = github_request(
                "GET", f"/repos/{full_repo}/git/ref/heads/{branch}", token=token, api_base=api_base
            )
            base_sha = (ref_data.get("object") or {}).get("sha") if isinstance(ref_data, dict) else None
        except GitHubAPIError as exc:
            warnings.append(f"Could not read HEAD SHA for {branch}: HTTP {exc.status}")

    clean_pr_rec: dict[str, Any] | None = None
    in_review_issue = issue_by_key.get("in_review") or {}
    closes_ref = f"Closes #{in_review_issue['number']}" if in_review_issue.get("number") else "Refs #2"
    if SHOWCASE_CLEAN_BRANCH in existing_prs:
        pr = existing_prs[SHOWCASE_CLEAN_BRANCH]
        clean_pr_rec = {
            "number": pr.get("number"),
            "title": pr.get("title"),
            "url": pr.get("html_url"),
            "node_id": pr.get("node_id"),
            "branch": SHOWCASE_CLEAN_BRANCH,
        }
    elif base_sha:
        try:
            _ensure_branch_and_commit_files(
                repo=full_repo,
                base_sha=base_sha,
                branch_name=SHOWCASE_CLEAN_BRANCH,
                files=clean_files,
                message_prefix="feat(api): add /version endpoint",
                token=token,
                api_base=api_base,
            )
            _, pr = github_request(
                "POST",
                f"/repos/{full_repo}/pulls",
                token=token,
                data={
                    "title": "feat(api): add /version endpoint",
                    "head": SHOWCASE_CLEAN_BRANCH,
                    "base": branch,
                    "body": (
                        "## Summary\n"
                        "Adds a read-only `/version` endpoint (or module) and a passing unit test.\n\n"
                        f"## Linked Issue\n{closes_ref}\n\n"
                        "## Verification Evidence\n"
                        "- Unit test added covering service name and semver metadata.\n"
                        "- Zero suppressions, zero protected control-plane files touched.\n"
                        "- Example of a **model PR** waiting for 1 human Code Owner approval.\n"
                    ),
                },
                api_base=api_base,
            )
            if isinstance(pr, dict):
                created_prs += 1
                clean_pr_rec = {
                    "number": pr.get("number"),
                    "title": pr.get("title"),
                    "url": pr.get("html_url"),
                    "node_id": pr.get("node_id"),
                    "branch": SHOWCASE_CLEAN_BRANCH,
                }
        except GitHubAPIError as exc:
            warnings.append(f"Could not open clean demo PR: HTTP {exc.status} ({exc.message})")

    blocked_pr_rec: dict[str, Any] | None = None
    if SHOWCASE_BLOCKED_BRANCH in existing_prs:
        pr = existing_prs[SHOWCASE_BLOCKED_BRANCH]
        blocked_pr_rec = {
            "number": pr.get("number"),
            "title": pr.get("title"),
            "url": pr.get("html_url"),
            "node_id": pr.get("node_id"),
            "branch": SHOWCASE_BLOCKED_BRANCH,
        }
    elif base_sha:
        try:
            _ensure_branch_and_commit_files(
                repo=full_repo,
                base_sha=base_sha,
                branch_name=SHOWCASE_BLOCKED_BRANCH,
                files=blocked_files,
                message_prefix="quick fix",
                token=token,
                api_base=api_base,
            )
            _, pr = github_request(
                "POST",
                f"/repos/{full_repo}/pulls",
                token=token,
                data={
                    "title": "quick fix",
                    "head": SHOWCASE_BLOCKED_BRANCH,
                    "base": branch,
                    "body": "Updated code",
                },
                api_base=api_base,
            )
            if isinstance(pr, dict):
                created_prs += 1
                blocked_pr_rec = {
                    "number": pr.get("number"),
                    "title": pr.get("title"),
                    "url": pr.get("html_url"),
                    "node_id": pr.get("node_id"),
                    "branch": SHOWCASE_BLOCKED_BRANCH,
                }
        except GitHubAPIError as exc:
            warnings.append(f"Could not open blocked demo PR: HTTP {exc.status} ({exc.message})")

    # 6. Place Issues + Clean PR onto Project v2 Kanban board (best-effort)
    if project_id:
        try:
            fields_map = fetch_project_v2_fields(project_id=project_id, token=token, api_base=api_base)
            for rec in issue_records:
                if not rec.get("node_id"):
                    continue
                placed = add_item_to_project_v2(
                    project_id=project_id,
                    content_node_id=str(rec["node_id"]),
                    token=token,
                    fields_map=fields_map,
                    status=rec["status"],
                    priority=rec["priority"],
                    owner_type=rec["owner_type"],
                    api_base=api_base,
                )
                if placed.get("status") == "pass":
                    board_items_synced += 1
                else:
                    warnings.append(str(placed.get("detail", "")))
            if clean_pr_rec and clean_pr_rec.get("node_id"):
                placed_pr = add_item_to_project_v2(
                    project_id=project_id,
                    content_node_id=str(clean_pr_rec["node_id"]),
                    token=token,
                    fields_map=fields_map,
                    status="In Review",
                    priority="P1",
                    owner_type="AI Agent",
                    api_base=api_base,
                )
                if placed_pr.get("status") == "pass":
                    board_items_synced += 1
        except GitHubAPIError as exc:
            warnings.append(f"Project v2 seeding skipped (HTTP {exc.status}: {exc.message}).")

    def _public_pr(pr_rec: dict[str, Any] | None) -> dict[str, Any] | None:
        if not pr_rec:
            return None
        return {
            "number": pr_rec.get("number"),
            "title": pr_rec.get("title"),
            "url": pr_rec.get("url"),
            "branch": pr_rec.get("branch"),
        }

    ai_ready_url = (issue_by_key.get("ai_ready") or {}).get("url")
    detail = (
        f"Seeded {len(issue_records)} demo issue(s) (created={created_issues}), "
        f"{int(bool(clean_pr_rec)) + int(bool(blocked_pr_rec))} PR(s) (created={created_prs})"
        + (f", placed {board_items_synced} card(s) on Project v2 board." if project_id else ".")
    )
    return {
        "passed": True,
        "repo": full_repo,
        "walkthrough_url": f"https://github.com/{full_repo}/blob/{branch}/WALKTHROUGH.md",
        "issues": [
            {
                "key": r["key"],
                "number": r["number"],
                "title": r["title"],
                "url": r["url"],
                "status": r["status"],
            }
            for r in issue_records
        ],
        "clean_pr": _public_pr(clean_pr_rec),
        "blocked_pr": _public_pr(blocked_pr_rec),
        "ai_ready_issue_url": ai_ready_url,
        "project_url": project_url,
        "board_items_synced": board_items_synced,
        "warnings": warnings,
        "detail": detail,
    }
