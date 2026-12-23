# Role-Model Showcase Repository & Live Mid-Sprint Demo — Design Spec

- **Date:** 2026-12-23
- **Status:** Approved
- **Repo:** `wasla-demo/dark-factory-installer` (`feat/role-model-showcase`)

## 1. Intent & Why
Give every newly bootstrapped GitHub Organization a live, working **Role-Model Repository** (paired with its private `*-holdout` repo), a pre-populated **GitHub Projects v2 Kanban board** across all workflow stages, and **2 live Pull Requests** (one clean green role-model PR waiting on human review, and one intentionally blocked PR demonstrating `pr-governance-gate` enforcement live). This removes the empty-org cold start and guarantees Step 4 (`Only select repositories` on the AI Coder App) always has a valid app repo on day one.

## 2. Decisions
- **Approach A (Dedicated `dark_factory/showcase.py` + first-class Step 1 Blueprint card):** Keeps real production starter repos cleanly separated from demo Issues/PRs.
- **Default state:** Pre-checked in Wizard Step 1 UI (customers can uncheck for an empty org). Python dataclass default `enable_showcase_repo: bool = False` preserves full backward compatibility for existing saved profiles.
- **Repo naming & visibility:** Editable default `df-role-model-demo`; visibility auto-matched to `github_plan` (`public` on `free` so branch protection enforces live, `private` on `team`).
- **Selectable stack:** `python-fastapi` (default), `nestjs-api`, `nextjs-app`, or `rust-axum`.
- **No new GitHub App permissions:** Uses existing Owner Provisioner App scopes (`administration`, `contents`, `workflows`, `issues`, `pull_requests`, `organization_projects`).

## 3. Seeded Mid-Sprint Content (100% Idempotent)
- `WALKTHROUGH.md` committed atomically on `main` before branch protection locks it.
- **5 Issues** (matched by exact title on re-run, assigned to `Sprint 1` / `Backlog` milestones & enterprise labels):
  1. `Done` (closed): `[Demo] Bootstrap service health endpoint & CI gates` (`P1`, `Human`)
  2. `In Review` (open): `[Demo] Add /version endpoint returning service metadata` (`P1`, `AI Agent`)
  3. `In Progress` (open): `[Demo] Add structured JSON request logging` (`P1`, `Pair`)
  4. `Ready (AI Approved)` (open): `[Demo] Add /metrics summary endpoint for AI agent pickup` (`ai/ready`, `P1`, `AI Agent`)
  5. `Backlog` (open): `[Demo] Add per-IP rate limiting middleware` (`P2`, `Human`)
- **2 Pull Requests** (matched by `head.ref` on re-run):
  - Clean green PR (`demo/feat-version-endpoint`): `feat(api): add /version endpoint`, linked `Closes #<issue-2>`, real route + passing unit test.
  - Blocked guardrail PR (`demo/blocked-ai-guardrail`): `quick fix`, missing ticket link, benign file with stack-appropriate silent suppression comment (`# nosemgrep` / `// eslint-disable-next-line` / `#[allow(unsafe_code)]`).
- **Project v2 Kanban placement:** `addProjectV2ItemById` + `updateProjectV2ItemFieldValue` for `Status`, `Priority`, and `Owner Type` (graceful `warn` on 403/personal account).

## 4. Cleanup & Tour Experience
- Wizard Steps 3 & 6 display a **Tour Your Live Dark Factory** card with direct clickable links to the Kanban board, `ai/ready` Issue, Clean PR, Blocked PR, and `WALKTHROUGH.md`.
- Uninstall tags the repo as role `"showcase"` with a 1-click **Select Demo Repos Only** button to delete the showcase + its `-holdout` cleanly without touching real repos.
