# AGENTS.md

This repository is protected by the **Dark Factory** deterministic gate (Tier 2 — Standard Service / API).
Every pull request is verified automatically without relying on an AI model to self-grade.

## Rules for AI Coding Agents
- Work through your scoped GitHub App installation token (`contents: write`, `pull_requests: write`).
- Always open a Pull Request against `main`. Never attempt direct pushes to `main`.
- Never edit or weaken tests, suppressions, or gate policies to turn a red check green.

## Protected Control-Plane Paths (Human Code Owner Required)
- `.gates/`
- `.github/workflows/`
- `.semgrep/`
- `CODEOWNERS`
- `.dockerignore`

Your GitHub App intentionally does **not** have `workflows: write` permission — GitHub blocks workflow edits at the server level.
