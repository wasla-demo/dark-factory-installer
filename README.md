# Dark Factory Installer

Turnkey, multi-company setup wizard and CLI for onboarding GitHub accounts, organizations, and repositories onto the **Dark Factory** deterministic security gate — zero external Python dependencies (`python3` stdlib + `openssl`).

## Dual-App Architecture (Per Company)

Each company gets its own isolated directory in `~/.config/dark-factory/companies/<slug>/` (`0700` dirs, `0600` `.pem` keys) with two strictly separated GitHub Apps:

1. **AI Coding App (`<company>-df-coder`, `private-key.pem`)**
   - Installed on **selected repositories only** (never private `*-holdout` repos or central `platform-gates`).
   - Hard-coded least-privilege permissions: `contents: write`, `pull_requests: write`, `checks: read`, `metadata: read`.
   - **No** `workflows`, **no** `administration`, **no** `secrets`, **no** `environments`.
   - Used exclusively by `./dark-factory token`, `./dark-factory git-credential`, `./dark-factory prove`, and `./dark-factory audit`.
2. **Owner Provisioner App (`<company>-df-admin`, `owner-provisioner.pem`)**
   - Used **only** by the human owner running `./dark-factory provision` or Step 4 of the Setup Wizard.
   - Strictly never exposed to AI coding agents (`secrets` and `environments` remain forbidden).
   - Automates 100% of repo onboarding & lockdown with **zero GitHub UI clicking**: pins central `platform-gates` commit SHA, opens the onboarding PR, enables Dependabot + Secret Scanning + Push Protection + Actions SHA-pinning + read-only `GITHUB_TOKEN` + auto-delete head branches, applies strict `main` branch protection, and verifies every setting by live read-back.

## Quickstart ("Windows 11" Setup Wizard)

```bash
./dark-factory wizard
```

Follow the 4 guided steps at `http://127.0.0.1:4199`:
1. **Company & 1-Click App** — register `<company>-df-coder` via GitHub App Manifest and save `private-key.pem` (`chmod 600`).
2. **Install on Selected Repos** — install on target repos only (never private `*-holdout` repos).
3. **Live Security Proof** — verifies 1-hour repo-scoped token, `404` on holdout, `403` on `.github/workflows/`, and `409` on direct writes to `main`.
4. **Zero-Click Provision, Lock & Audit** — register `<company>-df-admin` in 1 click, then onboard & lock any Tier 1 / Tier 2 / Tier 3 repo in 1 click.

## CLI Reference

```bash
# List all configured companies and App status
./dark-factory companies

# Mint a 1-hour token scoped strictly to ONE repository (AI Coding App only)
eval "$(./dark-factory token --company wasla-demo --repo wasla-demo/dark-factory-store --export)"

# Use as a Git credential helper inside any repo (zero standing PATs)
git config credential.https://github.com.helper \
  "!$(pwd)/dark-factory git-credential --company wasla-demo"

# Run the live security boundary proof suite
./dark-factory prove \
  --company wasla-demo \
  --repo wasla-demo/dark-factory-store \
  --holdout wasla-demo/dark-factory-holdout

# Zero-click onboard + harden + lock any new repository (Owner Provisioner App)
./dark-factory provision \
  --company wasla-demo \
  --repo wasla-demo/my-new-service \
  --tier 2 \
  --central-gate-repo wasla-demo/platform-gates

# Lock down an existing repo without opening a PR
./dark-factory provision \
  --company wasla-demo \
  --repo wasla-demo/platform-gates \
  --lock-only \
  --check "engine tests & pins check" \
  --check "workflows (zizmor, actionlint)"

# Audit a live repository against Tier 1 / 2 / 3 requirements
./dark-factory audit --company wasla-demo --repo wasla-demo/wasla --tier 3
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```
