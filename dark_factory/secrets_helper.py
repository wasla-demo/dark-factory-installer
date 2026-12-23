"""Optional local `gh` CLI helper for pushing repository/environment secrets safely.

Security guarantees:
- Uses `subprocess.run` with explicit argument lists (never `shell=True`).
- Pipes secret values strictly through `stdin` (`input=value`), NEVER on argv.
- Never prints, logs, returns, or writes secret values to disk.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,99}$")
REPO_FULL_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")


def check_gh_auth() -> dict[str, Any]:
    """Check whether the local `gh` CLI is installed and authenticated (no tokens exposed)."""
    if shutil.which("gh") is None:
        return {
            "installed": False,
            "authenticated": False,
            "accounts": [],
            "detail": "GitHub CLI (`gh`) is not installed locally. Use the browser links instead.",
        }
    proc = subprocess.run(
        ["gh", "auth", "status"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=10,
        check=False,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    accounts = re.findall(r"Logged in to github\.com account\s+([A-Za-z0-9-]+)", combined)
    seen: list[str] = []
    for acct in accounts:
        if acct not in seen:
            seen.append(acct)
    return {
        "installed": True,
        "authenticated": bool(seen) and (proc.returncode == 0 or "Logged in to github.com" in combined),
        "accounts": seen,
        "detail": (
            f"Authenticated as: {', '.join(seen)}"
            if seen
            else "gh CLI installed but not signed in (`gh auth login`)."
        ),
    }


def _validate_target(repo: str, name: str) -> None:
    if not REPO_FULL_RE.match(repo.strip()):
        raise ValueError(f"Invalid repository format: {repo!r} (expected owner/repo).")
    if not SECRET_NAME_RE.match(name.strip()):
        raise ValueError(
            f"Invalid secret/variable name: {name!r} (use uppercase A-Z, 0-9, '_')."
        )


def _ensure_repo_environment(repo: str, env_name: str) -> None:
    """Best-effort idempotent creation of a GitHub Environment before setting env secrets/vars."""
    import urllib.parse

    encoded_env = urllib.parse.quote(env_name.strip(), safe="")
    try:
        subprocess.run(
            ["gh", "api", "-X", "PUT", f"repos/{repo.strip()}/environments/{encoded_env}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pass


def _retry_with_other_gh_accounts(
    cmd: list[str],
    initial_proc: subprocess.CompletedProcess[str],
    *,
    input_value: str | None = None,
    timeout: int = 20,
) -> subprocess.CompletedProcess[str]:
    """If the default gh account fails with auth/404/403, retry with other local gh accounts."""
    err_low = ((initial_proc.stderr or "") + " " + (initial_proc.stdout or "")).lower()
    if not any(
        marker in err_low
        for marker in ("404", "403", "not found", "resource not accessible", "permission", "could not resolve")
    ):
        return initial_proc
    auth = check_gh_auth()
    accounts = list(auth.get("accounts") or [])
    if len(accounts) < 2:
        return initial_proc
    for acct in accounts:
        try:
            tok_proc = subprocess.run(
                ["gh", "auth", "token", "--user", acct],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5,
                check=False,
            )
        except subprocess.TimeoutExpired:
            continue
        tok = (tok_proc.stdout or "").strip()
        if tok_proc.returncode != 0 or not tok:
            continue
        env_copy = dict(os.environ)
        env_copy["GH_TOKEN"] = tok
        try:
            retry = subprocess.run(
                cmd,
                input=input_value,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env_copy,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            continue
        if retry.returncode == 0:
            return retry
    return initial_proc


def push_repo_secret(
    *,
    repo: str,
    name: str,
    value: str,
    env_name: str | None = None,
) -> tuple[bool, str]:
    """Push a GitHub Actions secret via `gh secret set` using stdin only."""
    _validate_target(repo, name)
    if not value:
        raise ValueError("Secret value must not be empty.")
    if shutil.which("gh") is None:
        return False, "gh CLI is not installed."

    cmd = ["gh", "secret", "set", name.strip(), "--repo", repo.strip()]
    if env_name and env_name.strip():
        _ensure_repo_environment(repo, env_name)
        cmd.extend(["--env", env_name.strip()])

    try:
        proc = subprocess.run(
            cmd,
            input=value,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "gh secret set timed out."
    if proc.returncode != 0:
        proc = _retry_with_other_gh_accounts(cmd, proc, input_value=value, timeout=20)
    target = f"{repo.strip()} (env: {env_name.strip()})" if env_name and env_name.strip() else repo.strip()
    if proc.returncode == 0:
        return True, f"Updated secret {name.strip()} on {target}."
    err = (proc.stderr or proc.stdout or "").strip()
    err = err.replace(value, "[REDACTED]").replace(value.strip(), "[REDACTED]")
    return False, f"gh secret set failed on {target}: {err[:240]}"


def push_org_secret(
    *,
    org: str,
    name: str,
    value: str,
    visibility: str = "all",
) -> tuple[bool, str]:
    """Push an Organization-level GitHub Actions secret via `gh secret set --org` (stdin only)."""
    cleaned_org = org.strip()
    if not cleaned_org or not ORG_NAME_RE.match(cleaned_org):
        raise ValueError(
            f"Invalid GitHub organization name: {org!r} (letters, digits, and '-' only)."
        )
    cleaned_name = name.strip()
    if not SECRET_NAME_RE.match(cleaned_name):
        raise ValueError(
            f"Invalid secret name: {name!r} (use uppercase A-Z, 0-9, '_')."
        )
    vis = (visibility or "all").strip().lower()
    if vis not in ("all", "private"):
        raise ValueError("visibility must be 'all' or 'private'.")
    if not value:
        raise ValueError("Secret value must not be empty.")
    if shutil.which("gh") is None:
        return False, "gh CLI is not installed."

    cmd = ["gh", "secret", "set", cleaned_name, "--org", cleaned_org, "--visibility", vis]
    try:
        proc = subprocess.run(
            cmd,
            input=value,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "gh secret set --org timed out."
    if proc.returncode != 0:
        proc = _retry_with_other_gh_accounts(cmd, proc, input_value=value, timeout=20)
    if proc.returncode == 0:
        return True, f"Updated org secret {cleaned_name} on {cleaned_org} (visibility: {vis})."
    err = (proc.stderr or proc.stdout or "").strip()
    err = err.replace(value, "[REDACTED]").replace(value.strip(), "[REDACTED]")
    return False, f"gh secret set --org failed on {cleaned_org}: {err[:240]}"


def push_repo_variable(
    *,
    repo: str,
    name: str,
    value: str,
    env_name: str | None = None,
) -> tuple[bool, str]:
    """Push a non-secret GitHub Actions variable via `gh variable set`."""
    _validate_target(repo, name)
    if shutil.which("gh") is None:
        return False, "gh CLI is not installed."

    cmd = ["gh", "variable", "set", name.strip(), "--repo", repo.strip()]
    if env_name and env_name.strip():
        cmd.extend(["--env", env_name.strip()])
    cmd.extend(["--body", value.strip()])
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    target = f"{repo.strip()} (env: {env_name.strip()})" if env_name and env_name.strip() else repo.strip()
    if proc.returncode == 0:
        return True, f"Updated variable {name.strip()} on {target}."
    err = (proc.stderr or proc.stdout or "").strip()
    return False, f"gh variable set failed on {target}: {err[:240]}"


def _gh_api_lines(path: str, jq_expr: str, *, env: dict[str, str] | None = None) -> tuple[bool, list[str]]:
    try:
        proc = subprocess.run(
            ["gh", "api", "--paginate", path, "--jq", jq_expr],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            timeout=8,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, []
    if proc.returncode != 0:
        return False, []
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    return True, lines


def discover_org_reviewers(org: str, account_type: str = "organization") -> dict[str, Any]:
    """Discover GitHub CODEOWNERS candidates via local `gh` CLI without exposing any tokens."""
    cleaned_org = org.strip()
    if cleaned_org and not ORG_NAME_RE.match(cleaned_org):
        raise ValueError(
            f"Invalid GitHub organization/account name: {org!r} (letters, digits, and '-' only)."
        )
    acct_type = (account_type or "organization").strip().lower()
    if acct_type not in ("organization", "personal"):
        acct_type = "organization"

    auth = check_gh_auth()
    gh_ok = bool(auth.get("installed") and auth.get("authenticated"))
    raw_accounts = list(auth.get("accounts") or [])
    local_accounts = [f"@{a}" for a in raw_accounts if a]

    members: list[str] = []
    teams: list[str] = []
    detail = ""

    if acct_type == "organization" and cleaned_org and gh_ok:
        # Try default gh session first, then individual signed-in accounts via env GH_TOKEN.
        attempts: list[dict[str, str] | None] = [None]
        if len(raw_accounts) > 1:
            for acct in raw_accounts:
                try:
                    tok_proc = subprocess.run(
                        ["gh", "auth", "token", "--user", acct],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    continue
                tok = (tok_proc.stdout or "").strip()
                if tok_proc.returncode == 0 and tok:
                    env_copy = dict(os.environ)
                    env_copy["GH_TOKEN"] = tok
                    attempts.append(env_copy)

        for env_map in attempts:
            ok_m, m_lines = _gh_api_lines(f"orgs/{cleaned_org}/members", ".[].login", env=env_map)
            if ok_m and m_lines:
                members = [f"@{m}" for m in m_lines]
                ok_t, t_lines = _gh_api_lines(f"orgs/{cleaned_org}/teams", ".[].slug", env=env_map)
                if ok_t:
                    teams = [f"@{cleaned_org}/{t}" for t in t_lines]
                break

        if members:
            detail = f"Found {len(members)} member(s)" + (f" and {len(teams)} team(s)" if teams else "") + f" in {cleaned_org}."
        else:
            detail = f"Could not list members of '{cleaned_org}' via gh CLI — pick a signed-in account below or invite a reviewer on GitHub."
    elif not gh_ok:
        detail = "gh CLI is not signed in — type @username handles manually or run `gh auth login`."
    elif acct_type == "personal" and cleaned_org:
        detail = f"Personal account detected — suggested @{cleaned_org}."
    else:
        detail = "Enter an Organization name or click a signed-in account chip below."

    # Deduplicate preserving order.
    members = list(dict.fromkeys(members))
    teams = list(dict.fromkeys(teams))
    local_accounts = list(dict.fromkeys(local_accounts))

    if acct_type == "organization" and members:
        suggested = list(members)
    elif acct_type == "personal" and cleaned_org:
        suggested = [f"@{cleaned_org}"]
    elif local_accounts:
        suggested = [local_accounts[0]]
    else:
        suggested = []

    invite_url = (
        f"https://github.com/orgs/{cleaned_org}/people"
        if acct_type == "organization" and cleaned_org
        else None
    )
    return {
        "org": cleaned_org,
        "account_type": acct_type,
        "gh_authenticated": gh_ok,
        "members": members,
        "teams": teams,
        "local_accounts": local_accounts,
        "suggested": suggested,
        "invite_url": invite_url,
        "detail": detail,
    }


def discover_user_organizations() -> dict[str, Any]:
    """Discover GitHub Organizations & signed-in personal accounts via local `gh` CLI (zero tokens exposed)."""
    existing_orgs_url = "https://github.com/settings/organizations"
    create_org_url = "https://github.com/organizations/plan"

    auth = check_gh_auth()
    gh_ok = bool(auth.get("installed") and auth.get("authenticated"))
    raw_accounts = list(auth.get("accounts") or [])

    if not gh_ok:
        return {
            "gh_authenticated": False,
            "organizations": [],
            "personal_accounts": [],
            "existing_orgs_url": existing_orgs_url,
            "create_org_url": create_org_url,
            "detail": "Sign in to GitHub CLI (`gh auth login`) to auto-list your organizations, or type your org name below.",
        }

    attempts: list[dict[str, str] | None] = [None]
    if len(raw_accounts) > 1:
        for acct in raw_accounts:
            try:
                tok_proc = subprocess.run(
                    ["gh", "auth", "token", "--user", acct],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=5,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                continue
            tok = (tok_proc.stdout or "").strip()
            if tok_proc.returncode == 0 and tok:
                env_copy = dict(os.environ)
                env_copy["GH_TOKEN"] = tok
                attempts.append(env_copy)

    orgs: list[str] = []
    seen_lower: set[str] = set()
    for env_map in attempts:
        ok, lines = _gh_api_lines("user/orgs", ".[].login", env=env_map)
        if not ok:
            continue
        for login in lines:
            cleaned = login.strip()
            if cleaned and cleaned.lower() not in seen_lower:
                seen_lower.add(cleaned.lower())
                orgs.append(cleaned)

    if orgs:
        detail = f"Found {len(orgs)} GitHub organization(s) via gh CLI — click one to auto-fill Step 1."
    else:
        detail = "No organizations returned via gh CLI — check View My GitHub Orgs or type your org name below."

    return {
        "gh_authenticated": True,
        "organizations": orgs,
        "personal_accounts": raw_accounts,
        "existing_orgs_url": existing_orgs_url,
        "create_org_url": create_org_url,
        "detail": detail,
    }


def discover_org_profile(org: str, account_type: str = "organization") -> dict[str, Any]:
    """Auto-discover org slug, GitHub plan, 2FA posture, and CODEOWNERS candidates via local `gh` CLI."""
    import json

    cleaned_org = org.strip()
    if not cleaned_org or not ORG_NAME_RE.match(cleaned_org):
        raise ValueError(
            f"Invalid GitHub organization/account name: {org!r} (letters, digits, and '-' only)."
        )
    acct_type = (account_type or "organization").strip().lower()
    if acct_type not in ("organization", "personal"):
        acct_type = "organization"

    rev = discover_org_reviewers(cleaned_org, account_type=acct_type)
    slug = re.sub(r"[^a-z0-9_-]+", "-", cleaned_org.lower()).strip("-")
    plan_raw = ""
    github_plan = "free"
    two_factor_enabled: bool | None = None

    if acct_type == "organization" and rev.get("gh_authenticated"):
        raw_accounts = [a.lstrip("@") for a in (rev.get("local_accounts") or []) if a]
        attempts: list[dict[str, str] | None] = [None]
        if len(raw_accounts) > 1:
            for acct in raw_accounts:
                try:
                    tok_proc = subprocess.run(
                        ["gh", "auth", "token", "--user", acct],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    continue
                tok = (tok_proc.stdout or "").strip()
                if tok_proc.returncode == 0 and tok:
                    env_copy = dict(os.environ)
                    env_copy["GH_TOKEN"] = tok
                    attempts.append(env_copy)

        for env_map in attempts:
            try:
                proc = subprocess.run(
                    ["gh", "api", f"orgs/{cleaned_org}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env_map,
                    timeout=6,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                continue
            if proc.returncode != 0 or not (proc.stdout or "").strip():
                continue
            try:
                org_json = json.loads(proc.stdout)
            except json.JSONDecodeError:
                continue
            if not isinstance(org_json, dict):
                continue
            plan_obj = org_json.get("plan")
            if isinstance(plan_obj, dict) and plan_obj.get("name"):
                plan_raw = str(plan_obj["name"]).strip().lower()
                if plan_raw in ("team", "business", "business_plus", "enterprise"):
                    github_plan = "team"
                else:
                    github_plan = "free"
            tfa = org_json.get("two_factor_requirement_enabled")
            if isinstance(tfa, bool):
                two_factor_enabled = tfa
            if plan_raw or two_factor_enabled is not None:
                break

    recommended_control_mode = (
        "solo_owner"
        if (acct_type == "personal" or len(rev.get("members") or []) <= 1)
        else "enterprise_strict"
    )
    return {
        **rev,
        "slug": slug,
        "github_plan": github_plan,
        "plan_raw": plan_raw or github_plan,
        "two_factor_enabled": two_factor_enabled,
        "recommended_control_mode": recommended_control_mode,
    }


def delete_repo_secret(
    *,
    repo: str,
    name: str,
    env_name: str | None = None,
) -> tuple[bool, str]:
    """Delete a GitHub Actions secret via `gh secret delete` (idempotent on 404/not found)."""
    _validate_target(repo, name)
    if shutil.which("gh") is None:
        return False, "gh CLI is not installed."

    cmd = ["gh", "secret", "delete", name.strip(), "--repo", repo.strip()]
    if env_name and env_name.strip():
        cmd.extend(["--env", env_name.strip()])

    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    target = f"{repo.strip()} (env: {env_name.strip()})" if env_name else repo.strip()
    if proc.returncode == 0:
        return True, f"Deleted secret {name.strip()} from {target}."
    combined = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()
    lowered = combined.lower()
    if "not found" in lowered or "404" in lowered:
        return True, f"Secret {name.strip()} was already absent on {target}."
    return False, f"gh secret delete failed on {target}: {combined[:240]}"
