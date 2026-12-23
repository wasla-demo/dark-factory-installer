"""Optional local `gh` CLI helper for pushing repository/environment secrets safely.

Security guarantees:
- Uses `subprocess.run` with explicit argument lists (never `shell=True`).
- Pipes secret values strictly through `stdin` (`input=value`), NEVER on argv.
- Never prints, logs, returns, or writes secret values to disk.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

SECRET_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,99}$")
REPO_FULL_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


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
        check=False,
    )
    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
    accounts = re.findall(r"account\s+([A-Za-z0-9-]+)", combined)
    seen: list[str] = []
    for acct in accounts:
        if acct not in seen:
            seen.append(acct)
    return {
        "installed": True,
        "authenticated": proc.returncode == 0 or bool(seen),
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
        cmd.extend(["--env", env_name.strip()])

    proc = subprocess.run(
        cmd,
        input=value,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    target = f"{repo.strip()} (env: {env_name.strip()})" if env_name else repo.strip()
    if proc.returncode == 0:
        return True, f"Updated secret {name.strip()} on {target}."
    err = (proc.stderr or proc.stdout or "").strip()
    err = err.replace(value, "[REDACTED]")
    return False, f"gh secret set failed on {target}: {err[:240]}"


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
