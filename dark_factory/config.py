"""Isolated per-company profile and private-key storage.

Each company lives in its own directory under ``~/.config/dark-factory/companies/<slug>/``
with strict POSIX permissions (0700 dirs, 0600 private key) so keys are never shared
across companies or committed inside repositories.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import shutil
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
VALID_TIERS = ("1", "2", "3")
VALID_VISIBILITIES = ("public", "private")
VALID_PLANS = ("free", "team")
VALID_TEMPLATES = (
    "empty-hardened",
    "rust-axum",
    "nestjs-api",
    "nextjs-app",
    "node-ts",
    "python-fastapi",
    "static-site",
    # Backward-compatible aliases for existing Blueprint JSON files
    "python-fastapi-tier1",
    "static-site-tier3",
)
VALID_STACKS = ("auto", "rust", "node", "nextjs", "nestjs", "python", "custom")
DEFAULT_SEALED_ADMIN_ROOT = Path("/etc/dark-factory")


def validate_repo_name(name: str) -> str:
    cleaned = name.strip()
    if not REPO_NAME_RE.match(cleaned) or ".." in cleaned or "/" in cleaned:
        raise ValueError(
            f"Invalid repository name {name!r}: use letters, digits, '.', '-', '_' (no slashes or '..')."
        )
    return cleaned


@dataclass
class StarterRepoSpec:
    name: str
    tier: str = "3"
    visibility: str = "public"
    create_holdout: bool = False
    template: str = "empty-hardened"
    stack: str = "auto"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StarterRepoSpec":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


@dataclass
class OrgBlueprint:
    org_name: str
    account_type: str = "organization"  # "organization" | "personal"
    github_plan: str = "free"  # "free" | "team"
    codeowners: list[str] = field(default_factory=list)
    required_approvals: int = 1
    fork_pr_policy: str = "all_external_contributors"
    default_branch: str = "main"
    central_gate_repo_name: str = "platform-gates"
    central_gate_visibility: str = "public"
    starter_repos: list[StarterRepoSpec] = field(default_factory=list)
    coolify_url: str | None = None
    alert_webhook_configured: bool = False
    use_gh_secrets_helper: bool = False

    def validate(self) -> list[str]:
        """Validate blueprint fields (raising ValueError on errors) and return advisory warnings."""
        warnings: list[str] = []
        self.org_name = self.org_name.strip()
        if not self.org_name or "/" in self.org_name or " " in self.org_name:
            raise ValueError(f"Invalid GitHub owner/organization name: {self.org_name!r}")
        if self.account_type not in ("organization", "personal"):
            raise ValueError("account_type must be 'organization' or 'personal'.")
        if self.github_plan not in VALID_PLANS:
            raise ValueError("github_plan must be 'free' or 'team'.")
        if self.central_gate_visibility not in VALID_VISIBILITIES:
            raise ValueError("central_gate_visibility must be 'public' or 'private'.")
        self.central_gate_repo_name = validate_repo_name(self.central_gate_repo_name)
        if self.required_approvals < 0:
            raise ValueError("required_approvals must be >= 0.")
        self.default_branch = self.default_branch.strip() or "main"
        normalized_owners: list[str] = []
        for raw in self.codeowners:
            h = str(raw).strip()
            if not h:
                continue
            normalized_owners.append(h if h.startswith("@") else f"@{h}")
        self.codeowners = normalized_owners or [f"@{self.org_name}"]

        if self.required_approvals >= 1 and len(self.codeowners) < 2:
            warnings.append(
                "Only 1 CODEOWNER handle configured with required_approvals >= 1. "
                "Add a second human reviewer or team (e.g. @org/reviewers) to avoid self-approval deadlocks on human-authored PRs."
            )
        if self.github_plan == "free" and self.central_gate_visibility == "private":
            warnings.append(
                f"GitHub Free plan does not enforce branch protection on private repo '{self.central_gate_repo_name}'. "
                "Set visibility to Public or upgrade to GitHub Team."
            )

        seen_names: set[str] = {self.central_gate_repo_name.lower()}
        for spec in self.starter_repos:
            spec.name = validate_repo_name(spec.name)
            if spec.tier not in VALID_TIERS:
                raise ValueError(f"Invalid tier {spec.tier!r} for repo {spec.name!r}; expected 1, 2, or 3.")
            if spec.visibility not in VALID_VISIBILITIES:
                raise ValueError(f"Invalid visibility {spec.visibility!r} for repo {spec.name!r}.")
            if spec.template not in VALID_TEMPLATES:
                raise ValueError(
                    f"Invalid template {spec.template!r} for repo {spec.name!r}; expected {VALID_TEMPLATES}."
                )
            lowered = spec.name.lower()
            if lowered in seen_names:
                raise ValueError(f"Duplicate repository name in blueprint: {spec.name!r}")
            seen_names.add(lowered)
            if spec.create_holdout:
                holdout_name = f"{spec.name}-holdout"
                if holdout_name.lower() in seen_names:
                    raise ValueError(f"Holdout repository name collides in blueprint: {holdout_name!r}")
                seen_names.add(holdout_name.lower())
            if self.github_plan == "free" and spec.visibility == "private":
                warnings.append(
                    f"GitHub Free plan does not enforce branch protection on private repo '{spec.name}'. "
                    "Set visibility to Public or upgrade to GitHub Team."
                )

        if self.coolify_url:
            cleaned_url = self.coolify_url.strip()
            if cleaned_url and not (cleaned_url.startswith("http://") or cleaned_url.startswith("https://")):
                raise ValueError("coolify_url must start with http:// or https://")
            self.coolify_url = cleaned_url or None
        else:
            self.coolify_url = None
        return warnings

    def needs_secrets_step(self) -> bool:
        return bool(self.coolify_url or any(s.create_holdout for s in self.starter_repos))

    def to_dict(self) -> dict[str, Any]:
        return {
            "org_name": self.org_name,
            "account_type": self.account_type,
            "github_plan": self.github_plan,
            "codeowners": list(self.codeowners),
            "required_approvals": int(self.required_approvals),
            "fork_pr_policy": self.fork_pr_policy,
            "default_branch": self.default_branch,
            "central_gate_repo_name": self.central_gate_repo_name,
            "central_gate_visibility": self.central_gate_visibility,
            "starter_repos": [s.to_dict() for s in self.starter_repos],
            "coolify_url": self.coolify_url,
            "alert_webhook_configured": bool(self.alert_webhook_configured),
            "use_gh_secrets_helper": bool(self.use_gh_secrets_helper),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OrgBlueprint":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        raw_repos = filtered.get("starter_repos") or []
        filtered["starter_repos"] = [
            StarterRepoSpec.from_dict(r) if isinstance(r, dict) else r for r in raw_repos
        ]
        return cls(**filtered)


def default_config_root() -> Path:
    env_root = os.environ.get("DARK_FACTORY_HOME")
    if env_root:
        return Path(env_root).expanduser()
    # When invoked via `sudo ./dark-factory provision`, resolve the invoking user's
    # profile directory so profiles stay consistent with the non-root user.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user and sudo_user != "root":
            try:
                user_home = Path(pwd.getpwnam(sudo_user).pw_dir)
                return user_home / ".config" / "dark-factory"
            except KeyError:
                pass
    return Path.home() / ".config" / "dark-factory"


def default_sealed_admin_root() -> Path:
    env_root = os.environ.get("DARK_FACTORY_ADMIN_ROOT")
    if env_root:
        return Path(env_root).expanduser()
    return DEFAULT_SEALED_ADMIN_ROOT


def validate_slug(slug: str) -> str:
    cleaned = slug.strip().lower()
    if not SLUG_RE.match(cleaned):
        raise ValueError(
            f"Invalid company slug {slug!r}: use lowercase letters, digits, '-' or '_' (max 63 chars)."
        )
    return cleaned


@dataclass
class CompanyProfile:
    slug: str
    owner: str
    account_type: str = "personal"  # "personal" | "organization"
    app_id: int | None = None
    app_slug: str | None = None
    app_name: str | None = None
    app_html_url: str | None = None
    installation_id: int | None = None
    repositories: list[str] = field(default_factory=list)
    permissions: dict[str, str] = field(default_factory=dict)
    last_proof_passed: bool = False
    last_proof_at: str | None = None
    last_audit_passed: bool = False
    last_audit_at: str | None = None
    # Separate Owner-Only Provisioner App (<slug>-df-admin) — NEVER used by AI coding agents.
    admin_app_id: int | None = None
    admin_app_slug: str | None = None
    admin_app_name: str | None = None
    admin_app_html_url: str | None = None
    admin_installation_id: int | None = None
    admin_repositories: list[str] = field(default_factory=list)
    admin_permissions: dict[str, str] = field(default_factory=dict)
    admin_key_sealed: bool = False
    # Optional per-company onboarding defaults (e.g. central platform-gates repo).
    central_gate_repo: str | None = None
    central_gate_ref: str | None = None
    default_codeowners: list[str] = field(default_factory=list)
    # Wizard v2 Blueprint & guided org-bootstrap state (strictly secret-free).
    blueprint: dict[str, Any] | None = None
    bootstrap_state: dict[str, Any] = field(default_factory=dict)
    github_plan: str = "free"
    required_approvals: int = 1
    admin_repository_selection: str | None = None
    coder_repository_selection: str | None = None
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CompanyProfile":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


def compute_next_step(profile: CompanyProfile | None) -> str:
    """Return the first incomplete step in the guided 6-step Wizard v2 flow."""
    if profile is None:
        return "blueprint"
    st = profile.bootstrap_state or {}
    if not profile.blueprint and not st.get("blueprint_saved"):
        return "blueprint"
    if not (profile.admin_app_id and profile.admin_installation_id):
        return "admin"
    if not st.get("platform_gates_bootstrapped"):
        return "bootstrap"
    if not (profile.app_id and profile.installation_id and st.get("coder_scope_verified")):
        return "coder"
    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
    if bp and bp.needs_secrets_step() and not st.get("secrets_done"):
        return "secrets"
    return "verify"


def export_blueprint(profile: CompanyProfile) -> dict[str, Any]:
    """Export a sanitized, reusable OrgBlueprint with zero App IDs, keys, or tokens."""
    if profile.blueprint:
        bp = OrgBlueprint.from_dict(profile.blueprint)
        return bp.to_dict()
    gate_name = "platform-gates"
    if profile.central_gate_repo and "/" in profile.central_gate_repo:
        gate_name = profile.central_gate_repo.split("/", 1)[1]
    bp = OrgBlueprint(
        org_name=profile.owner,
        account_type=profile.account_type,
        github_plan=profile.github_plan if profile.github_plan in VALID_PLANS else "free",
        codeowners=list(profile.default_codeowners or [f"@{profile.owner}"]),
        required_approvals=int(profile.required_approvals),
        central_gate_repo_name=gate_name,
    )
    return bp.to_dict()


class ConfigStore:
    """Manages ~/.config/dark-factory/companies/<slug>/ safely."""

    def __init__(
        self,
        root: Path | None = None,
        *,
        admin_root: Path | None = None,
    ) -> None:
        self.root = (root or default_config_root()).expanduser()
        self.companies_dir = self.root / "companies"
        self.admin_root = (admin_root or default_sealed_admin_root()).expanduser()

    def _chown_to_sudo_owner(self, path: Path) -> None:
        """Preserve invoking user's ownership when saving non-secret profile files under sudo."""
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            return
        uid_s = os.environ.get("SUDO_UID")
        gid_s = os.environ.get("SUDO_GID")
        if uid_s and gid_s and uid_s.isdigit() and gid_s.isdigit():
            try:
                os.chown(path, int(uid_s), int(gid_s))
            except OSError:
                pass

    def _ensure_dir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)
        self._chown_to_sudo_owner(path)

    def company_dir(self, slug: str) -> Path:
        return self.companies_dir / validate_slug(slug)

    def profile_path(self, slug: str) -> Path:
        return self.company_dir(slug) / "profile.json"

    def key_path(self, slug: str) -> Path:
        return self.company_dir(slug) / "private-key.pem"

    def admin_key_path(self, slug: str) -> Path:
        """Legacy $HOME path for the Owner Provisioner App private key (unsealed)."""
        return self.company_dir(slug) / "owner-provisioner.pem"

    def sealed_admin_key_path(self, slug: str) -> Path:
        """OS-isolated root-owned path (/etc/dark-factory/companies/<slug>/owner-provisioner.pem)."""
        return self.admin_root / "companies" / validate_slug(slug) / "owner-provisioner.pem"

    def is_admin_key_exposed_in_home(self, slug: str) -> bool:
        """True if owner-provisioner.pem still exists inside the user/agent-readable $HOME dir."""
        try:
            return self.admin_key_path(slug).is_file()
        except PermissionError:
            return False

    def resolve_admin_key_path(
        self, slug: str, *, explicit_path: Path | None = None
    ) -> tuple[Path | None, str]:
        """Resolve the Owner Provisioner key by security priority.

        Returns ``(path, location)`` where ``location`` is one of:
        - ``"explicit"``: caller passed ``--admin-key-file`` / temp stdin file
        - ``"sealed"``: readable from root-owned ``/etc/dark-factory/...``
        - ``"sealed_unreadable"``: sealed directory/file exists but blocked by OS permissions (EACCES)
        - ``"home_unsealed"``: legacy file inside ``$HOME/.config/dark-factory`` (agent-readable!)
        - ``"missing"``: no admin key found
        """
        cleaned = validate_slug(slug)
        if explicit_path is not None:
            resolved = Path(explicit_path).expanduser()
            if resolved.is_file():
                return resolved, "explicit"
            raise FileNotFoundError(f"Explicit admin key file not found: {resolved}")

        sealed = self.sealed_admin_key_path(cleaned)
        try:
            if sealed.is_file() and os.access(sealed, os.R_OK):
                return sealed, "sealed"
        except PermissionError:
            return None, "sealed_unreadable"

        if self.is_admin_key_exposed_in_home(cleaned):
            return self.admin_key_path(cleaned), "home_unsealed"

        # If profile was marked sealed (or sealed root exists with EACCES), report sealed_unreadable
        try:
            if self.admin_root.exists() and not os.access(self.admin_root, os.R_OK | os.X_OK):
                return None, "sealed_unreadable"
        except PermissionError:
            return None, "sealed_unreadable"

        try:
            prof = self.load_profile(cleaned)
            if prof.admin_key_sealed:
                return None, "sealed_unreadable"
        except (FileNotFoundError, OSError, json.JSONDecodeError):
            pass

        return None, "missing"

    def admin_key_status(self, slug: str) -> str:
        """Return 'sealed' | 'home_unsealed' | 'missing' safely without raising PermissionError."""
        _, loc = self.resolve_admin_key_path(slug)
        if loc in ("sealed", "sealed_unreadable"):
            return "sealed"
        return loc

    def save_profile(self, profile: CompanyProfile) -> Path:
        slug = validate_slug(profile.slug)
        profile.slug = slug
        profile.updated_at = datetime.now(timezone.utc).isoformat()
        self._ensure_dir(self.root)
        self._ensure_dir(self.companies_dir)
        cdir = self.company_dir(slug)
        self._ensure_dir(cdir)

        target = self.profile_path(slug)
        tmp = cdir / ".profile.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(profile.to_dict(), fh, indent=2, sort_keys=True)
                fh.write("\n")
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        self._chown_to_sudo_owner(target)
        return target

    def save_private_key(self, slug: str, pem: str) -> Path:
        return self._save_pem_file(slug, pem, self.key_path(validate_slug(slug)))

    def save_admin_private_key(self, slug: str, pem: str) -> Path:
        """Atomically save the Owner Provisioner App private key with 0600 permissions."""
        return self._save_pem_file(slug, pem, self.admin_key_path(validate_slug(slug)))

    def _save_pem_file(self, slug: str, pem: str, target: Path) -> Path:
        slug = validate_slug(slug)
        if "PRIVATE KEY" not in pem:
            raise ValueError("Refusing to save private key: PEM header missing.")
        self._ensure_dir(self.root)
        self._ensure_dir(self.companies_dir)
        cdir = self.company_dir(slug)
        self._ensure_dir(cdir)

        tmp = cdir / f".{target.name}.tmp"
        # Create atomically with 0o600 so key is never world-readable even briefly.
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(pem.strip() + "\n")
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        self._chown_to_sudo_owner(target)
        return target

    def load_profile(self, slug: str) -> CompanyProfile:
        path = self.profile_path(slug)
        if not path.exists():
            raise FileNotFoundError(f"Company {slug!r} not found at {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        return CompanyProfile.from_dict(data)

    def has_private_key(self, slug: str) -> bool:
        return self.key_path(slug).is_file()

    def has_admin_private_key(self, slug: str) -> bool:
        path, loc = self.resolve_admin_key_path(slug)
        return path is not None and loc in ("sealed", "home_unsealed", "explicit")

    def list_companies(self) -> list[CompanyProfile]:
        if not self.companies_dir.is_dir():
            return []
        profiles: list[CompanyProfile] = []
        for entry in sorted(self.companies_dir.iterdir()):
            pfile = entry / "profile.json"
            if entry.is_dir() and pfile.is_file():
                try:
                    profiles.append(
                        CompanyProfile.from_dict(
                            json.loads(pfile.read_text(encoding="utf-8"))
                        )
                    )
                except (OSError, json.JSONDecodeError, TypeError):
                    continue
        return profiles

    def delete_company(self, slug: str) -> dict[str, Any]:
        """Safely delete ~/.config/dark-factory/companies/<slug>/ and flag sealed keys if present."""
        cleaned = validate_slug(slug)
        cdir = self.company_dir(cleaned)
        removed_home_dir = False
        if cdir.exists():
            resolved_parent = cdir.resolve().parent
            expected_parent = self.companies_dir.resolve()
            if resolved_parent != expected_parent:
                raise ValueError(f"Refusing to delete unexpected path: {cdir}")
            shutil.rmtree(cdir)
            removed_home_dir = True

        sealed_dir = self.sealed_admin_key_path(cleaned).parent
        sealed_cleanup_command: str | None = None
        try:
            if sealed_dir.exists():
                sealed_cleanup_command = f"sudo rm -rf {sealed_dir}"
        except PermissionError:
            sealed_cleanup_command = f"sudo rm -rf {sealed_dir}"

        return {
            "removed_home_dir": removed_home_dir,
            "home_dir": str(cdir),
            "sealed_cleanup_command": sealed_cleanup_command,
        }

    def retired_apps_path(self) -> Path:
        return self.root / "retired-app-names.json"

    def load_retired_app_names(self) -> list[str]:
        path = self.retired_apps_path()
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return sorted({str(x).strip().lower() for x in data if str(x).strip()})
        except (OSError, json.JSONDecodeError):
            pass
        return []

    def record_retired_app_names(self, names: list[str]) -> None:
        cleaned = {str(n).strip().lower() for n in names if n and str(n).strip()}
        if not cleaned:
            return
        merged = sorted(set(self.load_retired_app_names()) | cleaned)
        self._ensure_dir(self.root)
        target = self.retired_apps_path()
        tmp = self.root / ".retired-app-names.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(merged, fh, indent=2)
                fh.write("\n")
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        self._chown_to_sudo_owner(target)

    def choose_available_app_name(self, base_name: str) -> str:
        retired = set(self.load_retired_app_names())
        candidate = base_name.strip()
        if candidate.lower() not in retired:
            return candidate
        idx = 2
        while f"{candidate}-{idx}".lower() in retired:
            idx += 1
        return f"{candidate}-{idx}"

    def unretire_app_names(self, names: list[str]) -> None:
        """Remove confirmed-deleted App slugs from retired-app-names.json so they can be reused."""
        to_remove = {str(n).strip().lower() for n in names if n and str(n).strip()}
        if not to_remove:
            return
        remaining = [n for n in self.load_retired_app_names() if n not in to_remove]
        target = self.retired_apps_path()
        if not remaining:
            if target.exists():
                target.unlink()
            return
        self._ensure_dir(self.root)
        tmp = self.root / ".retired-app-names.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(remaining, fh, indent=2)
                fh.write("\n")
        except Exception:
            if tmp.exists():
                tmp.unlink()
            raise
        os.replace(tmp, target)
        os.chmod(target, 0o600)
        self._chown_to_sudo_owner(target)
