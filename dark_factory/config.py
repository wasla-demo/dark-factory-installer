"""Isolated per-company profile and private-key storage.

Each company lives in its own directory under ``~/.config/dark-factory/companies/<slug>/``
with strict POSIX permissions (0700 dirs, 0600 private key) so keys are never shared
across companies or committed inside repositories.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def default_config_root() -> Path:
    env_root = os.environ.get("DARK_FACTORY_HOME")
    if env_root:
        return Path(env_root).expanduser()
    return Path.home() / ".config" / "dark-factory"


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
    # Optional per-company onboarding defaults (e.g. central platform-gates repo).
    central_gate_repo: str | None = None
    central_gate_ref: str | None = None
    default_codeowners: list[str] = field(default_factory=list)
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


class ConfigStore:
    """Manages ~/.config/dark-factory/companies/<slug>/ safely."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or default_config_root()).expanduser()
        self.companies_dir = self.root / "companies"

    def _ensure_dir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)
        os.chmod(path, 0o700)

    def company_dir(self, slug: str) -> Path:
        return self.companies_dir / validate_slug(slug)

    def profile_path(self, slug: str) -> Path:
        return self.company_dir(slug) / "profile.json"

    def key_path(self, slug: str) -> Path:
        return self.company_dir(slug) / "private-key.pem"

    def admin_key_path(self, slug: str) -> Path:
        """Private key for the owner-only Provisioner App (strictly separate from coding agent key)."""
        return self.company_dir(slug) / "owner-provisioner.pem"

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
        return self.admin_key_path(slug).is_file()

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
