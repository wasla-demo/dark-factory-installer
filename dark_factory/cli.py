"""CLI entrypoint for Dark Factory Installer."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from .config import ConfigStore, validate_slug
from .github_app import (
    list_installation_repositories,
    list_installations,
    mint_installation_token,
)
from .onboard import TIERS, audit_repository, build_scaffold_files, write_scaffold_to_directory
from .proof import run_security_proof
from .provision import provision_repository
from .wizard import create_server


def _cmd_wizard(args: argparse.Namespace, store: ConfigStore) -> int:
    server, state = create_server(store, port=args.port)
    url = state.base_url
    print(f"Dark Factory Setup Wizard running at {url}")
    print(f"Company profiles & keys stored in: {store.root}")
    print("Press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nWizard stopped.")
    finally:
        server.server_close()
    return 0


def _cmd_companies(args: argparse.Namespace, store: ConfigStore) -> int:
    profiles = store.list_companies()
    if args.json:
        print(json.dumps([p.to_dict() for p in profiles], indent=2))
        return 0
    if not profiles:
        print(f"No companies configured yet in {store.root}. Run `./dark-factory wizard` to add one.")
        return 0
    for p in profiles:
        key_ok = "key:ok" if store.has_private_key(p.slug) else "key:MISSING"
        inst = f"install:{p.installation_id}" if p.installation_id else "install:pending"
        admin_ok = (
            f"admin:{p.admin_app_id}/{p.admin_installation_id}"
            if p.admin_app_id and p.admin_installation_id and store.has_admin_private_key(p.slug)
            else ("admin:pending-install" if p.admin_app_id else "admin:none")
        )
        print(
            f"- {p.slug:18s} owner={p.owner} ({p.account_type}) "
            f"app_id={p.app_id} {inst} {key_ok} {admin_ok} repos={len(p.repositories)}"
        )
        for r in p.repositories:
            print(f"    • {r}")
    return 0


def _resolve_company(store: ConfigStore, slug: str):
    cleaned = validate_slug(slug)
    profile = store.load_profile(cleaned)
    key_path = store.key_path(cleaned)
    if not profile.app_id or not key_path.is_file():
        raise SystemExit(f"Company {cleaned!r} is missing App ID or private key.")
    if not profile.installation_id:
        installs = list_installations(profile.app_id, key_path)
        if not installs:
            raise SystemExit(
                f"Company {cleaned!r} App is not installed yet. "
                f"Install at https://github.com/apps/{profile.app_slug}/installations/new"
            )
        profile.installation_id = int(installs[0]["id"])
        store.save_profile(profile)
    return profile, key_path


def _resolve_company_admin(store: ConfigStore, slug: str):
    """Resolve the separate Owner Provisioner App (<company>-df-admin). Never used by coding agents."""
    cleaned = validate_slug(slug)
    profile = store.load_profile(cleaned)
    key_path = store.admin_key_path(cleaned)
    if not profile.admin_app_id or not key_path.is_file():
        raise SystemExit(
            f"Company {cleaned!r} has no Owner Provisioner App yet. "
            "Launch `./dark-factory wizard` -> Step 4 and click 'Create Owner Provisioner App' (1 click)."
        )
    if not profile.admin_installation_id:
        installs = list_installations(profile.admin_app_id, key_path)
        if not installs:
            raise SystemExit(
                f"Owner Provisioner App ({profile.admin_app_slug}) is not installed yet. "
                f"Install at https://github.com/apps/{profile.admin_app_slug}/installations/new"
            )
        matched = next(
            (
                i
                for i in installs
                if (i.get("account") or {}).get("login", "").lower()
                == profile.owner.lower()
            ),
            installs[0],
        )
        profile.admin_installation_id = int(matched["id"])
        store.save_profile(profile)
    return profile, key_path


def _cmd_token(args: argparse.Namespace, store: ConfigStore) -> int:
    profile, key_path = _resolve_company(store, args.company)
    repos = [args.repo] if args.repo else None
    minted = mint_installation_token(
        profile.app_id,
        key_path,
        profile.installation_id,
        repositories=repos,
    )
    if args.json:
        print(
            json.dumps(
                {
                    "token": minted.token,
                    "expires_at": minted.expires_at,
                    "permissions": minted.permissions,
                    "repositories": minted.repositories,
                },
                indent=2,
            )
        )
    elif args.export:
        print(f"export GH_TOKEN={minted.token}")
        print(f"export GITHUB_TOKEN={minted.token}")
    else:
        print(minted.token)
    return 0


def _cmd_git_credential(args: argparse.Namespace, store: ConfigStore) -> int:
    """Git credential helper protocol: prints x-access-token + 1h App token for github.com."""
    if args.operation != "get":
        return 0
    attrs: dict[str, str] = {}
    for line in sys.stdin:
        line = line.strip()
        if not line:
            break
        if "=" in line:
            k, v = line.split("=", 1)
            attrs[k] = v
    if attrs.get("host") != "github.com":
        return 0
    profile, key_path = _resolve_company(store, args.company)
    repos = [args.repo] if args.repo else None
    if not repos and attrs.get("path"):
        # e.g., owner/repo.git -> owner/repo
        repo_path = attrs["path"].removesuffix(".git").strip("/")
        if "/" in repo_path:
            repos = [repo_path]
    minted = mint_installation_token(
        profile.app_id,
        key_path,
        profile.installation_id,
        repositories=repos,
    )
    print("username=x-access-token")
    print(f"password={minted.token}")
    return 0


def _cmd_prove(args: argparse.Namespace, store: ConfigStore) -> int:
    profile, key_path = _resolve_company(store, args.company)
    report = run_security_proof(
        company=profile.slug,
        app_id=profile.app_id,
        private_key_path=key_path,
        installation_id=profile.installation_id,
        repo=args.repo,
        holdout_repo=args.holdout,
        default_branch=args.branch,
        run_write_probes=not args.no_write_probes,
    )
    profile.last_proof_passed = bool(report.passed)
    profile.last_proof_at = report.ran_at
    store.save_profile(profile)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Dark Factory Security Proof — {report.company} / {report.repo}")
        for c in report.checks:
            icon = {"pass": "✓", "fail": "✗", "warn": "!", "skip": "-"}.get(c.status, "?")
            print(f"  [{icon}] {c.title}: {c.detail}")
        print("\nRESULT:", "PASS" if report.passed else "FAIL")
    return 0 if report.passed else 1


def _cmd_audit(args: argparse.Namespace, store: ConfigStore) -> int:
    profile, key_path = _resolve_company(store, args.company)
    minted = mint_installation_token(
        profile.app_id, key_path, profile.installation_id
    )
    targets = [args.repo] if args.repo else [
        r["full_name"]
        for r in list_installation_repositories(minted.token)
        if isinstance(r, dict) and r.get("full_name")
    ]
    if not targets:
        print("No repositories found on this installation.")
        return 1
    all_reports = []
    any_fail = False
    for repo in targets:
        rep = audit_repository(repo=repo, token=minted.token, tier=args.tier, branch=args.branch)
        all_reports.append(rep.to_dict())
        if rep.score < rep.total:
            any_fail = True
        if not args.json:
            print(f"\nAudit: {rep.repo} ({rep.tier}) — {rep.score}/{rep.total}")
            for item in rep.items:
                icon = {"pass": "✓", "fail": "✗", "warn": "!", "info": "i"}.get(item.status, "?")
                print(f"  [{icon}] {item.title}: {item.detail}")
    profile.last_audit_passed = not any_fail
    profile.last_audit_at = all_reports[-1]["audited_at"] if all_reports else None
    store.save_profile(profile)
    if args.json:
        print(json.dumps(all_reports, indent=2))
    return 1 if any_fail else 0


def _cmd_onboard(args: argparse.Namespace, store: ConfigStore) -> int:
    files = build_scaffold_files(
        repo=args.repo,
        tier=args.tier,
        codeowners=args.codeowner or [],
        central_gate_repo=args.central_gate_repo,
        central_gate_ref=args.central_gate_ref,
        holdout_repo=args.holdout,
    )
    if args.output:
        target = Path(args.output).expanduser().resolve()
        written = write_scaffold_to_directory(files, target, overwrite=args.overwrite)
        print(f"Wrote {len(written)} file(s) to {target}:")
        for p in written:
            print(f"  • {p.relative_to(target)}")
    else:
        print(f"Preview for {args.repo} ({TIERS[args.tier]['name']}):")
        for rel in sorted(files):
            print(f"  • {rel} ({len(files[rel])} bytes)")
        print("\nPass --output /path/to/local/repo to write these files.")
    return 0


def _cmd_provision(args: argparse.Namespace, store: ConfigStore) -> int:
    """Zero-click automated repo onboarding + lockdown using the Owner Provisioner App."""
    profile, admin_key_path = _resolve_company_admin(store, args.company)
    central_repo = args.central_gate_repo or profile.central_gate_repo
    codeowners = args.codeowner or profile.default_codeowners or None
    token_repos = [args.repo]
    if args.holdout:
        token_repos.append(args.holdout)

    minted = mint_installation_token(
        profile.admin_app_id,
        admin_key_path,
        profile.admin_installation_id,
        repositories=token_repos,
    )
    report = provision_repository(
        repo=args.repo,
        token=minted.token,
        tier=args.tier,
        codeowners=codeowners,
        central_gate_repo=central_repo,
        central_gate_ref=args.central_gate_ref,
        branch=args.branch,
        holdout_repo=args.holdout,
        required_checks=args.check or None,
        scaffold_mode="skip" if args.lock_only else "pr",
        overwrite_files=args.overwrite,
    )
    if central_repo:
        profile.central_gate_repo = central_repo
    if report.central_gate_ref:
        profile.central_gate_ref = report.central_gate_ref
    if args.codeowner:
        profile.default_codeowners = list(args.codeowner)
    store.save_profile(profile)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Dark Factory Zero-Click Provision — {report.repo} ({report.tier}, branch={report.branch})")
        for s in report.steps:
            icon = {"pass": "✓", "fail": "✗", "warn": "!", "skip": "-"}.get(s.status, "?")
            print(f"  [{icon}] {s.title}: {s.detail}")
        if report.pull_request_url:
            print(f"\nOnboarding PR: {report.pull_request_url}")
        print("\nRESULT:", "PASS" if report.passed else "FAIL")
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dark-factory",
        description="Multi-company Dark Factory installer, GitHub App token broker, and repo onboarder.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_wiz = sub.add_parser("wizard", help="Launch the Windows-11-style local setup wizard.")
    p_wiz.add_argument("--port", type=int, default=4199)
    p_wiz.add_argument("--no-browser", action="store_true")
    p_wiz.set_defaults(func=_cmd_wizard)

    p_comp = sub.add_parser("companies", help="List configured company profiles.")
    p_comp.add_argument("--json", action="store_true")
    p_comp.set_defaults(func=_cmd_companies)

    p_tok = sub.add_parser("token", help="Mint a 1-hour repo-scoped GitHub App installation token.")
    p_tok.add_argument("--company", required=True)
    p_tok.add_argument("--repo", help="Optional repo (owner/name or name) to narrow token scope.")
    p_tok.add_argument("--export", action="store_true", help="Print shell export commands.")
    p_tok.add_argument("--json", action="store_true")
    p_tok.set_defaults(func=_cmd_token)

    p_cred = sub.add_parser("git-credential", help="Git credential helper for AI agents.")
    p_cred.add_argument("--company", required=True)
    p_cred.add_argument("--repo", help="Optional fixed repo scope.")
    p_cred.add_argument("operation", choices=["get", "store", "erase"])
    p_cred.set_defaults(func=_cmd_git_credential)

    p_prove = sub.add_parser("prove", help="Run live security boundary proof against GitHub.")
    p_prove.add_argument("--company", required=True)
    p_prove.add_argument("--repo", required=True, help="Target repo (owner/repo).")
    p_prove.add_argument("--holdout", help="Private holdout repo (owner/repo) expected to return 404.")
    p_prove.add_argument("--branch", default="main")
    p_prove.add_argument("--no-write-probes", action="store_true")
    p_prove.add_argument("--json", action="store_true")
    p_prove.set_defaults(func=_cmd_prove)

    p_audit = sub.add_parser("audit", help="Audit onboarded repositories for Dark Factory compliance.")
    p_audit.add_argument("--company", required=True)
    p_audit.add_argument("--repo", help="Optional single repo (owner/repo); defaults to all installed.")
    p_audit.add_argument("--tier", choices=sorted(TIERS), default="1")
    p_audit.add_argument("--branch", default="main")
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(func=_cmd_audit)

    p_onb = sub.add_parser("onboard", help="Generate Tier 1/2/3 onboarding pack + lockdown script.")
    p_onb.add_argument("--repo", required=True, help="Target repo (owner/repo).")
    p_onb.add_argument("--tier", choices=sorted(TIERS), default="1")
    p_onb.add_argument("--codeowner", action="append", help="Human Code Owner handle (repeatable).")
    p_onb.add_argument("--central-gate-repo", help="Optional central platform-gates repo (owner/repo).")
    p_onb.add_argument("--central-gate-ref", help="Optional pinned SHA/ref for platform-gates.")
    p_onb.add_argument("--holdout", help="Optional private holdout repo (owner/repo).")
    p_onb.add_argument("--output", help="Local directory to write generated files into.")
    p_onb.add_argument("--overwrite", action="store_true")
    p_onb.set_defaults(func=_cmd_onboard)

    p_prov = sub.add_parser(
        "provision",
        help="Zero-click onboard + harden + lock a repository using the Owner Provisioner App.",
    )
    p_prov.add_argument("--company", required=True)
    p_prov.add_argument("--repo", required=True, help="Target repo (owner/repo).")
    p_prov.add_argument("--tier", choices=sorted(TIERS), default="3")
    p_prov.add_argument("--codeowner", action="append", help="Human Code Owner handle (repeatable).")
    p_prov.add_argument("--central-gate-repo", help="Central platform-gates repo (owner/repo).")
    p_prov.add_argument("--central-gate-ref", help="Optional commit SHA/ref (auto-resolves HEAD SHA if omitted).")
    p_prov.add_argument("--branch", help="Optional branch to protect (defaults to repo default branch).")
    p_prov.add_argument("--holdout", help="Optional private holdout repo (owner/repo) to harden.")
    p_prov.add_argument(
        "--check",
        action="append",
        help="Optional custom required check name override (repeatable).",
    )
    p_prov.add_argument(
        "--lock-only",
        action="store_true",
        help="Skip creating PR scaffold files; only apply security hardening + branch protection.",
    )
    p_prov.add_argument("--overwrite", action="store_true", help="Overwrite existing scaffold files in the PR.")
    p_prov.add_argument("--json", action="store_true")
    p_prov.set_defaults(func=_cmd_provision)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = ConfigStore()
    return int(args.func(args, store))


if __name__ == "__main__":
    raise SystemExit(main())
