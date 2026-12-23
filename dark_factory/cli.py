"""CLI entrypoint for Dark Factory Installer."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
import webbrowser
from pathlib import Path

from .config import ConfigStore, OrgBlueprint, export_blueprint, validate_slug
from .github_app import (
    list_installation_repositories,
    list_installations,
    mint_installation_token,
)
from .migrate import migrate_repository
from .onboard import TIERS, audit_repository, build_scaffold_files, write_scaffold_to_directory
from .org_bootstrap import bootstrap_organization, verify_coder_scope
from .proof import run_security_proof
from .provision import provision_repository, resolve_central_gate_sha
from .uninstall import build_uninstall_preview, execute_uninstall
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


def _resolve_company_admin(
    store: ConfigStore,
    slug: str,
    *,
    explicit_key_path: Path | None = None,
):
    """Resolve the separate Owner Provisioner App (<company>-df-admin). Never used by coding agents."""
    cleaned = validate_slug(slug)
    profile = store.load_profile(cleaned)
    key_path, loc = store.resolve_admin_key_path(cleaned, explicit_path=explicit_key_path)
    if not profile.admin_app_id:
        raise SystemExit(
            f"Company {cleaned!r} has no Owner Provisioner App yet. "
            "Launch `./dark-factory wizard` -> Step 4 and click 'Create Owner Provisioner App' (1 click)."
        )
    if loc == "sealed_unreadable":
        raise SystemExit(
            f"Owner Provisioner key for {cleaned!r} is sealed in {store.sealed_admin_key_path(cleaned)} "
            "(unreadable by unprivileged user/agent). Run with `sudo ./dark-factory provision ...` "
            "or pass `--admin-key-file` / `--admin-key-stdin`."
        )
    if key_path is None:
        raise SystemExit(
            f"Company {cleaned!r} is missing its Owner Provisioner private key. "
            "Pass `--admin-key-file <path>` / `--admin-key-stdin`, or seal it in "
            f"{store.sealed_admin_key_path(cleaned)}."
        )
    if loc == "home_unsealed":
        print(
            f"WARNING: Owner Provisioner key is unsealed in {key_path} (readable by processes in your UID). "
            f"Run `./dark-factory seal-admin-key --company {cleaned}` to isolate it under {store.admin_root}.",
            file=sys.stderr,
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
    if getattr(args, "admin", False):
        profile, key_path = _resolve_company_admin(
            store,
            args.company,
            explicit_key_path=Path(args.admin_key_file).expanduser()
            if getattr(args, "admin_key_file", None)
            else None,
        )
        minted = mint_installation_token(
            profile.admin_app_id, key_path, profile.admin_installation_id
        )
    else:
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
    resolved_ref = args.central_gate_ref
    if args.central_gate_repo:
        resolved_ref = resolve_central_gate_sha(
            args.central_gate_repo,
            requested_ref=args.central_gate_ref,
        )
    files = build_scaffold_files(
        repo=args.repo,
        tier=args.tier,
        codeowners=args.codeowner or [],
        central_gate_repo=args.central_gate_repo,
        central_gate_ref=resolved_ref,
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


def _cmd_doctor(args: argparse.Namespace, store: ConfigStore) -> int:
    """Verify local OS credential isolation for a company profile."""
    cleaned = validate_slug(args.company)
    profile = store.load_profile(cleaned)
    checks: list[dict[str, str]] = []

    exposed = store.is_admin_key_exposed_in_home(cleaned)
    status = store.admin_key_status(cleaned)
    sealed_path = store.sealed_admin_key_path(cleaned)

    if profile.admin_app_id:
        if exposed:
            checks.append(
                {
                    "id": "admin-key-not-in-home",
                    "status": "fail",
                    "detail": (
                        f"owner-provisioner.pem is in $HOME ({store.admin_key_path(cleaned)}), "
                        "where any coding agent running under your UID can read it and undo branch protection."
                    ),
                }
            )
        else:
            checks.append(
                {
                    "id": "admin-key-not-in-home",
                    "status": "pass",
                    "detail": "owner-provisioner.pem is NOT present in $HOME.",
                }
            )

        if status == "sealed":
            checks.append(
                {
                    "id": "admin-key-sealed",
                    "status": "pass",
                    "detail": f"Owner Provisioner key is isolated under {sealed_path}.",
                }
            )
        else:
            checks.append(
                {
                    "id": "admin-key-sealed",
                    "status": "fail",
                    "detail": (
                        f"Owner Provisioner key is not sealed (status={status}). "
                        f"Seal it in {sealed_path} (root-owned 0400) or use off-box --admin-key-stdin."
                    ),
                }
            )
    else:
        checks.append(
            {
                "id": "admin-app-configured",
                "status": "info",
                "detail": "No Owner Provisioner App registered for this company.",
            }
        )

    passed = all(c["status"] != "fail" for c in checks)
    payload = {
        "company": cleaned,
        "admin_key_status": status,
        "admin_key_exposed_in_home": exposed,
        "sealed_admin_key_path": str(sealed_path),
        "passed": passed,
        "checks": checks,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Dark Factory Local Security Doctor — {cleaned}")
        for c in checks:
            icon = {"pass": "✓", "fail": "✗", "info": "i"}.get(c["status"], "?")
            print(f"  [{icon}] {c['id']}: {c['detail']}")
        print("\nRESULT:", "PASS" if passed else "FAIL")
    return 0 if passed else 1


def _cmd_seal_admin_key(args: argparse.Namespace, store: ConfigStore) -> int:
    """Seal owner-provisioner.pem out of $HOME into root-owned /etc/dark-factory/ (0400)."""
    cleaned = validate_slug(args.company)
    profile = store.load_profile(cleaned)
    source = (
        Path(args.source).expanduser()
        if args.source
        else store.admin_key_path(cleaned)
    )
    target = store.sealed_admin_key_path(cleaned)
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Sealing the Owner Provisioner key requires root ownership so coding agents cannot read it.")
        print("Run these commands as an administrator:")
        print(f"  sudo install -d -m 0700 -o root -g wheel {target.parent}")
        print(f"  sudo install -m 0400 -o root -g wheel {source} {target}")
        if source == store.admin_key_path(cleaned):
            print(f"  rm -P {source}")
        print(f"  sudo ./dark-factory seal-admin-key --company {cleaned} --mark-sealed")
        return 1

    if not args.mark_sealed:
        if not source.is_file():
            raise SystemExit(f"Source admin key not found: {source}")
        pem = source.read_text(encoding="utf-8")
        if "PRIVATE KEY" not in pem:
            raise SystemExit("Refusing to seal: PEM header missing.")
        target.parent.mkdir(parents=True, exist_ok=True)
        owner_dir_mode = stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR
        for d in (store.admin_root, store.admin_root / "companies", target.parent):
            d.chmod(owner_dir_mode)
            os.chown(d, 0, 0)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(pem.strip() + "\n")
        target.chmod(stat.S_IRUSR)
        os.chown(target, 0, 0)
        if store.admin_key_path(cleaned).is_file():
            store.admin_key_path(cleaned).unlink()

    profile.admin_key_sealed = True
    store.save_profile(profile)
    print(f"✓ Sealed Owner Provisioner key at {target} (root-owned 0400) and removed $HOME copy.")
    return 0


def _cmd_provision(args: argparse.Namespace, store: ConfigStore) -> int:
    """Zero-click automated repo onboarding + lockdown using the Owner Provisioner App."""
    tmp_key_path: Path | None = None
    explicit_key: Path | None = Path(args.admin_key_file).expanduser() if args.admin_key_file else None
    try:
        if args.admin_key_stdin:
            pem_data = sys.stdin.read()
            if "PRIVATE KEY" not in pem_data:
                raise SystemExit("Refusing --admin-key-stdin: PEM header missing.")
            fd, tmp_name = tempfile.mkstemp(prefix="df-admin-key-", suffix=".pem")
            os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(pem_data.strip() + "\n")
            tmp_key_path = Path(tmp_name)
            explicit_key = tmp_key_path

        profile, admin_key_path = _resolve_company_admin(
            store, args.company, explicit_key_path=explicit_key
        )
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
        enforce_admins = (
            False
            if getattr(args, "solo_owner", False)
            else (profile.control_mode != "solo_owner")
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
            required_approvals=args.required_approvals,
            enforce_admins=enforce_admins,
            scaffold_mode="skip" if args.lock_only else "pr",
            overwrite_files=args.overwrite,
        )
    finally:
        if tmp_key_path and tmp_key_path.exists():
            tmp_key_path.unlink()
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


def _cmd_bootstrap_org(args: argparse.Namespace, store: ConfigStore) -> int:
    """Bootstrap central platform-gates + starter repos + private holdout repos from a blueprint."""
    profile, admin_key_path = _resolve_company_admin(
        store,
        args.company,
        explicit_key_path=Path(args.admin_key_file).expanduser() if args.admin_key_file else None,
    )
    if args.blueprint:
        bp_data = json.loads(Path(args.blueprint).expanduser().read_text(encoding="utf-8"))
        bp = OrgBlueprint.from_dict(bp_data)
    elif profile.blueprint:
        bp = OrgBlueprint.from_dict(profile.blueprint)
    else:
        raise SystemExit(
            f"Company {args.company!r} has no saved blueprint. Save one in the Wizard or pass --blueprint <file.json>."
        )
    warnings = bp.validate()
    minted = mint_installation_token(
        profile.admin_app_id,  # type: ignore[arg-type]
        admin_key_path,
        profile.admin_installation_id,  # type: ignore[arg-type]
    )
    report = bootstrap_organization(blueprint=bp, token=minted.token)
    profile.blueprint = bp.to_dict()
    profile.github_plan = bp.github_plan
    profile.control_mode = bp.control_mode
    profile.required_approvals = bp.required_approvals
    profile.central_gate_repo = report["central_gate_repo"]
    profile.central_gate_ref = report["central_gate_ref"]
    profile.default_codeowners = list(bp.codeowners)
    st = dict(profile.bootstrap_state or {})
    st["blueprint_saved"] = True
    st["platform_gates_bootstrapped"] = bool(report["platform_gates"]["passed"])
    st["starter_repos_bootstrapped"] = bool(all(r["passed"] for r in report["repos"]))
    profile.bootstrap_state = st
    store.save_profile(profile)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Dark Factory Organization Bootstrap — {bp.org_name}")
        for w in warnings:
            print(f"  [!] warning: {w}")
        for step in report["steps"]:
            icon = {"pass": "✓", "fail": "✗", "warn": "!", "skip": "-"}.get(step["status"], "?")
            print(f"  [{icon}] {step['title']}: {step['detail']}")
        print(f"\nCentral Gate SHA: {report['central_gate_ref']}")
        print("RESULT:", "PASS" if report["passed"] else "FAIL")
    return 0 if report["passed"] else 1


def _cmd_export_blueprint(args: argparse.Namespace, store: ConfigStore) -> int:
    """Export a sanitized, reusable OrgBlueprint JSON with zero App IDs, keys, or tokens."""
    profile = store.load_profile(args.company)
    bp = export_blueprint(profile)
    text = json.dumps(bp, indent=2) + "\n"
    if args.output:
        out = Path(args.output).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"Exported sanitized blueprint to {out}")
    else:
        sys.stdout.write(text)
    return 0


def _cmd_verify_fleet(args: argparse.Namespace, store: ConfigStore) -> int:
    """Run live audits + coder scope check + security boundary proof across a company's blueprint."""
    profile = store.load_profile(args.company)
    bp = OrgBlueprint.from_dict(profile.blueprint) if profile.blueprint else None
    results: dict[str, object] = {
        "company": profile.slug,
        "coder_scope": None,
        "audits": [],
        "proofs": [],
    }
    passed = True

    if profile.app_id and profile.installation_id and store.has_private_key(profile.slug):
        coder_mint = mint_installation_token(
            profile.app_id, store.key_path(profile.slug), profile.installation_id
        )
        repos = list_installation_repositories(coder_mint.token)
        profile.repositories = sorted(
            r.get("full_name", "") for r in repos if isinstance(r, dict) and r.get("full_name")
        )
        profile.permissions = dict(coder_mint.permissions)
        profile.coder_repository_selection = coder_mint.repository_selection
        scope = verify_coder_scope(
            profile=profile,
            blueprint=bp,
            repository_selection=coder_mint.repository_selection,
        )
        results["coder_scope"] = scope
        if not scope["passed"]:
            passed = False

        proofs = []
        target_repos = (
            [(f"{bp.org_name}/{s.name}", f"{bp.org_name}/{s.name}-holdout" if s.create_holdout else None) for s in bp.starter_repos]
            if bp and bp.starter_repos
            else [(r, None) for r in profile.repositories[:1]]
        )
        for repo, holdout in target_repos:
            pr = run_security_proof(
                company=profile.slug,
                app_id=profile.app_id,
                private_key_path=store.key_path(profile.slug),
                installation_id=profile.installation_id,
                repo=repo,
                holdout_repo=holdout,
            )
            proofs.append(pr.to_dict())
            if not pr.passed:
                passed = False
        results["proofs"] = proofs

    admin_key, loc = store.resolve_admin_key_path(profile.slug)
    audits = []
    if profile.admin_app_id and profile.admin_installation_id and admin_key is not None and loc != "sealed_unreadable":
        admin_tok = mint_installation_token(
            profile.admin_app_id, admin_key, profile.admin_installation_id
        ).token
        audit_targets = (
            [(f"{bp.org_name}/{s.name}", s.tier) for s in bp.starter_repos]
            if bp and bp.starter_repos
            else [(r, "1") for r in profile.repositories]
        )
        for repo, tier in audit_targets:
            rep = audit_repository(repo=repo, token=admin_tok, tier=tier)
            audits.append(rep.to_dict())
            if rep.total == 0 or rep.score < rep.total:
                passed = False
    results["audits"] = audits
    results["passed"] = passed

    st = dict(profile.bootstrap_state or {})
    st["fleet_verified"] = passed
    profile.bootstrap_state = st
    store.save_profile(profile)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(f"Dark Factory Fleet Verification — {profile.slug}")
        scope = results.get("coder_scope")
        if isinstance(scope, dict):
            print(f"  [{'✓' if scope['passed'] else '✗'}] Coder scope: {len(scope['selected_repos'])} repo(s)")
            for iss in scope["issues"]:
                print(f"      - {iss}")
        for rep in audits:
            print(f"  [{'✓' if rep['score'] == rep['total'] else '!'}] Audit {rep['repo']}: {rep['score']}/{rep['total']}")
        for pr in results.get("proofs") or []:
            print(f"  [{'✓' if pr['passed'] else '✗'}] Proof {pr['repo']}: {'PASS' if pr['passed'] else 'FAIL'}")
        print("\nRESULT:", "PASS" if passed else "FAIL")
    return 0 if passed else 1


def _cmd_migrate(args: argparse.Namespace, store: ConfigStore) -> int:
    """Diagnose and safely migrate an existing/legacy repo into Dark Factory via 1 atomic PR."""
    explicit_key = Path(args.admin_key_file).expanduser() if args.admin_key_file else None
    profile, admin_key_path = _resolve_company_admin(
        store, args.company, explicit_key_path=explicit_key
    )
    mint_repos = None if args.create_holdout else [args.repo]
    minted = mint_installation_token(
        profile.admin_app_id,  # type: ignore[arg-type]
        admin_key_path,
        profile.admin_installation_id,  # type: ignore[arg-type]
        repositories=mint_repos,
    )
    result = migrate_repository(
        repo=args.repo,
        profile=profile,
        token=minted.token,
        tier=args.tier,
        create_holdout=bool(args.create_holdout),
        keep_custom_workflows=not bool(args.archive_all_legacy),
        include_quality_ci=not bool(args.no_quality_ci),
        sync_labels=not bool(args.no_labels),
        overwrite_files=bool(args.overwrite),
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        mode = "DRY-RUN" if result.get("dry_run") else "MIGRATION"
        print(f"Dark Factory Smart Repo Migrator ({mode}) — {result['repo']} (Tier {result['tier']})")
        for iss in (result.get("diagnosis") or {}).get("issues") or []:
            print(f"  [{iss['severity'].upper()}] {iss['title']}: {iss['detail']}")
        arch = result.get("archived_workflows") or []
        print(f"\nArchived legacy workflows ({len(arch)}):")
        for a in arch:
            print(f"  - {a['from']} -> {a['to']}")
        kept = result.get("kept_workflows") or []
        if kept:
            print(f"Kept workflows ({len(kept)}): {', '.join(kept)}")
        if result.get("pull_request_url"):
            print(f"\nMigration PR: {result['pull_request_url']}")
        if result.get("requires_gates_read_token"):
            print("Note: platform-gates is private — push GATES_READ_TOKEN in Step 5 after merging.")
        print("\nRESULT:", "PASS" if result.get("passed") else "FAIL")
    return 0 if result.get("passed") else 1


def _cmd_uninstall(args: argparse.Namespace, store: ConfigStore) -> int:
    """Safely uninstall Dark Factory from selected repos or an entire organization/company."""
    cleaned = validate_slug(args.company)
    explicit_key = Path(args.admin_key_file).expanduser() if args.admin_key_file else None
    preview = build_uninstall_preview(
        store=store,
        slug=cleaned,
        mode=args.mode,
        selected_repos=args.repo,
        delete_repos=args.delete_repo,
        remove_files=not args.keep_files,
        revert_settings=not args.keep_settings,
        delete_local_profile=not args.keep_local,
        explicit_admin_key=explicit_key,
    )
    if args.dry_run:
        if args.json:
            print(json.dumps(preview, indent=2))
        else:
            print(f"Dark Factory Uninstall Preview — {cleaned} (mode={args.mode})")
            for r in preview["repos"]:
                if r["selected"]:
                    print(f"  - [{r['action'].upper()}] {r['repo']} ({r['role']})")
            for a in preview["apps_to_uninstall"]:
                print(f"  - [UNINSTALL APP] {a['role']}: {a['app_slug'] or a['app_id']}")
            if preview["delete_local_profile"]:
                print(f"  - [DELETE LOCAL] {preview['local_home_dir']}")
        return 0

    if not args.yes:
        typed = input(f"Type exact company slug '{cleaned}' to confirm uninstall: ").strip()
    else:
        typed = cleaned
    report = execute_uninstall(
        store=store,
        slug=cleaned,
        confirm_slug=typed,
        mode=args.mode,
        selected_repos=args.repo,
        delete_repos=args.delete_repo,
        remove_files=not args.keep_files,
        revert_settings=not args.keep_settings,
        delete_local_profile=not args.keep_local,
        explicit_admin_key=explicit_key,
    )
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Dark Factory Uninstall — {cleaned} (mode={args.mode})")
        for s in report["steps"]:
            icon = {"pass": "✓", "fail": "✗", "warn": "!", "skip": "-"}.get(s["status"], "?")
            print(f"  [{icon}] {s['title']}: {s['detail']}")
        if report["manual_followup_links"]:
            print("\nManual follow-up links:")
            for lk in report["manual_followup_links"]:
                print(f"  - {lk['label']}: {lk['url']}")
        print("\nRESULT:", "PASS" if report["passed"] else "FAIL")
    return 0 if report["passed"] else 1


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
    p_audit.add_argument(
        "--admin",
        action="store_true",
        help="Use sealed Owner Provisioner App token to inspect full branch protection & fork-PR policy.",
    )
    p_audit.add_argument("--admin-key-file", help="Optional explicit admin PEM path when using --admin.")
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
        "--required-approvals",
        type=int,
        default=1,
        help="Required approving PR reviews (default: 1; GitHub ignores CODEOWNERS at 0).",
    )
    p_prov.add_argument(
        "--solo-owner",
        action="store_true",
        help="Allow org owner/admin bypass (enforce_admins=false) while keeping AI & non-owners blocked.",
    )
    p_prov.add_argument(
        "--lock-only",
        action="store_true",
        help="Skip creating PR scaffold files; only apply security hardening + branch protection.",
    )
    p_prov.add_argument("--overwrite", action="store_true", help="Overwrite existing scaffold files in the PR.")
    p_prov.add_argument(
        "--admin-key-file",
        help="Explicit path to Owner Provisioner PEM (overrides sealed /etc/dark-factory path).",
    )
    p_prov.add_argument(
        "--admin-key-stdin",
        action="store_true",
        help="Read Owner Provisioner PEM from stdin (e.g. piped from 1Password or Keychain).",
    )
    p_prov.add_argument("--json", action="store_true")
    p_prov.set_defaults(func=_cmd_provision)

    p_doc = sub.add_parser(
        "doctor",
        help="Check local credential isolation (fails if owner-provisioner.pem sits in $HOME).",
    )
    p_doc.add_argument("--company", required=True)
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_seal = sub.add_parser(
        "seal-admin-key",
        help="Seal owner-provisioner.pem into root-owned /etc/dark-factory/ (0400) and remove $HOME copy.",
    )
    p_seal.add_argument("--company", required=True)
    p_seal.add_argument("--source", help="Optional path to newly downloaded rotated PEM file.")
    p_seal.add_argument("--mark-sealed", action="store_true", help="Only mark profile sealed after manual install.")
    p_seal.set_defaults(func=_cmd_seal_admin_key)

    p_boot = sub.add_parser(
        "bootstrap-org",
        help="Bootstrap central platform-gates + starter repos + private holdouts from a blueprint.",
    )
    p_boot.add_argument("--company", required=True)
    p_boot.add_argument("--blueprint", help="Optional path to an OrgBlueprint JSON file.")
    p_boot.add_argument("--admin-key-file", help="Optional explicit admin PEM path.")
    p_boot.add_argument("--json", action="store_true")
    p_boot.set_defaults(func=_cmd_bootstrap_org)

    p_exp = sub.add_parser(
        "export-blueprint",
        help="Export a sanitized OrgBlueprint JSON (zero IDs, keys, or secrets).",
    )
    p_exp.add_argument("--company", required=True)
    p_exp.add_argument("--output", help="Optional output JSON path (defaults to stdout).")
    p_exp.set_defaults(func=_cmd_export_blueprint)

    p_vf = sub.add_parser(
        "verify-fleet",
        help="Run coder scope check, repo audits, and security proofs across the company blueprint.",
    )
    p_vf.add_argument("--company", required=True)
    p_vf.add_argument("--json", action="store_true")
    p_vf.set_defaults(func=_cmd_verify_fleet)

    p_mig = sub.add_parser(
        "migrate",
        help="Pre-flight diagnose and safely migrate an existing/legacy repo into Dark Factory via 1 PR.",
    )
    p_mig.add_argument("--company", required=True)
    p_mig.add_argument("--repo", required=True, help="Target repo (owner/repo).")
    p_mig.add_argument("--tier", choices=sorted(TIERS), help="Optional tier override (defaults to detected tier).")
    p_mig.add_argument("--create-holdout", action="store_true", help="Create private <repo>-holdout repo.")
    p_mig.add_argument("--archive-all-legacy", action="store_true", help="Archive custom non-security workflows too.")
    p_mig.add_argument("--no-quality-ci", action="store_true", help="Do not add polyglot ci.yml quality gate.")
    p_mig.add_argument("--no-labels", action="store_true", help="Skip enterprise label taxonomy sync.")
    p_mig.add_argument("--overwrite", action="store_true", help="Overwrite existing AGENTS.md/CLAUDE.md.")
    p_mig.add_argument("--dry-run", action="store_true", help="Preview diagnosis & migration plan without writing.")
    p_mig.add_argument("--admin-key-file", help="Optional explicit admin PEM path.")
    p_mig.add_argument("--json", action="store_true")
    p_mig.set_defaults(func=_cmd_migrate)

    p_un = sub.add_parser(
        "uninstall",
        help="Safely uninstall Dark Factory from selected repos or an entire organization/company.",
    )
    p_un.add_argument("--company", required=True)
    p_un.add_argument("--mode", choices=["selected", "full"], default="full")
    p_un.add_argument("--repo", action="append", help="Selected repo (owner/repo) to uninstall (repeatable).")
    p_un.add_argument("--delete-repo", action="append", help="Repo (owner/repo) to permanently delete instead of reverting.")
    p_un.add_argument("--keep-files", action="store_true", help="Do not remove Dark Factory files from repos.")
    p_un.add_argument("--keep-settings", action="store_true", help="Do not revert repository/Actions settings.")
    p_un.add_argument("--keep-local", action="store_true", help="Keep local profile & keys in ~/.config/dark-factory.")
    p_un.add_argument("--admin-key-file", help="Optional explicit admin PEM path.")
    p_un.add_argument("--dry-run", action="store_true", help="Preview uninstall plan without making changes.")
    p_un.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt.")
    p_un.add_argument("--json", action="store_true")
    p_un.set_defaults(func=_cmd_uninstall)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = ConfigStore()
    return int(args.func(args, store))


if __name__ == "__main__":
    raise SystemExit(main())
