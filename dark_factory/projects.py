"""GitHub Projects v2 bootstrap, default sprint milestones, and Org security posture audit."""

from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any

from .github_app import GITHUB_API_BASE, GitHubAPIError, github_request

DEFAULT_MILESTONES: tuple[dict[str, str], ...] = (
    {
        "title": "Sprint 1",
        "description": "Initial delivery sprint for prioritized issues and ai/ready tasks.",
    },
    {
        "title": "Backlog",
        "description": "Triaged work queued for upcoming sprints.",
    },
)

PROJECT_STATUS_OPTIONS: tuple[str, ...] = (
    "Backlog",
    "Ready (AI Approved)",
    "In Progress",
    "In Review",
    "Blocked",
    "Done",
)

_PROJECT_STATUS_META: tuple[dict[str, str], ...] = (
    {"name": "Backlog", "color": "GRAY", "description": "Triaged work waiting for prioritization"},
    {"name": "Ready (AI Approved)", "color": "GREEN", "description": "Approved spec labeled ai/ready for agent pickup"},
    {"name": "In Progress", "color": "BLUE", "description": "Actively being implemented"},
    {"name": "In Review", "color": "YELLOW", "description": "Open PR waiting on gates or human review"},
    {"name": "Blocked", "color": "RED", "description": "Blocked by dependency, failing gate, or human decision"},
    {"name": "Done", "color": "PURPLE", "description": "Merged and complete"},
)

PROJECT_PRIORITY_OPTIONS: tuple[dict[str, str], ...] = (
    {"name": "P0", "color": "RED", "description": "Drop everything — outage or active security risk"},
    {"name": "P1", "color": "ORANGE", "description": "Must ship in the current sprint"},
    {"name": "P2", "color": "YELLOW", "description": "Normal planned work"},
    {"name": "P3", "color": "GREEN", "description": "Nice-to-have or backlog item"},
)

PROJECT_OWNER_OPTIONS: tuple[dict[str, str], ...] = (
    {"name": "AI Agent", "color": "PURPLE", "description": "Owned by an AI coding agent"},
    {"name": "Human", "color": "BLUE", "description": "Owned by a human engineer"},
    {"name": "Pair", "color": "GREEN", "description": "Joint human + AI collaboration"},
)


def _graphql_request(
    *,
    query: str,
    variables: dict[str, Any],
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Perform a GraphQL call against GitHub API using the shared stdlib client."""
    url = f"{api_base.rstrip('/')}/graphql"
    _, payload = github_request(
        "POST",
        url,
        token=token,
        data={"query": query, "variables": variables},
        api_base=api_base,
    )
    if not isinstance(payload, dict):
        return {}
    errors = payload.get("errors")
    if errors:
        msg = "; ".join(str(e.get("message", e)) for e in errors if isinstance(e, dict))
        raise GitHubAPIError(403, msg or "GraphQL error", body=payload, url=url)
    data = payload.get("data")
    return data if isinstance(data, dict) else {}


def sync_repo_milestones(
    *,
    repo: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Idempotently ensure default Sprint 1 and Backlog milestones exist on a repo."""
    try:
        _, existing_raw = github_request(
            "GET",
            f"/repos/{repo}/milestones?state=all&per_page=100",
            token=token,
            api_base=api_base,
        )
    except GitHubAPIError as exc:
        if exc.status in (403, 404):
            return {
                "status": "warn",
                "created": 0,
                "detail": (
                    f"Could not sync milestones on {repo} (HTTP {exc.status}: {exc.message}). "
                    "Ensure Admin Provisioner App has `issues: write`."
                ),
            }
        raise

    existing_titles = {
        str(item.get("title", "")).strip().lower()
        for item in (existing_raw if isinstance(existing_raw, list) else [])
        if isinstance(item, dict)
    }
    created = 0
    for ms in DEFAULT_MILESTONES:
        if ms["title"].lower() in existing_titles:
            continue
        try:
            github_request(
                "POST",
                f"/repos/{repo}/milestones",
                token=token,
                data={"title": ms["title"], "description": ms["description"], "state": "open"},
                api_base=api_base,
            )
            created += 1
        except GitHubAPIError as exc:
            if exc.status in (403, 404, 422):
                return {
                    "status": "warn",
                    "created": created,
                    "detail": (
                        f"Milestone sync partially stopped on {repo} at '{ms['title']}' "
                        f"(HTTP {exc.status}: {exc.message}). Created={created}."
                    ),
                }
            raise

    return {
        "status": "pass",
        "created": created,
        "detail": f"Default milestones synced (created={created}, total={len(DEFAULT_MILESTONES)}).",
    }


def bootstrap_org_project_v2(
    *,
    org: str,
    title: str = "Engineering & AI Delivery",
    token: str,
    account_type: str = "organization",
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Idempotently create an Organization GitHub Project v2 board with AI delivery fields."""
    fallback_url = f"https://github.com/orgs/{org}/projects" if account_type == "organization" else None
    if account_type != "organization":
        return {
            "status": "info",
            "created": False,
            "project_id": None,
            "project_number": None,
            "project_url": None,
            "title": title,
            "detail": "Org Project v2 bootstrap is skipped for personal accounts.",
        }

    lookup_query = """
    query($org: String!) {
      organization(login: $org) {
        id
        projectsV2(first: 25) {
          nodes {
            id
            number
            title
            url
            fields(first: 30) {
              nodes {
                ... on ProjectV2SingleSelectField {
                  id
                  name
                  options {
                    id
                    name
                  }
                }
              }
            }
          }
        }
      }
    }
    """
    try:
        data = _graphql_request(
            query=lookup_query,
            variables={"org": org},
            token=token,
            api_base=api_base,
        )
        org_node = data.get("organization") or {}
        org_id = org_node.get("id")
        if not org_id:
            return {
                "status": "warn",
                "created": False,
                "project_id": None,
                "project_number": None,
                "project_url": None,
                "projects_list_url": fallback_url,
                "title": title,
                "detail": f"Could not resolve organization node ID for '{org}'.",
            }

        existing_nodes = ((org_node.get("projectsV2") or {}).get("nodes") or [])
        target_node = next(
            (
                n
                for n in existing_nodes
                if isinstance(n, dict) and str(n.get("title", "")).strip().lower() == title.strip().lower()
            ),
            None,
        )
        created = False
        if target_node is None:
            create_mut = """
            mutation($ownerId: ID!, $title: String!) {
              createProjectV2(input: { ownerId: $ownerId, title: $title }) {
                projectV2 {
                  id
                  number
                  title
                  url
                  fields(first: 30) {
                    nodes {
                      ... on ProjectV2SingleSelectField {
                        id
                        name
                        options {
                          id
                          name
                        }
                      }
                    }
                  }
                }
              }
            }
            """
            cdata = _graphql_request(
                query=create_mut,
                variables={"ownerId": org_id, "title": title},
                token=token,
                api_base=api_base,
            )
            target_node = ((cdata.get("createProjectV2") or {}).get("projectV2")) or {}
            created = True

        project_id = target_node.get("id")
        project_number = target_node.get("number")
        project_url = target_node.get("url")
        raw_fields = [
            f
            for f in ((target_node.get("fields") or {}).get("nodes") or [])
            if isinstance(f, dict) and f.get("name")
        ]
        existing_fields = {str(f.get("name", "")).strip().lower() for f in raw_fields}

        # Upgrade built-in Status field with the Dark Factory workflow columns when missing.
        status_field = next(
            (f for f in raw_fields if str(f.get("name", "")).strip().lower() == "status"),
            None,
        )
        updated_fields: list[str] = []
        if status_field and status_field.get("id"):
            cur_opts = {
                str(o.get("name", "")).strip().lower()
                for o in (status_field.get("options") or [])
                if isinstance(o, dict) and o.get("name")
            }
            desired_opts = {o["name"].lower() for o in _PROJECT_STATUS_META}
            if not desired_opts.issubset(cur_opts):
                update_mut = """
                mutation($fieldId: ID!, $options: [ProjectV2SingleSelectFieldOptionInput!]!) {
                  updateProjectV2Field(input: {
                    fieldId: $fieldId,
                    singleSelectOptions: $options
                  }) {
                    projectV2Field {
                      ... on ProjectV2SingleSelectField { id name }
                    }
                  }
                }
                """
                try:
                    _graphql_request(
                        query=update_mut,
                        variables={
                            "fieldId": status_field["id"],
                            "options": list(_PROJECT_STATUS_META),
                        },
                        token=token,
                        api_base=api_base,
                    )
                    updated_fields.append("Status")
                except GitHubAPIError:
                    pass

        created_fields: list[str] = []
        field_mut = """
        mutation($projectId: ID!, $name: String!, $options: [ProjectV2SingleSelectFieldOptionInput!]!) {
          createProjectV2Field(input: {
            projectId: $projectId,
            dataType: SINGLE_SELECT,
            name: $name,
            singleSelectOptions: $options
          }) {
            projectV2Field {
              ... on ProjectV2SingleSelectField { id name }
            }
          }
        }
        """
        for field_name, options in (
            ("Priority", list(PROJECT_PRIORITY_OPTIONS)),
            ("Owner Type", list(PROJECT_OWNER_OPTIONS)),
        ):
            if field_name.lower() in existing_fields or not project_id:
                continue
            try:
                _graphql_request(
                    query=field_mut,
                    variables={"projectId": project_id, "name": field_name, "options": options},
                    token=token,
                    api_base=api_base,
                )
                created_fields.append(field_name)
            except GitHubAPIError:
                pass

        return {
            "status": "pass",
            "created": created,
            "project_id": project_id,
            "project_number": project_number,
            "project_url": project_url,
            "projects_list_url": fallback_url,
            "title": title,
            "created_fields": created_fields,
            "updated_fields": updated_fields,
            "detail": (
                f"{'Created' if created else 'Reused'} Project v2 '{title}' (#{project_number})"
                + (f"; added fields: {', '.join(created_fields)}" if created_fields else "")
                + (f"; updated fields: {', '.join(updated_fields)}" if updated_fields else "")
                + "."
            ),
        }
    except GitHubAPIError as exc:
        return {
            "status": "warn",
            "created": False,
            "project_id": None,
            "project_number": None,
            "project_url": None,
            "projects_list_url": fallback_url,
            "title": title,
            "detail": (
                f"Project v2 bootstrap skipped (HTTP {exc.status}: {exc.message}). "
                "Re-install or grant `organization_projects: write` on the Admin Provisioner App, or create the board in GitHub UI."
            ),
        }


def audit_org_security_posture(
    *,
    org: str,
    token: str,
    account_type: str = "organization",
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Audit key organization-level GitHub security defaults (read-only)."""
    if account_type != "organization":
        return {
            "org": org,
            "passed": True,
            "items": [
                {
                    "id": "org-posture",
                    "title": "Organization security posture",
                    "status": "info",
                    "detail": "Skipped for personal account.",
                }
            ],
        }

    items: list[dict[str, str]] = []
    try:
        _, org_data = github_request("GET", f"/orgs/{org}", token=token, api_base=api_base)
    except GitHubAPIError as exc:
        return {
            "org": org,
            "passed": True,
            "items": [
                {
                    "id": "org-posture",
                    "title": "Organization security posture",
                    "status": "info",
                    "detail": f"Could not inspect /orgs/{org} (HTTP {exc.status}: {exc.message}).",
                }
            ],
        }

    if not isinstance(org_data, dict):
        return {"org": org, "passed": True, "items": []}

    # App installation tokens omit admin-only org fields (e.g. two_factor_requirement_enabled).
    # Read-only fallback via local authenticated `gh` CLI when hitting the real GitHub API.
    if (
        org_data.get("two_factor_requirement_enabled") is None
        and api_base == GITHUB_API_BASE
        and shutil.which("gh")
    ):
        try:
            proc = subprocess.run(
                ["gh", "api", f"orgs/{org}"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                gh_org = json.loads(proc.stdout)
                if isinstance(gh_org, dict):
                    merged = dict(org_data)
                    for key in (
                        "two_factor_requirement_enabled",
                        "default_repository_permission",
                        "members_can_create_public_repositories",
                    ):
                        if merged.get(key) is None and gh_org.get(key) is not None:
                            merged[key] = gh_org[key]
                    org_data = merged
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            pass

    # 1. 2FA enforcement
    two_fa = org_data.get("two_factor_requirement_enabled")
    if two_fa is True:
        items.append(
            {
                "id": "org-2fa",
                "title": "Organization 2FA required",
                "status": "pass",
                "detail": "All organization members are required to enable 2FA.",
            }
        )
    elif two_fa is False:
        items.append(
            {
                "id": "org-2fa",
                "title": "Organization 2FA required",
                "status": "warn",
                "detail": f"2FA is NOT required on {org}. Enable at https://github.com/organizations/{org}/settings/security",
            }
        )
    else:
        items.append(
            {
                "id": "org-2fa",
                "title": "Organization 2FA required",
                "status": "info",
                "detail": "Field hidden from current token (verify in Org Settings -> Security).",
            }
        )

    # 2. Default repository permission
    def_perm = org_data.get("default_repository_permission")
    if isinstance(def_perm, str) and def_perm:
        is_safe = def_perm.lower() in ("none", "read")
        items.append(
            {
                "id": "org-default-perm",
                "title": "Default member repository permission",
                "status": "pass" if is_safe else "warn",
                "detail": (
                    f"default_repository_permission='{def_perm}' (least privilege)."
                    if is_safe
                    else f"default_repository_permission='{def_perm}' is overly broad; recommend 'read' or 'none'."
                ),
            }
        )

    # 3. Restrict public repo creation
    can_pub = org_data.get("members_can_create_public_repositories")
    if isinstance(can_pub, bool):
        items.append(
            {
                "id": "org-public-repo-creation",
                "title": "Restrict public repo creation by members",
                "status": "pass" if not can_pub else "warn",
                "detail": (
                    "Members cannot accidentally create public repositories."
                    if not can_pub
                    else "Members can create public repos; consider disabling in Org Settings -> Member privileges."
                ),
            }
        )

    passed = all(i["status"] != "fail" for i in items)
    return {"org": org, "passed": passed, "items": items}


def fetch_project_v2_fields(
    *,
    project_id: str,
    token: str,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, dict[str, Any]]:
    """Fetch single-select field IDs and option IDs for a GitHub Project v2 board."""
    query = """
    query($projectId: ID!) {
      node(id: $projectId) {
        ... on ProjectV2 {
          fields(first: 30) {
            nodes {
              ... on ProjectV2SingleSelectField {
                id
                name
                options {
                  id
                  name
                }
              }
            }
          }
        }
      }
    }
    """
    data = _graphql_request(
        query=query,
        variables={"projectId": project_id},
        token=token,
        api_base=api_base,
    )
    node = data.get("node") or {}
    nodes = ((node.get("fields") or {}).get("nodes") or [])
    fields_map: dict[str, dict[str, Any]] = {}
    for f in nodes:
        if not isinstance(f, dict) or not f.get("id") or not f.get("name"):
            continue
        options = {
            str(opt.get("name", "")).strip().lower(): str(opt["id"])
            for opt in (f.get("options") or [])
            if isinstance(opt, dict) and opt.get("id") and opt.get("name")
        }
        fields_map[str(f["name"]).strip().lower()] = {
            "id": str(f["id"]),
            "options": options,
        }
    return fields_map


def add_item_to_project_v2(
    *,
    project_id: str,
    content_node_id: str,
    token: str,
    fields_map: dict[str, dict[str, Any]] | None = None,
    status: str | None = None,
    priority: str | None = None,
    owner_type: str | None = None,
    api_base: str = GITHUB_API_BASE,
) -> dict[str, Any]:
    """Idempotently add an Issue or PR node to a Project v2 board and set single-select fields."""
    if not project_id or not content_node_id:
        return {"status": "warn", "item_id": None, "detail": "Missing project_id or content_node_id."}

    add_mut = """
    mutation($projectId: ID!, $contentId: ID!) {
      addProjectV2ItemById(input: { projectId: $projectId, contentId: $contentId }) {
        item {
          id
        }
      }
    }
    """
    update_mut = """
    mutation($projectId: ID!, $itemId: ID!, $fieldId: ID!, $optionId: String!) {
      updateProjectV2ItemFieldValue(input: {
        projectId: $projectId,
        itemId: $itemId,
        fieldId: $fieldId,
        value: { singleSelectOptionId: $optionId }
      }) {
        projectV2Item {
          id
        }
      }
    }
    """
    try:
        cdata = _graphql_request(
            query=add_mut,
            variables={"projectId": project_id, "contentId": content_node_id},
            token=token,
            api_base=api_base,
        )
        item = ((cdata.get("addProjectV2ItemById") or {}).get("item")) or {}
        item_id = item.get("id")
        if not item_id:
            return {"status": "warn", "item_id": None, "detail": "GitHub did not return a Project v2 item ID."}

        updated: list[str] = []
        fmap = fields_map or {}
        for field_key, desired_val in (
            ("status", status),
            ("priority", priority),
            ("owner type", owner_type),
        ):
            if not desired_val:
                continue
            finfo = fmap.get(field_key)
            if not finfo:
                continue
            opt_id = (finfo.get("options") or {}).get(desired_val.strip().lower())
            if not opt_id:
                continue
            try:
                _graphql_request(
                    query=update_mut,
                    variables={
                        "projectId": project_id,
                        "itemId": item_id,
                        "fieldId": finfo["id"],
                        "optionId": opt_id,
                    },
                    token=token,
                    api_base=api_base,
                )
                updated.append(f"{field_key}={desired_val}")
            except GitHubAPIError:
                pass
        return {
            "status": "pass",
            "item_id": item_id,
            "updated": updated,
            "detail": f"Added item to Project v2" + (f" ({', '.join(updated)})." if updated else "."),
        }
    except GitHubAPIError as exc:
        return {
            "status": "warn",
            "item_id": None,
            "detail": f"Could not place item on Project v2 board (HTTP {exc.status}: {exc.message}).",
        }
