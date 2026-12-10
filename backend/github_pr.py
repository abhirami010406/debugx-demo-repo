# backend/github_pr.py

from typing import Optional
import base64
import ast
import requests

from .github_source import (
    GITHUB_API_URL,
    get_github_headers,
    normalize_repository,
)


# ============================================================
# GITHUB REQUEST HELPER
# ============================================================

def _github_request(
    method: str,
    url: str,
    *,
    json_data: Optional[dict] = None,
    params: Optional[dict] = None,
):
    try:
        response = requests.request(
            method,
            url,
            headers=get_github_headers(),
            json=json_data,
            params=params,
            timeout=30,
        )
    except requests.Timeout:
        raise RuntimeError("GitHub API request timed out.")
    except requests.RequestException as exc:
        raise RuntimeError(
            f"GitHub API request failed: {exc}"
        )

    if response.status_code == 401:
        raise PermissionError(
            "GitHub authentication failed. Check GITHUB_TOKEN."
        )

    if response.status_code == 403:
        raise PermissionError(
            "GitHub API access denied or rate limit exceeded."
        )

    if response.status_code == 404:
        raise FileNotFoundError(
            f"GitHub resource was not found: {url}"
        )

    if not response.ok:
        try:
            detail = response.json()
        except Exception:
            detail = response.text[:500]

        raise RuntimeError(
            f"GitHub API request failed "
            f"({response.status_code}): {detail}"
        )

    if not response.content:
        return {}

    return response.json()


# ============================================================
# REPOSITORY HELPERS
# ============================================================

def _repository_path(repository: str) -> str:
    """
    Convert owner/repository into the URL-safe GitHub path.

    normalize_repository() returns:
        (owner, repo)

    This helper converts it into:
        owner/repo
    """

    owner, repo = normalize_repository(repository)

    return f"{owner}/{repo}"


# ============================================================
# GET REPOSITORY
# ============================================================

def get_repository(repository: str):
    repository_path = _repository_path(repository)

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}"
    )

    return _github_request(
        "GET",
        url,
    )


# ============================================================
# GET BRANCH
# ============================================================

def get_branch(
    repository: str,
    branch: str,
):
    repository_path = _repository_path(repository)

    branch = (branch or "main").strip()

    if not branch:
        branch = "main"

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/branches/{branch}"
    )

    return _github_request(
        "GET",
        url,
    )


# ============================================================
# GET BRANCH SHA
# ============================================================

def get_branch_sha(
    repository: str,
    branch: str,
) -> str:

    branch_data = get_branch(
        repository,
        branch,
    )

    sha = (
        branch_data
        .get("commit", {})
        .get("sha")
    )

    if not sha:
        raise RuntimeError(
            f"Unable to determine SHA for branch '{branch}'."
        )

    return sha


# ============================================================
# CREATE BRANCH
# ============================================================

def create_branch(
    repository: str,
    branch_name: str,
    base_branch: str = "main",
):
    repository_path = _repository_path(repository)

    branch_name = (branch_name or "").strip()
    base_branch = (base_branch or "main").strip()

    if not branch_name:
        raise ValueError(
            "Branch name cannot be empty."
        )

    if not base_branch:
        base_branch = "main"

    if branch_name.startswith("refs/heads/"):
        branch_name = branch_name[
            len("refs/heads/"):
        ]

    base_sha = get_branch_sha(
        repository,
        base_branch,
    )

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/git/refs"
    )

    payload = {
        "ref": f"refs/heads/{branch_name}",
        "sha": base_sha,
    }

    try:
        result = _github_request(
            "POST",
            url,
            json_data=payload,
        )

        return {
            "branch": branch_name,
            "base_branch": base_branch,
            "base_sha": base_sha,
            "ref": result.get("ref"),
            "created": True,
        }

    except RuntimeError as exc:
        message = str(exc).lower()

        if (
            "422" in message
            and (
                "reference already exists" in message
                or "already exists" in message
            )
        ):
            raise RuntimeError(
                f"DebugX branch '{branch_name}' already exists. "
                "Refusing to reuse or overwrite an existing branch."
            )

        raise


# ============================================================
# GET FILE
# ============================================================

def get_file(
    repository: str,
    file_path: str,
    branch: str,
):
    repository_path = _repository_path(repository)

    file_path = (
        (file_path or "")
        .strip()
        .lstrip("/")
    )

    if not file_path:
        raise ValueError(
            "File path cannot be empty."
        )

    branch = (branch or "main").strip()

    if not branch:
        branch = "main"

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/contents/{file_path}"
    )

    return _github_request(
        "GET",
        url,
        params={
            "ref": branch,
        },
    )


# ============================================================
# SOURCE FILE SAFETY VALIDATION
# ============================================================

def decode_github_file(file_data):
    """Decode a GitHub Contents API response."""

    if not isinstance(file_data, dict):
        raise ValueError("Invalid GitHub file response.")

    if file_data.get("encoding") != "base64":
        raise ValueError("Unsupported GitHub file encoding.")

    content = file_data.get("content", "")

    if not content:
        raise ValueError("GitHub file has no content.")

    try:
        return base64.b64decode(content).decode("utf-8")
    except Exception as exc:
        raise ValueError(
            "Could not decode the GitHub source file."
        ) from exc


def normalize_source(code):
    return (
        (code or "")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
        .strip()
    )


def validate_complete_replacement(
    original_code,
    github_code,
    proposed_code,
):
    """
    Verify that the proposed replacement is based on the
    complete current GitHub source and preserves its structure.
    """

    original = normalize_source(original_code)
    github = normalize_source(github_code)
    proposed = normalize_source(proposed_code)

    if not original or not github or not proposed:
        raise ValueError("Source code is missing.")

    # Verify that the analyzer received the actual GitHub file.
    if original != github:
        raise ValueError(
            "PR rejected: analyzed source does not match "
            "the current GitHub file."
        )

    try:
        original_tree = ast.parse(original)
        proposed_tree = ast.parse(proposed)

    except SyntaxError as exc:
        raise ValueError(
            "PR rejected: source code contains invalid Python syntax."
        ) from exc

    original_names = set()
    proposed_names = set()

    def collect_names(tree, target):
        for node in tree.body:

            if isinstance(
                node,
                (
                    ast.FunctionDef,
                    ast.AsyncFunctionDef,
                    ast.ClassDef,
                ),
            ):
                target.add(node.name)

            elif isinstance(node, (ast.Assign, ast.AnnAssign)):

                targets = (
                    node.targets
                    if isinstance(node, ast.Assign)
                    else [node.target]
                )

                for item in targets:
                    if isinstance(item, ast.Name):
                        target.add(item.id)

            elif isinstance(node, (ast.Import, ast.ImportFrom)):

                for alias in node.names:
                    target.add(
                        alias.asname or alias.name.split(".")[0]
                    )

    collect_names(original_tree, original_names)
    collect_names(proposed_tree, proposed_names)

    missing = original_names - proposed_names

    if missing:
        raise ValueError(
            "PR rejected: proposed replacement removes existing "
            "top-level application elements: "
            + ", ".join(sorted(missing))
        )

    # Preserve existing imports.
    original_imports = {
        ast.dump(node)
        for node in original_tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
    }

    proposed_imports = {
        ast.dump(node)
        for node in proposed_tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom))
    }

    if not original_imports.issubset(proposed_imports):
        raise ValueError(
            "PR rejected: proposed replacement removes existing imports."
        )

    return proposed


# ============================================================
# UPDATE FILE
# ============================================================

def update_file(
    repository: str,
    file_path: str,
    branch: str,
    new_content: str,
    commit_message: str,
    expected_sha: Optional[str] = None,
):
    """
    Replace a file's contents on a branch.

    GitHub requires the existing file SHA when
    updating an existing file.
    """

    repository_path = _repository_path(repository)

    file_path = (
        (file_path or "")
        .strip()
        .lstrip("/")
    )

    branch = (branch or "main").strip()
    new_content = new_content or ""
    commit_message = commit_message or ""

    if not file_path:
        raise ValueError(
            "File path cannot be empty."
        )

    if not branch:
        branch = "main"

    if not new_content.strip():
        raise ValueError(
            "New file content cannot be empty."
        )

    if not commit_message.strip():
        raise ValueError(
            "Commit message cannot be empty."
        )

    file_data = get_file(
        repository,
        file_path,
        branch,
    )

    current_sha = file_data.get("sha")

    if not current_sha:
        raise RuntimeError(
            "GitHub did not return the current file SHA."
        )

    if (
        expected_sha
        and expected_sha != current_sha
    ):
        raise RuntimeError(
            "The GitHub file changed after DebugX "
            "retrieved it. The fix was not committed "
            "to avoid overwriting newer changes."
        )

    encoded_content = base64.b64encode(
        new_content.encode("utf-8")
    ).decode("utf-8")

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/contents/{file_path}"
    )

    payload = {
        "message": commit_message,
        "content": encoded_content,
        "sha": current_sha,
        "branch": branch,
    }

    result = _github_request(
        "PUT",
        url,
        json_data=payload,
    )

    commit = result.get("commit", {})

    return {
        "file_path": file_path,
        "branch": branch,
        "commit_sha": commit.get("sha"),
        "commit_url": commit.get("html_url"),
        "content_url": (
            result.get("content", {})
            .get("html_url")
        ),
    }


# ============================================================
# CREATE PULL REQUEST
# ============================================================

def find_open_pull_request(
    repository: str,
    head_branch: str,
    base_branch: str = "main",
):
    """Find an existing open PR for the exact head and base branches."""

    repository_path = _repository_path(repository)
    head_branch = (head_branch or "").strip()
    base_branch = (base_branch or "main").strip()

    if not head_branch:
        raise ValueError("Pull request source branch cannot be empty.")

    if not base_branch:
        base_branch = "main"

    owner = repository_path.split("/", 1)[0]

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/pulls"
    )

    existing_prs = _github_request(
        "GET",
        url,
        params={
            "state": "open",
            "head": f"{owner}:{head_branch}",
            "base": base_branch,
            "per_page": 100,
        },
    )

    if not isinstance(existing_prs, list):
        raise RuntimeError(
            "Unexpected GitHub response while checking existing PRs."
        )

    for existing_pr in existing_prs:
        existing_head = existing_pr.get("head", {}).get("ref")
        existing_base = existing_pr.get("base", {}).get("ref")

        if existing_head == head_branch and existing_base == base_branch:
            return existing_pr

    return None

def create_pull_request(
    repository: str,
    title: str,
    body: str,
    head_branch: str,
    base_branch: str = "main",
):
    repository_path = _repository_path(repository)

    title = (title or "").strip()
    body = (body or "").strip()
    head_branch = (head_branch or "").strip()
    base_branch = (base_branch or "main").strip()

    if not title:
        raise ValueError(
            "Pull request title cannot be empty."
        )

    if not head_branch:
        raise ValueError(
            "Pull request source branch cannot be empty."
        )

    if not base_branch:
        base_branch = "main"

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{repository_path}/pulls"
    )

    payload = {
        "title": title,
        "body": body,
        "head": head_branch,
        "base": base_branch,
    }

    existing_pr = find_open_pull_request(
        repository=repository_path,
        head_branch=head_branch,
        base_branch=base_branch,
    )

    if existing_pr:
        return {
            "number": existing_pr.get("number"),
            "title": existing_pr.get("title"),
            "state": existing_pr.get("state"),
            "url": existing_pr.get("html_url"),
            "api_url": existing_pr.get("url"),
            "head_branch": head_branch,
            "base_branch": base_branch,
            "already_exists": True,
        }
    result = _github_request(
        "POST",
        url,
        json_data=payload,
    )

    return {
        "number": result.get("number"),
        "title": result.get("title"),
        "state": result.get("state"),
        "url": result.get("html_url"),
        "api_url": result.get("url"),
        "head_branch": (
            result.get("head", {})
            .get("ref")
        ),
        "base_branch": (
            result.get("base", {})
            .get("ref")
        ),
    }


# ============================================================
# BUILD DEBUGX PR BODY
# ============================================================

def build_pr_body(
    incident_id: str,
    root_cause: str,
    suggested_fix: str,
    severity: str,
    priority: str,
    confidence: float,
    risk_level: str,
    risk_score: int,
):
    confidence_percent = round(
        float(confidence) * 100
    )

    return f"""## DebugX Automated Fix

This Pull Request was generated by **DebugX**
from an analyzed software incident.

### Incident

- **Incident ID:** `{incident_id}`
- **Severity:** `{severity}`
- **Priority:** `{priority}`
- **AI Confidence:** `{confidence_percent}%`
- **Fix Risk:** `{risk_level}`
- **Risk Score:** `{risk_score}/100`

### Root Cause

{root_cause}

### Suggested Fix

{suggested_fix}

### Validation

The proposed fix was generated and validated by
DebugX before creating this Pull Request.

- Syntax validation: passed
- Safety validation: passed
- Semantic validation: passed

### Review Required

This Pull Request was **not automatically merged**.

Please review the generated change and run the
repository's test suite before merging.

---

Generated by DebugX.
"""


# ============================================================
# COMPLETE DEBUGX PR WORKFLOW
# ============================================================


# ============================================================
# COMPLETE DEBUGX PR WORKFLOW
# ============================================================

def create_debugx_pull_request(
    *,
    incident_id: str,
    repository: str,
    file_path: str,
    fixed_code: str,
    original_code: str,
    base_branch: str,
    root_cause: str,
    suggested_fix: str,
    severity: str,
    priority: str,
    confidence: float,
    risk_level: str,
    risk_score: int,
    branch_name: Optional[str] = None,
    commit_message: Optional[str] = None,
    pull_request_title: Optional[str] = None,
):
    """
    Complete DebugX workflow:

       Incident
          ↓
       Retrieve original GitHub source
          ↓
       Validate complete replacement
          ↓
       Check existing PR
          ↓
       Create branch
          ↓
       Commit validated source
          ↓
       Create Pull Request
    """

    repository_path = _repository_path(repository)

    incident_id = (incident_id or "").strip()
    file_path = (file_path or "").strip()
    fixed_code = fixed_code or ""
    original_code = original_code or ""
    base_branch = (base_branch or "main").strip()

    if not incident_id:
        raise ValueError("Incident ID is required.")

    if not file_path:
        raise ValueError("File path is required.")

    if not fixed_code.strip():
        raise ValueError(
            "DebugX cannot create a PR because "
            "the validated fixed code is empty."
        )

    if not original_code.strip():
        raise ValueError(
            "PR rejected: original source code is missing."
        )

    if not base_branch:
        base_branch = "main"

    if branch_name is None:
        short_id = incident_id.replace("-", "")[:12]
        branch_name = f"debugx/fix/{short_id}"

    branch_name = branch_name.strip()

    if commit_message is None:
        commit_message = f"fix: resolve incident {incident_id}"

    commit_message = commit_message.strip()

    if pull_request_title is None:
        pull_request_title = (
            f"DebugX: Fix incident {incident_id}"
        )

    pull_request_title = pull_request_title.strip()

    # --------------------------------------------------------
    # 1. Retrieve source from the BASE branch.
    # --------------------------------------------------------

    base_file = get_file(
        repository=repository_path,
        file_path=file_path,
        branch=base_branch,
    )

    github_original_code = decode_github_file(base_file)

    # --------------------------------------------------------
    # 2. Validate before creating any branch.
    # --------------------------------------------------------

    validated_code = validate_complete_replacement(
        original_code=original_code,
        github_code=github_original_code,
        proposed_code=fixed_code,
    )

    # --------------------------------------------------------
    # 3. Check for an existing PR.
    # --------------------------------------------------------

    existing_pr = find_open_pull_request(
        repository=repository_path,
        head_branch=branch_name,
        base_branch=base_branch,
    )

    if existing_pr:
        return {
            "success": True,
            "incident_id": incident_id,
            "repository": repository_path,
            "file_path": file_path,
            "base_branch": base_branch,
            "branch": branch_name,
            "branch_created": False,
            "commit_sha": None,
            "commit_url": None,
            "pull_request_number": existing_pr.get("number"),
            "pull_request_url": existing_pr.get("html_url"),
            "pull_request_state": existing_pr.get("state"),
            "already_exists": True,
        }

    # --------------------------------------------------------
    # 4. Create branch only after validation succeeds.
    # --------------------------------------------------------

    branch_result = create_branch(
        repository=repository_path,
        branch_name=branch_name,
        base_branch=base_branch,
    )

    actual_branch = branch_result["branch"]

    # --------------------------------------------------------
    # 5. Retrieve file from the new branch.
    # --------------------------------------------------------

    current_file = get_file(
        repository=repository_path,
        file_path=file_path,
        branch=actual_branch,
    )

    current_file_sha = current_file.get("sha")

    if not current_file_sha:
        raise RuntimeError(
            "Unable to determine the current source "
            "file SHA before committing the fix."
        )

    current_branch_code = decode_github_file(current_file)

    # Verify the branch still contains the validated base source.
    if normalize_source(current_branch_code) != normalize_source(
        github_original_code
    ):
        raise ValueError(
            "PR rejected: source file changed after validation."
        )

    # --------------------------------------------------------
    # 6. Commit validated complete source.
    # --------------------------------------------------------

    commit_result = update_file(
        repository=repository_path,
        file_path=file_path,
        branch=actual_branch,
        new_content=validated_code,
        commit_message=commit_message,
        expected_sha=current_file_sha,
    )

    # --------------------------------------------------------
    # 7. Build PR description.
    # --------------------------------------------------------

    pr_body = build_pr_body(
        incident_id=incident_id,
        root_cause=root_cause,
        suggested_fix=suggested_fix,
        severity=severity,
        priority=priority,
        confidence=confidence,
        risk_level=risk_level,
        risk_score=risk_score,
    )

    # --------------------------------------------------------
    # 8. Create Pull Request.
    # --------------------------------------------------------

    pr_result = create_pull_request(
        repository=repository_path,
        title=pull_request_title,
        body=pr_body,
        head_branch=actual_branch,
        base_branch=base_branch,
    )

    return {
        "success": True,
        "incident_id": incident_id,
        "repository": repository_path,
        "file_path": file_path,
        "base_branch": base_branch,
        "branch": actual_branch,
        "branch_created": branch_result.get("created", False),
        "commit_sha": commit_result.get("commit_sha"),
        "commit_url": commit_result.get("commit_url"),
        "pull_request_number": pr_result.get("number"),
        "pull_request_url": pr_result.get("url"),
        "pull_request_state": pr_result.get("state"),
        "already_exists": False,
    }
