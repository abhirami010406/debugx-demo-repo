
import os
from pathlib import Path
from typing import Optional

import requests
from dotenv import load_dotenv


# ============================================================
# CONFIGURATION
# ============================================================

ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(ENV_FILE)

GITHUB_API_URL = "https://api.github.com"

REQUEST_TIMEOUT = 15


# ============================================================
# GITHUB AUTHENTICATION
# ============================================================

def get_github_headers():
    token = os.getenv("GITHUB_TOKEN")

    if not token:
        raise RuntimeError(
            "GITHUB_TOKEN is not configured in backend/.env"
        )

    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }


# ============================================================
# REPOSITORY VALIDATION
# ============================================================

def normalize_repository(repository: str):
    if not repository:
        raise ValueError(
            "Repository is required"
        )

    repository = repository.strip()

    if repository.startswith("https://github.com/"):
        repository = repository.replace(
            "https://github.com/",
            "",
            1,
        )

    elif repository.startswith("http://github.com/"):
        repository = repository.replace(
            "http://github.com/",
            "",
            1,
        )

    repository = repository.rstrip("/")
    repository = repository.removesuffix(".git")

    parts = repository.split("/")

    if len(parts) != 2:
        raise ValueError(
            "Repository must be in owner/repository format"
        )

    owner, repo = parts

    if not owner or not repo:
        raise ValueError(
            "GitHub owner and repository are required"
        )

    # GitHub names cannot contain these characters.
    invalid_chars = {
        " ",
        "\\",
        "..",
        ":",
        ";",
        "'",
        '"',
    }

    if any(char in owner for char in invalid_chars):
        raise ValueError(
            "Invalid GitHub repository owner"
        )

    if any(char in repo for char in invalid_chars):
        raise ValueError(
            "Invalid GitHub repository name"
        )

    return owner, repo


# ============================================================
# SAFE FILE PATH
# ============================================================

def normalize_file_path(file_path: str) -> str:
    if not file_path:
        raise ValueError(
            "File path is required"
        )

    file_path = file_path.strip().replace("\\", "/")

    if not file_path:
        raise ValueError(
            "File path cannot be empty"
        )

    # Never allow absolute paths.
    if file_path.startswith("/"):
        raise ValueError(
            "Absolute file paths are not allowed"
        )

    # Never allow Windows drive paths.
    if len(file_path) >= 2 and file_path[1] == ":":
        raise ValueError(
            "Drive-based file paths are not allowed"
        )

    parts = file_path.split("/")

    # Prevent path traversal.
    if ".." in parts:
        raise ValueError(
            "Path traversal is not allowed"
        )

    if any(not part for part in parts):
        raise ValueError(
            "Invalid file path"
        )

    return "/".join(parts)


# ============================================================
# GITHUB REQUEST HELPER
# ============================================================

def github_get(url: str, params: Optional[dict] = None):
    try:
        response = requests.get(
            url,
            headers=get_github_headers(),
            params=params,
            timeout=REQUEST_TIMEOUT,
        )

    except requests.Timeout:
        raise RuntimeError(
            "GitHub API request timed out"
        )

    except requests.RequestException as exc:
        raise RuntimeError(
            f"GitHub API request failed: {exc}"
        )

    if response.status_code == 401:
        raise PermissionError(
            "GitHub authentication failed. "
            "Check the GITHUB_TOKEN."
        )

    if response.status_code == 403:
        raise PermissionError(
            "GitHub API access denied. "
            "Check token permissions or rate limits."
        )

    if response.status_code == 404:
        raise FileNotFoundError(
            "GitHub resource was not found."
        )

    if not response.ok:
        raise RuntimeError(
            f"GitHub API failed "
            f"({response.status_code}): "
            f"{response.text[:500]}"
        )

    return response.json()


# ============================================================
# GET SOURCE CODE
# ============================================================

def get_source_code(
    repository: str,
    file_path: str,
    branch: str = "main",
):
    owner, repo = normalize_repository(repository)
    file_path = normalize_file_path(file_path)

    branch = (branch or "main").strip()

    if not branch:
        branch = "main"

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{owner}/{repo}/contents/{file_path}"
    )

    data = github_get(
        url,
        params={
            "ref": branch,
        },
    )

    if not isinstance(data, dict):
        raise RuntimeError(
            "Unexpected GitHub file response."
        )

    if data.get("type") != "file":
        raise ValueError(
            f"GitHub path is not a file: {file_path}"
        )

    content = data.get("content")

    if content is None:
        raise RuntimeError(
            "GitHub did not return file content."
        )

    import base64

    try:
        decoded = base64.b64decode(
            content
        ).decode("utf-8")

    except (ValueError, UnicodeDecodeError) as exc:
        raise RuntimeError(
            f"Unable to decode GitHub file: {exc}"
        )

    return decoded


# ============================================================
# GET REPOSITORY FILE
# ============================================================

def get_repository_file(
    repository: str,
    file_path: str,
    branch: str = "main",
):
    owner, repo = normalize_repository(repository)
    file_path = normalize_file_path(file_path)

    branch = (branch or "main").strip()

    if not branch:
        branch = "main"

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{owner}/{repo}/contents/{file_path}"
    )

    data = github_get(
        url,
        params={
            "ref": branch,
        },
    )

    if not isinstance(data, dict):
        raise RuntimeError(
            "Unexpected GitHub repository response."
        )

    return data
