import os
from pathlib import Path

import requests
from dotenv import load_dotenv


# ---------------------------------------------------------
# Load DebugX backend .env
# ---------------------------------------------------------

ENV_FILE = Path(__file__).resolve().parent / ".env"
load_dotenv(ENV_FILE)


GITHUB_API_URL = "https://api.github.com"


# ---------------------------------------------------------
# GitHub headers
# ---------------------------------------------------------

def get_github_headers():
    token = os.getenv("GITHUB_TOKEN")

    if not token:
        raise RuntimeError("GITHUB_TOKEN is not configured")

    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    }


# ---------------------------------------------------------
# Repository normalization
# ---------------------------------------------------------

def normalize_repository(repository: str):
    if not repository:
        raise ValueError("Repository is required")

    repository = repository.strip()

    if repository.startswith("https://github.com/"):
        repository = repository.replace(
            "https://github.com/",
            "",
            1,
        )

    if repository.startswith("http://github.com/"):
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

    return parts[0], parts[1]


# ---------------------------------------------------------
# Get Pull Request
# ---------------------------------------------------------

def get_pull_request(
    repository: str,
    pull_request_number: int,
):
    owner, repo = normalize_repository(repository)

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{owner}/{repo}/pulls/"
        f"{pull_request_number}"
    )

    response = requests.get(
        url,
        headers=get_github_headers(),
        timeout=15,
    )

    if response.status_code == 404:
        raise FileNotFoundError(
            f"Pull Request #{pull_request_number} "
            f"not found in {repository}"
        )

    if response.status_code in (401, 403):
        raise PermissionError(
            f"GitHub API access denied: {response.text}"
        )

    if not response.ok:
        raise RuntimeError(
            f"GitHub Pull Request API failed "
            f"({response.status_code}): {response.text}"
        )

    return response.json()


# ---------------------------------------------------------
# Get workflow runs for PR
# ---------------------------------------------------------

def get_workflow_runs_for_branch(
    repository: str,
    branch: str,
):
    owner, repo = normalize_repository(repository)

    url = (
        f"{GITHUB_API_URL}/repos/"
        f"{owner}/{repo}/actions/runs"
    )

    params = {
        "branch": branch,
        "per_page": 20,
    }

    response = requests.get(
        url,
        headers=get_github_headers(),
        params=params,
        timeout=15,
    )

    if response.status_code == 404:
        raise FileNotFoundError(
            f"Workflow runs not found for {repository}"
        )

    if response.status_code in (401, 403):
        raise PermissionError(
            f"GitHub API access denied: {response.text}"
        )

    if not response.ok:
        raise RuntimeError(
            f"GitHub workflow API failed "
            f"({response.status_code}): {response.text}"
        )

    return response.json().get("workflow_runs", [])


# ---------------------------------------------------------
# Select DebugX workflow
# ---------------------------------------------------------

def select_debugx_workflow_run(workflow_runs):
    if not workflow_runs:
        return None

    debugx_runs = [
        run
        for run in workflow_runs
        if run.get("name") == "DebugX Tests"
    ]

    candidates = debugx_runs

    if not candidates:
        return None

    candidates.sort(
        key=lambda run: run.get("updated_at", ""),
        reverse=True,
    )

    return candidates[0]


# ---------------------------------------------------------
# Get CI status for Pull Request
# ---------------------------------------------------------

def get_ci_status_for_pr(
    repository: str,
    pull_request_number: int,
):
    pr = get_pull_request(
        repository,
        pull_request_number,
    )

    head = pr.get("head", {})

    head_branch = head.get("ref")
    head_sha = head.get("sha")

    if not head_branch or not head_sha:
        return {
            "available": False,
            "status": "not_found",
            "conclusion": None,
            "tests_passed": False,
            "workflow_name": None,
            "run_id": None,
            "run_number": None,
            "workflow_url": None,
            "commit_sha": head_sha,
            "branch": head_branch,
            "message": "Pull Request does not contain a valid head branch or commit.",
        }

    workflow_runs = get_workflow_runs_for_branch(
        repository,
        head_branch,
    )

    # Prefer runs for the exact PR HEAD commit.
    matching_runs = [
        run
        for run in workflow_runs
        if run.get("head_sha") == head_sha
    ]

    run = select_debugx_workflow_run(
        matching_runs
    )

    if not run:
        return {
            "available": False,
            "status": "not_found",
            "conclusion": None,
            "tests_passed": False,
            "workflow_name": None,
            "run_id": None,
            "run_number": None,
            "workflow_url": None,
            "commit_sha": head_sha,
            "branch": head_branch,
            "message": "No GitHub Actions workflow run found for the current Pull Request commit.",
        }

    status = run.get("status")
    conclusion = run.get("conclusion")

    tests_passed = (
        status == "completed"
        and conclusion == "success"
    )

    if status == "completed":
        if conclusion == "success":
            message = "All automated tests passed."
        elif conclusion == "failure":
            message = "Automated tests failed."
        elif conclusion == "cancelled":
            message = "CI workflow was cancelled."
        else:
            message = (
                f"CI completed with conclusion: {conclusion}"
            )
    else:
        message = (
            f"CI workflow is currently {status}."
        )

    return {
        "available": True,
        "status": status,
        "conclusion": conclusion,
        "tests_passed": tests_passed,
        "workflow_name": run.get("name"),
        "run_id": run.get("id"),
        "run_number": run.get("run_number"),
        "workflow_url": run.get("html_url"),
        "commit_sha": head_sha,
        "branch": head_branch,
        "event": run.get("event"),
        "created_at": run.get("created_at"),
        "updated_at": run.get("updated_at"),
        "message": message,
        "pull_request_number": pull_request_number,
        "pull_request_url": pr.get("html_url"),
        "pull_request_state": pr.get("state"),
    }