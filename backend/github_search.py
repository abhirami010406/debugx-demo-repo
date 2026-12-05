import os
import requests
from typing import List, Dict, Any


GITHUB_API = "https://api.github.com"


def search_github_issues(
    error_type: str,
    error_message: str,
    max_results: int = 5
) -> List[Dict[str, Any]]:

    query = (
        f'"{error_type}" '
        f'"{error_message[:100]}"'
    )

    headers = {
        "Accept": "application/vnd.github+json"
    }

    token = os.getenv(
        "GITHUB_TOKEN"
    )

    if token:

        headers["Authorization"] = (
            f"Bearer {token}"
        )

    try:

        response = requests.get(
            f"{GITHUB_API}/search/issues",
            params={
                "q": query,
                "per_page": max_results
            },
            headers=headers,
            timeout=8
        )

        if response.status_code != 200:
            return []

        data = response.json()

        results = []

        for item in data.get(
            "items",
            []
        ):

            results.append({
                "title": item.get(
                    "title",
                    "GitHub issue"
                ),

                "url": item.get(
                    "html_url"
                ),

                "description": (
                    item.get(
                        "body"
                    ) or ""
                )[:500],

                "source": "GitHub"
            })

        return results

    except requests.RequestException:
        return []