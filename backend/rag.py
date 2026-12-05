import requests
from typing import List, Dict, Any


STACK_EXCHANGE_API = (
    "https://api.stackexchange.com/2.3/search/advanced"
)


def get_rag_context(
    error_type: str,
    error_message: str,
    max_results: int = 5
) -> List[Dict[str, Any]]:
    """
    Retrieve external debugging intelligence.

    DebugX uses Stack Overflow / Stack Exchange as an
    external knowledge source for similar errors.

    This function is intentionally safe to fail:
    if the external service is unavailable, DebugX
    simply returns an empty list.
    """

    query = (
        f"{error_type} "
        f"{error_message[:200]}"
    )

    try:

        response = requests.get(
            STACK_EXCHANGE_API,
            params={
                "order": "desc",
                "sort": "relevance",
                "q": query,
                "site": "stackoverflow",
                "pagesize": max_results
            },
            timeout=10
        )

        if response.status_code != 200:
            return []

        data = response.json()

        results = []

        for item in data.get(
            "items",
            []
        ):

            title = item.get(
                "title",
                "Related Stack Overflow discussion"
            )

            url = item.get(
                "link"
            )

            results.append({
                "title": title,
                "url": url,
                "description": (
                    "Related Stack Overflow "
                    "discussion for this error."
                ),
                "source": "Stack Overflow"
            })

        return results

    except requests.RequestException:
        return []

    except Exception:
        return []