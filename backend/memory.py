from typing import Optional, Dict, Any, List
import re

from backend.memory_repository import load_memory, save_memory


def normalize_error(
    error_type: str,
    error_message: str
) -> str:

    text = f"{error_type} {error_message}".lower()

    text = re.sub(r"\d+", "<number>", text)
    text = re.sub(r"'[^']+'", "'<value>'", text)
    text = re.sub(r'"[^"]+"', '"<value>"', text)

    return text.strip()


def find_similar_failure(
    error_type: str,
    error_message: str
) -> Optional[Dict[str, Any]]:

    memory = load_memory()

    if not memory:
        return None

    current = normalize_error(error_type, error_message)
    current_words = set(current.split())

    best_match = None
    best_score = 0

    for item in memory:

        stored = normalize_error(
            item.get("error_type", ""),
            item.get("error_message", "")
        )

        stored_words = set(stored.split())

        if not stored_words:
            continue

        intersection = current_words & stored_words
        union = current_words | stored_words

        score = len(intersection) / max(1, len(union))

        if error_type.lower() == item.get("error_type", "").lower():
            score += 0.25

        if score > best_score:
            best_score = score
            best_match = item

    if best_match and best_score >= 0.35:

        result = dict(best_match)

        result["similarity"] = round(
            min(best_score, 1.0),
            2
        )

        result["fix_validated"] = (
            result.get("fix_validated") is True
        )

        if not result["fix_validated"]:
            result["suggested_fix"] = ""

        return result

    return None


def save_failure(
    error_type: str,
    error_message: str,
    analysis: Dict[str, Any]
):

    memory = load_memory()

    entry = {
        "error_type": error_type,
        "error_message": error_message,
        "root_cause": analysis.get("root_cause", ""),
        "suggested_fix": (
            analysis.get("suggested_fix", "")
            if analysis.get("fix_validated") is True
            else ""
        ),
        "fix_validated": (
            analysis.get("fix_validated") is True
        ),
        "affected_file": analysis.get("affected_file", ""),
        "affected_function": analysis.get("affected_function", "")
    }

    memory.insert(0, entry)
    save_memory(memory[:500])
