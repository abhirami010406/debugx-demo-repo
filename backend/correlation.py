import re
from difflib import SequenceMatcher
from itertools import combinations


MAX_CORRELATIONS = 50
MIN_CORRELATION_SCORE = 35
MIN_ROOT_SIMILARITY = 0.72


def normalize(value):
    if value is None:
        return ""

    return re.sub(r"\s+", " ", str(value).strip().lower())


def normalize_path(value):
    if not value:
        return ""

    path = str(value).strip().replace("\\", "/")
    path = re.sub(r"/+", "/", path)

    return path.lower().rstrip("/")


def get_value(incident, *fields):
    for field in fields:
        value = incident.get(field)

        if value is not None and str(value).strip():
            return value

    return ""


def get_affected_file(incident):
    return normalize_path(
        get_value(incident, "affected_file", "source_file")
    )


def get_file_name(path):
    if not path:
        return ""

    return path.replace("\\", "/").rstrip("/").split("/")[-1]


def same_affected_file(path_a, path_b):
    a = normalize_path(path_a)
    b = normalize_path(path_b)

    if not a or not b:
        return False

    if a == b:
        return True

    a_has_directory = "/" in a
    b_has_directory = "/" in b

    if a_has_directory and not b_has_directory:
        return get_file_name(a) == b

    if b_has_directory and not a_has_directory:
        return get_file_name(b) == a

    return False


def text_similarity(text_a, text_b):
    a = normalize(text_a)
    b = normalize(text_b)

    if not a or not b:
        return 0.0

    return SequenceMatcher(None, a, b).ratio()


def get_function(incident):
    return normalize(
        get_value(
            incident,
            "affected_function",
            "function_name"
        )
    )


def get_error_type(incident):
    return normalize(
        get_value(incident, "error_type")
    )


def get_root_cause(incident):
    return get_value(
        incident,
        "root_cause",
        "root_cause_explanation"
    )


def compare_incidents(incident_a, incident_b):
    score = 0
    evidence = []
    strong_evidence = []

    file_a = get_affected_file(incident_a)
    file_b = get_affected_file(incident_b)

    function_a = get_function(incident_a)
    function_b = get_function(incident_b)

    error_a = get_error_type(incident_a)
    error_b = get_error_type(incident_b)

    root_a = get_root_cause(incident_a)
    root_b = get_root_cause(incident_b)

    message_a = get_value(
        incident_a, "error_message", "message"
    )
    message_b = get_value(
        incident_b, "error_message", "message"
    )

    repository_a = normalize(
        get_value(incident_a, "repository", "repository_name")
    )
    repository_b = normalize(
        get_value(incident_b, "repository", "repository_name")
    )

    environment_a = normalize(
        get_value(incident_a, "environment")
    )
    environment_b = normalize(
        get_value(incident_b, "environment")
    )

    service_a = normalize(
        get_value(incident_a, "service_name", "service")
    )
    service_b = normalize(
        get_value(incident_b, "service_name", "service")
    )

    if not same_affected_file(file_a, file_b):
        return None

    if (
        repository_a
        and repository_b
        and repository_a != repository_b
    ):
        return None

    score += 25

    evidence.append(
        f"Same affected file: {get_file_name(file_a)}"
    )

    if function_a and function_b and function_a == function_b:
        score += 25

        evidence.append(
            f"Same affected function: {function_a}"
        )

        strong_evidence.append("same_function")

    if error_a and error_b and error_a == error_b:
        score += 12

        evidence.append(
            f"Same error type: {error_a}"
        )

    root_similarity = text_similarity(root_a, root_b)

    if root_similarity >= MIN_ROOT_SIMILARITY:
        score += round(root_similarity * 25)

        evidence.append(
            f"Similar root-cause explanations "
            f"({round(root_similarity * 100)}% similarity)"
        )

        strong_evidence.append("similar_root_cause")

    message_similarity = text_similarity(
        message_a, message_b
    )

    if message_similarity >= 0.78:
        score += round(message_similarity * 15)

        evidence.append(
            f"Similar error messages "
            f"({round(message_similarity * 100)}% similarity)"
        )

    if environment_a and environment_a == environment_b:
        score += 5

        evidence.append(
            f"Same environment: {environment_a}"
        )

    if repository_a and repository_a == repository_b:
        score += 10

        evidence.append("Same repository")

    if service_a and service_a == service_b:
        score += 5

        evidence.append(
            f"Same service: {service_a}"
        )

    if not strong_evidence:
        return None

    if score < MIN_CORRELATION_SCORE:
        return None

    return {
        "score": min(score, 100),
        "evidence": evidence,
    }


def can_join_cluster(incident, cluster):
    """
    An incident can join a cluster when:
    - Its file matches the cluster.
    - Its repository does not conflict.
    - Its error type agrees with the cluster.
    - Its function agrees, or its root cause is sufficiently
      similar to the cluster's existing incidents.

    Missing function names are allowed when root-cause evidence
    supports the relationship.
    """

    for member in cluster:
        if not same_affected_file(
            get_affected_file(incident),
            get_affected_file(member)
        ):
            return False

        repo_a = normalize(
            get_value(incident, "repository", "repository_name")
        )
        repo_b = normalize(
            get_value(member, "repository", "repository_name")
        )

        if repo_a and repo_b and repo_a != repo_b:
            return False

        error_a = get_error_type(incident)
        error_b = get_error_type(member)

        if error_a and error_b and error_a != error_b:
            return False

    function = get_function(incident)

    existing_functions = [
        get_function(member)
        for member in cluster
        if get_function(member)
    ]

    if function:
        if existing_functions:
            if any(item != function for item in existing_functions):
                return False

        return True

    # Missing function: use root-cause similarity against
    # the existing cluster instead.
    similarities = [
        text_similarity(
            get_root_cause(incident),
            get_root_cause(member)
        )
        for member in cluster
    ]

    if not similarities:
        return False

    return (
        sum(similarities) / len(similarities)
        >= MIN_ROOT_SIMILARITY
    )


def build_correlations(incidents):
    valid_incidents = [
        incident
        for incident in incidents
        if isinstance(incident, dict)
        and get_value(incident, "incident_id")
        and get_affected_file(incident)
    ]

    if len(valid_incidents) < 2:
        return []

    # Process incidents with known functions first.
    valid_incidents.sort(
        key=lambda incident: (
            bool(get_function(incident)),
            bool(get_root_cause(incident))
        ),
        reverse=True
    )

    clusters = []

    for incident in valid_incidents:
        placed = False

        for cluster in clusters:
            if not can_join_cluster(incident, cluster):
                continue

            # Require meaningful evidence against the cluster.
            comparisons = [
                compare_incidents(incident, member)
                for member in cluster
            ]

            valid_comparisons = [
                result
                for result in comparisons
                if result is not None
            ]

            if len(valid_comparisons) != len(cluster):
                # Missing function records can be accepted using
                # cluster-level root-cause similarity.
                if get_function(incident):
                    continue

                similarities = [
                    text_similarity(
                        get_root_cause(incident),
                        get_root_cause(member)
                    )
                    for member in cluster
                ]

                if (
                    not similarities
                    or sum(similarities) / len(similarities)
                    < MIN_ROOT_SIMILARITY
                ):
                    continue

            cluster.append(incident)
            placed = True
            break

        if not placed:
            clusters.append([incident])

    correlations = []

    for cluster in clusters:
        if len(cluster) < 2:
            continue

        comparisons = []

        for incident_a, incident_b in combinations(cluster, 2):
            result = compare_incidents(
                incident_a, incident_b
            )

            if result:
                comparisons.append(result)

        if not comparisons:
            continue

        score = round(
            sum(item["score"] for item in comparisons)
            / len(comparisons)
        )

        evidence = set()

        for result in comparisons:
            evidence.update(result["evidence"])

        filename = get_file_name(
            get_affected_file(cluster[0])
        )

        evidence.add(
            f"Same affected file: {filename}"
        )

        error_types = [
            get_error_type(item)
            for item in cluster
            if get_error_type(item)
        ]

        error_type = (
            max(set(error_types), key=error_types.count)
            if error_types
            else "unknown"
        )

        functions = [
            get_function(item)
            for item in cluster
            if get_function(item)
        ]

        function_name = ""

        if functions:
            most_common = max(
                set(functions),
                key=functions.count
            )

            if (
                functions.count(most_common) / len(functions)
                >= 0.7
            ):
                function_name = most_common

        title = f"Recurring {error_type.title()} pattern"

        if function_name:
            title += f" - {function_name}"

        correlations.append({
            "title": title,
            "description": (
                f"{len(cluster)} incidents share a recurring "
                f"{error_type} pattern in {filename}."
            ),
            "score": score,
            "incident_count": len(cluster),
            "incident_ids": [
                item["incident_id"]
                for item in cluster
            ],
            "evidence": sorted(evidence),
        })

    correlations.sort(
        key=lambda item: (
            item["incident_count"],
            item["score"]
        ),
        reverse=True
    )

    return correlations[:MAX_CORRELATIONS]