import re

from .models import IncidentRequest, IngestRequest


# ============================================================
# ERROR TYPE EXTRACTION
# ============================================================

def extract_error_type(
    error_type: str,
    error_message: str,
    stack_trace: str,
) -> str:
    """
    Determine the exception type automatically when it was
    not explicitly supplied by the incoming error event.
    """

    if error_type and error_type.strip():
        return error_type.strip()

    text = f"{stack_trace}\n{error_message}"

    match = re.search(
        r"\b([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Warning))\b",
        text,
    )

    if match:
        return match.group(1)

    return "UnknownError"


# ============================================================
# SOURCE FILE EXTRACTION
# ============================================================


def extract_source_file(stack_trace: str) -> str:
    """Extract the source filename from a Python stack trace."""
    if not stack_trace or not stack_trace.strip():
        return ""

    matches = re.findall(
        r'File ["\']([^"\']+)["\'], line \d+',
        stack_trace,
    )

    if not matches:
        return ""

    return matches[-1].replace("\\", "/").split("/")[-1]



# ============================================================
# SOURCE FILE PATH EXTRACTION
# ============================================================

def extract_source_path(stack_trace: str) -> str:
    """
    Extract a repository-relative source path from a Python
    stack trace.

    Windows example:
        File "E:\\DebugX\\demo-app\\main.py", line 54

    Returns:
        main.py

    Repository-relative paths are preserved:
        File "backend/services/orders.py", line 42

    Returns:
        backend/services/orders.py
    """
    if not stack_trace:
        return ""

    matches = re.findall(
        r'File ["\']([^"\']+)["\'], line \d+',
        stack_trace,
    )

    if not matches:
        return ""

    path = matches[-1].replace("\\", "/").strip()

    # Remove Windows drive and local directory information.
    # For automatic capture, the repository-relative file
    # is normally the final portion of the local path.
    if len(path) >= 2 and path[1] == ":":
        path = path.split("/")[-1]

    # Handle Unix absolute paths as well.
    if path.startswith("/"):
        path = path.split("/")[-1]

    return path
# ============================================================
# SOURCE LINE EXTRACTION
# ============================================================

def extract_source_line(stack_trace: str):
    """
    Extract the line number from the final stack-trace frame.
    """

    if not stack_trace:
        return None

    matches = re.findall(
        r'File ["\'][^"\']+["\'], line (\d+)',
        stack_trace,
    )

    if not matches:
        return None

    try:
        return int(matches[-1])
    except (TypeError, ValueError):
        return None


# ============================================================
# BUILD INCIDENT REQUEST
# ============================================================

def build_incident_request(
    payload: IngestRequest,
) -> IncidentRequest:
    """
    Convert an incoming ingestion event into the normalized
    IncidentRequest consumed by DebugX analysis.
    """

    error_type = extract_error_type(
        payload.error_type,
        payload.error_message,
        payload.stack_trace,
    )

    source_file = (
        payload.source_file
        if payload.source_file
        else extract_source_file(
            payload.stack_trace
        )
    )

    return IncidentRequest(
        method=payload.method,
        endpoint=payload.endpoint,
        status_code=payload.status_code,
        error_type=error_type,
        error_message=payload.error_message,
        stack_trace=payload.stack_trace,
        source_code=payload.source_code or "",
        source_file=source_file,
        service_name=payload.service_name,
        environment=payload.environment,
        repository=payload.repository,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
    )
