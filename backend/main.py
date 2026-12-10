import os
from dotenv import load_dotenv
from .auth import router as auth_router, get_current_user, require_admin
import hashlib
import logging
from pathlib import Path, PureWindowsPath
from fastapi.responses import JSONResponse
from typing import Any
from .github_ci import get_ci_status_for_pr
from .github_pr import create_debugx_pull_request
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from .correlation import build_correlations
from .auth import router as auth_router
from datetime import datetime, timezone
from .models import (
    IncidentRequest,
    AnalysisResult,
    AcceptFixRequest,
    IngestRequest,
    ReviewFixRequest,
)
from .analyzer import analyze
from .repository import (
    save_incident,
    get_incidents as list_incidents,
    get_incident as fetch_incident,
    delete_incident as remove_incident,
    delete_all_incidents as remove_all_incidents,
    get_fix_history as list_fix_history,
    save_fix_history,
)
from .ingestion_repository import record_ingested_incident
from .error_ingestion import (
    build_incident_request,
    extract_source_path,
)
from .github_source import get_source_code


# ============================================================
# APP
# ============================================================



app = FastAPI(
    title="DebugX Backend",
    description="AI-powered software incident analysis and debugging platform",
    version="2.0.0",
)
app.include_router(auth_router)
# ============================================================
# INGESTION AUTHENTICATION
# ============================================================

load_dotenv(Path(__file__).resolve().parent / ".env")

logging.basicConfig(
    level=os.getenv("DEBUGX_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("debugx")

DEBUGX_INGEST_API_KEY = os.getenv(
    "DEBUGX_INGEST_API_KEY",
)

DEBUGX_REVIEW_API_KEY = os.getenv(
    "DEBUGX_REVIEW_API_KEY",
)


def verify_ingest_api_key(
    x_debugx_api_key: str | None = Header(
        default=None,
        alias="X-DebugX-API-Key",
    ),
):
    if not DEBUGX_INGEST_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="DebugX ingestion API key is not configured.",
        )

    if x_debugx_api_key != DEBUGX_INGEST_API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing DebugX ingestion API key.",
        )

    return True


def verify_developer_api_key(
    x_debugx_review_key: str | None = Header(
        default=None,
        alias="X-DebugX-Review-Key",
    ),
):
    if not DEBUGX_REVIEW_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="DebugX developer review API key is not configured.",
        )

    if x_debugx_review_key != DEBUGX_REVIEW_API_KEY:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing developer review API key.",
        )

    return True


# ============================================================
# CORS
# ============================================================

CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "DEBUGX_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if origin.strip()
]

if "*" in CORS_ORIGINS:
    raise RuntimeError("Wildcard CORS origins are not allowed.")

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
# ============================================================
# CSRF PROTECTION
# ============================================================

@app.middleware("http")
async def csrf_protection(request, call_next):

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:

        path = request.url.path

        # API-key authenticated integrations are exempt.
        api_key_routes = {
            "/api/ingest",
            "/api/accept-fix",
        }

        is_review_endpoint = (
            path.startswith("/api/incidents/")
            and path.endswith("/review-fix")
        )

        if path not in api_key_routes and not is_review_endpoint:

            origin = request.headers.get("origin")

            if not origin or origin not in CORS_ORIGINS:
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": "Request rejected: invalid or missing Origin."
                    },
                )

    return await call_next(request)


def model_to_dict(model):
    if hasattr(model, "model_dump"):
        return model.model_dump()

    return model.dict()
def generate_incident_fingerprint(incident):
    """
    Generate a stable fingerprint for the same underlying failure.

    The fingerprint intentionally uses technical failure context
    rather than the incident UUID or timestamp.
    """

    error_type = str(
        incident.get("error_type", "")
    ).strip().lower()

    error_message = str(
        incident.get("error_message", "")
    ).strip().lower()

    method = str(
        incident.get("method", "")
    ).strip().upper()

    endpoint = str(
        incident.get("endpoint", "")
    ).strip().lower()

    source_file = str(
        incident.get("source_file", "")
    ).strip().lower()

    affected_line = str(
        incident.get("affected_line", "")
    ).strip()

    affected_function = str(
        incident.get("affected_function", "")
    ).strip().lower()

    fingerprint_source = "|".join(
        [
            error_type,
            error_message,
            method,
            endpoint,
            source_file,
            affected_line,
            affected_function,
        ]
    )

    return hashlib.sha256(
        fingerprint_source.encode("utf-8")
    ).hexdigest()


# ============================================================
# ROOT
# ============================================================

@app.get("/")
def root():
    return {
        "name": "DebugX",
        "version": "2.0.0",
        "status": "running",
        "description": (
            "AI-powered software incident analysis "
            "and debugging platform"
        ),
    }


# ============================================================
# HEALTH
# ============================================================

@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "debugx-backend",
        "version": "2.0.0",
    }


# ============================================================
# MANUAL ANALYSIS
# ============================================================

@app.post("/api/analyze", response_model=AnalysisResult)
def analyze_incident(
    request: IncidentRequest,
    user=Depends(get_current_user),
):
    try:
        result = analyze(request)

        # Preserve deployment / GitHub metadata from the
        # original incident request.
        result.service_name = request.service_name
        result.environment = request.environment
        result.repository = request.repository
        result.commit_sha = request.commit_sha
        result.branch = request.branch

        data = model_to_dict(result)

        save_incident(data)

        return result

    except Exception as exc:
        logger.exception("Incident analysis failed.")
        raise HTTPException(
            status_code=500,
            detail="Incident analysis failed. Please try again.",
        )
# ============================================================
# AUTOMATIC ERROR INGESTION + GITHUB SOURCE
# ============================================================

@app.post(
    "/api/ingest",
    response_model=AnalysisResult,
)
def ingest_incident(
    request: IngestRequest,
    _: bool = Depends(verify_ingest_api_key),
):

    try:

        # ----------------------------------------------------
        # STEP 1
        # Convert incoming application error into
        # DebugX IncidentRequest
        # ----------------------------------------------------

        incident = build_incident_request(request)

        # ----------------------------------------------------
        # STEP 2
        # Extract the repository-relative source path
        # from the stack trace.
        #
        # Example:
        # File "backend/services/orders.py", line 42
        #
        # becomes:
        # backend/services/orders.py
        # ----------------------------------------------------

        source_path = extract_source_path(
            request.stack_trace
        )

        # ----------------------------------------------------
        # ----------------------------------------------------
        # STEP 3
        # Retrieve complete source code from GitHub.
        # Prefer GitHub source for safe full-file fixes.
        # ----------------------------------------------------

        github_source_retrieved = False

        github_file_path = (
            request.source_file.strip().replace("\\", "/")
            if request.source_file and request.source_file.strip()
            else source_path
        )

        if request.repository and github_file_path:

            try:
                source_code = get_source_code(
                    repository=request.repository,
                    file_path=github_file_path,
                    branch=request.branch or "main",
                )

                if source_code and source_code.strip():
                    incident.source_code = source_code
                    github_source_retrieved = True

                    logger.info(
                        "Complete GitHub source retrieved: %s/%s",
                        request.repository,
                        github_file_path,
                    )

            except Exception as github_error:
                logger.warning(
                    "GitHub source retrieval failed; "
                    "falling back to monitored application source: %s",
                    github_error,
                )

        if not github_source_retrieved:
            if incident.source_code and incident.source_code.strip():
                logger.info(
                    "Using source captured from monitored application."
                )
            else:
                logger.warning(
                    "No source code available for incident analysis."
                )


        # ----------------------------------------------------
        # STEP 4
        # Run existing DebugX analyzer
        # ----------------------------------------------------

        result = analyze(incident)

        # Preserve the original traceback from the monitored application.
        result.stack_trace = request.stack_trace or incident.stack_trace

        # Prefer the middleware's repository-relative source path.
        if request.source_file and request.source_file.strip():
            captured_source_file = request.source_file.strip().replace("\\", "/")
            result.source_file = captured_source_file
            result.affected_file = captured_source_file

            location_parts = [captured_source_file]
            if result.affected_line is not None:
                location_parts.append(f"line {result.affected_line}")
            if result.affected_function:
                location_parts.append(f"in {result.affected_function}")
            result.affected_location = ":".join(location_parts[:2])
            if result.affected_function:
                result.affected_location += f" in {result.affected_function}"


        # ----------------------------------------------------
        # STEP 5
        # Preserve ingestion metadata
        # ----------------------------------------------------

        result.service_name = request.service_name
        result.environment = request.environment

        # Preserve the actual source captured during ingestion.
        result.source_code = incident.source_code or ""

        result.repository = request.repository
        result.commit_sha = request.commit_sha
        result.branch = request.branch or "main"

                # ----------------------------------------------------
        # STEP 6
        # Fingerprint and store incident
        # ----------------------------------------------------

        data = model_to_dict(result)

        fingerprint = generate_incident_fingerprint(data)
        data["fingerprint"] = fingerprint

        now = utc_now()
        data["occurrence_count"] = 1
        data["first_seen_at"] = data.get("created_at") or now
        data["last_seen_at"] = now

        stored_incident = record_ingested_incident(data)

        logger.info(
            "Incident stored in MySQL. Fingerprint: %s; Occurrences: %s",
            fingerprint,
            stored_incident.get("occurrence_count", 1),
        )

        return AnalysisResult(**stored_incident)

    except Exception as exc:
        logger.exception("Automatic incident ingestion failed.")

        raise HTTPException(
            status_code=500,
            detail=(
                "Automatic incident ingestion failed. Please try again."
            ),
        )


# ============================================================
# GET ALL INCIDENTS
# ============================================================

@app.get("/api/incidents")
def get_incidents(user=Depends(get_current_user)):
    return list_incidents()


# ============================================================
# GET RECENT INCIDENTS
# ============================================================

@app.get("/api/incidents/recent")
def get_recent_incidents(user=Depends(get_current_user)):
    incidents = list_incidents()
    return incidents[-10:][::-1]


# ============================================================
# DELETE SINGLE INCIDENT
# ============================================================

@app.delete("/api/incidents/{incident_id}")
def delete_incident(
    incident_id: str,
    user=Depends(require_admin),
):
    if not remove_incident(incident_id):
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return {
        "message": "Incident deleted",
        "incident_id": incident_id,
    }


# ============================================================
# DELETE ALL INCIDENTS
# ============================================================

@app.delete("/api/incidents")
def delete_all_incidents(user=Depends(require_admin)):
    remove_all_incidents()

    return {
        "message": "All incidents deleted",
    }


# ============================================================
# DASHBOARD
# ============================================================

@app.get("/api/dashboard")
def dashboard(user=Depends(get_current_user)):

    incidents = list_incidents()

    total = len(incidents)

    critical = sum(
        1
        for incident in incidents
        if str(
            incident.get("severity", "")
        ).lower() == "critical"
    )

    high_priority = sum(
        1
        for incident in incidents
        if str(
            incident.get("priority", "")
        ).lower() == "P1".lower()
    )

    resolved = sum(
        1
        for incident in incidents
        if incident.get("resolved") is True
        or incident.get("status") == "resolved"
    )

    return {
        "total_incidents": total,
        "critical_incidents": critical,
        "high_priority_incidents": high_priority,
        "resolved_incidents": resolved,
    }


# ============================================================
# INCIDENT TRENDS
# ============================================================

@app.get("/api/incidents/trends")
def incident_trends(user=Depends(get_current_user)):

    incidents = list_incidents()

    trend_data = {}

    for incident in incidents:

        created_at = incident.get(
            "created_at",
            "",
        )

        if created_at:
            date_key = created_at[:10]
        else:
            date_key = "unknown"

        trend_data.setdefault(
            date_key,
            0,
        )

        trend_data[date_key] += 1

    return [
        {
            "date": date,
            "count": count,
        }
        for date, count in sorted(
            trend_data.items()
        )
    ]


# ============================================================
# ERROR CORRELATION
# ============================================================

@app.get("/api/incidents/correlation")
def incident_correlation(user=Depends(get_current_user)):

    incidents = list_incidents()

    correlations = build_correlations(
        incidents
    )

    return {
        "correlations": correlations,
        "total_correlations": len(correlations),
        "incidents_analyzed": len(incidents),
    }


# ============================================================
# GET SINGLE INCIDENT
# ============================================================

@app.get("/api/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    user=Depends(get_current_user),
):
    incident = fetch_incident(incident_id)

    if incident is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    return incident


# ============================================================
# DEVELOPER FIX REVIEW
# ============================================================

@app.post("/api/incidents/{incident_id}/review-fix")
def review_fix(
    incident_id: str,
    request: ReviewFixRequest,
    _: bool = Depends(verify_developer_api_key),
):
    incident = fetch_incident(incident_id)

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found.")

    if incident.get("pull_request_url"):
        raise HTTPException(
            status_code=409,
            detail="A pull request already exists for this incident.",
        )

    fix_preview = incident.get("fix_preview") or {}

    validated_code = fix_preview.get("fixed_code") or ""
    incident_fixed_code = incident.get("fixed_code") or ""

    validation_passed = (
        fix_preview.get("available") is True
        and fix_preview.get("validated") is True
        and fix_preview.get("validation_status") == "passed"
        and bool(validated_code.strip())
        and incident_fixed_code == validated_code
    )

    if not validation_passed:
        raise HTTPException(
            status_code=400,
            detail=(
                "Fix approval rejected. The incident does not contain "
                "a verified DebugX fix that passed validation."
            ),
        )

    approved = request.decision == "approve"

    incident["fix_reviewed"] = True
    incident["developer_reviewed"] = True
    incident["developer_approved"] = approved
    incident["fix_review_status"] = (
        "approved" if approved else "rejected"
    )
    incident["fix_accepted"] = False
    incident["developer_reviewed_at"] = utc_now()
    incident["developer_review_note"] = request.review_note

    save_incident(incident)

    return {
        "success": True,
        "incident_id": incident_id,
        "decision": request.decision,
        "developer_reviewed": True,
        "developer_approved": approved,
        "fix_review_status": incident["fix_review_status"],
        "reviewed_at": incident["developer_reviewed_at"],
        "message": (
            "Fix approved. It can now be submitted for GitHub PR creation."
            if approved
            else "Fix rejected. GitHub PR creation is not permitted."
        ),
    }


# ============================================================
# ACCEPT FIX
# ============================================================
def utc_now():
    return datetime.now(timezone.utc).isoformat()

@app.post("/api/accept-fix")
def accept_fix(
    request: AcceptFixRequest,
    _: bool = Depends(verify_developer_api_key),
):
    try:
        incident = fetch_incident(request.incident_id)

        if incident is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        # ---------------------------------------------------------
        # ---------------------------------------------------------
        # VERIFY EXPLICIT DEVELOPER APPROVAL
        # ---------------------------------------------------------

        if (
            incident.get("developer_reviewed") is not True
            or incident.get("developer_approved") is not True
            or incident.get("fix_review_status") != "approved"
        ):
            raise HTTPException(
                status_code=403,
                detail=(
                    "Developer approval is required before "
                    "creating a GitHub pull request."
                ),
            )

        # Defer duplicate handling until validation and metadata checks.
        existing_pr_url = incident.get("pull_request_url") or ""
        existing_fix_accepted = incident.get("fix_accepted") is True

        # ---------------------------------------------------------
        # 1. VERIFY THAT DEBUGX GENERATED A VALIDATED FIX
        # ---------------------------------------------------------

        fix_preview = incident.get("fix_preview") or {}

        validated_fixed_code = (
            fix_preview.get("fixed_code") or ""
        )

        validation_passed = (
            fix_preview.get("available") is True
            and fix_preview.get("validated") is True
            and fix_preview.get("validation_status") == "passed"
            and bool(validated_fixed_code.strip())
            and incident.get("fixed_code") == validated_fixed_code
        )

        if not validation_passed:
            raise HTTPException(
                status_code=400,
                detail=(
                    "GitHub PR creation rejected. This incident does not "
                    "contain a verified fix that passed DebugX validation."
                ),
            )

        # ---------------------------------------------------------
        # 2. VERIFY DEVELOPER-SUBMITTED CODE
        # ---------------------------------------------------------

        submitted_code = (request.new_content or "").strip()

        if submitted_code and submitted_code != validated_fixed_code.strip():
            raise HTTPException(
                status_code=400,
                detail=(
                    "Submitted code does not match the validated "
                    "DebugX fix. The validated fix cannot be modified "
                    "during approval."
                ),
            )

        # The backend always uses the validated DebugX fix.
        fixed_code = validated_fixed_code.strip()

        # ---------------------------------------------------------
        # 3. RESOLVE GITHUB REPOSITORY
        # ---------------------------------------------------------

        repository = (
            incident.get("repository")
            or (
                f"{request.owner.strip()}/{request.repo.strip()}"
                if request.owner and request.repo
                else ""
            )
        )

        if not repository:
            raise HTTPException(
                status_code=400,
                detail="GitHub repository is required.",
            )

        # ---------------------------------------------------------
        # 4. RESOLVE AFFECTED FILE
        # ---------------------------------------------------------

        file_path = (
            request.file_path
            or incident.get("affected_file")
            or incident.get("source_file")
        )

        if not file_path:
            raise HTTPException(
                status_code=400,
                detail="Affected file path is required.",
            )

        # Convert local source path to repository-relative GitHub path.
        file_path = file_path.strip().replace("\\", "/")
        source_root = os.getenv("DEBUGX_SOURCE_ROOT")

        if len(file_path) >= 2 and file_path[1] == ":":
            if not source_root:
                raise HTTPException(status_code=400, detail="DEBUGX_SOURCE_ROOT is required.")
            try:
                file_path = PureWindowsPath(file_path).relative_to(PureWindowsPath(source_root)).as_posix()
            except ValueError:
                raise HTTPException(status_code=400, detail="Affected file is outside DEBUGX_SOURCE_ROOT.")
        elif file_path.startswith("/"):
            if not source_root:
                raise HTTPException(status_code=400, detail="DEBUGX_SOURCE_ROOT is required.")
            try:
                file_path = Path(file_path).resolve().relative_to(Path(source_root).resolve()).as_posix()
            except ValueError:
                raise HTTPException(status_code=400, detail="Affected file is outside DEBUGX_SOURCE_ROOT.")
        # 5. FIX RISK
        # ---------------------------------------------------------

        fix_risk = incident.get("fix_risk") or {}

        if isinstance(fix_risk, dict):
            fix_risk_score = fix_risk.get(
                "fix_risk_score",
                fix_risk.get("score", 0),
            )
        else:
            fix_risk_score = 0

        # ---------------------------------------------------------
        # 6. RECOVER AN EXISTING PR WITHOUT CREATING ANOTHER
        # ---------------------------------------------------------

        if existing_pr_url or existing_fix_accepted:
            if not existing_pr_url or incident.get("pull_request_number") is None:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "This incident is already marked as accepted, "
                        "but its GitHub Pull Request metadata is incomplete. "
                        "Manual investigation is required."
                    ),
                )

            fix_history = list_fix_history()

            existing_history = next(
                (
                    record
                    for record in fix_history
                    if record.get("incident_id") == request.incident_id
                ),
                None,
            )

            if existing_history is not None:
                raise HTTPException(
                    status_code=409,
                    detail="A pull request and fix-history record already exist.",
                )

            recovery_record = {
                "incident_id": request.incident_id,
                "repository": repository,
                "file_path": file_path,
                "branch": incident.get("fix_branch"),
                "commit_sha": incident.get("fix_commit_sha"),
                "commit_url": incident.get("fix_commit_url"),
                "already_exists": True,
                "pull_request_number": incident.get("pull_request_number"),
                "pull_request_url": existing_pr_url,
                "pull_request_state": incident.get("pull_request_state"),
                "fix_risk_score": fix_risk_score,
                "developer_reviewed": True,
                "developer_approved": True,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "status": "pull_request_open",
                "message": (
                    "Developer approved the validated DebugX fix. "
                    "DebugX recovered the previously created GitHub Pull Request "
                    "and reconstructed its missing fix-history record. "
                    "No new branch or commit was created. "
                    "The Pull Request was not automatically merged."
                ),
            }

            save_fix_history(recovery_record)

            return {
                "success": True,
                "incident_id": request.incident_id,
                "repository": repository,
                "file_path": file_path,
                "developer_reviewed": True,
                "developer_approved": True,
                "fix_review_status": "approved",
                "base_branch": request.base_branch or "main",
                "branch": incident.get("fix_branch"),
                "branch_created": False,
                "commit_sha": incident.get("fix_commit_sha"),
                "commit_url": incident.get("fix_commit_url"),
                "already_exists": True,
                "pull_request_number": incident.get("pull_request_number"),
                "pull_request_url": existing_pr_url,
                "pull_request_state": incident.get("pull_request_state"),
                "message": (
                    "Recovered the existing GitHub Pull Request and "
                    "reconstructed the missing fix-history record. "
                    "No new GitHub branch, commit, or Pull Request was created."
                ),
            }

        # ---------------------------------------------------------
        # 7. PREPARE THE ALREADY APPROVED FIX
        # ---------------------------------------------------------

        incident["fix_reviewed"] = True
        incident["developer_reviewed"] = True
        incident["fix_accepted"] = False
        incident["repository"] = repository
        incident["affected_file"] = (
            incident.get("affected_file") or file_path
        )
        incident["branch"] = (
            request.base_branch or incident.get("branch") or "main"
        )
        # 7. CREATE GITHUB BRANCH + COMMIT + PR
        # ---------------------------------------------------------

        try:
            pr_result = create_debugx_pull_request(
                incident_id=incident["incident_id"],
                repository=repository,
                file_path=file_path,
                fixed_code=validated_fixed_code,
                original_code=fix_preview.get("original_code") or "",
                base_branch=request.base_branch or "main",
                root_cause=incident.get("root_cause", ""),
                suggested_fix=incident.get("suggested_fix", ""),
                severity=incident.get("severity", "medium"),
                priority=incident.get("priority", "medium"),
                confidence=incident.get("ai_confidence", 0.0),
                risk_level=fix_risk.get("risk_level", "LOW"),
                risk_score=fix_risk_score,
                branch_name=request.branch_name or None,
                commit_message=request.commit_message or None,
                pull_request_title=request.pull_request_title or None,
            )

        except Exception as exc:
            logger.exception("GitHub PR creation failed.")
            # Preserve developer approval for a safe retry.
            incident["developer_approved"] = True
            incident["fix_review_status"] = "approved"
            incident["fix_accepted"] = False
            save_incident(incident)

            raise HTTPException(
                status_code=502,
                detail="GitHub Pull Request creation failed. Please try again.",
            )

        # GitHub PR creation succeeded.
        incident["developer_approved"] = True
        incident["fix_review_status"] = "approved"
        incident["fix_accepted"] = True
        # ---------------------------------------------------------
        # 8. STORE PR INFORMATION
        # ---------------------------------------------------------

        incident["pull_request_number"] = pr_result.get(
            "pull_request_number"
        )

        incident["pull_request_url"] = pr_result.get(
            "pull_request_url"
        )

        incident["fix_branch"] = pr_result.get(
            "branch"
        )

        incident["fix_commit_sha"] = (
            pr_result.get("commit_sha")
            or incident.get("fix_commit_sha")
        )

        incident["fix_commit_url"] = (
            pr_result.get("commit_url")
            or incident.get("fix_commit_url")
        )

        incident["pull_request_state"] = pr_result.get(
            "pull_request_state"
        )

        incident["fix_review_status"] = "approved"

        save_incident(incident)

        # ---------------------------------------------------------
        # 9. FIX HISTORY
        # ---------------------------------------------------------

        fix_history = list_fix_history()

        fix_record = {
            "incident_id": request.incident_id,
            "repository": repository,
            "file_path": file_path,
            "branch": pr_result.get("branch"),
            "commit_sha": (
                pr_result.get("commit_sha")
                or incident.get("fix_commit_sha")
            ),
            "commit_url": (
                pr_result.get("commit_url")
                or incident.get("fix_commit_url")
            ),
            "already_exists": pr_result.get("already_exists", False),
            "pull_request_number": pr_result.get(
                "pull_request_number"
            ),
            "pull_request_url": pr_result.get(
                "pull_request_url"
            ),
            "pull_request_state": pr_result.get(
                "pull_request_state"
            ),
            "fix_risk_score": fix_risk_score,

            "developer_reviewed": True,
            "developer_approved": True,

            "created_at": datetime.now(
                timezone.utc
            ).isoformat(),

            "status": "pull_request_open",

            "message": (
                "Developer approved the validated DebugX fix. "
                "DebugX recovered the existing GitHub Pull Request. "
                "No new branch or commit was created. "
                "The Pull Request was not automatically merged."
                if pr_result.get("already_exists")
                else
                "Developer approved the validated DebugX fix. "
                "DebugX created a GitHub branch, committed the "
                "validated fix, and opened a Pull Request. "
                "The Pull Request was not automatically merged."
            ),
        }

        existing_history_index = next(
            (
                index
                for index, record in enumerate(fix_history)
                if record.get("incident_id") == request.incident_id
            ),
            None,
        )

        if existing_history_index is not None:
            existing_record = fix_history[existing_history_index]

            # Preserve the original creation timestamp.
            fix_record["created_at"] = (
                existing_record.get("created_at")
                or fix_record["created_at"]
            )

            fix_history[existing_history_index] = fix_record
        else:
            fix_history.append(fix_record)

        save_fix_history(fix_record)

        # ---------------------------------------------------------
        # 10. RESPONSE
        # ---------------------------------------------------------

        return {
            "success": True,
            "incident_id": request.incident_id,
            "repository": repository,
            "file_path": file_path,

            "developer_reviewed": True,
            "developer_approved": True,
            "fix_review_status": "approved",

            "base_branch": request.base_branch or "main",

            "branch": pr_result.get("branch"),
            "branch_created": pr_result.get(
                "branch_created",
                True,
            ),

            "commit_sha": (
                pr_result.get("commit_sha")
                or incident.get("fix_commit_sha")
            ),

            "commit_url": (
                pr_result.get("commit_url")
                or incident.get("fix_commit_url")
            ),

            "already_exists": pr_result.get(
                "already_exists",
                False,
            ),

            "pull_request_number": pr_result.get(
                "pull_request_number"
            ),

            "pull_request_url": pr_result.get(
                "pull_request_url"
            ),

            "pull_request_state": pr_result.get(
                "pull_request_state"
            ),

            "message": (
                "Developer approved the validated DebugX fix. "
                "The Pull Request was created successfully. "
                "DebugX will not automatically merge the Pull Request."
            ),
        }

    except HTTPException:
        raise

    except Exception as exc:
        logger.exception("Failed to accept fix.")
        raise HTTPException(
            status_code=500,
            detail="An internal error occurred while accepting the fix.",
        )



# ============================================================
# FIX HISTORY
# ============================================================

@app.get("/api/fix-history")
def get_fix_history(user=Depends(get_current_user)):
    return list_fix_history()
@app.get("/api/incidents/{incident_id}/ci")
def get_incident_ci(
    incident_id: str,
    user=Depends(get_current_user),
):
    try:
        incident = fetch_incident(incident_id)

        if not incident:
            raise HTTPException(
                status_code=404,
                detail="Incident not found",
            )

        repository = incident.get("repository")

        if not repository:
            raise HTTPException(
                status_code=400,
                detail="Incident does not contain a GitHub repository",
            )

        # -------------------------------------------------
        # Find the Pull Request created by DebugX
        # -------------------------------------------------

        fix_history = list_fix_history()

        fix_record = next(
            (
                item
                for item in reversed(fix_history)
                if item.get("incident_id") == incident_id
            ),
            None,
        )

        if not fix_record:
            raise HTTPException(
                status_code=404,
                detail="No GitHub fix record found for this incident",
            )

        pull_request_number = (
            fix_record.get("pull_request_number")
        )

        if not pull_request_number:
            raise HTTPException(
                status_code=400,
                detail="No Pull Request number available for this incident",
            )

        # -------------------------------------------------
        # Ask GitHub for CI status of current PR HEAD
        # -------------------------------------------------

        ci_result = get_ci_status_for_pr(
            repository=repository,
            pull_request_number=int(
                pull_request_number
            ),
        )

        return {
            "incident_id": incident_id,
            "repository": repository,
            **ci_result,
        }

    except HTTPException:
        raise

    except PermissionError as exc:
        raise HTTPException(
            status_code=403,
            detail=str(exc),
        )

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc),
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except Exception as exc:
        logger.exception("CI status lookup failed.")
        raise HTTPException(
            status_code=500,
            detail="Unable to retrieve CI status. Please try again later.",
        )



















