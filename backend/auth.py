import os
import json
import hmac
import hashlib
import secrets
import base64

from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy import select, func,text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .database import get_db
from .db_models import UserRecord


router = APIRouter(prefix="/api/auth", tags=["Authentication"])

COOKIE_NAME = "debugx_session"
SESSION_HOURS = 8


# ============================================================
# REQUEST MODELS
# ============================================================

class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
class UserStatusRequest(BaseModel):
    is_active: bool

# ============================================================
# PASSWORD SECURITY
# ============================================================

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=64,
    )

    return (
        f"scrypt${base64.b64encode(salt).decode()}"
        f"${base64.b64encode(password_hash).decode()}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, salt_text, hash_text = stored_hash.split("$")

        if algorithm != "scrypt":
            return False

        salt = base64.b64decode(salt_text, validate=True)
        expected_hash = base64.b64decode(hash_text, validate=True)
        if len(salt) != 16 or len(expected_hash) != 64:
            return False

        actual_hash = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=2**14,
            r=8,
            p=1,
            dklen=64,
        )

        return hmac.compare_digest(actual_hash, expected_hash)

    except (ValueError, TypeError):
        return False


# ============================================================
# SESSION TOKEN
# ============================================================

def get_auth_secret() -> bytes:
    secret = os.getenv("DEBUGX_AUTH_SECRET", "")

    if len(secret.encode("utf-8")) < 32:
        raise HTTPException(
            status_code=500,
            detail="Authentication is not configured correctly.",
        )

    return secret.encode("utf-8")


def create_session_token(user_id: str) -> str:
    expires_at = int(
        (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS))
        .timestamp()
    )

    payload = {
        "user_id": user_id,
        "expires_at": expires_at,
    }

    encoded_payload = base64.urlsafe_b64encode(
        json.dumps(payload).encode()
    ).decode().rstrip("=")

    signature = hmac.new(
        get_auth_secret(),
        encoded_payload.encode(),
        hashlib.sha256,
    ).digest()

    encoded_signature = base64.urlsafe_b64encode(
        signature
    ).decode().rstrip("=")

    return f"{encoded_payload}.{encoded_signature}"


def verify_session_token(token: str) -> str | None:
    try:
        encoded_payload, encoded_signature = token.split(".")

        expected_signature = hmac.new(
            get_auth_secret(),
            encoded_payload.encode(),
            hashlib.sha256,
        ).digest()

        supplied_signature = base64.urlsafe_b64decode(
            encoded_signature + "=" * (-len(encoded_signature) % 4)
        )

        if not hmac.compare_digest(
            expected_signature,
            supplied_signature,
        ):
            return None

        payload = json.loads(
            base64.urlsafe_b64decode(
                encoded_payload + "=" * (-len(encoded_payload) % 4)
            )
        )

        if not isinstance(payload, dict):
            return None

        user_id = payload.get("user_id")
        expires_at = payload.get("expires_at")

        if not isinstance(user_id, str) or not user_id:
            return None

        if not isinstance(expires_at, int):
            return None

        if expires_at <= int(datetime.now(timezone.utc).timestamp()):
            return None

        return user_id

    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def set_session_cookie(response: Response, user_id: str):
    response.set_cookie(
        key=COOKIE_NAME,
        value=create_session_token(user_id),
        httponly=True,
        secure=os.getenv("DEBUGX_COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
        max_age=SESSION_HOURS * 60 * 60,
        path="/",
    )


# ============================================================
# CURRENT USER
# ============================================================

def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
):
    token = request.cookies.get(COOKIE_NAME)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Please log in to continue.",
        )

    user_id = verify_session_token(token)

    if not user_id:
        raise HTTPException(
            status_code=401,
            detail="Your session has expired. Please log in again.",
        )

    user = db.get(UserRecord, user_id)

    if not user or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="Invalid user session.",
        )

    return user
# ============================================================
# ADMIN PERMISSION
# ============================================================

def require_admin(user=Depends(get_current_user)):
    if user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin permission required.",
        )

    return user


# ============================================================
# REGISTER
# ============================================================

@router.post("/register")
def register(
    request: RegisterRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    email = str(request.email).strip().lower()

    # Lock first-time registration across backend instances.
    lock_name = "debugx_first_admin_registration"

    lock_acquired = db.execute(
        text("SELECT GET_LOCK(:lock_name, 10)"),
        {"lock_name": lock_name},
    ).scalar()

    if lock_acquired != 1:
        raise HTTPException(
            status_code=503,
            detail="Registration is temporarily busy. Please try again.",
        )

    try:
        existing_user = db.scalar(
            select(UserRecord).where(UserRecord.email == email)
        )

        if existing_user:
            raise HTTPException(
                status_code=409,
                detail="An account with this email already exists.",
            )

        user_count = db.scalar(
            select(func.count()).select_from(UserRecord)
        )

        assigned_role = (
            "admin" if user_count == 0 else "developer"
        )

        user = UserRecord(
            id=str(uuid4()),
            name=request.name.strip(),
            email=email,
            password_hash=hash_password(request.password),
            is_active=True,
            role=assigned_role,
        )

        db.add(user)

        db.commit()
        db.refresh(user)

    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists.",
        )

    finally:
        db.execute(
            text("SELECT RELEASE_LOCK(:lock_name)"),
            {"lock_name": lock_name},
        )

    set_session_cookie(response, user.id)

    return {
        "message": "Registration successful.",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": user.role,
        },
    }


# ============================================================
# LOGIN
# ============================================================

@router.post("/login")
def login(
    request: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
):
    email = str(request.email).strip().lower()

    user = db.scalar(
        select(UserRecord).where(UserRecord.email == email)
    )

    if not user or not verify_password(
        request.password,
        user.password_hash,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="This account is disabled.",
        )

    set_session_cookie(response, user.id)

    return {
        "message": "Login successful.",
        "user": {
            "id": user.id,
            "name": user.name,
            "email": user.email,
        },
    }


# ============================================================
# CURRENT SESSION
# ============================================================

@router.get("/me")
def get_me(user=Depends(get_current_user)):
    return {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
    }
# ============================================================
# ADMIN USER MANAGEMENT
# ============================================================

@router.get("/users")
def get_all_users(
    admin=Depends(require_admin),
    db: Session = Depends(get_db),
):
    users = db.scalars(
        select(UserRecord).order_by(UserRecord.created_at.desc())
    ).all()

    return [
        {
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": user.role,
            "is_active": user.is_active,
            "created_at": (
                user.created_at.isoformat()
                if user.created_at else None
            ),
        }
        for user in users
    ]


@router.patch("/users/{user_id}/status")
def update_user_status(
    user_id: str,
    payload: UserStatusRequest,
    admin=Depends(require_admin),
    db: Session = Depends(get_db),
):
    target_user = db.get(UserRecord, user_id)

    if not target_user:
        raise HTTPException(
            status_code=404,
            detail="User not found.",
        )

    if target_user.role == "admin" and not payload.is_active:
        raise HTTPException(
            status_code=403,
            detail="Admin accounts cannot be deactivated.",
        )

    target_user.is_active = payload.is_active

    db.commit()
    db.refresh(target_user)

    return {
        "message": "User status updated successfully.",
        "id": target_user.id,
        "is_active": target_user.is_active,
    }


# ============================================================
# LOGOUT
# ============================================================

@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        secure=os.getenv("DEBUGX_COOKIE_SECURE", "false").lower() == "true",
        samesite="strict",
    )

    return {"message": "Logged out successfully."}