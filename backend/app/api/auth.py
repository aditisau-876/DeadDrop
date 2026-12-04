from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core import passwords
from app.core.config import settings
from app.core.cookies import clear_refresh_cookie, set_refresh_cookie
from app.core.csrf import CsrfError, check_csrf
from app.core.security import (
    create_access_token,
    generate_identifier,
    get_current_user,
    hash_password,
    require_roles,
    session_service,
    verify_password,
)
from app.db.database import get_db
from app.models.trustee import Trustee
from app.models.user import User
from app.schemas.auth import (
    AdminUserCreate,
    ChangePasswordRequest,
    LoginRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)
from app.services.auth_sessions import RefreshError, utcnow

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

GENERIC_LOGIN_ERROR = "Incorrect email or password, or the account is temporarily locked."


def public_user(user: User) -> UserResponse:
    return UserResponse(
        id=user.id, email=user.email, full_name=user.full_name, role=user.role, is_active=user.is_active
    )


def _require_csrf(request: Request) -> None:
    try:
        check_csrf(request.headers, settings.cors_origin_list)
    except CsrfError as exc:
        raise HTTPException(status_code=403, detail="Cross-site request rejected.") from exc


def _start_session(user: User, request: Request, response: Response, db: Session) -> TokenResponse:
    """New refresh-token family + access token; refresh token only ever travels in the cookie."""
    issued = session_service(db).start(user.id, user.token_version, request.headers.get("user-agent"))
    max_age = int((issued.record.idle_expires_at - utcnow()).total_seconds())
    set_refresh_cookie(response, issued.token, max_age)
    return TokenResponse(
        access_token=create_access_token(user, issued.record.id),
        expires_in=settings.access_token_expire_minutes * 60,
        user=public_user(user),
    )


def _register_failure(user: User, db: Session) -> None:
    user.failed_login_count += 1
    over = user.failed_login_count - settings.login_max_failures
    if over >= 0:
        delay = min(settings.login_lockout_base_seconds * (2 ** min(over, 10)), settings.login_lockout_max_seconds)
        user.locked_until = utcnow() + timedelta(seconds=delay)
    db.commit()


@router.post("/register", response_model=TokenResponse, status_code=201)
def register(data: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    if not settings.allow_public_registration:
        raise HTTPException(status_code=403, detail="Public registration is disabled.")
    email = data.email.lower().strip()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    user = User(
        id=generate_identifier(), email=email, password_hash=hash_password(data.password),
        full_name=data.full_name.strip(), role="owner", is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return _start_session(user, request, response, db)


@router.post("/login", response_model=TokenResponse)
def login(data: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == data.email.lower().strip()))
    locked = bool(user and user.locked_until and utcnow() < user.locked_until)
    valid = False
    if user is None or locked:
        passwords.verify_dummy(data.password)  # same work, no early exit, no account oracle
    else:
        valid = user.is_active and verify_password(data.password, user.password_hash)
    if not valid:
        if user is not None and not locked:
            _register_failure(user, db)
        # Identical response for unknown user, wrong password, deactivated and locked accounts.
        raise HTTPException(
            status_code=401, detail=GENERIC_LOGIN_ERROR, headers={"WWW-Authenticate": "Bearer"}
        )
    assert user is not None
    user.failed_login_count = 0
    user.locked_until = None
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = hash_password(data.password)  # transparent upgrade of old hashes
    db.commit()
    return _start_session(user, request, response, db)


def _refresh_failure(status_code: int, detail: str, clear: bool) -> JSONResponse:
    out = JSONResponse(status_code=status_code, content={"detail": detail})
    if clear:
        clear_refresh_cookie(out)
    return out


@router.post("/refresh", response_model=TokenResponse)
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    _require_csrf(request)
    raw = request.cookies.get(settings.refresh_cookie_name)
    if not raw:
        return _refresh_failure(401, "No active session.", clear=False)

    def lookup(user_id: str):
        user = db.get(User, user_id)
        return None if user is None else (user.is_active, user.token_version)

    try:
        issued = session_service(db).rotate(raw, lookup, request.headers.get("user-agent"))
    except RefreshError as exc:
        if exc.code == "race":  # benign concurrent refresh (e.g. two tabs): client retries
            return _refresh_failure(409, "Session refresh in progress; retry.", clear=False)
        return _refresh_failure(401, "Session expired. Please sign in again.", clear=True)
    user = db.get(User, issued.record.user_id)
    max_age = int((issued.record.idle_expires_at - utcnow()).total_seconds())
    set_refresh_cookie(response, issued.token, max_age)
    return TokenResponse(
        access_token=create_access_token(user, issued.record.id),
        expires_in=settings.access_token_expire_minutes * 60,
        user=public_user(user),
    )


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    _require_csrf(request)
    raw = request.cookies.get(settings.refresh_cookie_name)
    if raw:
        session_service(db).end(raw)
    clear_refresh_cookie(response)
    return {"status": "signed_out"}


@router.post("/logout-all")
def logout_all(response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.token_version += 1
    db.commit()
    session_service(db).end_all(user.id)
    clear_refresh_cookie(response)
    return {"status": "all_sessions_revoked"}


@router.post("/change-password", response_model=TokenResponse)
def change_password(
    data: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if not verify_password(data.current_password, user.password_hash):
        raise HTTPException(status_code=403, detail="Current password is incorrect.")
    user.password_hash = hash_password(data.new_password)
    user.token_version += 1
    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    session_service(db).end_all(user.id, "password_changed")
    db.refresh(user)
    return _start_session(user, request, response, db)  # keep only this device signed in


@router.get("/me",response_model=UserResponse)
def me(user:User=Depends(get_current_user)):
    return public_user(user)
@router.post("/admin/users",response_model=UserResponse,status_code=201)
def admin_create_user(data:AdminUserCreate,db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    email=data.email.lower().strip()
    if db.scalar(select(User).where(User.email==email)):
        raise HTTPException(status_code=409,detail="An account with this email already exists.")
    if data.role=="admin" and admin.role!="admin":
        raise HTTPException(status_code=403,detail="Only an administrator can create administrators.")
    linked_trustee=None
    if data.role=="trustee":
        if not data.trustee_id: raise HTTPException(status_code=422,detail="trustee_id is required for trustee accounts.")
        linked_trustee=db.get(Trustee,data.trustee_id)
        if linked_trustee is None: raise HTTPException(status_code=404,detail="Trustee record not found.")
        if linked_trustee.user_id is not None: raise HTTPException(status_code=409,detail="This trustee is already linked to a user account.")
    elif data.trustee_id:
        raise HTTPException(status_code=422,detail="Only trustee accounts can be linked to a trustee record.")
    user=User(id=generate_identifier(),email=email,password_hash=hash_password(data.password),full_name=data.full_name.strip(),role=data.role,is_active=True)
    db.add(user)
    if linked_trustee is not None: linked_trustee.user_id=user.id
    db.commit(); db.refresh(user)
    return public_user(user)

@router.get("/admin/users",response_model=list[UserResponse])
def admin_list_users(db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    return [public_user(item) for item in db.scalars(select(User).order_by(User.created_at)).all()]

@router.post("/admin/users/{user_id}/deactivate",response_model=UserResponse)
def admin_deactivate_user(user_id:str,db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    if user_id == admin.id:
        raise HTTPException(status_code=400,detail="Administrators cannot deactivate their own account.")
    target=db.get(User,user_id)
    if target is None:
        raise HTTPException(status_code=404,detail="User account not found.")
    target.is_active=False
    target.token_version += 1  # invalidates outstanding access tokens immediately
    db.commit(); db.refresh(target)
    session_service(db).end_all(target.id, "deactivated")
    return public_user(target)
