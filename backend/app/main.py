import logging
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from app.api import (
    auth_router,
    assets_router,
    audit_logs_router,
    blockchain_router,
    health_router,
    policies_router,
    recovery_router,
    recovery_packages_router,
    shares_router,
    trustees_router,
    share_rotation_router,
    rotation_attempts_router
)
from app.core.config import settings
from app.db.database import SessionLocal
from app.services.audit_log import record_request_safely
from app.api.blockchain_events import (
    router as blockchain_events_router,
)
import asyncio
from contextlib import asynccontextmanager

from app.blockchain.scheduler import (
    automatic_sync_enabled,
    blockchain_sync_loop,
)

logger = logging.getLogger(__name__)

@asynccontextmanager
async def lifespan(app: FastAPI):
    sync_task = None

    if automatic_sync_enabled():
        sync_task = asyncio.create_task(
            blockchain_sync_loop(),
            name="deaddrop-blockchain-sync",
        )

        logger.info(
            "Automatic blockchain synchronization enabled."
        )
    else:
        logger.info(
            "Automatic blockchain synchronization disabled."
        )

    yield

    if sync_task is not None:
        sync_task.cancel()

        try:
            await sync_task
        except asyncio.CancelledError:
            logger.info(
                "Blockchain sync scheduler stopped."
            )

app = FastAPI(
    title=settings.app_name,
    description=(
        "Publicly Verifiable, Policy-Composable "
        "Emergency Recovery Protocol"
    ),
    version="0.2.0",
    lifespan=lifespan,
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,  # required for the HttpOnly refresh cookie; origins are an explicit list
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-DeadDrop-CSRF"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store"
    if settings.refresh_cookie_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


@app.middleware("http")
async def audit_mutating_requests(
    request: Request,
    call_next,
):
    """
    Record metadata for state-changing requests.
    Request bodies and secret material are never stored.
    """

    status_code = 500

    try:
        response = await call_next(request)
        status_code = response.status_code
        return response

    finally:
        if request.method.upper() in {
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
        }:
            db = SessionLocal()

            try:
                record_request_safely(
                    db=db,
                    request=request,
                    status_code=status_code,
                )
            finally:
                db.close()


app.include_router(health_router)
app.include_router(auth_router)
app.include_router(policies_router)
app.include_router(trustees_router)
app.include_router(recovery_router)
app.include_router(recovery_packages_router)
app.include_router(assets_router)
app.include_router(shares_router)
app.include_router(audit_logs_router)
app.include_router(share_rotation_router)
app.include_router(blockchain_router)
app.include_router(blockchain_events_router)

@app.get("/")
def root():
    return {
        "service": "DeadDrop",
        "status": "operational",
        "version": "0.2.0",
    }


