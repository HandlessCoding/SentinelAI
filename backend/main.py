"""Create the FastAPI application and load the model during startup."""

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.csv_uploads import router as csv_router
from backend.database import DatabaseConfigurationError
from backend.investigations import router as investigation_router
from backend.local_auth import LocalAuthMiddleware, configured_auth
from backend.local_auth import router as auth_router
from backend.routes import router
from backend.schemas import MAX_BATCH_SIZE
from backend.traffic import router as traffic_router
from backend.upload_jobs import router as upload_jobs_router
from backend.upload_jobs import upload_jobs_enabled
from backend.website_case_routes import website_case_router
from backend.website_notice_routes import website_notice_router
from backend.website_review_routes import website_review_router
from backend.website_routes import website_source_router
from backend.workspace_routes import company_workspace_router
from ml.inference import DEFAULT_ARTIFACT_DIR, FROZEN_PIPELINE_SHA256, load_model

logger = logging.getLogger(__name__)


def load_local_model():
    repository_root = Path(__file__).resolve().parents[1]
    return load_model(repository_root / DEFAULT_ARTIFACT_DIR, expected_pipeline_sha256=FROZEN_PIPELINE_SHA256)


def create_app(model_loader=load_local_model, *, offline_context=None, workspace_identity=None, website_test_inbox=None):
    @asynccontextmanager
    async def lifespan(app):
        if workspace_identity is None:
            app.state.model = model_loader()
        yield

    app = FastAPI(
        title="SentinelAI",
        description="Local UNSW-NB15 inference and offline Zeek traffic triage.",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.state.local_auth = configured_auth()
    app.state.offline_alert_context = offline_context
    app.add_middleware(LocalAuthMiddleware)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"], www_redirect=False
    )

    @app.exception_handler(RequestValidationError)
    async def handle_invalid_request(request: Request, error: RequestValidationError):
        issues = error.errors()
        if any(issue["type"] == "json_invalid" for issue in issues):
            return JSONResponse(status_code=400, content={"detail": "Malformed JSON."})
        if any(issue["loc"][:2] == ("header", "idempotency-key") for issue in issues):
            detail = "Provide a valid Idempotency-Key header."
        elif request.url.path in {"/predict", "/analyze"}:
            detail = f"Provide a records array with 1 to {MAX_BATCH_SIZE} objects."
        else:
            detail = "Invalid request fields or parameters."
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.exception_handler(SQLAlchemyError)
    @app.exception_handler(DatabaseConfigurationError)
    async def handle_database_error(_request: Request, error: Exception):
        logger.error("Database request failed (%s)", type(error).__name__)
        return JSONResponse(status_code=503, content={"detail": "Database unavailable."})

    if workspace_identity is not None:
        if app.state.local_auth is not None:
            raise ValueError("Company identities cannot be combined with legacy local authentication.")
        app.include_router(company_workspace_router(workspace_identity))
        app.include_router(website_source_router(workspace_identity, test_inbox=website_test_inbox))
        if website_test_inbox is not None:
            app.include_router(website_notice_router(workspace_identity, website_test_inbox))
        app.include_router(website_review_router(workspace_identity))
        app.include_router(website_case_router(workspace_identity))
        return app
    app.include_router(auth_router)
    app.include_router(router)
    app.include_router(investigation_router)
    app.include_router(csv_router)
    app.include_router(traffic_router)
    if upload_jobs_enabled(authenticated=app.state.local_auth is not None):
        app.include_router(upload_jobs_router)
    return app


app = create_app()
