"""FastAPI application entry point for the DocuSafe secure document vault."""

from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.routes import audit_router, auth_router, documents_router

app = FastAPI(
    title=settings.app_name,
    description="Password-protected secure document vault API with AES-128-GCM encryption.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition", "Retry-After"],
)

@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    # Never return submitted passwords or other input in validation errors.
    return JSONResponse(status_code=422, content={"detail": [
        {"msg": err["msg"], "type": err["type"]} for err in exc.errors()
    ]})


@app.middleware("http")
async def private_response(request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
    return response


app.include_router(auth_router)
app.include_router(documents_router)
app.include_router(audit_router)


@app.get("/health", tags=["health"])
def health_check() -> dict[str, str]:
    """Report that the API process is running."""
    return {"status": "running"}


@app.get("/health/database", tags=["health"])
def database_health_check(
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, str]:
    """Check PostgreSQL connectivity without returning connection details."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        ) from None
    return {"status": "ok", "database": "connected"}
