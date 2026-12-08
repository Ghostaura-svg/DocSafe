"""API router exports."""

from app.routes.audit import router as audit_router
from app.routes.auth import router as auth_router
from app.routes.documents import router as documents_router

__all__ = ["audit_router", "auth_router", "documents_router"]
