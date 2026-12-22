"""Permanent self-service account deletion."""
import logging
from contextlib import ExitStack

from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models import ActiveSession, Document, LoginAttempt, RevokedToken, User
from app.security.passwords import verify_password
from app.security.rate_limit import auth_rate_limiter
from app.security.session_state import account_key
from app.services.audit_service import record_audit_event
from app.services.document_service import discard_user_previews
from app.services.storage_service import (
    finalize_staged_delete, restore_staged_encrypted_file, stage_delete_encrypted_file,
)

logger = logging.getLogger(__name__)


def delete_account(db: Session, user: User, password: str, ip_address: str | None) -> None:
    uid = user.id
    auth_rate_limiter.record_hit(
        f"password-change:{uid}", limit=settings.login_account_rate_limit,
        window_seconds=settings.auth_rate_limit_window_seconds,
    )
    if not verify_password(user.password_hash, password):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    staged = []
    try:
        with ExitStack() as restore:
            db.execute(delete(LoginAttempt).where(LoginAttempt.account == account_key(user.email)))
            # Serialize against new uploads and reject a concurrent password change.
            locked = db.scalar(select(User.id).where(
                User.id == uid, User.password_hash == user.password_hash, User.is_active.is_(True)
            ).with_for_update())
            if locked is None:
                raise HTTPException(status_code=401, detail="Sign in again.")
            names = db.scalars(select(Document.stored_filename).where(
                Document.owner_id == uid, Document.encrypted_data.is_(None)
            ).with_for_update()).all()
            for name in names:
                path = stage_delete_encrypted_file(name)
                if path is not None:
                    restore.callback(restore_staged_encrypted_file, path, name)
                    staged.append(path)
            record_audit_event(
                db, event_type="ACCOUNT_DELETED", outcome="SUCCESS", user_id=uid,
                details="Account and vault removed", ip_address=ip_address, commit=False,
            )
            db.execute(delete(Document).where(Document.owner_id == uid))
            db.execute(delete(ActiveSession).where(ActiveSession.user_id == uid))
            db.execute(delete(RevokedToken).where(RevokedToken.user_id == uid))
            db.execute(delete(User).where(User.id == uid))
            db.commit()
            restore.pop_all()
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        logger.exception("Account deletion failed")
        raise HTTPException(status_code=500, detail="Unable to delete the account safely.") from exc

    discard_user_previews(uid)
    for path in staged:
        try:
            finalize_staged_delete(path)
        except OSError:
            # Database commit already removed the wrapped keys. Continue the other unlinks.
            logger.exception("Unable to remove staged ciphertext %s", path.name)
