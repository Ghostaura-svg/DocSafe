"""Protected document vault routes: upload, AES visualizer trace, list, download, and delete."""

from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.models.user import User
from app.schemas.document import DocumentListResponse, DocumentResponse
from app.security.dependencies import get_current_user
from app.services.audit_service import get_client_ip
from app.services.document_service import (
    commit_visualized_upload,
    delete_owned_document,
    download_owned_document,
    get_document_ciphertext_preview,
    get_owned_document,
    list_user_documents,
    prepare_visualized_upload,
    upload_and_visualize_document,
    upload_document,
)

router = APIRouter(prefix="/api/documents", tags=["documents"])


def _build_content_disposition(filename: str) -> str:
    ascii_fallback = (
        filename.encode("ascii", "ignore").decode("ascii").replace('"', "").strip()
        or "document"
    )
    encoded = quote(filename, safe="")
    return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded}'


async def _read_upload_with_size_guard(file: UploadFile) -> bytes:
    max_bytes = settings.max_upload_size_bytes
    content = await file.read(max_bytes + 1)
    if len(content) > max_bytes:
        max_mb = max_bytes // (1024 * 1024)
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds the maximum allowed size of {max_mb} MB.",
        )
    return content


@router.post(
    "",
    response_model=DocumentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt and store an uploaded document",
)
async def upload(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    file: UploadFile = File(...),
) -> DocumentResponse:
    content = await _read_upload_with_size_guard(file)
    document = upload_document(
        db,
        user=current_user,
        filename=file.filename,
        content_type=file.content_type,
        content=content,
        ip_address=get_client_ip(request),
    )
    return DocumentResponse.model_validate(document)


@router.post(
    "/prepare-visualize",
    summary="Stage an upload and return a GCM trace or an independent AES block lesson",
)
async def prepare_visualize(
    response: Response,
    current_user: Annotated[User, Depends(get_current_user)],
    file: UploadFile = File(...),
    block_demo: bool = False,
    gcm_demo: bool = False,
) -> dict[str, object]:
    content = await _read_upload_with_size_guard(file)
    response.headers["Cache-Control"] = "no-store"
    return prepare_visualized_upload(
        user=current_user,
        filename=file.filename,
        content_type=file.content_type,
        content=content,
        block_demo=block_demo,
        gcm_demo=gcm_demo,
    )


@router.post(
    "/commit-visualize/{preview_id}",
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt and save the complete staged file after completing AES animation",
)
def commit_visualize(
    preview_id: str,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, object]:
    document, preview = commit_visualized_upload(
        db,
        preview_id=preview_id,
        user=current_user,
        ip_address=get_client_ip(request),
    )
    return {
        "document": DocumentResponse.model_validate(document),
        "preview": preview,
    }


@router.post(
    "/encrypt-visualize",
    status_code=status.HTTP_201_CREATED,
    summary="Encrypt and store an uploaded document and return the AES-128-GCM Block 1 trace",
)
async def upload_and_visualize(
    response: Response,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    file: UploadFile = File(...),
) -> dict[str, object]:
    content = await _read_upload_with_size_guard(file)
    response.headers["Cache-Control"] = "no-store"
    document, trace = upload_and_visualize_document(
        db,
        user=current_user,
        filename=file.filename,
        content_type=file.content_type,
        content=content,
        ip_address=get_client_ip(request),
    )
    return {
        "document": DocumentResponse.model_validate(document),
        "trace": trace,
    }


@router.get(
    "",
    response_model=DocumentListResponse,
    summary="List encrypted documents owned by the authenticated user",
)
def list_documents(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> DocumentListResponse:
    docs = list_user_documents(db, user=current_user)
    items = [DocumentResponse.model_validate(doc) for doc in docs]
    return DocumentListResponse(items=items, total=len(items))


@router.get(
    "/policy",
    summary="Return active upload size and file-type policy",
)
def get_upload_policy(
    current_user: Annotated[User, Depends(get_current_user)],
) -> dict[str, object]:
    return {
        "max_upload_size_bytes": settings.max_upload_size_bytes,
        "allowed_extensions": list(settings.allowed_extensions),
    }


@router.get(
    "/{document_id}",
    response_model=DocumentResponse,
    summary="Get metadata for a single owned document",
)
def get_document_detail(
    document_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> DocumentResponse:
    document = get_owned_document(
        db,
        document_id=document_id,
        user=current_user,
        ip_address=get_client_ip(request),
        action_name="view metadata",
    )
    return DocumentResponse.model_validate(document)


@router.get(
    "/{document_id}/ciphertext-preview",
    summary="Return non-secret stored ciphertext prefix and GCM tag for verification",
)
def preview_ciphertext(
    document_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> dict[str, object]:
    return get_document_ciphertext_preview(
        db,
        document_id=document_id,
        user=current_user,
        ip_address=get_client_ip(request),
    )


@router.get(
    "/{document_id}/download",
    summary="Authorize, verify integrity, decrypt, and download an owned document",
)
def download_document(
    document_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    document, plaintext = download_owned_document(
        db,
        document_id=document_id,
        user=current_user,
        ip_address=get_client_ip(request),
    )
    headers = {
        "Content-Disposition": _build_content_disposition(document.original_filename),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    return Response(
        content=plaintext,
        media_type=document.content_type or "application/octet-stream",
        headers=headers,
    )


@router.delete(
    "/{document_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an owned document and its encrypted storage file",
)
def delete_document(
    document_id: int,
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    delete_owned_document(
        db,
        document_id=document_id,
        user=current_user,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
