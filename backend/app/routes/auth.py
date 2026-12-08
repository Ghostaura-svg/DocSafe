"""Authentication API routes: registration, login, logout, and current user profile."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.user import User
from app.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security.dependencies import get_current_user, get_token_payload
from app.services.audit_service import get_client_ip
from app.services.auth_service import authenticate_user, logout_user, register_user

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    payload: UserRegisterRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> User:
    return register_user(
        db,
        full_name=payload.full_name,
        email=payload.email,
        password=payload.password,
        ip_address=get_client_ip(request),
    )


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate user credentials and issue a JWT access token",
)
def login(
    payload: UserLoginRequest,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
) -> TokenResponse:
    user, access_token, expires_in = authenticate_user(
        db,
        email=payload.email,
        password=payload.password,
        ip_address=get_client_ip(request),
    )
    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the current JWT access token",
)
def logout(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    token_payload: Annotated[dict, Depends(get_token_payload)],
    db: Annotated[Session, Depends(get_db)],
) -> Response:
    logout_user(
        db,
        token_payload=token_payload,
        user=current_user,
        ip_address=get_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Return the authenticated user's profile",
)
def get_me(current_user: Annotated[User, Depends(get_current_user)]) -> User:
    return current_user
