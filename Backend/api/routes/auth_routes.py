"""Authentication Routes"""

from fastapi import APIRouter, HTTPException, Depends, status, Request
from datetime import datetime, timedelta, timezone
from fastapi.security import OAuth2PasswordRequestForm

from ..models import User, UserRegisterRequest, Token, APIResponse
from ..database import db_manager
from ..auth import (
    authenticate_user, create_access_token, get_current_active_user,
    get_password_hash, ACCESS_TOKEN_EXPIRE_MINUTES
)
from loguru import logger
import os

DEFAULT_AUTH_VIEW_LIMIT = int(os.getenv("DEFAULT_USER_VIEW_LIMIT", "500"))

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=APIResponse)
async def register(user: UserRegisterRequest):
    """User registration"""
    try:
        email = user.email.strip().lower()
        view_limit = user.view_limit or DEFAULT_AUTH_VIEW_LIMIT
        if view_limit <= 0:
            view_limit = DEFAULT_AUTH_VIEW_LIMIT

        existing_user = await db_manager.get_user_by_username(email)
        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Account already exists"
            )
        
        existing_email = await db_manager.get_user_by_email(email)
        if existing_email:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Email already registered"
            )
        
        hashed_password = get_password_hash(user.password)
        user_data = {
            "username": email,
            "email": email,
            "full_name": user.full_name,
            "hashed_password": hashed_password,
            "is_active": True,
            "created_at": datetime.now(timezone.utc),
            "view_limit": view_limit
        }
        
        user_id = await db_manager.create_user(user_data)
        
        return APIResponse(
            success=True,
            message="User registered successfully",
            data={"user_id": str(user_id)}
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"User registration failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Error occurred during registration"
        )


@router.post("/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends(), request: Request = None):
    """User login"""
    identifier = form_data.username.strip().lower()
    user = await authenticate_user(identifier, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    
    await db_manager.update_user_login_time(user.username, datetime.now(timezone.utc))
    
    client_ip = request.client.host if request else None
    user_agent = request.headers.get("user-agent") if request else None
    await db_manager.record_login_history(user.username, client_ip, user_agent)
    
    return {"access_token": access_token, "token_type": "bearer"}


@router.post("/refresh", response_model=Token)
async def refresh_token(current_user: User = Depends(get_current_active_user)):
    """Refresh access token with sliding expiration"""
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": current_user.username}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}


@router.get("/me", response_model=User)
async def read_users_me(current_user: User = Depends(get_current_active_user)):
    """Get current user information"""
    return current_user
