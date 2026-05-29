"""Authentication Routes"""

from fastapi import APIRouter, HTTPException, Depends, status, Request
from datetime import datetime, timedelta, timezone
from fastapi.security import OAuth2PasswordRequestForm

from slowapi import Limiter
from slowapi.util import get_remote_address

from ..models import User, UserRegisterRequest, GoogleLoginRequest, Token, APIResponse
from ..database import db_manager
from ..auth import (
    authenticate_user, create_access_token, get_current_active_user,
    get_password_hash, ACCESS_TOKEN_EXPIRE_MINUTES
)
from loguru import logger
import os

limiter = Limiter(key_func=get_remote_address)

DEFAULT_AUTH_VIEW_LIMIT = int(os.getenv("DEFAULT_USER_VIEW_LIMIT", "500"))
DEFAULT_DETECTION_QUOTA = int(os.getenv("DEFAULT_DETECTION_QUOTA", "10"))
GOOGLE_CLIENT_ID = os.getenv(
    "GOOGLE_CLIENT_ID",
    "683837468831-a4io4bac387h893a56kivdmt45rjahvc.apps.googleusercontent.com"
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", response_model=APIResponse)
@limiter.limit("5/minute")
async def register(request: Request, user: UserRegisterRequest):
    """User registration"""
    try:
        email = user.email.strip().lower()
        # view_limit is NOT user-settable at registration (prevents self-granting
        # an inflated quota). Admins can adjust it later in the console.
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
            "view_limit": view_limit,
            "detection_quota": DEFAULT_DETECTION_QUOTA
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
@limiter.limit("10/minute")
async def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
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


@router.post("/google", response_model=Token)
@limiter.limit("10/minute")
async def google_login(request: Request, body: GoogleLoginRequest):
    """Login or register with Google"""
    try:
        from google.oauth2 import id_token
        from google.auth.transport import requests as google_requests

        idinfo = id_token.verify_oauth2_token(
            body.credential, google_requests.Request(), GOOGLE_CLIENT_ID
        )
    except ValueError as e:
        logger.warning(f"Google token verification failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Google credential"
        )

    google_id = idinfo["sub"]
    email = idinfo.get("email", "").lower()
    name = idinfo.get("name", "")
    picture = idinfo.get("picture", "")

    if not email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Google account has no email"
        )

    # 1. Look up by google_id (returning user with Google)
    user_data = await db_manager.get_user_by_google_id(google_id)

    if not user_data:
        # 2. Look up by email (existing local user → link Google)
        user_data = await db_manager.get_user_by_email(email)

        if user_data:
            await db_manager.link_google_to_user(email, google_id, picture)
            user_data["google_id"] = google_id
            user_data["auth_provider"] = "both"
            if picture:
                user_data["avatar_url"] = picture
            logger.info(f"Linked Google account to existing user: {email}")
        else:
            # 3. Brand new user → auto register
            new_user = {
                "username": email,
                "email": email,
                "full_name": name,
                "hashed_password": "",
                "is_active": True,
                "created_at": datetime.now(timezone.utc),
                "view_limit": DEFAULT_AUTH_VIEW_LIMIT,
                "detection_quota": DEFAULT_DETECTION_QUOTA,
                "role": "user",
                "auth_provider": "google",
                "google_id": google_id,
                "avatar_url": picture,
            }
            await db_manager.create_user(new_user)
            user_data = await db_manager.get_user_by_email(email)
            logger.info(f"Auto-registered Google user: {email}")

    # Issue our JWT
    username = user_data["username"]
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": username}, expires_delta=access_token_expires
    )

    await db_manager.update_user_login_time(username, datetime.now(timezone.utc))

    client_ip = request.client.host if request else None
    user_agent = request.headers.get("user-agent") if request else None
    await db_manager.record_login_history(username, client_ip, user_agent)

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
