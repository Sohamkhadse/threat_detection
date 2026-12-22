from datetime import timedelta
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import get_settings
from .database import get_db, parse_object_id, serialize_doc, utcnow

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def create_access_token(user_id: str, email: str, role: str = "analyst") -> str:
    settings = get_settings()
    expire = utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "iat": utcnow(),
        "exp": expire,
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
) -> dict:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    payload = decode_access_token(credentials.credentials)
    user_id = payload.get("sub")
    oid = parse_object_id(user_id or "")
    if not oid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user token.")

    db = get_db()
    user = await db.users.find_one({"_id": oid}, {"password_hash": 0})
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")
    return serialize_doc(user)


async def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    """Strictly restrict endpoint to the single platform administrator."""
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required.",
        )
    return current_user


async def ensure_single_admin() -> None:
    """
    Bootstrap the single admin account from ADMIN_EMAIL and ADMIN_PASSWORD env vars.
    Ensures ONLY ONE admin exists in MongoDB; demotes any unexpected extra admin records.
    """
    settings = get_settings()
    admin_email = (settings.ADMIN_EMAIL or "").strip().lower()
    admin_password = settings.ADMIN_PASSWORD or ""
    if not admin_email or not admin_password:
        return

    db = get_db()
    # Ensure no other account holds role='admin'
    await db.users.update_many(
        {"role": "admin", "email": {"$ne": admin_email}},
        {"$set": {"role": "user"}},
    )

    existing = await db.users.find_one({"email": admin_email})
    if existing:
        await db.users.update_one(
            {"_id": existing["_id"]},
            {"$set": {
                "role": "admin",
                "full_name": settings.ADMIN_FULL_NAME or existing.get("full_name") or "Platform Administrator",
                "password_hash": hash_password(admin_password),
                "updated_at": utcnow(),
            }},
        )
    else:
        await db.users.insert_one({
            "full_name": settings.ADMIN_FULL_NAME or "Platform Administrator",
            "email": admin_email,
            "organization": "AI Agent Hunter Admin",
            "role": "admin",
            "password_hash": hash_password(admin_password),
            "created_at": utcnow(),
        })

