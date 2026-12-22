from fastapi import APIRouter, Depends, HTTPException, status

from ..auth import create_access_token, get_current_user, hash_password, require_admin, verify_password
from ..config import get_settings
from ..database import get_db, parse_object_id, serialize_doc, utcnow
from ..schemas import UserLogin, UserRegister
from ..security import log_audit

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister):
    """Public registration ALWAYS creates a standard user (role='user'). Never grants admin."""
    db = get_db()
    settings = get_settings()
    reserved_admin_email = (settings.ADMIN_EMAIL or "").strip().lower()
    if reserved_admin_email and payload.email == reserved_admin_email:
        raise HTTPException(status_code=403, detail="This email address is reserved for the platform administrator.")

    existing = await db.users.find_one({"email": payload.email})
    if existing:
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    role = "user"
    doc = {
        "full_name": payload.full_name.strip(),
        "email": payload.email,
        "organization": (payload.organization or "").strip(),
        "role": role,
        "password_hash": hash_password(payload.password),
        "created_at": utcnow(),
    }
    res = await db.users.insert_one(doc)
    user_id = str(res.inserted_id)
    token = create_access_token(user_id, payload.email, role)

    await log_audit("auth.register", user_id=user_id, user_email=payload.email, details={"role": role})
    user_safe = serialize_doc(await db.users.find_one({"_id": res.inserted_id}, {"password_hash": 0}))
    return {"access_token": token, "token_type": "bearer", "user": user_safe}


@router.post("/login")
async def login(payload: UserLogin):
    """Standard user login (blocks admin accounts from using regular user login if preferred, or allows normal users)."""
    db = get_db()
    email = payload.email.strip().lower()
    user = await db.users.find_one({"email": email})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        await log_audit("auth.login_failed", user_email=email, status="failed")
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    if user.get("role") == "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator accounts must sign in using the dedicated Special Admin Login tab.",
        )

    user_id = str(user["_id"])
    token = create_access_token(user_id, email, user.get("role", "user"))
    await log_audit("auth.login", user_id=user_id, user_email=email, details={"role": user.get("role", "user")})
    user_safe = {k: v for k, v in user.items() if k != "password_hash"}
    return {"access_token": token, "token_type": "bearer", "user": serialize_doc(user_safe)}


@router.post("/admin-login")
async def admin_login(payload: UserLogin):
    """Dedicated Special Admin Login — permits ONLY the single platform administrator."""
    db = get_db()
    settings = get_settings()
    email = payload.email.strip().lower()
    configured_admin = (settings.ADMIN_EMAIL or "").strip().lower()

    if not configured_admin or not settings.ADMIN_PASSWORD:
        raise HTTPException(
            status_code=503,
            detail="Admin login is not configured yet. Set ADMIN_EMAIL and ADMIN_PASSWORD in .env and restart the backend.",
        )

    user = await db.users.find_one({"email": email, "role": "admin"})
    if not user or email != configured_admin or not verify_password(payload.password, user.get("password_hash", "")):
        await log_audit("auth.admin_login_failed", user_email=email, status="failed")
        raise HTTPException(status_code=401, detail="Invalid administrator credentials.")

    user_id = str(user["_id"])
    token = create_access_token(user_id, email, "admin")
    await log_audit("auth.admin_login", user_id=user_id, user_email=email)
    user_safe = {k: v for k, v in user.items() if k != "password_hash"}
    return {"access_token": token, "token_type": "bearer", "user": serialize_doc(user_safe)}


@router.get("/me")
async def me(current_user: dict = Depends(get_current_user)):
    return {"user": current_user}


@router.get("/admin/users")
async def list_users_admin(admin_user: dict = Depends(require_admin)):
    db = get_db()
    users = [serialize_doc(u) async for u in db.users.find({}, {"password_hash": 0}).sort("created_at", -1)]
    return {"total": len(users), "items": users}


@router.delete("/admin/users/{user_id}")
async def delete_user_admin(user_id: str, admin_user: dict = Depends(require_admin)):
    db = get_db()
    oid = parse_object_id(user_id)
    if not oid:
        raise HTTPException(status_code=400, detail="Invalid user ID.")
    target = await db.users.find_one({"_id": oid})
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    if target.get("role") == "admin":
        raise HTTPException(status_code=400, detail="The single administrator account cannot be deleted from here.")
    await db.users.delete_one({"_id": oid})
    await log_audit("admin.user_delete", user_id=admin_user["id"], user_email=admin_user["email"], target=target.get("email"))
    return {"deleted": True}

