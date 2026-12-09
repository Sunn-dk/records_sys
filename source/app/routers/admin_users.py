"""Administrator user-account, role-assignment (SSD), and temporary grant endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.db import SessionRecord
from app.dependencies import (
    get_admin_role_service,
    get_auth_service,
    require_permission,
    verify_authenticated_csrf,
)
from app.security.authz import authorize
from app.services.academic_service import AdminRoleService
from app.services.auth_service import AuthService

router = APIRouter(prefix="/api/admin/users", tags=["admin-users"])


class CreateUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=64)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=12, max_length=128)
    roles: list[str] = Field(min_length=1, max_length=2)


class AssignRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_code: str = Field(min_length=3, max_length=32)


class GrantDirectPermissionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permission_code: str = Field(min_length=3, max_length=64)
    reason: str = Field(min_length=5, max_length=255)
    duration_hours: int = Field(default=4, ge=1, le=24)


@router.get("")
@authorize("users:manage")
def list_users(
    _actor: SessionRecord = Depends(require_permission("users:manage")),
    role_service: AdminRoleService = Depends(get_admin_role_service),
) -> dict[str, object]:
    """List user account metadata and active roles (never password_hash)."""
    return {"items": role_service.list_users()}


@router.post("", status_code=201)
@authorize("users:manage")
def create_user(
    payload: CreateUserRequest,
    actor: SessionRecord = Depends(require_permission("users:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
) -> dict[str, object]:
    """Create a user account (System Administrator only)."""
    user_id = auth.admin_create_user(
        actor=actor,
        username=payload.username,
        email=payload.email,
        password=payload.password,
        role_codes=payload.roles,
    )
    return {"user_id": user_id, "username": payload.username.strip(), "roles": payload.roles}


@router.post("/{target_user_id}/disable")
@authorize("users:manage")
def disable_user(
    target_user_id: int,
    actor: SessionRecord = Depends(require_permission("users:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
) -> dict[str, object]:
    """Disable a user account and revoke all live sessions immediately."""
    auth.admin_set_user_active(actor=actor, target_user_id=target_user_id, is_active=False)
    return {"user_id": target_user_id, "is_active": False}


@router.post("/{target_user_id}/enable")
@authorize("users:manage")
def enable_user(
    target_user_id: int,
    actor: SessionRecord = Depends(require_permission("users:manage")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    auth: AuthService = Depends(get_auth_service),
) -> dict[str, object]:
    """Re-enable a disabled user account."""
    auth.admin_set_user_active(actor=actor, target_user_id=target_user_id, is_active=True)
    return {"user_id": target_user_id, "is_active": True}


@router.post("/{target_user_id}/roles")
@authorize("roles:assign")
def assign_role(
    target_user_id: int,
    payload: AssignRoleRequest,
    actor: SessionRecord = Depends(require_permission("roles:assign")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    role_service: AdminRoleService = Depends(get_admin_role_service),
) -> dict[str, object]:
    """Assign a role to another user after checking Static Separation of Duties."""
    status = role_service.assign_role(
        actor=actor, target_user_id=target_user_id, role_code=payload.role_code.strip()
    )
    return {"user_id": target_user_id, "role_code": payload.role_code.strip(), "status": status}


@router.delete("/{target_user_id}/roles/{role_code}")
@authorize("roles:assign")
def revoke_role(
    target_user_id: int,
    role_code: str,
    actor: SessionRecord = Depends(require_permission("roles:assign")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    role_service: AdminRoleService = Depends(get_admin_role_service),
) -> dict[str, object]:
    """Revoke an active role immediately (blocks self-revocation and last-admin revocation)."""
    role_service.revoke_role(actor=actor, target_user_id=target_user_id, role_code=role_code.strip())
    return {"user_id": target_user_id, "role_code": role_code.strip(), "status": "revoked"}


@router.post("/{target_user_id}/direct-permissions", status_code=201)
@authorize("roles:assign")
def grant_direct_permission(
    target_user_id: int,
    payload: GrantDirectPermissionRequest,
    actor: SessionRecord = Depends(require_permission("roles:assign")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    role_service: AdminRoleService = Depends(get_admin_role_service),
) -> dict[str, object]:
    """Grant a time-bound direct permission (e.g., temporary grades:read_all for Admin)."""
    grant_id, expires_at = role_service.grant_temporary_permission(
        actor=actor,
        target_user_id=target_user_id,
        permission_code=payload.permission_code.strip(),
        reason=payload.reason,
        duration_hours=payload.duration_hours,
    )
    return {
        "grant_id": grant_id,
        "user_id": target_user_id,
        "permission_code": payload.permission_code.strip(),
        "expires_at": expires_at.isoformat(),
    }


@router.delete("/{target_user_id}/direct-permissions/{grant_id}")
@authorize("roles:assign")
def revoke_direct_permission(
    target_user_id: int,
    grant_id: int,
    actor: SessionRecord = Depends(require_permission("roles:assign")),
    _csrf: SessionRecord = Depends(verify_authenticated_csrf),
    role_service: AdminRoleService = Depends(get_admin_role_service),
) -> dict[str, object]:
    """Immediately revoke a time-bound direct permission grant."""
    role_service.revoke_temporary_permission(actor=actor, target_user_id=target_user_id, grant_id=grant_id)
    return {"grant_id": grant_id, "user_id": target_user_id, "status": "revoked"}
