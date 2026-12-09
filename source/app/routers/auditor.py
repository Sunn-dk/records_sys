"""Security Auditor strictly read-only endpoints (audit logs & RBAC config)."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query

from app.db import SessionRecord
from app.dependencies import get_auditor_service, require_permission
from app.security.authz import authorize
from app.services.academic_service import AuditorService

router = APIRouter(prefix="/api/audit", tags=["auditor"])


@router.get("/logs")
@authorize("audit_logs:read")
def read_audit_logs(
    page: int = Query(default=1, ge=1, le=10000),
    page_size: int = Query(default=20, ge=1, le=100),
    event_type: str | None = Query(default=None, max_length=48),
    result: str | None = Query(default=None, pattern=r"^(SUCCESS|DENIED|FAILURE)$"),
    acting_username: str | None = Query(default=None, max_length=64),
    from_ts: datetime | None = Query(default=None),
    to_ts: datetime | None = Query(default=None),
    _session: SessionRecord = Depends(require_permission("audit_logs:read")),
    service: AuditorService = Depends(get_auditor_service),
) -> dict[str, object]:
    """Read paginated, filtered security audit logs and verify hash-chain integrity."""
    return service.get_logs(
        page=page,
        page_size=page_size,
        event_type=event_type.strip() if event_type else None,
        result=result,
        acting_username=acting_username.strip() if acting_username else None,
        from_ts=from_ts,
        to_ts=to_ts,
    )


@router.get("/access-control-config")
@authorize("rbac_config:read")
def read_access_control_config(
    _session: SessionRecord = Depends(require_permission("rbac_config:read")),
    service: AuditorService = Depends(get_auditor_service),
) -> dict[str, object]:
    """Read roles, permissions, conflicts, and current role assignments (no hashes)."""
    return service.get_access_control_config()
