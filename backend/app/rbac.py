from fastapi import HTTPException, status

from .models import Role


ROLE_PERMISSIONS = {
    Role.ADMIN: {
        "booking:create",
        "intake:update",
        "note:create",
        "note:transition",
        "task:view",
        "audit:view",
        "user:invite",
        "appointment:complete",
    },
    Role.STAFF: {
        "booking:create",
        "intake:update",
        "task:view",
    },
    Role.PROVIDER: {
        "note:create",
        "note:transition",
        "task:view",
        "intake:update",
        "appointment:complete",
    },
    Role.PATIENT: {
        "intake:update",
    },
}


def require_permission(role: Role, permission: str) -> None:
    permissions = ROLE_PERMISSIONS.get(role, set())
    if permission not in permissions:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission denied for role={role} on {permission}",
        )
