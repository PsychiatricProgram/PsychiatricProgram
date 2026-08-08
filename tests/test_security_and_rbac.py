from fastapi import HTTPException

from backend.app.models import Role
from backend.app.rbac import require_permission
from backend.app.security import create_access_token, decode_access_token


def test_access_token_round_trip() -> None:
    token = create_access_token(subject="42", role=Role.ADMIN.value)
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert payload["role"] == Role.ADMIN.value


def test_rbac_allows_admin_invite_permission() -> None:
    require_permission(Role.ADMIN, "user:invite")


def test_rbac_denies_patient_booking_permission() -> None:
    try:
        require_permission(Role.PATIENT, "booking:create")
        raise AssertionError("Expected HTTPException")
    except HTTPException as exc:
        assert exc.status_code == 403
