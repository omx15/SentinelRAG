"""Identity and authentication routes."""

from fastapi import APIRouter, Depends

from app.security.auth import Principal, get_current_principal

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.get("/whoami")
def who_am_i(principal: Principal = Depends(get_current_principal)) -> dict:
    return {
        "subject": principal.subject,
        "tenant_id": principal.tenant_id,
        "roles": sorted(principal.roles),
    }
