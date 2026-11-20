
from fastapi import Depends, HTTPException, status

from auth import get_authenticated_reviewer
from review_service import ReviewerContext


AUTHORIZED_INVESTIGATOR_ROLES = frozenset({
    "security_analyst",
    "incident_manager"
})


def require_investigator(
    user: ReviewerContext = Depends(
        get_authenticated_reviewer
    )
) -> ReviewerContext:

    # Authentication is checked by the JWT dependency.
    # Authorization is checked here.

    if user.role not in AUTHORIZED_INVESTIGATOR_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions to investigate alerts"
        )

    return user
