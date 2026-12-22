"""The FastAPI dependencies of fastgate."""

from fastapi import HTTPException, Request

from fastgate._session import load_user
from fastgate.user import User


async def current_user(request: Request) -> User:
    """Return the signed-in user. Use this as a FastAPI dependency.

    Example:
        ```python
        @app.get("/me")
        async def me(user: Annotated[User, Depends(current_user)]) -> User:
            return user
        ```

    Raises:
        HTTPException: With the status 401 if nobody is signed in.
    """
    user = await load_user(request)
    if user is None:
        raise HTTPException(status_code=401, detail="Not signed in")
    return user
