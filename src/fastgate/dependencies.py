"""The FastAPI dependencies of fastgate."""

from fastapi import HTTPException
from starlette.requests import HTTPConnection

from fastgate._session import delete_ended_session, load_user
from fastgate.user import User


async def current_user(connection: HTTPConnection) -> User:
    """Return the signed-in user. Use this as a FastAPI dependency.

    If the session of the user ended, the 401 also deletes the session cookie.

    The dependency works in an HTTP route and in a WebSocket route. A
    WebSocket route checks the user one time, when the connection opens.

    Example:
        ```python
        @app.get("/me")
        async def me(user: Annotated[User, Depends(current_user)]) -> User:
            return user
        ```

    Raises:
        HTTPException: With the status 401 if nobody is signed in. A
            WebSocket connection then does not open.
    """
    user = await load_user(connection)
    if user is None:
        delete_ended_session(connection)
        raise HTTPException(status_code=401, detail="Not signed in")
    return user
