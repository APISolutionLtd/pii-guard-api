from fastapi import Header, HTTPException, status

from . import database


class AuthedClient:
    def __init__(self, row):
        self.id = row["id"]
        self.owner_email = row["owner_email"]
        self.plan = row["plan"]
        self.key_prefix = row["key_prefix"]


async def require_api_key(x_api_key: str = Header(None, alias="X-API-Key")) -> AuthedClient:
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header. Get a key at POST /v1/keys.",
        )

    row = database.lookup_key(x_api_key)
    if row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked API key.")

    client = AuthedClient(row)

    limit = database.PLAN_LIMITS.get(client.plan)
    if limit is not None:
        used = database.get_usage_today(client.id)
        if used >= limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Daily limit of {limit} calls reached for plan '{client.plan}'. Upgrade your plan to continue.",
            )

    return client
