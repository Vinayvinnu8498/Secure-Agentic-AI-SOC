
import os
from uuid import UUID

import httpx


ALLOWED_AUDIENCES = frozenset({
    "https://graph.microsoft.com",
    "https://api.loganalytics.io",
})


class MicrosoftAuthenticationError(RuntimeError):
    failure_class = "token_unavailable"


class MicrosoftTokenProvider:
    def __init__(self, *, tenant_id, client_id, client_secret,
                 transport=None):
        self.tenant_id = str(UUID(tenant_id))
        self.client_id = str(UUID(client_id))

        if not isinstance(client_secret, str) or not client_secret.strip():
            raise ValueError("Microsoft credential required")

        self._client_secret = client_secret
        self._transport = transport

    @classmethod
    def from_environment(cls, config):
        if config is None:
            raise PermissionError("Microsoft connectors disabled")

        return cls(
            tenant_id=config.tenant_id,
            client_id=os.environ["SOC_MICROSOFT_CLIENT_ID"],
            client_secret=os.environ["SOC_MICROSOFT_CLIENT_SECRET"],
        )

    async def __call__(self, audience):
        if audience not in ALLOWED_AUDIENCES:
            raise PermissionError("Unauthorized token audience")

        url = (
            "https://login.microsoftonline.com/"
            + self.tenant_id
            + "/oauth2/v2.0/token"
        )

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=30,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = await client.post(
                    url,
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self.client_id,
                        "client_secret": self._client_secret,
                        "scope": audience + "/.default",
                    },
                )

            if response.status_code != 200:
                raise MicrosoftAuthenticationError(
                    "Microsoft authentication denied"
                )

            payload = response.json()

            if not isinstance(payload, dict):
                raise MicrosoftAuthenticationError(
                    "Invalid Microsoft token response"
                )

            token = payload.get("access_token")

            if (
                not isinstance(token, str)
                or not token.strip()
                or str(payload.get("token_type", "")).lower() != "bearer"
            ):
                raise MicrosoftAuthenticationError(
                    "Invalid Microsoft access credential"
                )

            return token

        except (httpx.HTTPError, ValueError):
            raise MicrosoftAuthenticationError(
                "Microsoft authentication failed"
            ) from None
