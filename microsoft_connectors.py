
from datetime import datetime, timezone
from uuid import UUID
from urllib.parse import urlparse

import httpx


class ConnectorError(RuntimeError):
    pass


class MicrosoftEvidenceConnector:
    def __init__(self, token_provider, *, workspace_id=None, transport=None):
        self.token_provider = token_provider
        self.workspace_id = (
            str(UUID(workspace_id)) if workspace_id else None
        )
        self.transport = transport

    async def retrieve(self, capability, *, start, end, limit=100):
        if (
            start.utcoffset() is None
            or end.utcoffset() is None
            or start >= end
            or (end - start).total_seconds() > 86400
            or type(limit) is not int
            or not 1 <= limit <= 100
        ):
            raise ValueError("Invalid bounded evidence query")

        start = start.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        end = end.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        params = None
        body = None

        if capability == "entra_signins":
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/auditLogs/signIns"
            params = {
                "$filter": (
                    f"createdDateTime ge {start} "
                    f"and createdDateTime lt {end}"
                ),
                "$top": limit,
            }

        elif capability == "defender_alerts":
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/alerts_v2"
            params = {
                "$filter": (
                    f"createdDateTime ge {start} "
                    f"and createdDateTime lt {end}"
                ),
                "$top": limit,
            }

        elif capability == "sentinel_signins":
            if not self.workspace_id:
                raise ConnectorError("Approved workspace required")

            audience = "https://api.loganalytics.io"
            url = (
                "https://api.loganalytics.azure.com/v1/workspaces/"
                + self.workspace_id + "/query"
            )

            body = {
                "query": (
                    "SigninLogs "
                    "| project TimeGenerated, Id, UserPrincipalName, "
                    "IPAddress, ResultType "
                    f"| take {limit}"
                ),
                "timespan": f"{start}/{end}",
            }

        else:
            raise PermissionError("Unsupported evidence capability")

        token = await self.token_provider(audience)

        if not isinstance(token, str) or not token.strip():
            raise PermissionError("Connector credential unavailable")

        try:
            async with httpx.AsyncClient(
                transport=self.transport,
                timeout=30,
                follow_redirects=False,
            ) as client:
                response = await client.request(
                    "POST" if body is not None else "GET",
                    url,
                    params=params,
                    json=body,
                    headers={"Authorization": "Bearer " + token},
                )

                if response.status_code != 200:
                    raise ConnectorError(
                        f"Evidence request rejected: HTTP {response.status_code}"
                    )

                payload = response.json()

        except (httpx.HTTPError, ValueError):
            raise ConnectorError("Evidence retrieval failed") from None

        if not isinstance(payload, dict):
            raise ConnectorError("Invalid evidence response")

        if body is None:
            records = payload.get("value")
        else:
            tables = payload.get("tables")
            if not isinstance(tables, list) or len(tables) != 1:
                raise ConnectorError("Invalid Sentinel response")

            table = tables[0]
            columns = [column["name"] for column in table["columns"]]
            rows = table["rows"]

            if len(set(columns)) != len(columns):
                raise ConnectorError("Duplicate Sentinel columns")

            if any(len(row) != len(columns) for row in rows):
                raise ConnectorError("Invalid Sentinel row")

            records = [dict(zip(columns, row)) for row in rows]

        if (
            not isinstance(records, list)
            or len(records) > limit
            or any(not isinstance(record, dict) for record in records)
        ):
            raise ConnectorError("Invalid or excessive evidence records")

        return {
            "capability": capability,
            "records": records,
            "truncated": bool(payload.get("@odata.nextLink"))
                or len(records) == limit,
        }
