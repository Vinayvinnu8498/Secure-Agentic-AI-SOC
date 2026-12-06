
from datetime import datetime, timezone
from uuid import UUID
import json

import httpx


class ConnectorError(RuntimeError):
    pass


class ConnectorAuthorizationError(ConnectorError):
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
        hunting_columns = None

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

        elif capability == "entra_role_changes":
            # Only the two explicit directory role membership operations.
            # Graph documents ge/le on activityDateTime. The normalizer
            # separately enforces the half-open authorized interval.
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/auditLogs/directoryAudits"
            params = {
                "$filter": (
                    f"activityDateTime ge {start} and activityDateTime le {end} "
                    "and (activityDisplayName eq 'Add member to role' "
                    "or activityDisplayName eq 'Remove member from role')"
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

        elif capability == "defender_email_events":
            from email_evidence import HUNTING_COLUMNS
            hunting_columns = HUNTING_COLUMNS
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/runHuntingQuery"
            body = {
                "Query": (
                    "EmailEvents "
                    f"| where Timestamp >= datetime({start}) "
                    f"and Timestamp < datetime({end}) "
                    '| where ThreatTypes has "Phish" '
                    "| project Timestamp, NetworkMessageId, ReportId, "
                    "RecipientEmailAddress, DeliveryAction, ThreatTypes "
                    "| order by Timestamp desc, NetworkMessageId asc, ReportId asc, "
                    "RecipientEmailAddress asc "
                    f"| take {limit}"
                ),
                "Timespan": f"{start}/{end}",
            }

        elif capability == "defender_process_events":
            from process_evidence import HUNTING_COLUMNS
            hunting_columns = HUNTING_COLUMNS
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/runHuntingQuery"
            body = {
                "Query": (
                    "DeviceProcessEvents "
                    f"| where Timestamp >= datetime({start}) "
                    f"and Timestamp < datetime({end}) "
                    '| where ActionType == "ProcessCreated" '
                    "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, FileName "
                    "| order by Timestamp desc, DeviceId asc, ReportId asc "
                    f"| take {limit}"
                ),
                "Timespan": f"{start}/{end}",
            }

        elif capability == "defender_file_events":
            from file_evidence import FILE_ACTIONS, HUNTING_COLUMNS

            hunting_columns = HUNTING_COLUMNS
            action_filter = ", ".join(json.dumps(action) for action in FILE_ACTIONS)
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/runHuntingQuery"
            body = {
                "Query": (
                    "DeviceFileEvents "
                    f"| where Timestamp >= datetime({start}) "
                    f"and Timestamp < datetime({end}) "
                    f"| where ActionType in ({action_filter}) "
                    "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, "
                    "RequestProtocol, LabelPresence = iff(isnotempty(SensitivityLabel), "
                    '"present", "unreported"), '
                    "PathKey = iff(isnotempty(FolderPath) and isnotempty(FileName), "
                    'hash_sha256(tostring(pack_array(FolderPath, FileName))), "") '
                    "| order by Timestamp desc, DeviceId asc, ReportId asc "
                    f"| take {limit}"
                ),
                "Timespan": f"{start}/{end}",
            }

        elif capability == "defender_network_events":
            from network_evidence import HUNTING_COLUMNS, NETWORK_ACTIONS

            hunting_columns = HUNTING_COLUMNS
            action_filter = ", ".join(json.dumps(action) for action in NETWORK_ACTIONS)
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/runHuntingQuery"
            body = {
                "Query": (
                    "DeviceNetworkEvents "
                    f"| where Timestamp >= datetime({start}) "
                    f"and Timestamp < datetime({end}) "
                    f"| where ActionType in ({action_filter}) "
                    "| project Timestamp, DeviceId, ReportId = tostring(ReportId), ActionType, "
                    "RemoteIP, RemotePort = tostring(RemotePort), Protocol, "
                    "InitiatingProcessFileName, InitiatingProcessAccountUpn "
                    "| order by Timestamp desc, DeviceId asc, ReportId asc "
                    f"| take {limit}"
                ),
                "Timespan": f"{start}/{end}",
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
                    f"| where TimeGenerated >= datetime({start}) "
                    f"and TimeGenerated < datetime({end}) "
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
                trust_env=False,
            ) as client:
                async with client.stream(
                    "POST" if body is not None else "GET",
                    url,
                    params=params,
                    json=body,
                    headers={"Authorization": "Bearer " + token},
                ) as response:

                    if response.status_code in (401, 403):
                        raise ConnectorAuthorizationError(
                            "Evidence provider authorization denied"
                        )
                    if response.status_code != 200:
                        raise ConnectorError(
                            "Evidence provider rejected request"
                        )

                    content = bytearray()

                    async for chunk in response.aiter_bytes(
                        chunk_size=65536
                    ):
                        if len(content) + len(chunk) > 2_000_000:
                            raise ConnectorError(
                                "Evidence response exceeds size limit"
                            )

                        content.extend(chunk)

                    if hunting_columns is not None:
                        from microsoft_hunting import unique_json_object
                        payload = json.loads(content, object_pairs_hook=unique_json_object)
                    else:
                        payload = json.loads(content)

        except (httpx.HTTPError, ValueError):
            raise ConnectorError("Evidence retrieval failed") from None

        if (
            not isinstance(payload, dict)
            or "error" in payload
            or "partialError" in payload
        ):
            raise ConnectorError(
                "Invalid or incomplete evidence response"
            )

        next_link = payload.get("@odata.nextLink")

        if "@odata.nextLink" in payload and (
            type(next_link) is not str
            or not next_link.strip()
        ):
            raise ConnectorError("Invalid pagination metadata")

        if hunting_columns is not None:
            from microsoft_hunting import parse_hunting_results

            try:
                records = parse_hunting_results(payload, hunting_columns)
            except ValueError:
                raise ConnectorError("Invalid hunting response") from None
        elif body is None:
            records = payload.get("value")
        else:
            tables = payload.get("tables")
            if not isinstance(tables, list) or len(tables) != 1:
                raise ConnectorError("Invalid Sentinel response")

            table = tables[0]

            if not isinstance(table, dict):
                raise ConnectorError("Invalid Sentinel table")

            raw_columns = table.get("columns")
            rows = table.get("rows")

            if (
                not isinstance(raw_columns, list)
                or not isinstance(rows, list)
                or len(rows) > limit
                or any(
                    not isinstance(column, dict)
                    or type(column.get("name")) is not str
                    for column in raw_columns
                )
            ):
                raise ConnectorError("Invalid Sentinel schema")

            columns = [
                column["name"]
                for column in raw_columns
            ]

            expected_columns = {
                "TimeGenerated",
                "Id",
                "UserPrincipalName",
                "IPAddress",
                "ResultType",
            }

            if (
                len(columns) != len(expected_columns)
                or set(columns) != expected_columns
            ):
                raise ConnectorError("Unexpected Sentinel columns")

            if any(
                not isinstance(row, list)
                or len(row) != len(columns)
                for row in rows
            ):
                raise ConnectorError("Invalid Sentinel row")

            records = [
                dict(zip(columns, row))
                for row in rows
            ]

        if (
            not isinstance(records, list)
            or len(records) > limit
            or any(not isinstance(record, dict) for record in records)
        ):
            raise ConnectorError("Invalid or excessive evidence records")

        truncated = bool(payload.get("@odata.nextLink")) or len(records) == limit
        if capability == "entra_role_changes":
            # Discard only exact end-boundary records. Other malformed or
            # out-of-scope records still fail closed at normalization.
            boundary = datetime.fromisoformat(end.replace("Z", "+00:00"))
            def at_end(record):
                value = record.get("activityDateTime")
                if not isinstance(value, str):
                    return False
                try:
                    return datetime.fromisoformat(value.replace("Z", "+00:00")) == boundary
                except ValueError:
                    return False
            records = [record for record in records if not at_end(record)]
        return {
            "capability": capability,
            "records": records,
            "truncated": truncated,
        }
