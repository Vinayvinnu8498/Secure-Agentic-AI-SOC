
from datetime import datetime
from uuid import UUID
import json

import httpx

from microsoft_kql_templates import (
    DEFENDER_HUNTING_COLUMNS,
    DEFENDER_NATIVE_HUNTING_COLUMNS,
    KQL_CAPABILITIES,
    SENTINEL_SIGNIN_COLUMNS,
    bounded_query_window,
    render_kql_request,
)


class ConnectorError(RuntimeError):
    # Fixed audit category; never the provider's own error text.
    failure_class = "invalid_provider_response"


class ConnectorAuthorizationError(ConnectorError):
    failure_class = "provider_authorization_denied"


class ProviderRejectedError(ConnectorError):
    failure_class = "provider_rejected"


class ProviderThrottledError(ProviderRejectedError):
    failure_class = "provider_throttled"


class ProviderUnreachableError(ConnectorError):
    failure_class = "provider_unreachable"


class ClockSkewError(ConnectorError):
    """This host's clock disagrees with the evidence provider beyond tolerance."""
    failure_class = "provider_clock_skew"


def max_clock_skew_seconds():
    import os

    raw = os.environ.get("SOC_MAX_CLOCK_SKEW_SECONDS", "120")
    if not raw.isdigit() or not 5 <= int(raw) <= 900:
        raise ConnectorError("Invalid clock skew configuration")
    return int(raw)


def check_provider_clock(date_header, *, now=None):
    """Compare the provider's HTTP Date with this host. Missing headers are not judged."""
    from datetime import timezone
    from email.utils import parsedate_to_datetime

    if not date_header:
        return None
    try:
        provider = parsedate_to_datetime(date_header)
    except (TypeError, ValueError):
        return None
    if provider is None or provider.utcoffset() is None:
        return None
    local = datetime.now(timezone.utc) if now is None else now
    skew = (provider - local).total_seconds()
    if abs(skew) > max_clock_skew_seconds():
        # Evidence times would be judged against a wrong clock: refuse by name.
        raise ClockSkewError("Host clock skew exceeds tolerance")
    return skew


class MicrosoftEvidenceConnector:
    def __init__(self, token_provider, *, workspace_id=None, transport=None):
        self.token_provider = token_provider
        self.workspace_id = (
            str(UUID(workspace_id)) if workspace_id else None
        )
        self.transport = transport

    async def retrieve(self, capability, *, start, end, limit=100, tenant_id=None, native_process_links=False):
        if type(capability) is not str:
            raise PermissionError("Unsupported evidence capability")
        if (type(native_process_links) is not bool
                or (native_process_links and capability not in DEFENDER_NATIVE_HUNTING_COLUMNS)):
            raise PermissionError("Unsupported native process link query")
        if capability in KQL_CAPABILITIES:
            body = render_kql_request(
                capability, start=start, end=end, limit=limit, tenant_id=tenant_id,
                native_process_links=native_process_links,
            )
        else:
            start, end = bounded_query_window(start=start, end=end, limit=limit)
            body = None

        params = None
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

        elif capability in DEFENDER_HUNTING_COLUMNS:
            columns = DEFENDER_NATIVE_HUNTING_COLUMNS if native_process_links else DEFENDER_HUNTING_COLUMNS
            hunting_columns = columns[capability]
            audience = "https://graph.microsoft.com"
            url = audience + "/v1.0/security/runHuntingQuery"

        elif capability in {"sentinel_signins", "sentinel_role_changes"}:
            if not self.workspace_id:
                raise ConnectorError("Approved workspace required")

            audience = "https://api.loganalytics.io"
            url = (
                "https://api.loganalytics.azure.com/v1/workspaces/"
                + self.workspace_id + "/query"
            )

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
                    if response.status_code == 429:
                        raise ProviderThrottledError(
                            "Evidence provider throttled request"
                        )
                    if response.status_code != 200:
                        raise ProviderRejectedError(
                            "Evidence provider rejected request"
                        )

                    check_provider_clock(response.headers.get("date"))

                    content = bytearray()

                    async for chunk in response.aiter_bytes(
                        chunk_size=65536
                    ):
                        if len(content) + len(chunk) > 2_000_000:
                            raise ConnectorError(
                                "Evidence response exceeds size limit"
                            )

                        content.extend(chunk)

                    if hunting_columns is not None or capability == "sentinel_role_changes":
                        from microsoft_hunting import unique_json_object
                        payload = json.loads(content, object_pairs_hook=unique_json_object)
                    else:
                        payload = json.loads(content)

        except httpx.HTTPError:
            raise ProviderUnreachableError("Evidence retrieval failed") from None
        except ValueError:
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
        elif capability == "sentinel_role_changes":
            from sentinel_audit_evidence import parse_sentinel_audit_results

            try:
                records = parse_sentinel_audit_results(payload, limit)
            except ValueError:
                raise ConnectorError("Invalid Sentinel AuditLogs response") from None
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

            if (
                len(columns) != len(SENTINEL_SIGNIN_COLUMNS)
                or set(columns) != set(SENTINEL_SIGNIN_COLUMNS)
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
