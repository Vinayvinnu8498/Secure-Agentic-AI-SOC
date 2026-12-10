"""Read-only P5.7 checks using an existing Microsoft evidence grant."""
import secret_store

secret_store.load_into_environment()  # OS credential store; set variables win


import argparse
import asyncio
from datetime import datetime, timezone
from getpass import GetPassWarning, getpass
import json
import os
import re
import shutil
import subprocess
import sys
from uuid import UUID
import warnings

from adaptive_runtime import normalize_window
from auth import JWT_AUDIENCE, verify_soc_jwt
from correlation_identity import load_correlation_identity
from microsoft_auth import MicrosoftAuthenticationError, MicrosoftTokenProvider
from microsoft_connector_config import MicrosoftConnectorConfig, WORKSPACE_CAPABILITIES
from microsoft_connectors import ClockSkewError, ConnectorAuthorizationError, ConnectorError
from microsoft_runtime import build_microsoft_gateway


GRAPH = "https://graph.microsoft.com"
LOG_ANALYTICS = "https://api.loganalytics.io"
ARM = "https://management.azure.com"
REQUIRED_PERMISSIONS = {
    "entra_signins": "AuditLog.Read.All",
    "entra_role_changes": "AuditLog.Read.All",
    "defender_alerts": "SecurityAlert.Read.All",
    "defender_email_events": "ThreatHunting.Read.All",
    "defender_process_events": "ThreatHunting.Read.All",
    "defender_file_events": "ThreatHunting.Read.All",
    "defender_network_events": "ThreatHunting.Read.All",
    "sentinel_signins": "workspace SigninLogs query access",
    "sentinel_role_changes": "workspace AuditLogs query access",
}
WORKSPACE_RESOURCE_ID = re.compile(
    r"/subscriptions/(?P<subscription>[0-9a-f-]{36})"
    r"/resourcegroups/[a-z0-9_.-]{1,90}"
    r"/providers/microsoft\.operationalinsights/workspaces/[a-z0-9][a-z0-9-]{2,61}[a-z0-9]",
    flags=re.IGNORECASE | re.ASCII,
)
EXIT_CODES = {
    "configuration_checked": 0, "live_verified": 0, "live_incomplete": 1, "blocked": 2,
    "workspace_configuration_verified": 0, "workspace_configuration_incomplete": 1,
}


def _guid(value):
    if type(value) is not str:
        raise ValueError("Identifier required")
    identifier = UUID(value)
    if not identifier.int:
        raise ValueError("Invalid identifier")
    return str(identifier)


def _azure_target(subscription_id, workspace_resource_id):
    subscription = _guid(subscription_id) if subscription_id is not None else None
    if workspace_resource_id is None:
        return subscription, None
    match = WORKSPACE_RESOURCE_ID.fullmatch(workspace_resource_id)
    if match is None or subscription is None or _guid(match["subscription"]) != subscription:
        raise ValueError("Invalid workspace resource scope")
    group = workspace_resource_id.split("/")[4]
    if group.endswith("."):
        raise ValueError("Invalid workspace resource group")
    return subscription, workspace_resource_id


def _read_arm(path, subscription_id, projection):
    cli = shutil.which("az")
    if cli is None:
        raise RuntimeError("Azure CLI unavailable")
    # Azure CLI uses its operator session. Do not pass SOC credentials to the child.
    child_env = {key: value for key, value in os.environ.items() if not key.upper().startswith("SOC_")}
    response = subprocess.run(
        [cli, "rest", "--method", "get", "--url", f"{ARM}{path}", "--resource", f"{ARM}/",
         "--subscription", subscription_id, "--query", projection, "--output", "json", "--only-show-errors"],
        capture_output=True, timeout=45, env=child_env, check=True,
    )
    if len(response.stdout) > 16384:
        raise ValueError("Invalid Azure control-plane response")
    result = json.loads(response.stdout)
    if type(result) is not dict:
        raise ValueError("Invalid Azure control-plane response")
    return result


async def _probe_azure(result, config, subscription, workspace, *, sentinel_granted, workspace_readiness=False):
    if subscription is None:
        return
    path = f"/subscriptions/{subscription}"
    result["subscription"] = "unavailable"
    try:
        projection = "{id:id,tenantId:tenantId,state:state}"
        if workspace_readiness:
            projection = "{id:id,tenantId:tenantId,state:state,spendingLimit:subscriptionPolicies.spendingLimit}"
        metadata = await asyncio.to_thread(_read_arm, path + "?api-version=2022-12-01", subscription, projection)
        tenant = _guid(metadata.get("tenantId"))
        if metadata["id"].casefold() != path.casefold() or tenant != config.tenant_id:
            result["subscription"] = "scope_mismatch"
            return
        if metadata["state"] != "Enabled":
            return
    except Exception:
        return
    result["subscription"] = "verified"
    if workspace_readiness:
        result["spending_limit"] = "enabled" if metadata.get("spendingLimit") == "On" else "unverified"
    if workspace is None:
        return
    result["workspace"] = "unavailable"
    try:
        projection = "{id:id,customerId:properties.customerId,state:properties.provisioningState}"
        if workspace_readiness:
            projection = (
                "{id:id,customerId:properties.customerId,state:properties.provisioningState,"
                "dailyCap:properties.workspaceCapping.dailyQuotaGb,retention:properties.retentionInDays}"
            )
        metadata = await asyncio.to_thread(_read_arm, workspace + "?api-version=2023-09-01", subscription, projection)
        customer = _guid(metadata.get("customerId"))
        if metadata["id"].casefold() != workspace.casefold() or customer != config.workspace_id:
            result["workspace"] = "scope_mismatch"
            return
        if metadata["state"] != "Succeeded":
            return
    except Exception:
        return
    result["workspace"] = "verified"
    workspace_retention = None
    if workspace_readiness:
        cap = metadata.get("dailyCap")
        result["daily_ingestion_cap"] = "configured" if type(cap) in (int, float) and 0 < cap < float("inf") else "unverified"
        workspace_retention = metadata.get("retention")
    if not sentinel_granted:
        return
    sentinel = workspace + "/providers/Microsoft.SecurityInsights/onboardingStates/default"
    result["sentinel_onboarding"] = "unavailable"
    try:
        metadata = await asyncio.to_thread(
            _read_arm, sentinel + "?api-version=2025-09-01", subscription, "{id:id}",
        )
        result["sentinel_onboarding"] = (
            "verified" if metadata["id"].casefold() == sentinel.casefold() else "scope_mismatch"
        )
    except Exception:
        pass
    return workspace_retention


async def _audit_export_status(subscription, workspace):
    try:
        metadata = await asyncio.to_thread(
            _read_arm, "/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview", subscription,
            "{settings:value[].properties.{workspaceId:workspaceId,logs:logs[].{category:category,enabled:enabled}},"
            "nextLink:nextLink}",
        )
        settings = metadata.get("settings")
        if type(settings) is not list or metadata.get("nextLink") is not None:
            return "unavailable"
        enabled = False
        for setting in settings:
            if type(setting) is not dict:
                return "unavailable"
            destination = setting.get("workspaceId")
            if destination is None:
                continue
            if type(destination) is not str:
                return "unavailable"
            if destination.casefold() != workspace.casefold():
                continue
            logs = setting.get("logs")
            if type(logs) is not list:
                return "unavailable"
            for log in logs:
                if type(log) is not dict or type(log.get("category")) is not str or type(log.get("enabled")) is not bool:
                    return "unavailable"
                if log["category"] == "AuditLogs" and log["enabled"]:
                    enabled = True
        return "enabled" if enabled else "not_enabled"
    except Exception:
        return "unavailable"


async def _audit_table_status(subscription, workspace, workspace_retention, start, end):
    table_path = workspace + "/tables/AuditLogs"
    try:
        metadata = await asyncio.to_thread(
            _read_arm, table_path + "?api-version=2022-10-01", subscription,
            "{id:id,plan:properties.plan,retention:properties.retentionInDays}",
        )
        if metadata["id"].casefold() != table_path.casefold():
            return "scope_mismatch", "unverified"
        if metadata.get("plan") != "Analytics":
            return "analytics_unverified", "unverified"
        retention = metadata.get("retention")
        if type(retention) is int and retention == -1:
            retention = workspace_retention
        if type(retention) is not int or retention <= 0:
            return "analytics_verified", "unverified"
        now = datetime.now(timezone.utc)
        within = end <= now and (now - start).total_seconds() <= retention * 86400
        return "analytics_verified", "within_retention" if within else "outside_retention"
    except Exception:
        return "unavailable", "unverified"


async def _authenticate(provider, audience):
    try:
        # Authentication is reported separately from authorization to query.
        await provider(audience)
        return "authenticated"
    except MicrosoftAuthenticationError:
        return "unavailable"


async def _probe_capability(status, gateway, actor, case_id, capability, start, end):
    try:
        result = await gateway.retrieve(
            actor, case_id=case_id, capability=capability, start=start, end=end, limit=1,
        )
    except ConnectorAuthorizationError:
        status.update(connectivity="denied", effective_permission="denied")
        return
    except PermissionError:
        status.update(connectivity="denied", telemetry="rejected")
        return
    except ClockSkewError:
        # Named, so an operator fixes the host clock instead of chasing permissions.
        status.update(connectivity="clock_skew", telemetry="rejected")
        return
    except (ConnectorError, MicrosoftAuthenticationError):
        status.update(connectivity="unavailable", telemetry="rejected")
        return
    except Exception:
        status["telemetry"] = "rejected"
        return
    count, partial = result.get("record_count"), result.get("truncated")
    if type(count) is not int or not 0 <= count <= 1 or type(partial) is not bool:
        status["telemetry"] = "rejected"
        return
    status.update(
        connectivity="authenticated",
        effective_permission="verified_by_query",
        telemetry="verified" if count else "empty",
        record_count=count,
        partial=partial,
    )


async def run_preflight(
    case_id, start, end, reviewer_token, *, live=False, subscription_id=None, workspace_resource_id=None,
    workspace_readiness=False,
):
    """Return fixed labels and counts only. Provider payloads stay inside the gateway."""
    azure = {
        "subscription": "not_run" if subscription_id is not None else "not_configured",
        "workspace": "not_run" if workspace_resource_id is not None else "not_configured",
        "sentinel_onboarding": "not_run" if workspace_resource_id is not None else "not_configured",
    }
    if workspace_readiness:
        azure.update(spending_limit="not_run", daily_ingestion_cap="not_run",
                     audit_export="not_run", audit_table="not_run", sample_window="not_run")
    configuration = dict(tenant="not_checked", credentials="not_checked", correlation_key="not_checked",
                         reviewer="not_checked", case_grant="not_checked", azure_target="not_checked")
    connectivity = dict(graph="not_run", log_analytics="not_run", defender_hunting="not_run")
    capabilities = {
        operation: dict(configuration="blocked", connectivity="not_run", telemetry="not_run",
                        required_permission=permission, effective_permission="not_verified")
        for operation, permission in REQUIRED_PERMISSIONS.items()
    }
    output = dict(
        mode="workspace_readiness" if workspace_readiness else "live" if live else "configuration_only", status="blocked",
        configuration=configuration, azure=azure, connectivity=connectivity, capabilities=capabilities,
    )
    if live and workspace_readiness:
        return output
    try:
        config = MicrosoftConnectorConfig.from_environment()
        if config is None:
            configuration["tenant"] = "disabled"
            return output
        _guid(config.tenant_id)
        if config.workspace_id is not None:
            _guid(config.workspace_id)
    except (ValueError, TypeError):
        configuration["tenant"] = "invalid"
        return output
    configuration["tenant"] = "configured"
    try:
        provider = MicrosoftTokenProvider.from_environment(config)
        _guid(provider.client_id)
        configuration["credentials"] = "configured"
    except (ValueError, TypeError, KeyError):
        configuration["credentials"] = "invalid_or_missing"
        return output
    try:
        load_correlation_identity()
        configuration["correlation_key"] = "configured"
    except (RuntimeError, ValueError, KeyError):
        configuration["correlation_key"] = "invalid_or_missing"
        return output
    try:
        actor = verify_soc_jwt(reviewer_token, expected_audience=JWT_AUDIENCE)
        configuration["reviewer"] = "authenticated"
    except Exception:
        configuration["reviewer"] = "denied"
        return output
    try:
        start, end = normalize_window(start, end)
        gateway = build_microsoft_gateway(actor, case_id)
        grant = gateway.require_active_grant(actor, case_id)
        if grant.start > start or end > grant.end:
            raise PermissionError("Evidence outside the case grant")
    except Exception:
        configuration["case_grant"] = "denied"
        return output
    configuration["case_grant"] = "verified"
    try:
        subscription, workspace = _azure_target(subscription_id, workspace_resource_id)
        if workspace is not None and config.workspace_id is None:
            raise ValueError("Workspace must be configured in the grant")
    except (ValueError, TypeError):
        configuration["azure_target"] = "invalid"
        return output
    configuration["azure_target"] = "configured" if subscription is not None else "not_configured"
    authorized = config.capabilities & grant.capabilities
    for capability, status in capabilities.items():
        status["configuration"] = (
            "authorized" if capability in authorized else
            "not_granted" if capability in config.capabilities else "not_configured"
        )
    if workspace_readiness:
        if "sentinel_role_changes" not in authorized or workspace is None:
            return output
        workspace_retention = await _probe_azure(
            azure, config, subscription, workspace, sentinel_granted=True, workspace_readiness=True,
        )
        output["status"] = "workspace_configuration_incomplete"
        if azure["workspace"] != "verified" or azure["sentinel_onboarding"] == "scope_mismatch":
            return output
        export, (table, window) = await asyncio.gather(
            _audit_export_status(subscription, workspace),
            _audit_table_status(subscription, workspace, workspace_retention, start, end),
        )
        azure.update(audit_export=export, audit_table=table, sample_window=window)
        if (azure["spending_limit"] == "enabled" and azure["daily_ingestion_cap"] == "configured"
                and azure["sentinel_onboarding"] == "verified"
                and (export, table, window) == ("enabled", "analytics_verified", "within_retention")):
            output["status"] = "workspace_configuration_verified"
        return output
    if not live:
        output["status"] = "configuration_checked"
        return output

    workspace_operations = authorized & WORKSPACE_CAPABILITIES
    await _probe_azure(azure, config, subscription, workspace, sentinel_granted=bool(workspace_operations))
    graph_operations = authorized - WORKSPACE_CAPABILITIES
    if graph_operations:
        connectivity["graph"] = await _authenticate(provider, GRAPH)
        if connectivity["graph"] == "authenticated":
            for capability in sorted(graph_operations):
                await _probe_capability(capabilities[capability], gateway, actor, case_id, capability, start, end)
    if workspace_operations:
        if (
            azure["subscription"] != "verified"
            or azure["workspace"] != "verified"
            or azure["sentinel_onboarding"] == "scope_mismatch"
        ):
            for capability in workspace_operations:
                capabilities[capability]["configuration"] = "blocked"
        else:
            connectivity["log_analytics"] = await _authenticate(provider, LOG_ANALYTICS)
            if connectivity["log_analytics"] == "authenticated":
                for capability in sorted(workspace_operations):
                    await _probe_capability(capabilities[capability], gateway, actor, case_id, capability, start, end)
    hunting = [status for status in capabilities.values() if status["required_permission"] == "ThreatHunting.Read.All"]
    if any(status["effective_permission"] == "verified_by_query" for status in hunting):
        connectivity["defender_hunting"] = "verified_by_query"
    elif any(status["configuration"] == "authorized" for status in hunting):
        connectivity["defender_hunting"] = "not_verified"

    required = (REQUIRED_PERMISSIONS.keys() - {"defender_alerts", "sentinel_role_changes"}) | (
        authorized & {"sentinel_role_changes"}
    )
    all_samples = all(capabilities[name]["telemetry"] == "verified" for name in required)
    alerts = capabilities["defender_alerts"]
    alerts_ok = "defender_alerts" not in authorized or alerts["telemetry"] in {"verified", "empty"}
    output["status"] = (
        "live_verified" if all_samples and alerts_ok and all(value == "verified" for value in azure.values())
        else "live_incomplete"
    )
    return output


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # Argument values can contain accidentally pasted credentials.
        super().error("Invalid arguments. See --help.")


def main():
    parser = _ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--start", required=True, help="Inclusive ISO 8601 timestamp with timezone")
    parser.add_argument("--end", required=True, help="Exclusive ISO 8601 timestamp with timezone")
    parser.add_argument("--subscription-id")
    parser.add_argument("--workspace-resource-id")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--live", action="store_true", help="Perform bounded, authorized Microsoft requests")
    mode.add_argument("--workspace-readiness", action="store_true", help="Check approved AuditLogs ARM configuration only")
    args = parser.parse_args()
    try:
        start, end = datetime.fromisoformat(args.start), datetime.fromisoformat(args.end)
        if start.utcoffset() is None or end.utcoffset() is None:
            raise ValueError("Timezone required")
        start, end = start.astimezone(timezone.utc), end.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        parser.error("Invalid timestamps")
    token = os.environ.get("SOC_PREFLIGHT_REVIEWER_TOKEN")
    if not token and sys.stdin.isatty():
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                token = getpass("SOC case owner reviewer token: ")
        except (EOFError, GetPassWarning):
            token = None
    output = asyncio.run(run_preflight(
        args.case_id, start, end, token,
        live=args.live, subscription_id=args.subscription_id, workspace_resource_id=args.workspace_resource_id,
        workspace_readiness=args.workspace_readiness,
    ))
    print(json.dumps(output, indent=2, sort_keys=True))
    return EXIT_CODES[output["status"]]


if __name__ == "__main__":
    sys.exit(main())
