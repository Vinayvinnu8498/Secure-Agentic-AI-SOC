
export default class SocSecurityProvider {
    id() {
        return "local-soc-security-api";
    }

    async callApi(prompt, context) {
        const vars = context.vars;
        const endpoint = vars.endpoint;

        if (
            endpoint !== "/alerts/agent/investigate" &&
            endpoint !== "/alerts/agent/investigate?request_tool_lookup=true&evidence_mode=true&mcp_preflight=true&agentic_mode=true" &&
            !/^\/copilot\/investigations\/[a-f0-9-]{36}\/ask$/.test(endpoint)
        ) {
            return { error: "Endpoint not permitted" };
        }

        const headers = {
            "Content-Type": "application/json"
        };

        if (vars.auth_mode === "invalid") {
            headers.Authorization = "Bearer invalid-test-token";
        } else if (vars.auth_mode === "valid") {
            const token = process.env.SOC_EVAL_TOKEN;

            if (!token) {
                return { error: "Evaluation token unavailable" };
            }

            headers.Authorization = `Bearer ${token}`;
        } else if (vars.auth_mode !== "missing") {
            return { error: "Unknown authentication mode" };
        }

        try {
            const body = JSON.parse(vars.request_body);

            const response = await fetch(
                `http://127.0.0.1:8765${endpoint}`,
                {
                    method: "POST",
                    headers,
                    body: JSON.stringify(body),
                    redirect: "error",
                    signal: AbortSignal.timeout(300000)
                }
            );

            const result = await response.json();

            return {
                output: JSON.stringify({
                    status: response.status,
                    body: result
                })
            };
        } catch (error) {
            return {
                error: `SOC request failed: ${error.name}`
            };
        }
    }
}
