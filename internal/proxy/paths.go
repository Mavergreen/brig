package proxy

// Route Paths for each agent's provider, measured by watching each agent
// (PROVISIONAL until a real login; a request missing here fails
// with 403 until it is added). Each call returns fresh slices. Paths are
// upstream paths, after the route's Prefix is removed; each carries only
// the methods measured on it. WebSocket upgrades (measured as GET attempts on
// the responses endpoints) are refused before any path check.

func post(p string) Path { return Path{Path: p, Methods: []string{"POST"}} }
func get(p string) Path  { return Path{Path: p, Methods: []string{"GET"}} }

// AnthropicPaths is api.anthropic.com for claude (CLAUDE_CODE_OAUTH_TOKEN
// with CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1) and for pi's anthropic
// provider. MEASURED: claude sent HEAD /api/hello and POST
// /v1/messages?beta=true; pi sent POST /v1/messages. Nothing else reached
// the base URL.
func AnthropicPaths() []Path {
	return []Path{post("/v1/messages"), {Path: "/api/hello", Methods: []string{"HEAD"}}}
}

// CodexChatGPTPaths is chatgpt.com for codex in ChatGPT mode
// (openai_base_url .../backend-api/codex, chatgpt_base_url .../backend-api/).
// MEASURED: GET /backend-api/codex/models, POST
// /backend-api/codex/analytics-events/events, GET
// /backend-api/wham/accounts/check (required: without it codex stops with
// "workspace routing discovery failed") and GET
// /backend-api/wham/settings/user. REASONED: POST
// /backend-api/codex/responses (the run stopped before it; pi's POST to
// the same path was measured). Left out on purpose though codex tried
// them: /backend-api/ps/plugins/*, /backend-api/plugins/featured and POST
// /backend-api/ps/mcp, none required, and ps/mcp reaches the user's
// ChatGPT connectors.
func CodexChatGPTPaths() []Path {
	return []Path{
		get("/backend-api/codex/models"),
		post("/backend-api/codex/responses"),
		post("/backend-api/codex/analytics-events/events"),
		get("/backend-api/wham/accounts/check"),
		get("/backend-api/wham/settings/user"),
	}
}

// CodexAPIKeyPaths is api.openai.com for codex with an API key. MEASURED:
// POST /v1/responses (after a refused WebSocket GET).
func CodexAPIKeyPaths() []Path {
	return []Path{post("/v1/responses")}
}

// PiChatGPTPaths is chatgpt.com for pi's openai-codex provider. MEASURED:
// POST /backend-api/codex/responses (after a refused WebSocket GET).
func PiChatGPTPaths() []Path {
	return []Path{post("/backend-api/codex/responses")}
}
