// Package preset defines what brig runs for each agent: argv, environment,
// guest files, the history directory and, per way of signing in, the proxy
// route and the guest's placeholder credential.
//
// Every value comes from watching each agent run against a stand-in
// provider, and is PROVISIONAL until the owner's real login. Where that
// did not measure a detail, a comment says
// "PROVISIONAL (unmeasured)". No preset holds a real credential: a Route's
// Real and Source are left unset for the run to fill from AuthVariant.Key.
//
// Ways of signing in are AuthVariants, subscription first, then API key.
// The run picks one per provider by the stored login's kind (creds.Kind).
//
// Placeholders have the measured shape of the real credential, so the
// agent takes the auth path we expect, and each contains
// "brig-placeholder-<preset>", so it is recognisable and never valid.
package preset

import (
	"os"
	"time"

	"github.com/Mavergreen/brig/internal/creds"
	"github.com/Mavergreen/brig/internal/proxy"
)

// Mode says what a route does with the guest's credential.
type Mode int

const (
	// Swap: the guest holds a placeholder, the proxy sends the real value.
	Swap Mode = iota
	// Fallback: the guest keeps its own credential; the proxy only
	// forwards. No preset uses it yet.
	Fallback
)

// Providers a variant can serve; also its route's name.
const (
	ProviderAnthropic = "anthropic" // api.anthropic.com
	ProviderChatGPT   = "chatgpt"   // chatgpt.com, a ChatGPT subscription
	ProviderOpenAI    = "openai"    // api.openai.com, an API key
)

// Credential keys, the names under which creds stores each login. One key
// per account, so a refresh by one agent never breaks another.
const (
	KeyAnthropic = "anthropic" // a token or an API key: claude and pi
	KeyChatGPT   = "chatgpt"   // OAuth login: codex and pi (openai-codex)
	KeyOpenAI    = "openai"    // API key: codex and pi
)

// Where the guest reaches the proxy (measured: guestfwd 10.0.2.100:80).
const proxyURL = "http://10.0.2.100:80"

// Markers in File.Contents that the run substitutes, because the values
// are known only once the login is read. For a Kind oauth variant, the run
// builds the access JWT with proxy.PlaceholderJWT (adding the ChatGPT
// account's claims), puts it in Route.Placeholder and in place of
// AccessToken: the route and the file name the same value.
const (
	AccessToken = "@ACCESS_TOKEN@"
	IDToken     = "@ID_TOKEN@"
	AccountID   = "@ACCOUNT_ID@"
	LastRefresh = "@LAST_REFRESH@" // RFC 3339, set to now: codex refreshes after 8 days
	Workspace   = "@WORKSPACE@"    // the guest path of the workspace
)

// farFutureMS is pi's placeholder "expires" (milliseconds). pi writes back
// what it refreshes, and its refresh URL is hard-coded to auth.openai.com,
// which the proxy never serves: so the placeholder must never look expired,
// and pi must never be asked to refresh.
const farFutureMS = "4102444800000" // 2100-01-01

var farFuture = time.UnixMilli(4102444800000)

// File is a file written into the guest before launch.
type File struct {
	Path     string // absolute guest path
	Contents string
	Mode     os.FileMode
}

// AuthVariant is one way of signing in to one provider.
type AuthVariant struct {
	Provider string // ProviderAnthropic, ProviderChatGPT or ProviderOpenAI
	Kind     string // creds.KindToken, KindOAuth or KindAPIKey
	Key      string // the creds name holding the login
	Env      map[string]string
	// Files are written after the history mount is up and overwritten on
	// every run: those under Preset.GuestHome would otherwise carry a
	// previous run's refreshed placeholder or a stale account id.
	Files []File
	// Route's Real and Source are filled from the login.
	Route proxy.Route
	// Tokens answers the guest's own OAuth refresh with placeholders;
	// the run fills IDToken and AccessToken.
	Tokens []proxy.TokenRoute
}

// Preset is how to run one agent.
type Preset struct {
	Name string
	Argv []string
	// PromptsFlags are the members of Argv that turn the agent's own
	// permission prompts off (the VM is the sandbox).
	PromptsFlags []string
	Env          map[string]string // for every variant
	Files        []File            // for every variant, written as AuthVariant.Files are
	Mode         Mode
	// Auth is every way of signing in, subscription first. A provider may
	// have several variants (a token or an API key): the run takes the
	// one matching the stored login's creds.Kind.
	Auth  []AuthVariant
	Allow []string // CONNECT allowlist: empty for every agent
	// GuestHome is the history mount point in the guest.
	GuestHome string
	// Settings are host paths under ~ copied read-only at start.
	Settings []string
	// Config are the paths under GuestHome the agent loads as code or as
	// configuration that can run code or change what it trusts: hooks,
	// commands, skills, plugins, extensions, MCP servers. They are brig's:
	// reset at every start to what brig writes there (the Files under
	// GuestHome, or nothing) and read-only to the guest, so nothing a
	// session plants in them outlives it. A trailing "/" is a directory,
	// made empty.
	Config []string
	// Scratch are paths under GuestHome the agent writes itself and runs
	// later (shell snapshots it sources): emptied at every start, and
	// writable.
	Scratch []string
}

// Variant returns the variant for provider and kind.
func (p Preset) Variant(provider, kind string) (AuthVariant, bool) {
	for _, a := range p.Auth {
		if a.Provider == provider && a.Kind == kind {
			return a, true
		}
	}
	return AuthVariant{}, false
}

func route(provider, upstream, header, placeholder string, paths []proxy.Path) proxy.Route {
	return proxy.Route{Prefix: "/" + provider + "/", Upstream: upstream, Header: header, Placeholder: placeholder, Paths: paths}
}

// jwt is the preset's stand-in for a ChatGPT access token: JWT-shaped, far
// from expiry, and naming the placeholder. The run rebuilds it with the
// account's claims (measured: codex and pi read chatgpt_account_id).
func jwt(name string) string {
	return proxy.PlaceholderJWT(map[string]any{"brig_placeholder": "brig-placeholder-" + name}, farFuture)
}

// Get returns a fresh copy of the named preset: "claude", "codex" or
// "pi", for a guest user whose home is home (the user takes the host
// user's name, so no guest path is fixed).
func Get(name, home string) (Preset, bool) {
	switch name {
	case "claude":
		return claude(home), true
	case "codex":
		return codex(home), true
	case "pi":
		return pi(home), true
	}
	return Preset{}, false
}

// Run is the "run" preset: any command, no network, no history.
func Run(argv []string) Preset {
	return Preset{Name: "run", Argv: append([]string(nil), argv...), Env: map[string]string{}, Mode: Swap}
}

// claudeJSON seeds ~/.claude.json. Only hasCompletedOnboarding was measured
// (plus a trusted project). PROVISIONAL (unmeasured): the other keys stop
// the trust dialog, the bypass-permissions acceptance and, for an API key,
// the "use this key?" question (which wants the key's last 20 characters).
func claudeJSON(home, approvedKey string) File {
	extra := ""
	if approvedKey != "" {
		extra = ",\"customApiKeyResponses\":{\"approved\":[\"" + approvedKey[len(approvedKey)-20:] + "\"],\"rejected\":[]}"
	}
	return File{Path: home + "/.claude.json", Mode: 0o600, Contents: "{\"hasCompletedOnboarding\":true,\"bypassPermissionsModeAccepted\":true," +
		"\"projects\":{\"" + Workspace + "\":{\"hasTrustDialogAccepted\":true}}" + extra + "}\n"}
}

// claudeConfig is what Claude Code loads from ~/.claude as code or as
// configuration, taken from its 2.1.332 binary: the paths its own sandbox
// denies writes to under the config home, and every other path it joins
// there to read settings, hooks, plugins or prompts it acts on, and the
// files its own protected list names: the legacy global config
// .config.json, which it prefers over ~/.claude.json when both are
// non-empty (its mcpServers start at launch), the .claude*.json global
// configs it reads there under CLAUDE_CONFIG_DIR, and the
// .credentials.json and .device-keys.json logins, which no guest should
// leave for a later session. Claude Code writes some of them itself
// (installing a plugin, a theme): in a session that fails, and the
// session goes on.
var claudeConfig = []string{
	".config.json", ".claude.json", ".claude-staging-oauth.json", ".claude-local-oauth.json", ".claude-custom-oauth.json",
	".credentials.json", ".device-keys.json",
	"settings.json", "settings.local.json", "keybindings.json",
	"remote-settings.json", "remote-settings.json.signature.json", "remote-settings.json.signature-iat.json",
	"policy-limits.json", "policy-limits.json.signature.json", "policy-limits.json.signature-iat.json",
	"scheduled_tasks.json", "launch.json", "daemon.json", "loop.md",
	"hooks/", "commands/", "agents/", "skills/", "plugins/", "cowork_plugins/", "mods/",
	"output-styles/", "workflows/", "routines/", "rules/", "themes/",
	"state/", "seed-admin/", "local/", "chrome/", "ccr/",
}

func claude(home string) Preset {
	const (
		tok = "sk-ant-oat01-brig-placeholder-claude"
		key = "sk-ant-api03-brig-placeholder-claude"
	)
	base := proxyURL + "/anthropic"
	return Preset{
		Name:         "claude",
		Argv:         []string{"claude", "--dangerously-skip-permissions"},
		PromptsFlags: []string{"--dangerously-skip-permissions"},
		Env:          map[string]string{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"},
		Auth: []AuthVariant{
			{
				Provider: ProviderAnthropic, Kind: creds.KindToken, Key: KeyAnthropic,
				Env:   map[string]string{"ANTHROPIC_BASE_URL": base, "CLAUDE_CODE_OAUTH_TOKEN": tok},
				Files: []File{claudeJSON(home, "")},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "Authorization", tok, proxy.AnthropicPaths()),
			},
			{
				// Measured: ANTHROPIC_API_KEY sending X-Api-Key to the base
				// URL. PROVISIONAL (unmeasured): that the same paths suffice
				// with a key.
				Provider: ProviderAnthropic, Kind: creds.KindAPIKey, Key: KeyAnthropic,
				Env:   map[string]string{"ANTHROPIC_BASE_URL": base, "ANTHROPIC_API_KEY": key},
				Files: []File{claudeJSON(home, key)},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "x-api-key", key, proxy.AnthropicPaths()),
			},
		},
		GuestHome: home + "/.claude",
		Settings:  []string{".claude/CLAUDE.md"},
		Config:    claudeConfig,
		Scratch:   []string{"shell-snapshots/", "session-env/", "backups/"},
	}
}

// codexConfig is what codex loads from ~/.codex as code or as
// configuration, taken from its 0.165 binary and its documentation:
// config.toml (MCP servers, notify, profiles), the legacy managed config,
// hooks, execpolicy rules, custom prompts, skills, plugins, agent roles,
// themes, the instructions file that overrides AGENTS.md, and .env, which
// codex loads into its own environment and so into every command it
// runs.
var codexConfig = []string{
	".env", "config.toml", "managed_config.toml", "requirements.toml", "hooks.json", "AGENTS.override.md",
	"hooks/", "rules/", "prompts/", "skills/", "plugins/", "agents/", "themes/",
}

func codex(home string) Preset {
	const (
		refresh = "/codex-auth/oauth/token"
		rt      = "brig-placeholder-codex-refresh"
		key     = "sk-brig-placeholder-codex"
	)
	return Preset{
		Name:         "codex",
		Argv:         []string{"codex", "--dangerously-bypass-approvals-and-sandbox"},
		PromptsFlags: []string{"--dangerously-bypass-approvals-and-sandbox"},
		Env:          map[string]string{},
		Auth: []AuthVariant{
			{
				Provider: ProviderChatGPT, Kind: creds.KindOAuth, Key: KeyChatGPT,
				Env: map[string]string{"CODEX_REFRESH_TOKEN_URL_OVERRIDE": proxyURL + refresh},
				Files: []File{
					// Both base URLs are needed: without chatgpt_base_url codex
					// stops at wham/accounts/check.
					{Path: home + "/.codex/config.toml", Mode: 0o600, Contents: "openai_base_url = \"" + proxyURL + "/chatgpt/backend-api/codex\"\n" +
						"chatgpt_base_url = \"" + proxyURL + "/chatgpt/backend-api/\"\n"},
					{Path: home + "/.codex/auth.json", Mode: 0o600, Contents: "{\"auth_mode\":\"chatgpt\",\"tokens\":{\"id_token\":\"" + IDToken +
						"\",\"access_token\":\"" + AccessToken + "\",\"refresh_token\":\"" + rt + "\",\"account_id\":\"" + AccountID +
						"\"},\"last_refresh\":\"" + LastRefresh + "\"}\n"},
				},
				Route:  route(ProviderChatGPT, "https://chatgpt.com", "Authorization", jwt("codex"), proxy.CodexChatGPTPaths()),
				Tokens: []proxy.TokenRoute{{Path: refresh, Placeholders: []string{rt}, RefreshToken: rt, ExpiresIn: 365 * 24 * time.Hour}},
			},
			{
				// Measured: CODEX_API_KEY with openai_base_url .../v1 (POST
				// /v1/responses, Bearer). OPENAI_API_KEY is the documented
				// variable; both are set. PROVISIONAL (unmeasured): that
				// OPENAI_API_KEY alone is read, and a real key's behaviour.
				Provider: ProviderOpenAI, Kind: creds.KindAPIKey, Key: KeyOpenAI,
				Env:   map[string]string{"OPENAI_API_KEY": key, "CODEX_API_KEY": key},
				Files: []File{{Path: home + "/.codex/config.toml", Mode: 0o600, Contents: "openai_base_url = \"" + proxyURL + "/openai/v1\"\n"}},
				Route: route(ProviderOpenAI, "https://api.openai.com", "Authorization", key, proxy.CodexAPIKeyPaths()),
			},
		},
		GuestHome: home + "/.codex",
		Settings:  []string{".codex/AGENTS.md"},
		Config:    codexConfig,
		Scratch:   []string{"shell_snapshots/", ".tmp/"},
	}
}

// piConfig is what pi loads from ~/.pi/agent as code or as
// configuration, taken from pi 1.6.1's sources (config.js,
// resource-loader.js, package-manager.js, resolve-config-value.js):
// settings, models and auth.json (a value starting "!" runs a command),
// MCP servers, keybindings, the system prompt files,
// global context files, and the extensions, skills, prompts, themes,
// tools and installed packages (npm, git) it loads. bin holds the fd and
// rg links brig makes.
//
// trust.json is not on the list: it holds the user's trust in this
// folder's own .pi resources, which the guest can already write, and pi
// 1.6.1 crashes when choosing "Trust" can't save it.
var piConfig = []string{
	"settings.json", "models.json", "auth.json", "mcp.json", "keybindings.json",
	"SYSTEM.md", "APPEND_SYSTEM.md", "AGENTS.override.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD",
	"extensions/", "skills/", "prompts/", "themes/", "tools/", "bin/", "npm/", "git/",
}

// pi runs the provider the stored login names: Anthropic (a Claude
// subscription token or an API key), ChatGPT, or an OpenAI API key.
//
// A Claude subscription used through pi is a third-party harness, so
// Anthropic bills it as extra usage, per token, not against the Claude
// plan limits (pi itself warns of this). The run prints that to the owner.
func pi(home string) Preset {
	const (
		tok = "sk-ant-oat01-brig-placeholder-pi"
		key = "sk-ant-api03-brig-placeholder-pi"
		oai = "sk-brig-placeholder-pi"
	)
	return Preset{
		Name:         "pi",
		Argv:         []string{"pi"},
		PromptsFlags: nil, // pi has no permission prompts
		Env:          map[string]string{"PI_OFFLINE": "1", "PI_TELEMETRY": "0"},
		Files: []File{
			// PROVISIONAL (unmeasured): the openai provider's baseUrl, and
			// that pi appends /responses to it.
			{Path: home + "/.pi/agent/models.json", Mode: 0o600, Contents: "{\"providers\":{\"anthropic\":{\"baseUrl\":\"" + proxyURL + "/anthropic\"}," +
				"\"openai-codex\":{\"baseUrl\":\"" + proxyURL + "/chatgpt/backend-api\"}," +
				"\"openai\":{\"baseUrl\":\"" + proxyURL + "/openai/v1\"}}}\n"},
		},
		Auth: []AuthVariant{
			{
				Provider: ProviderAnthropic, Kind: creds.KindToken, Key: KeyAnthropic,
				Env:   map[string]string{"ANTHROPIC_OAUTH_TOKEN": tok},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "Authorization", tok, proxy.AnthropicPaths()),
			},
			{
				// PROVISIONAL (unmeasured): pi's Anthropic API-key header
				// (x-api-key assumed) and paths.
				Provider: ProviderAnthropic, Kind: creds.KindAPIKey, Key: KeyAnthropic,
				Env:   map[string]string{"ANTHROPIC_API_KEY": key},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "x-api-key", key, proxy.AnthropicPaths()),
			},
			{
				Provider: ProviderChatGPT, Kind: creds.KindOAuth, Key: KeyChatGPT,
				Files: []File{{Path: home + "/.pi/agent/auth.json", Mode: 0o600, Contents: "{\"openai-codex\":{\"type\":\"oauth\",\"access\":\"" + AccessToken +
					"\",\"refresh\":\"brig-placeholder-pi-refresh\",\"expires\":" + farFutureMS + ",\"accountId\":\"" + AccountID + "\"}}\n"}},
				Route: route(ProviderChatGPT, "https://chatgpt.com", "Authorization", jwt("pi"), proxy.PiChatGPTPaths()),
			},
			{
				// PROVISIONAL (unmeasured): pi's OpenAI API-key path
				// (/v1/responses assumed, as for codex).
				Provider: ProviderOpenAI, Kind: creds.KindAPIKey, Key: KeyOpenAI,
				Env:   map[string]string{"OPENAI_API_KEY": oai},
				Route: route(ProviderOpenAI, "https://api.openai.com", "Authorization", oai, proxy.CodexAPIKeyPaths()),
			},
		},
		GuestHome: home + "/.pi/agent",
		Settings:  []string{".pi/agent/AGENTS.md"},
		Config:    piConfig,
	}
}
