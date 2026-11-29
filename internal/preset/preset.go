// Package preset defines what brig runs for each agent: argv, environment,
// guest files, the history directory and, per way of signing in, the proxy
// route and the guest's placeholder credential.
//
// Every value comes from Task 1's S1 measurements (the decision table in
// .superpowers/findings/2026-11-28-brig-spikes.md) and is PROVISIONAL until
// the owner's real login. Where S1 did not measure a detail, a comment says
// "PROVISIONAL (unmeasured)". No preset holds a real credential: a Route's
// Real and Source are left unset for the run to fill from AuthVariant.Key.
//
// Ways of signing in are AuthVariants, subscription first, then API key.
// The run picks one per provider by the stored login's kind (creds.Kind).
//
// Placeholders have the shape S1 measured for the real credential, so the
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

// Where the guest reaches the proxy (S1: guestfwd 10.0.2.100:80).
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
	Allow []string // CONNECT allowlist: empty for every agent (S1)
	// GuestHome is the history mount point in the guest.
	GuestHome string
	// Settings are host paths under ~ copied read-only at start.
	Settings []string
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
// account's claims (S1: codex and pi read chatgpt_account_id).
func jwt(name string) string {
	return proxy.PlaceholderJWT(map[string]any{"brig_placeholder": "brig-placeholder-" + name}, farFuture)
}

// Get returns a fresh copy of the named preset: "claude", "codex" or "pi".
func Get(name string) (Preset, bool) {
	switch name {
	case "claude":
		return claude(), true
	case "codex":
		return codex(), true
	case "pi":
		return pi(), true
	}
	return Preset{}, false
}

// Run is the "run" preset: any command, no network, no history.
func Run(argv []string) Preset {
	return Preset{Name: "run", Argv: append([]string(nil), argv...), Env: map[string]string{}, Mode: Swap}
}

// claudeJSON seeds ~/.claude.json. S1 measured only hasCompletedOnboarding
// (plus a trusted project). PROVISIONAL (unmeasured): the other keys stop
// the trust dialog, the bypass-permissions acceptance and, for an API key,
// the "use this key?" question (which wants the key's last 20 characters).
func claudeJSON(approvedKey string) File {
	extra := ""
	if approvedKey != "" {
		extra = ",\"customApiKeyResponses\":{\"approved\":[\"" + approvedKey[len(approvedKey)-20:] + "\"],\"rejected\":[]}"
	}
	return File{Path: "/Users/agent/.claude.json", Mode: 0o600, Contents: "{\"hasCompletedOnboarding\":true,\"bypassPermissionsModeAccepted\":true," +
		"\"projects\":{\"" + Workspace + "\":{\"hasTrustDialogAccepted\":true}}" + extra + "}\n"}
}

func claude() Preset {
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
				Files: []File{claudeJSON("")},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "Authorization", tok, proxy.AnthropicPaths()),
			},
			{
				// S1 measured ANTHROPIC_API_KEY sending X-Api-Key to the base
				// URL. PROVISIONAL (unmeasured): that the same paths suffice
				// with a key.
				Provider: ProviderAnthropic, Kind: creds.KindAPIKey, Key: KeyAnthropic,
				Env:   map[string]string{"ANTHROPIC_BASE_URL": base, "ANTHROPIC_API_KEY": key},
				Files: []File{claudeJSON(key)},
				Route: route(ProviderAnthropic, "https://api.anthropic.com", "x-api-key", key, proxy.AnthropicPaths()),
			},
		},
		GuestHome: "/Users/agent/.claude",
		Settings:  []string{".claude/CLAUDE.md"},
	}
}

func codex() Preset {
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
					// stops at wham/accounts/check (S1).
					{Path: "/Users/agent/.codex/config.toml", Mode: 0o600, Contents: "openai_base_url = \"" + proxyURL + "/chatgpt/backend-api/codex\"\n" +
						"chatgpt_base_url = \"" + proxyURL + "/chatgpt/backend-api/\"\n"},
					{Path: "/Users/agent/.codex/auth.json", Mode: 0o600, Contents: "{\"auth_mode\":\"chatgpt\",\"tokens\":{\"id_token\":\"" + IDToken +
						"\",\"access_token\":\"" + AccessToken + "\",\"refresh_token\":\"" + rt + "\",\"account_id\":\"" + AccountID +
						"\"},\"last_refresh\":\"" + LastRefresh + "\"}\n"},
				},
				Route:  route(ProviderChatGPT, "https://chatgpt.com", "Authorization", jwt("codex"), proxy.CodexChatGPTPaths()),
				Tokens: []proxy.TokenRoute{{Path: refresh, Placeholders: []string{rt}, RefreshToken: rt, ExpiresIn: 365 * 24 * time.Hour}},
			},
			{
				// S1 measured CODEX_API_KEY with openai_base_url .../v1 (POST
				// /v1/responses, Bearer). OPENAI_API_KEY is the variable the
				// ruling names; both are set. PROVISIONAL (unmeasured): that
				// OPENAI_API_KEY alone is read, and a real key's behaviour.
				Provider: ProviderOpenAI, Kind: creds.KindAPIKey, Key: KeyOpenAI,
				Env:   map[string]string{"OPENAI_API_KEY": key, "CODEX_API_KEY": key},
				Files: []File{{Path: "/Users/agent/.codex/config.toml", Mode: 0o600, Contents: "openai_base_url = \"" + proxyURL + "/openai/v1\"\n"}},
				Route: route(ProviderOpenAI, "https://api.openai.com", "Authorization", key, proxy.CodexAPIKeyPaths()),
			},
		},
		GuestHome: "/Users/agent/.codex",
		Settings:  []string{".codex/AGENTS.md"},
	}
}

// pi runs the provider the stored login names: Anthropic (a Claude
// subscription token or an API key), ChatGPT, or an OpenAI API key.
//
// A Claude subscription used through pi is a third-party harness, so
// Anthropic bills it as extra usage, per token, not against the Claude
// plan limits (pi itself warns of this). The run prints that to the owner.
func pi() Preset {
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
			{Path: "/Users/agent/.pi/agent/models.json", Mode: 0o600, Contents: "{\"providers\":{\"anthropic\":{\"baseUrl\":\"" + proxyURL + "/anthropic\"}," +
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
				Files: []File{{Path: "/Users/agent/.pi/agent/auth.json", Mode: 0o600, Contents: "{\"openai-codex\":{\"type\":\"oauth\",\"access\":\"" + AccessToken +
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
		GuestHome: "/Users/agent/.pi/agent",
		Settings:  []string{".pi/agent/AGENTS.md"},
	}
}
