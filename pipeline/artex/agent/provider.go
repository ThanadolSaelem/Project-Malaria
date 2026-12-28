// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) to the dual SQLite graph. See the ARTEX architecture design doc
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic-, OpenAI- or Ollama-format endpoint (the last being keyless).
// If no usable configuration is found — a key for the cloud formats, a base
// URL for keyless Ollama — FromEnv returns ok=false and the exploration engine
// stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/security/policy"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType independently controls the thinking "on/off" field (thinking.type):
	//   "" = don't send (default, compatible with models that don't support the field);
	//   "disabled" = explicitly off; "enabled" = on. Fully decoupled from
	//   ReasoningEffort — some endpoints have no thinking field and activate thinking
	//   via the effort parameter alone, so the two can be set independently.
	ThinkingType string
	// ReasoningEffort independently controls the thinking "effort" field:
	//   "" = don't send (default); "low"/"medium"/"high"/"xhigh"/"max" = the effort level.
	//   Mapped to top-level reasoning_effort for OpenAI, and to output_config.effort
	//   for Anthropic.
	ReasoningEffort string
	// Stream controls whether this profile uses the streaming (SSE) API. true (default)
	// = streaming; false = true non-streaming (send stream:false, get the full JSON in
	// one shot, via Provider.Complete). Non-streaming bypasses some gateways' broken
	// SSE implementations (empty frames, dropped thinking frames), at the cost of
	// losing live progress / live token counts during the run. Mapped to
	// agentcore.Options.NonStreaming = !Stream.
	Stream bool
	// MaxTokens is the per-reply output cap (tokens). 0 = don't send the field and let
	// the server default decide (historical behavior). Unlike ContextWindowK, which is
	// the model's total capacity used only locally to size compaction thresholds and
	// never sent in a request, this value is sent with every request. Mapped to
	// agentcore.Options.MaxTokens.
	MaxTokens int
	// MaxTokensField selects which request field carries MaxTokens, only effective for
	// format=openai:
	//   "" = max_tokens (default); "max_completion_tokens" = the newer field.
	// OpenAI reasoning models (o-series/GPT-5) accept only the latter and reject
	// max_tokens outright with unsupported_parameter, while most compatible gateways
	// accept only the former — so no auto-detection; the user picks per endpoint.
	MaxTokensField string
	// SessionHeaderKey, when non-empty, makes every LLM request carry a custom HTTP
	// header named by this value, with the [current session's session id] as its value
	// (chat session = conv-<id>, worker = exp<x>-worker-i<intent>, etc.; see
	// WorkerSessionID). Used by gateways that do prompt caching / sticky routing keyed
	// on a session-id header. Empty = don't send. The value is attached to the request
	// context via transcript.WithSessionID and read by the RoundTripper, so even a
	// shared provider emits different header values per session.
	SessionHeaderKey string
	// UserAgent, when non-empty, overrides the User-Agent header on every outbound
	// LLM request built from this config. Empty = don't set it, leaving the Go/Norma
	// default UA untouched (the historical behavior). Validated by ValidateUserAgent.
	UserAgent string
	// SkipSSLVerify disables TLS certificate verification (-k) on outbound HTTPS
	// LLM requests built from this config (for self-signed internal endpoints).
	// Scoped strictly to this client's cloned http.Transport.
	SkipSSLVerify bool
	// Retry holds the retry parameters resolved for this config (profile override →
	// global policy → built-in default, resolved server-side). See RetryConfig for
	// the per-layer semantics; zero values = fully inherit the built-in defaults.
	Retry RetryConfig
}

// RetryConfig holds the retry parameters that travel with one LLM config. The
// "attempts" of each layer share one semantics: 0 = use the built-in default count;
// negative = disable this layer's retries; >0 = use this value. The "interval" of
// each layer: 0 = keep the layer's original exponential backoff; >0 = use this
// fixed interval instead.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK connection retries (connection reset/
	// timeout/429/5xx, before the stream starts), mapped directly to
	// llm.Config.MaxRetries / RetryInterval. Default 3 attempts, exponential from
	// 0.5s (capped at 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK empty-response retries (completed but no
	// content block, openai format only), mapped to llm.Config.EmptyResponseRetries /
	// EmptyResponseInterval. Default 2 attempts, same exponential ladder.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: same-provider safe-window retries — a layer this
	// project adds on top of the SDK, replaying a broken/overloaded/in-stream 429 only
	// when no output has been delivered to the caller yet. Invisible to the SDK;
	// consumed by server/task_llm.go. Default 2 attempts, exponential from 0.5s
	// (capped at 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	defaultWindowK = 200  // unset → assume a 200K window (Claude default)
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// FormatOllama marks a LOCAL Ollama server profile. Ollama exposes an
// OpenAI-compatible Chat Completions endpoint (/v1), so on the wire it speaks
// llm.FormatOpenAI; the distinct sentinel matters everywhere a profile must be
// treated as usable WITHOUT an API key — Ollama runs keyless on localhost/LAN.
// See NeedsAPIKey and NewProvider (which maps it onto FormatOpenAI while
// forcing our base-URL/key defaults so an empty key never falls back to
// OpenAI's public endpoint).
const FormatOllama llm.Format = "ollama"

// DefaultOllamaBaseURL is the base of Ollama's OpenAI-compatible endpoint the
// provider appends /chat/completions to. Must never end up empty: with an
// empty BaseURL, the SDK would fall back to OpenAI's public endpoint.
const DefaultOllamaBaseURL = "http://127.0.0.1:11434/v1"

// ollamaPlaceholderKey is sent as the Bearer token when no key is configured.
// Ollama ignores authorization, but a concrete value keeps the SDK from
// falling back to OPENAI_API_KEY (which would silently ship a real cloud key
// to the local server) and keeps the header stable.
const ollamaPlaceholderKey = "ollama"

// normalizeOllamaBaseURL maps whatever the operator typed onto the /v1 root the
// OpenAI-compatible provider expects: it strips a pasted "/chat/completions"
// suffix, an empty value becomes the local default, and a missing "/v1" is
// appended so the natural "http://host:11434" also works. Shared by the saved
// profile path (ConfigFrom) and the environment path (FromEnv): both used to
// differ, and only the profile path normalized.
func normalizeOllamaBaseURL(raw string) string {
	b := strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(raw), "/chat/completions"), "/")
	if b == "" {
		return DefaultOllamaBaseURL
	}
	if !strings.HasSuffix(b, "/v1") {
		b += "/v1"
	}
	return b
}

// NeedsAPIKey reports whether this provider format requires an API key to be
// usable. Ollama (local server) is keyless; every cloud format needs one.
func (c Config) NeedsAPIKey() bool { return c.Format != FormatOllama }

// isCloudProxyModel reports whether a model alias routed through a local proxy
// (such as LiteLLM at http://litellm:4000/v1) actually targets an external cloud
// API (NVIDIA NIM, OpenRouter, OpenAI, Anthropic, Gemini, etc.) that rejects
// llama.cpp-specific fields like `id_slot`.
func isCloudProxyModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	switch m {
	case "nim", "nvidia", "openrouter", "openai", "anthropic", "gemini", "claude", "gpt", "deepseek-chat", "deepseek-reasoner":
		return true
	}
	for _, pref := range []string{
		"nim/", "nim-", "nvidia/", "nvidia-",
		"or-", "openrouter/",
		"openai/", "gpt-4", "gpt-5", "o1-", "o3-", "o4-",
		"anthropic/", "claude-",
		"gemini-", "gemini/", "google/",
		"groq/", "together/", "fireworks/", "mistral/", "cohere/", "bedrock/", "vertex_ai/", "azure/",
	} {
		if strings.HasPrefix(m, pref) {
			return true
		}
	}
	return false
}

func isLocalOrCompactEndpoint(c Config) bool {
	if c.Format == FormatOllama {
		return true
	}
	b := strings.ToLower(strings.TrimSpace(c.BaseURL))
	m := strings.ToLower(strings.TrimSpace(c.Model))
	// External cloud providers routed through LiteLLM (e.g. NVIDIA NIM, OpenRouter)
	// must NEVER be treated as local llama-server endpoints, or id_slot causes HTTP 400.
	if isCloudProxyModel(m) {
		return false
	}
	if u, err := url.Parse(b); err == nil {
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || host == "127.0.0.1" || host == "::1" || host == "host.docker.internal" {
			return true
		}
	}
	if strings.Contains(b, "litellm:4000") ||
		strings.Contains(b, ":8090") || strings.Contains(b, ":8091") || strings.Contains(b, ":8092") ||
		strings.Contains(b, ":8093") || strings.Contains(b, ":8094") || strings.Contains(b, ":8095") ||
		strings.Contains(b, ":8096") || strings.Contains(b, ":8097") || strings.Contains(b, ":8098") ||
		strings.Contains(b, ":8099") || strings.Contains(b, ":11434") {
		return true
	}
	if strings.Contains(m, "dark-frost") || strings.Contains(m, "cyber-frost") || strings.Contains(m, "inkling") ||
		strings.Contains(m, "bonsai") || strings.Contains(m, "qwen3-5") || strings.Contains(m, "qwen3.5") {
		return true
	}
	switch m {
	case "inkling", "inkling2", "inkling-2-mini", "cyber-model", "cyber-tiel", "cybermodel", "orchestrator", "exploit-specialist", "summarizer":
		return true
	}
	return false
}

// IsLocalEndpoint reports whether this config targets a local/compact inference
// endpoint. Slot pinning is deliberately disabled for ordinary cloud providers.
func (c Config) IsLocalEndpoint() bool { return isLocalOrCompactEndpoint(c) }

type llmSlotContextKey struct{}

// WithLLMSlot pins a request to a llama-server slot. The HTTP transport only
// applies it when configured for a local endpoint and Chat Completions.
func WithLLMSlot(ctx context.Context, slot int) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if slot < 0 {
		return ctx
	}
	return context.WithValue(ctx, llmSlotContextKey{}, slot)
}

func llmSlotFromContext(ctx context.Context) (int, bool) {
	if ctx == nil {
		return 0, false
	}
	slot, ok := ctx.Value(llmSlotContextKey{}).(int)
	return slot, ok && slot >= 0
}

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// 48K for local GGUF/LiteLLM profiles (PentAGI window-compaction discipline so
// compact/MoE models never drown in 35K+ raw tool output) or 200K cloud default;
// otherwise clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		if isLocalOrCompactEndpoint(c) {
			k = 48
		} else {
			k = defaultWindowK
		}
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
//
// Capping MaxOutputTokens prevents norma/compaction from reserving the full
// 20,000-token Claude-scale summary budget on smaller local windows (e.g. 42K
// on llama-server -c 131072 -np 3), which otherwise collapses autoThreshold to
// ~9K tokens and triggers multi-minute 50KB compaction summaries every turn.
func compactionConfig(windowTokens int, maxOutput ...int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	maxOut := 0
	if len(maxOutput) > 0 && maxOutput[0] > 0 {
		maxOut = maxOutput[0]
	}
	switch {
	case windowTokens <= 64000:
		if maxOut <= 0 || maxOut > 4096 {
			maxOut = 4096
		}
	case windowTokens <= 128000:
		if maxOut <= 0 || maxOut > 8192 {
			maxOut = 8192
		}
	default:
		if maxOut > 12000 {
			maxOut = 12000
		}
	}
	return &compaction.Config{
		ContextWindow:   windowTokens,
		MaxOutputTokens: maxOut,
		KeepRecent:      8,
	}
}

// FromEnv resolves the LLM provider config:
//
//	ARTEX_LLM_PROVIDER = anthropic|openai|openai-responses|ollama (default: inferred from keys)
//	ARTEX_LLM_MODEL    = model id        (default: per provider)
//	ARTEX_LLM_BASE_URL = endpoint        (optional; ollama defaults to localhost:11434/v1)
//	ARTEX_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials (unused for ollama)
func FromEnv() (Config, bool) {
	// Case- and space-insensitive: "Ollama" used to miss every case below and
	// fall through to anthropic, sending ANTHROPIC_API_KEY to the Ollama base URL.
	prov := strings.ToLower(strings.TrimSpace(policy.LookupNonEmpty("ARTEX_LLM_PROVIDER")))
	anthKey := policy.LookupNonEmpty("ANTHROPIC_API_KEY")
	oaiKey := policy.LookupNonEmpty("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("ARTEX_LLM_BASE_URL"),
		Model:   os.Getenv("ARTEX_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
		// Streaming by default; ARTEX_LLM_STREAM=false/0/off explicitly switches to
		// non-streaming.
		Stream: !isFalsy(os.Getenv("ARTEX_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "ollama":
		c.Format = FormatOllama
		// Deliberately NOT inheriting OPENAI_API_KEY: a local Ollama ignores the
		// bearer token, so the only thing the inheritance could do is ship a real
		// cloud key to the endpoint. A gateway that does require a key can still
		// be configured as a saved profile with an explicit one.
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	// Ollama runs without a key: only the cloud formats gate on one.
	if c.APIKey == "" && c.NeedsAPIKey() {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // streaming by default; the caller overrides per profile
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	case "ollama":
		c.Format = FormatOllama
		// Ollama's OpenAI-compatible endpoint lives at /v1 and the provider
		// appends "/chat/completions". Never leave it empty: an empty BaseURL
		// would let the SDK fall back to OpenAI's public endpoint with this
		// profile's request.
		c.BaseURL = normalizeOllamaBaseURL(c.BaseURL)
		if c.Model == "" {
			c.Model = "llama3.2"
		}
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name
// ("anthropic"/"openai"/"openai-responses"/"ollama").
func (c Config) Provider() string {
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	case FormatOllama:
		return "ollama"
	}
	return "anthropic"
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey, c.UserAgent, c.IsLocalEndpoint(), c.SkipSSLVerify)
	if err != nil {
		return nil, err
	}
	wireFormat := c.Format
	baseURL := c.BaseURL
	apiKey := c.APIKey
	// Ollama speaks OpenAI's Chat Completions on the wire. Bundle the keyless
	// defaults here so an Ollama config can never leak toward the SDK's env-
	// driven fallbacks: BaseURL to OpenAI's public endpoint, APIKey to
	// OPENAI_API_KEY. A local Ollama ignores the placeholder token; a gateway
	// that requires one carries a real key in the profile.
	if wireFormat == FormatOllama {
		wireFormat = llm.FormatOpenAI
		if strings.TrimSpace(baseURL) == "" {
			baseURL = DefaultOllamaBaseURL
		}
		if strings.TrimSpace(apiKey) == "" {
			apiKey = ollamaPlaceholderKey
		}
	}
	lc := llm.Config{
		Format:     wireFormat,
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Model:      c.Model,
		HTTPClient: client,
	}
	// The thinking on/off and effort fields are each passed through as-is (empty =
	// the field is not sent). The two are decoupled: send only thinking.type, only
	// effort, both, or neither.
	lc.ThinkingType = c.ThinkingType
	lc.ReasoningEffort = c.ReasoningEffort
	// Field-name selection for the output cap (empty = use max_tokens). The cap's
	// VALUE is not here: it travels per round with agentcore.Options.MaxTokens; the
	// provider only decides which key to put it under.
	lc.MaxTokensField = c.MaxTokensField
	// Retry params share the SDK's semantics (attempts: 0=default/negative=off;
	// interval: 0=exponential backoff/>0=fixed), passed through verbatim.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	prov, err := llm.NewProvider(lc)
	if err != nil {
		return nil, err
	}
	return wrapResilientStreamProvider(prov, c), nil
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"insufficient funds", "out of credit", "credit used up", "in arrears",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
	// userAgent, when non-empty, is set as the User-Agent header on every request.
	// Empty leaves the default UA untouched. See Config.UserAgent.
	userAgent string
	// localEndpoint gates id_slot injection; remote cloud APIs must never receive it.
	localEndpoint bool
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.URL != nil {
		isChatCompletion := strings.HasSuffix(strings.TrimRight(req.URL.Path, "/"), "/chat/completions")
		if body := requestBodySnapshot(req); body != "" {
			curBody := []byte(body)
			changedAny := false
			if isChatCompletion {
				if sanitized, changed := sanitizeOrphanToolMessages(curBody); changed {
					curBody = sanitized
					changedAny = true
				}
			}
			var rewritten []byte
			var changed bool
			if t.localEndpoint && isChatCompletion {
				if slot, ok := llmSlotFromContext(req.Context()); ok {
					rewritten, changed = injectIDSlot(curBody, slot)
				} else {
					rewritten, changed = stripIDSlot(curBody)
				}
			} else {
				rewritten, changed = stripIDSlot(curBody)
			}
			if changed {
				curBody = rewritten
				changedAny = true
			}
			if changedAny {
				req = cloneRequestWithBody(req, curBody)
			}
		}
	}
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	// Custom User-Agent: override only when configured, so an empty value keeps the
	// underlying transport's default UA exactly as before.
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	rawSnap := requestBodySnapshot(req)

	var fallbackBody []byte
	usedMultimodal := false
	if req.Method == http.MethodPost && strings.Contains(rawSnap, ImageMarkerPrefix) {
		urlPath := ""
		if req.URL != nil {
			urlPath = req.URL.Path
		}
		if wireBody, fbBody, logBody, changed := transformMultimodalRequest(urlPath, []byte(rawSnap)); changed {
			usedMultimodal = true
			fallbackBody = fbBody
			req = cloneRequestWithBody(req, wireBody)
			if len(logBody) > 0 {
				capt.SetRequest(string(logBody))
			} else {
				capt.SetRequest(rawSnap)
			}
		} else {
			capt.SetRequest(rawSnap)
		}
	} else {
		capt.SetRequest(rawSnap)
	}

	// Honor any pending Retry-After cooldown recorded by a prior 429 attempt on
	// this turn before opening a new connection (covers both norma's internal
	// doStream retries and resilientStreamProvider retries).
	if hint := streamRetryHintFrom(req.Context()); hint != nil {
		if wait := hint.pendingWait(time.Now()); wait > 0 {
			if !streamRetrySleepFunc(req.Context(), wait) {
				return nil, req.Context().Err()
			}
		}
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}

	// Automatic graceful fallback: if the backing model is text-only (no mmproj/vision)
	// and rejects native image_url/image content blocks with 400/422, retry once with
	// the clean text-only body so the agent can seamlessly fall back to vision_read_image.
	if usedMultimodal && len(fallbackBody) > 0 && (resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity) {
		errBody, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr == nil && isUnsupportedImageError(string(errBody)) {
			log.Printf("[multimodal] endpoint rejected native image input (HTTP %d); retrying with text-only fallback", resp.StatusCode)
			retryReq := cloneRequestWithBody(req, fallbackBody)
			capt.SetRequest(string(fallbackBody))
			resp, err = t.base.RoundTrip(retryReq)
			if err != nil || resp == nil {
				return resp, err
			}
		} else {
			resp.Body = io.NopCloser(bytes.NewReader(errBody))
			resp.ContentLength = int64(len(errBody))
		}
	}

	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 400/422/429 branches below read through this wrapper, so their bodies land in
	// the capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	// Guard SSE streams against silent TCP FIN / clean EOF truncation without
	// finish_reason or data: [DONE], converting it to io.ErrUnexpectedEOF so
	// resilientStreamProvider discards partial output and retries cleanly.
	if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		resp.Body = wrapSSETruncationCheck(resp.Body)
	}

	// Normalize llama-server / local gateway context-overflow 400 errors (e.g.
	// "exceed_context_size_error" / "exceeds the available context size") so
	// norma's compaction.IsOverflow(err) recognizes them and triggers Reactive()
	// auto-compaction + retry instead of failing the worker with model_error.
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnprocessableEntity {
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr == nil && isContextOverflowMessage(string(body)) {
			body = normalizeContextOverflowBody(body)
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		return resp, nil
	}

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
		return resp, nil
	}
	// Transient 429 (e.g., gateway `user_busy` while releasing an aborted -np
	// slot lease, or ordinary rate limiting): record Retry-After on the request
	// context so subsequent retry attempts wait cleanly before redialing.
	if hint := streamRetryHintFrom(req.Context()); hint != nil {
		now := time.Now()
		ra := parseRetryAfter(resp.Header.Get("Retry-After"), now)
		if ra == 0 && strings.Contains(strings.ToLower(string(body)), "user_busy") {
			ra = minSessionSlotReleaseWait
		}
		if ra > 0 {
			hint.recordRetryAfter(ra, now)
		}
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func injectIDSlot(body []byte, slot int) ([]byte, bool) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil || payload == nil {
		return nil, false
	}
	encoded, err := json.Marshal(slot)
	if err != nil {
		return nil, false
	}
	payload["id_slot"] = encoded
	out, err := json.Marshal(payload)
	return out, err == nil
}

// isContextOverflowMessage recognizes llama.cpp / llama-server and local gateway
// context-overflow error bodies that do not contain OpenAI's exact "context_length"
// or "too long" substrings expected by norma/compaction.IsOverflow.
func isContextOverflowMessage(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "exceed_context_size_error") ||
		strings.Contains(low, "exceeds the available context size") ||
		strings.Contains(low, "exceeds context") ||
		strings.Contains(low, "prompt exceeds") ||
		strings.Contains(low, "context window exceeded")
}

// normalizeContextOverflowBody appends the standard "context_length_exceeded"
// token into a JSON error payload (or raw text fallback) so norma's
// compaction.IsOverflow(err) always triggers Reactive() auto-compaction.
func normalizeContextOverflowBody(body []byte) []byte {
	low := strings.ToLower(string(body))
	if strings.Contains(low, "context_length") || strings.Contains(low, "maximum context") || strings.Contains(low, "too long") {
		return body
	}
	var root map[string]any
	if err := json.Unmarshal(body, &root); err == nil {
		if errObj, ok := root["error"].(map[string]any); ok {
			msg, _ := errObj["message"].(string)
			errObj["message"] = strings.TrimSpace(msg) + " (maximum context length exceeded: context_length_exceeded)"
			if out, merr := json.Marshal(root); merr == nil {
				return out
			}
		}
	}
	return append(append([]byte(nil), body...), []byte(" (maximum context length exceeded: context_length_exceeded)")...)
}

func stripIDSlot(body []byte) ([]byte, bool) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil || payload == nil {
		return nil, false
	}
	if _, exists := payload["id_slot"]; !exists {
		return nil, false
	}
	delete(payload, "id_slot")
	out, err := json.Marshal(payload)
	return out, err == nil
}

// sanitizeOrphanToolMessages ensures OpenAI Chat Completions message arrays
// never contain unpaired assistant tool_calls or orphaned role="tool" outputs
// (which can occur after mid-chain compaction or interrupted tool turns and
// otherwise trigger HTTP 400 from llama-server / OpenAI-compatible gateways).
func sanitizeOrphanToolMessages(body []byte) ([]byte, bool) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(body, &payload); err != nil || payload == nil {
		return nil, false
	}
	rawMsgs, ok := payload["messages"]
	if !ok || len(rawMsgs) == 0 {
		return nil, false
	}
	var msgs []json.RawMessage
	if err := json.Unmarshal(rawMsgs, &msgs); err != nil || len(msgs) == 0 {
		return nil, false
	}

	type msgHeader struct {
		Role       string            `json:"role"`
		ToolCallID string            `json:"tool_call_id"`
		ToolCalls  []json.RawMessage `json:"tool_calls"`
		Content    json.RawMessage   `json:"content"`
	}
	type toolCallIDOnly struct {
		ID string `json:"id"`
	}

	// Pass 1: collect all tool_call_ids that have a role="tool" response.
	headers := make([]msgHeader, len(msgs))
	responded := make(map[string]bool)
	for i, raw := range msgs {
		_ = json.Unmarshal(raw, &headers[i])
		if headers[i].Role == "tool" && headers[i].ToolCallID != "" {
			responded[headers[i].ToolCallID] = true
		}
	}

	// Pass 2: keep only matched assistant tool_calls and tool responses whose
	// matching assistant tool_call appeared earlier.
	emitted := make(map[string]bool)
	cleaned := make([]json.RawMessage, 0, len(msgs))
	changed := false

	isEmptyContent := func(raw json.RawMessage) bool {
		s := strings.TrimSpace(string(raw))
		return s == "" || s == "null" || s == `""`
	}

	for i, raw := range msgs {
		h := headers[i]
		switch h.Role {
		case "assistant":
			if len(h.ToolCalls) == 0 {
				cleaned = append(cleaned, raw)
				continue
			}
			keptCalls := make([]json.RawMessage, 0, len(h.ToolCalls))
			for _, tc := range h.ToolCalls {
				var meta toolCallIDOnly
				if json.Unmarshal(tc, &meta) == nil && meta.ID != "" && responded[meta.ID] {
					keptCalls = append(keptCalls, tc)
					emitted[meta.ID] = true
				}
			}
			if len(keptCalls) == len(h.ToolCalls) {
				cleaned = append(cleaned, raw)
				continue
			}
			changed = true
			if len(keptCalls) == 0 && isEmptyContent(h.Content) {
				// Entire assistant turn was dangling tool_calls; drop it.
				continue
			}
			var msgMap map[string]json.RawMessage
			if err := json.Unmarshal(raw, &msgMap); err != nil {
				cleaned = append(cleaned, raw)
				continue
			}
			if len(keptCalls) == 0 {
				delete(msgMap, "tool_calls")
			} else {
				enc, err := json.Marshal(keptCalls)
				if err == nil {
					msgMap["tool_calls"] = enc
				}
			}
			if encMsg, err := json.Marshal(msgMap); err == nil {
				cleaned = append(cleaned, encMsg)
			}
		case "tool":
			if h.ToolCallID == "" || !emitted[h.ToolCallID] {
				changed = true
				continue
			}
			cleaned = append(cleaned, raw)
		default:
			cleaned = append(cleaned, raw)
		}
	}

	if !changed {
		return nil, false
	}
	encMsgs, err := json.Marshal(cleaned)
	if err != nil {
		return nil, false
	}
	payload["messages"] = encMsgs
	out, err := json.Marshal(payload)
	return out, err == nil
}

func cloneRequestWithBody(req *http.Request, body []byte) *http.Request {
	cloned := req.Clone(req.Context())
	payload := append([]byte(nil), body...)
	cloned.Body = io.NopCloser(bytes.NewReader(payload))
	cloned.ContentLength = int64(len(payload))
	cloned.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	}
	return cloned
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey, userAgent string, opts ...bool) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Fresh TCP connection per LLM request (DisableKeepAlives: true) prevents
	// multi-turn loops from reusing an aging Wi-Fi/NAT socket that a middlebox
	// or gateway with Connection: close silently dropped. Aggressive 15s TCP
	// keepalive probes keep the active socket alive during long silent prefill
	// windows (20–90s+), and ResponseHeaderTimeout: 0 ensures prefill never
	// times out waiting for the first byte.
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 15 * time.Second,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    6,
		},
	}
	transport.DialContext = dialer.DialContext
	transport.DisableKeepAlives = true
	transport.ResponseHeaderTimeout = 0
	transport.ExpectContinueTimeout = 1 * time.Second
	localEndpoint := len(opts) > 0 && opts[0]
	skipSSLVerify := len(opts) > 1 && opts[1]
	if skipSSLVerify {
		if transport.TLSClientConfig != nil {
			transport.TLSClientConfig = transport.TLSClientConfig.Clone()
			transport.TLSClientConfig.InsecureSkipVerify = true
		} else {
			transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		}
	}
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // empty = direct; no fallback to the HTTP_PROXY/HTTPS_PROXY env vars
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: quotaAwareTransport{base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey), userAgent: strings.TrimSpace(userAgent), localEndpoint: localEndpoint}}, nil
}

// MaxUserAgentLen bounds a custom User-Agent value. Generous for real UA strings
// while keeping a pathological value out of every outbound request.
const MaxUserAgentLen = 256

// ValidateUserAgent trims a custom User-Agent and returns the cleaned value. An
// empty/blank input is valid and means "no override" (keep the default UA). A
// non-empty value is rejected when it exceeds MaxUserAgentLen or contains any
// control character (including CR/LF, which would allow header injection).
func ValidateUserAgent(raw string) (string, error) {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return "", nil
	}
	if len(ua) > MaxUserAgentLen {
		return "", fmt.Errorf("user agent too long: %d bytes (max %d)", len(ua), MaxUserAgentLen)
	}
	for _, r := range ua {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("user agent contains a control character")
		}
	}
	return ua, nil
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "click test" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — no HTTP request was ever sent (config resolution or connection setup failed)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — attempt %d/%d HTTP %d\nresponse body: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(empty)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(truncated, %d bytes total)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Capture the raw wire messages: what a connection test most needs to see is
	// exactly what the gateway returned (status code + response body), which is gone
	// once norma decodes the response into StreamEvents. quotaAwareTransport finds
	// this Capture on the context and fills in each HTTP attempt's status and body.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// A connection test is a one-shot path that bypasses agentcore's session loop, so
	// nobody attaches a session id to the context. For endpoints configured with a
	// SessionHeaderKey (e.g. opencode zen mandates the x-opencode-session header and
	// rejects with 400 MissingSessionID without it), this caused the "conversations
	// work, but clicking test gives a 400" discrepancy. Here we attach a one-time
	// random session id so the test uses the exact same header logic as a real
	// conversation; endpoints without a SessionHeaderKey don't read it, no side
	// effects.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	// MaxTokens must be generous: reasoning models (e.g. deepseek-v4-pro) emit a long
	// stretch of thinking before answering (measured ~2900 tokens even for a one-word
	// "ping"). Given only 32, the model stays stuck "thinking" until it hits the
	// output cap (finish=length) and gets truncated — the connection test still passes
	// (err=nil) but shows as a messy "interrupted/length/resume". Give it enough
	// budget to emit OK cleanly (finish=stop).
	// EscalateMaxTokens stays false: don't raise the cap and retry on truncation, to
	// avoid burning tokens in a resume loop.
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"You are a connection test. Just output the two characters OK — no thinking, no explanation, nothing else."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      8192,
		NonStreaming:   !c.Stream, // use this profile's real send/receive mode for the connection test
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	// err==nil is not enough: requests that go through while the model emits nothing
	// at all really happen (thinking burned the whole budget, the body got swallowed
	// by a safety policy, a compatibility layer dropped the content). Such a config
	// means "no replies" in conversations, yet the test would report success — exactly
	// the discrepancy this check eliminates. No visible body = fail.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("the model returned no content (the request went through, but no text was returned)")
	}
	return lat, reply, nil
}
