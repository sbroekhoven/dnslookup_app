package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

func env(vars map[string]string) LookupFunc {
	return func(key string) (string, bool) {
		v, ok := vars[key]
		return v, ok
	}
}

func TestDefaults(t *testing.T) {
	c, err := Load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.SiteTitle != "DNS lookup" || c.Port != "8080" || c.SiteURL != "" {
		t.Errorf("site settings: %+v", c)
	}
	if !c.BlockInternalNames || c.TrustProxy || c.TrustCloudflare {
		t.Errorf("safe defaults: %+v", c)
	}
	if c.RateLimitPerMinute != 30 || c.RateLimitBurst != 10 || c.MaxConcurrentLookups != 20 || c.QueryTimeout != 3*time.Second {
		t.Errorf("limits: %+v", c)
	}
	if len(c.Resolvers) != len(dnsquery.DefaultResolvers) || c.DefaultResolver != "cloudflare" {
		t.Errorf("resolvers: %+v, default %q", c.Resolvers, c.DefaultResolver)
	}
	if c.LogLevel != slog.LevelInfo {
		t.Errorf("log level %v", c.LogLevel)
	}
}

func TestCustom(t *testing.T) {
	c, err := Load(env(map[string]string{
		"SITE_TITLE":            "DNS",
		"SITE_URL":              "https://dns.suspiciousbytes.com/",
		"PORT":                  "8082",
		"TINYLYTICS_SITE":       "abc_DEF-123",
		"TRUST_PROXY":           "true",
		"RESOLVERS":             "own=192.0.2.53@udp,quad9=9.9.9.9@tls#dns.quad9.net",
		"DEFAULT_RESOLVER":      "Quad9",
		"RATE_LIMIT_PER_MINUTE": "0",
		"QUERY_TIMEOUT_SECONDS": "5",
		"BLOCK_INTERNAL_NAMES":  "false",
		"LOG_LEVEL":             "debug",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.SiteURL != "https://dns.suspiciousbytes.com" {
		t.Errorf("SITE_URL should lose its trailing slash: %q", c.SiteURL)
	}
	if c.DefaultResolver != "quad9" || len(c.Resolvers) != 2 || c.Resolvers[0].Addr != "192.0.2.53:53" {
		t.Errorf("resolvers: %+v, default %q", c.Resolvers, c.DefaultResolver)
	}
	if r, ok := c.Resolver("QUAD9"); !ok || r.Net != "tcp-tls" {
		t.Errorf("Resolver lookup: %+v %v", r, ok)
	}
	if !c.TrustProxy || c.BlockInternalNames || c.RateLimitPerMinute != 0 || c.QueryTimeout != 5*time.Second || c.LogLevel != slog.LevelDebug {
		t.Errorf("settings: %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	tests := map[string]string{
		"SITE_URL":               "dns.example.com",
		"PORT":                   "http",
		"TINYLYTICS_SITE":        `x"><script>`,
		"TRUST_PROXY":            "yes please",
		"RATE_LIMIT_BURST":       "0",
		"QUERY_TIMEOUT_SECONDS":  "-1",
		"MAX_CONCURRENT_LOOKUPS": "many",
		"RESOLVERS":              "bad",
		"DEFAULT_RESOLVER":       "nope",
		"LOG_LEVEL":              "loud",
	}
	for key, value := range tests {
		_, err := Load(env(map[string]string{key: value}))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%q: got %v, want an error naming %s", key, value, err, key)
		}
	}

	// All mistakes are reported at once
	_, err := Load(env(map[string]string{"PORT": "x", "LOG_LEVEL": "x"}))
	if err == nil || !strings.Contains(err.Error(), "PORT") || !strings.Contains(err.Error(), "LOG_LEVEL") {
		t.Errorf("expected both errors, got %v", err)
	}
}
