// Package config reads the settings from environment variables. main loads
// a .env file into the environment first, if there is one.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

// Config holds all settings
type Config struct {
	SiteTitle      string
	SiteURL        string
	Port           string
	TinylyticsSite string

	TrustProxy      bool
	TrustCloudflare bool

	Resolvers       []dnsquery.Resolver
	DefaultResolver string

	RateLimitPerMinute   int
	RateLimitBurst       int
	MaxConcurrentLookups int
	QueryTimeout         time.Duration
	BlockInternalNames   bool

	LogLevel slog.Level
}

// LookupFunc reads one variable, like os.LookupEnv
type LookupFunc func(key string) (string, bool)

// Load reads the settings and checks them, so a mistake stops the app at
// startup instead of showing up later
func Load(lookup LookupFunc) (*Config, error) {
	env := envReader{lookup: lookup}
	c := &Config{
		SiteTitle:            env.str("SITE_TITLE", "DNS lookup"),
		SiteURL:              strings.TrimRight(env.str("SITE_URL", ""), "/"),
		Port:                 env.str("PORT", "8080"),
		TinylyticsSite:       env.str("TINYLYTICS_SITE", ""),
		TrustProxy:           env.bool("TRUST_PROXY", false),
		TrustCloudflare:      env.bool("TRUST_CLOUDFLARE", false),
		RateLimitPerMinute:   env.int("RATE_LIMIT_PER_MINUTE", 30, 0),
		RateLimitBurst:       env.int("RATE_LIMIT_BURST", 10, 1),
		MaxConcurrentLookups: env.int("MAX_CONCURRENT_LOOKUPS", 20, 1),
		QueryTimeout:         time.Duration(env.int("QUERY_TIMEOUT_SECONDS", 3, 1)) * time.Second,
		BlockInternalNames:   env.bool("BLOCK_INTERNAL_NAMES", true),
	}

	if c.SiteURL != "" && !strings.HasPrefix(c.SiteURL, "https://") && !strings.HasPrefix(c.SiteURL, "http://") {
		env.fail("SITE_URL must start with https:// or http://")
	}
	if _, err := strconv.ParseUint(c.Port, 10, 16); err != nil {
		env.fail("PORT must be a port number")
	}
	if c.TinylyticsSite != "" && strings.Trim(c.TinylyticsSite, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
		env.fail("TINYLYTICS_SITE may only contain letters, digits, _ and -")
	}

	switch strings.ToLower(env.str("LOG_LEVEL", "info")) {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info", "":
		c.LogLevel = slog.LevelInfo
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		env.fail("LOG_LEVEL must be debug, info, warn or error")
	}

	c.Resolvers = slices.Clone(dnsquery.DefaultResolvers)
	if s := env.str("RESOLVERS", ""); s != "" {
		list, err := dnsquery.ParseResolvers(s)
		if err != nil {
			env.fail("RESOLVERS: " + err.Error())
		} else {
			c.Resolvers = list
		}
	}
	c.DefaultResolver = strings.ToLower(env.str("DEFAULT_RESOLVER", c.Resolvers[0].Name))
	if _, ok := c.Resolver(c.DefaultResolver); !ok {
		env.fail(fmt.Sprintf("DEFAULT_RESOLVER %q is not in the list of resolvers", c.DefaultResolver))
	}

	if c.TrustCloudflare && c.TrustProxy {
		slog.Warn("TRUST_CLOUDFLARE and TRUST_PROXY are both on; CF-Connecting-IP is used first")
	}
	return c, errors.Join(env.errs...)
}

// Resolver finds a resolver by name
func (c *Config) Resolver(name string) (dnsquery.Resolver, bool) {
	for _, r := range c.Resolvers {
		if r.Name == strings.ToLower(name) {
			return r, true
		}
	}
	return dnsquery.Resolver{}, false
}

// ResolverNames lists the names of the resolvers
func (c *Config) ResolverNames() []string {
	names := make([]string, len(c.Resolvers))
	for i, r := range c.Resolvers {
		names[i] = r.Name
	}
	return names
}

// envReader collects every error, so all mistakes are reported at once
type envReader struct {
	lookup LookupFunc
	errs   []error
}

func (e *envReader) fail(msg string) { e.errs = append(e.errs, errors.New(msg)) }

func (e *envReader) str(key, fallback string) string {
	if v, ok := e.lookup(key); ok {
		return strings.TrimSpace(v)
	}
	return fallback
}

func (e *envReader) bool(key string, fallback bool) bool {
	v := e.str(key, "")
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.fail(key + " must be true or false")
		return fallback
	}
	return b
}

func (e *envReader) int(key string, fallback, minimum int) int {
	v := e.str(key, "")
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < minimum {
		e.fail(fmt.Sprintf("%s must be a whole number of at least %d", key, minimum))
		return fallback
	}
	return n
}
