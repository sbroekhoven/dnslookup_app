package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/sbroekhoven/dnslookup_app/internal/config"
	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

const browserAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

// fakeDNS answers every type with one record and remembers what was asked
type fakeDNS struct {
	mu       sync.Mutex
	calls    int
	name     string
	types    []uint16
	resolver string
	value    string // value of every record, "" for a default
}

func (f *fakeDNS) Lookup(ctx context.Context, name string, types []uint16, r dnsquery.Resolver) []dnsquery.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.name, f.types, f.resolver = name, types, r.Name
	var results []dnsquery.Result
	for _, t := range types {
		value := f.value
		if value == "" {
			value = "value-for-" + dnsquery.TypeName(t)
		}
		results = append(results, dnsquery.Result{
			Type:          dnsquery.TypeName(t),
			Status:        "NOERROR",
			Authenticated: true,
			Answer:        []dnsquery.Record{{Name: name, TTL: 300, Type: dnsquery.TypeName(t), Value: value}},
		})
	}
	return results
}

func newTestServer(t *testing.T, vars map[string]string) (*Server, *fakeDNS) {
	t.Helper()
	cfg, err := config.Load(func(key string) (string, bool) {
		v, ok := vars[key]
		return v, ok
	})
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeDNS{}
	s, err := New(cfg, fake)
	if err != nil {
		t.Fatal(err)
	}
	return s, fake
}

func get(h http.Handler, path, accept string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHomeHTML(t *testing.T) {
	s, _ := newTestServer(t, nil)
	rec := get(s.Handler(), "/", browserAccept)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, want := range []string{`action="/lookup"`, `<option value="MX"`, `value="quad9"`, `value="quad9-plain"`, `<optgroup label="DNS over TLS (encrypted)">`, `<optgroup label="Plain DNS (not encrypted)">`, "A <a href=\"https://suspiciousbytes.com\">suspiciousbytes.com</a> project", "curl http://example.com/example.com/mx"} {
		if !strings.Contains(body, want) {
			t.Errorf("home page is missing %q", want)
		}
	}
}

func TestHomeText(t *testing.T) {
	s, fake := newTestServer(t, map[string]string{"SITE_URL": "https://dns.suspiciousbytes.com"})
	for _, accept := range []string{"", "*/*"} {
		rec := get(s.Handler(), "/", accept)
		body := rec.Body.String()
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Fatalf("got %d %s", rec.Code, rec.Header().Get("Content-Type"))
		}
		if !strings.Contains(body, "curl https://dns.suspiciousbytes.com/example.com/mx") || !strings.Contains(body, "cloudflare (default)") {
			t.Errorf("usage text:\n%s", body)
		}
	}
	if fake.calls != 0 {
		t.Error("the home page should not do lookups")
	}
}

func TestPicoBundled(t *testing.T) {
	s, _ := newTestServer(t, nil)
	h := s.Handler()
	rec := get(h, "/", browserAccept)
	body := rec.Body.String()
	if !strings.Contains(body, `href="/static/pico.min.css"`) || !strings.Contains(body, `href="/static/app.css"`) {
		t.Error("Pico CSS should be loaded from /static/")
	}
	for _, cdn := range []string{"cdn.", "jsdelivr", "unpkg", "googleapis"} {
		if strings.Contains(body, cdn) {
			t.Errorf("page refers to a CDN: %s", cdn)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "https:") {
		t.Errorf("CSP: %s", csp)
	}

	for _, file := range []string{"/static/pico.min.css", "/static/app.css"} {
		if rec := get(h, file, ""); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
			t.Errorf("%s: %d %s", file, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	if rec := get(h, "/static/", ""); rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "pico.min.css") {
		t.Error("the static directory should not be listed")
	}
}

func TestTinylytics(t *testing.T) {
	s, _ := newTestServer(t, map[string]string{"TINYLYTICS_SITE": "abc123"})
	rec := get(s.Handler(), "/", browserAccept)
	if !strings.Contains(rec.Body.String(), `data-site="abc123"`) {
		t.Error("tinylytics script missing")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self' https://tinylytics.app") {
		t.Error("CSP should allow tinylytics")
	}
}

func TestLookupText(t *testing.T) {
	s, fake := newTestServer(t, nil)
	rec := get(s.Handler(), "/Example.COM/mx", "")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("got %d %s: %s", rec.Code, rec.Header().Get("Content-Type"), body)
	}
	if fake.name != "example.com." || !slices.Equal(fake.types, []uint16{dns.TypeMX}) || fake.resolver != "cloudflare" {
		t.Errorf("asked %q %v %q", fake.name, fake.types, fake.resolver)
	}
	for _, want := range []string{"; example.com. via cloudflare", ";; MX", "DNSSEC validated", "example.com.  300  IN  MX  value-for-MX"} {
		if !strings.Contains(body, want) {
			t.Errorf("text output is missing %q:\n%s", want, body)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Vary") != "Accept" {
		t.Errorf("headers: %v", rec.Header())
	}
}

func TestLookupDefaults(t *testing.T) {
	s, fake := newTestServer(t, nil)
	h := s.Handler()

	get(h, "/example.com", "")
	if !slices.Equal(fake.types, dnsquery.CommonTypes) {
		t.Errorf("a name without a type should get the common types, got %v", fake.types)
	}

	get(h, "/8.8.8.8", "")
	if fake.name != "8.8.8.8.in-addr.arpa." || !slices.Equal(fake.types, []uint16{dns.TypePTR}) {
		t.Errorf("an IP address should get a PTR lookup, got %q %v", fake.name, fake.types)
	}

	get(h, "/example.com/a,aaaa?resolver=Quad9", "")
	if !slices.Equal(fake.types, []uint16{dns.TypeA, dns.TypeAAAA}) || fake.resolver != "quad9" {
		t.Errorf("got %v via %q", fake.types, fake.resolver)
	}

	get(h, "/lookup?name=https://www.example.com/path&type=TXT&format=text", "")
	if fake.name != "www.example.com." || !slices.Equal(fake.types, []uint16{dns.TypeTXT}) {
		t.Errorf("form lookup: %q %v", fake.name, fake.types)
	}
}

func TestLookupShort(t *testing.T) {
	s, _ := newTestServer(t, nil)
	rec := get(s.Handler(), "/example.com/a,mx?short", "")
	if got := rec.Body.String(); got != "value-for-A\nvalue-for-MX\n" {
		t.Errorf("short output: %q", got)
	}
}

func TestLookupJSON(t *testing.T) {
	s, _ := newTestServer(t, nil)
	h := s.Handler()
	for _, tc := range []struct{ path, accept string }{
		{"/8.8.8.8", "application/json"},
		{"/8.8.8.8?format=json", ""},
		{"/lookup?name=8.8.8.8&format=json", browserAccept},
	} {
		rec := get(h, tc.path, tc.accept)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("%s: got %d %s", tc.path, rec.Code, rec.Header().Get("Content-Type"))
		}
		var resp jsonResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Query.IP != "8.8.8.8" || resp.Query.Name != "8.8.8.8.in-addr.arpa." || resp.Query.Protocol != "DNS over TLS" {
			t.Errorf("%s: query %+v", tc.path, resp.Query)
		}
		if len(resp.Results) != 1 || resp.Results[0].Type != "PTR" || len(resp.Results[0].Answer) != 1 {
			t.Errorf("%s: results %+v", tc.path, resp.Results)
		}
	}
}

func TestLookupHTML(t *testing.T) {
	s, fake := newTestServer(t, map[string]string{"SITE_URL": "https://dns.suspiciousbytes.com"})
	fake.value = `"<script>alert(1)</script>"`
	rec := get(s.Handler(), "/lookup?name=example.com&type=TXT&resolver=google", browserAccept)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d", rec.Code)
	}
	if strings.Contains(body, "<script>alert(1)") {
		t.Error("record values must be escaped")
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		`<option value="TXT" selected>`,
		`<option value="google" selected>`,
		"DNSSEC validated",
		`content="noindex"`,
		"curl &#34;https://dns.suspiciousbytes.com/example.com/txt?resolver=google&#34;",
		"https://dns.suspiciousbytes.com/lookup?name=example.com&amp;resolver=google&amp;type=TXT",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("result page is missing %q", want)
		}
	}

	// The form without a name goes back to the home page
	if rec := get(s.Handler(), "/lookup?name=", browserAccept); rec.Code != http.StatusSeeOther {
		t.Errorf("empty form: got %d", rec.Code)
	}
}

func TestBadInput(t *testing.T) {
	s, fake := newTestServer(t, nil)
	h := s.Handler()
	for path, want := range map[string]string{
		"/example.com/any":              "not supported",
		"/example.com/axfr":             "not supported",
		"/example.com?resolver=1.2.3.4": "unknown resolver",
		"/192.168.1.1":                  "internal names",
		"/printer.local":                "internal names",
		"/10.in-addr.arpa/ns":           "internal names",
		"/exa_mple%20com":               "not allowed",
		"/lookup":                       "enter a domain name",
	} {
		rec := get(h, path, "")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: got %d %q, want 400 with %q", path, rec.Code, rec.Body.String(), want)
		}
		if strings.Contains(rec.Body.String(), "invalid input") {
			t.Errorf("%s: the error should not start with 'invalid input'", path)
		}
	}
	// HTML and JSON errors
	if rec := get(h, "/lookup?name=x..y", browserAccept); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `class="error"`) {
		t.Errorf("HTML error: %d", rec.Code)
	}
	if rec := get(h, "/x..y?format=json", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("JSON error: %d %s", rec.Code, rec.Body.String())
	}
	if fake.calls != 0 {
		t.Errorf("invalid requests should not reach the resolver, got %d lookups", fake.calls)
	}
}

func TestSpecialPaths(t *testing.T) {
	s, fake := newTestServer(t, nil)
	h := s.Handler()
	if rec := get(h, "/favicon.ico", ""); rec.Code != http.StatusNotFound {
		t.Errorf("favicon: %d", rec.Code)
	}
	if rec := get(h, "/robots.txt", ""); !strings.Contains(rec.Body.String(), "Disallow: /") {
		t.Errorf("robots.txt: %q", rec.Body.String())
	}
	if rec := get(h, "/healthz", ""); rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Errorf("healthz: %d %q", rec.Code, rec.Body.String())
	}
	if fake.calls != 0 {
		t.Errorf("special paths should not be looked up, got %d lookups", fake.calls)
	}
	if rec := get(h, "/healthz", ""); rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("security headers missing")
	}
}

func TestRateLimit(t *testing.T) {
	s, _ := newTestServer(t, map[string]string{"RATE_LIMIT_PER_MINUTE": "1", "RATE_LIMIT_BURST": "2"})
	h := s.Handler()
	for i, want := range []int{200, 200, 429} {
		rec := get(h, "/example.com/a", "")
		if rec.Code != want {
			t.Errorf("request %d: got %d, want %d", i+1, rec.Code, want)
		}
		if want == 429 && rec.Header().Get("Retry-After") == "" {
			t.Error("429 should have Retry-After")
		}
	}
	// Invalid input doesn't use up the limit, but isn't looked up either
	if rec := get(h, "/example.com/any", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("got %d", rec.Code)
	}
}

func TestRateLimiterRefills(t *testing.T) {
	l := newRateLimiter(1, 1)
	now := time.Now()
	l.now = func() time.Time { return now }
	if !l.allow("a") || l.allow("a") {
		t.Fatal("burst of 1")
	}
	if !l.allow("b") {
		t.Error("another IP has its own bucket")
	}
	now = now.Add(time.Second)
	if !l.allow("a") {
		t.Error("a token should be back after a second")
	}
}

func TestBusy(t *testing.T) {
	s, fake := newTestServer(t, map[string]string{"MAX_CONCURRENT_LOOKUPS": "1"})
	s.slots <- struct{}{} // another lookup is running
	rec := get(s.Handler(), "/example.com", "")
	if rec.Code != http.StatusServiceUnavailable || fake.calls != 0 {
		t.Errorf("got %d with %d lookups, want 503 without lookups", rec.Code, fake.calls)
	}
}

func TestClientIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:4321"
	req.Header.Add("X-Forwarded-For", "6.6.6.6, 203.0.113.7")
	req.Header.Set("X-Real-IP", "7.7.7.7")
	req.Header.Set("CF-Connecting-IP", "8.8.8.8")

	for vars, want := range map[[2]string]string{
		{"false", "false"}: "10.0.0.5",
		{"true", "false"}:  "203.0.113.7",
		{"false", "true"}:  "8.8.8.8",
	} {
		s, _ := newTestServer(t, map[string]string{"TRUST_PROXY": vars[0], "TRUST_CLOUDFLARE": vars[1]})
		if got := s.clientIP(req); got != netip.MustParseAddr(want) {
			t.Errorf("proxy=%s cloudflare=%s: got %s, want %s", vars[0], vars[1], got, want)
		}
	}
}
