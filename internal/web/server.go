// Package web is the website and the curl-friendly API
package web

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"time"

	"github.com/sbroekhoven/dnslookup_app/internal/config"
	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

// Templates and static files, including Pico CSS, are built into the binary
//
//go:embed templates static
var files embed.FS

// Lookuper asks a resolver for records. dnsquery.Client is the real one;
// tests use a fake, so they don't need the network.
type Lookuper interface {
	Lookup(ctx context.Context, name string, types []uint16, r dnsquery.Resolver) []dnsquery.Result
}

// Server is the web app
type Server struct {
	cfg       *config.Config
	dns       Lookuper
	templates *template.Template
	csp       string
	limiter   *rateLimiter
	// slots limits how many lookups run at the same time
	slots chan struct{}
}

// New sets up the web app
func New(cfg *config.Config, dns Lookuper) (*Server, error) {
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"typeNames": dnsquery.TypeNames,
	}).ParseFS(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:       cfg,
		dns:       dns,
		templates: tmpl,
		csp:       contentSecurityPolicy(cfg.TinylyticsSite != ""),
		slots:     make(chan struct{}, cfg.MaxConcurrentLookups),
	}
	if cfg.RateLimitPerMinute > 0 {
		s.limiter = newRateLimiter(float64(cfg.RateLimitPerMinute)/60, cfg.RateLimitBurst)
	}
	return s, nil
}

// Handler returns the routes with all middleware
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(files, "static")
	if err != nil {
		panic(err) // the embedded directory always exists
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /lookup", s.lookupFromQuery)
	// curl-friendly: /example.com and /example.com/mx
	mux.HandleFunc("GET /{name}", s.lookupFromPath)
	mux.HandleFunc("GET /{name}/{type}", s.lookupFromPath)

	mux.HandleFunc("GET /healthz", health)
	mux.HandleFunc("GET /robots.txt", robots)
	// Browsers ask for this on their own. Without this route it would be
	// looked up as a domain, as .ico is a real top-level domain.
	mux.HandleFunc("GET /favicon.ico", http.NotFound)
	// {file} instead of a /static/ prefix, so it doesn't clash with
	// /{name}/{type}. It also means directories are never listed.
	mux.Handle("GET /static/{file}", http.StripPrefix("/static/", http.FileServerFS(static)))

	return securityHeaders(s.csp, s.logRequests(mux))
}

// Run serves until ctx is cancelled, then lets running requests finish
func (s *Server) Run(ctx context.Context) error {
	srv := &http.Server{
		Addr:              ":" + s.cfg.Port,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
	}

	errc := make(chan error, 1)
	go func() {
		slog.Info("starting server", "addr", srv.Addr, "resolvers", s.cfg.ResolverNames(), "default", s.cfg.DefaultResolver)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}

	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	slog.Info("stopped")
	return nil
}

// requestTimeout is the time limit for all queries of one request. A UDP
// answer that is too big is asked again over TCP, so allow two queries.
func (s *Server) requestTimeout() time.Duration {
	return 2*s.cfg.QueryTimeout + time.Second
}

// CheckHealth asks a running server on port for /healthz and returns the
// exit code. Used by the Docker HEALTHCHECK, as the image has no curl.
func CheckHealth(port string) int {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
