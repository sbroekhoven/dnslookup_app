package web

import (
	"log/slog"
	"net/http"
	"time"
)

// contentSecurityPolicy only allows the site's own files, so Pico CSS has to
// be served by the app itself. When analytics is on, the tinylytics script
// and the requests it sends are allowed too.
func contentSecurityPolicy(tinylytics bool) string {
	script, connect, img := "'self'", "'self'", "'self' data:"
	if tinylytics {
		script += " https://tinylytics.app"
		connect += " https://tinylytics.app"
		img += " https://tinylytics.app"
	}
	return "default-src 'self'; script-src " + script + "; connect-src " + connect +
		"; img-src " + img + "; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
}

// securityHeaders adds the security headers to every response
func securityHeaders(csp string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		// Only sent over HTTPS, as reported by the proxy in X-Forwarded-Proto
		if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// statusRecorder remembers the status code so it can be logged
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(status int) {
	s.status = status
	s.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the real ResponseWriter
func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// logRequests logs every request with its status and duration. It logs the
// route, like "GET /{name}/{type}", not the path: the path holds the names
// visitors look up, and those don't belong in the logs.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/healthz" {
			return
		}
		slog.Info("request",
			"route", r.Pattern,
			"status", rec.status,
			"duration", time.Since(start),
			"remote", s.clientIP(r).String(),
		)
	})
}

func health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte("ok\n"))
}

// robots lets search engines index the home page, but not lookup results
func robots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("User-agent: *\nAllow: /$\nAllow: /static/\nDisallow: /\n"))
}
