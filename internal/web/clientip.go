package web

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientIP returns the visitor's address, used for rate limiting.
//
// Without trusted proxies that is the address of the connection. Headers like
// X-Forwarded-For can be sent by anyone, so they are only used when the
// settings say a proxy sets them:
//
//   - TRUST_CLOUDFLARE: CF-Connecting-IP, set by Cloudflare
//   - TRUST_PROXY: the last address in X-Forwarded-For, which the proxy adds
//     itself, or else X-Real-IP
func (s *Server) clientIP(r *http.Request) netip.Addr {
	if s.cfg.TrustCloudflare {
		if addr, ok := parseIP(r.Header.Get("CF-Connecting-IP")); ok {
			return addr
		}
	}
	if s.cfg.TrustProxy {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if addr, ok := parseIP(parts[len(parts)-1]); ok {
				return addr
			}
		}
		if addr, ok := parseIP(r.Header.Get("X-Real-IP")); ok {
			return addr
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, _ := parseIP(host)
	return addr
}

func parseIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
