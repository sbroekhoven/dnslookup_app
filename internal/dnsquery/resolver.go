package dnsquery

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
)

// Resolver is a DNS server the app may ask. Resolvers only come from the
// settings: visitors can pick one by name but can never enter an address,
// so the app can't be used to reach internal or arbitrary servers.
type Resolver struct {
	Name string
	// Addr is host:port
	Addr string
	// Net is "udp", "tcp" or "tcp-tls" (DNS over TLS)
	Net string
	// TLSServerName is checked against the certificate for DNS over TLS
	TLSServerName string
}

// Encrypted reports whether the resolver uses DNS over TLS
func (r Resolver) Encrypted() bool { return r.Net == "tcp-tls" }

// Protocol describes how the resolver is reached
func (r Resolver) Protocol() string {
	switch r.Net {
	case "tcp-tls":
		return "DNS over TLS"
	case "tcp":
		return "plain DNS over TCP"
	default:
		return "plain DNS"
	}
}

// DefaultResolvers are used when RESOLVERS isn't set: each public resolver
// over DNS over TLS, which is encrypted and can't be changed on the way, and
// over plain DNS (UDP, with TCP for large answers), which is what most
// computers use and is handy to compare with.
var DefaultResolvers = []Resolver{
	{Name: "cloudflare", Addr: "1.1.1.1:853", Net: "tcp-tls", TLSServerName: "one.one.one.one"},
	{Name: "google", Addr: "8.8.8.8:853", Net: "tcp-tls", TLSServerName: "dns.google"},
	{Name: "quad9", Addr: "9.9.9.9:853", Net: "tcp-tls", TLSServerName: "dns.quad9.net"},
	{Name: "cloudflare-plain", Addr: "1.1.1.1:53", Net: "udp"},
	{Name: "google-plain", Addr: "8.8.8.8:53", Net: "udp"},
	{Name: "quad9-plain", Addr: "9.9.9.9:53", Net: "udp"},
}

var resolverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ParseResolvers reads a list like
//
//	cloudflare=1.1.1.1:853@tls#one.one.one.one,local=127.0.0.1:53@udp
//
// Each entry is name=host:port@protocol, with #servername for TLS. The
// protocol is udp, tcp or tls. Without a port, 53 is used, or 853 for TLS.
func ParseResolvers(s string) ([]Resolver, error) {
	var list []Resolver
	for entry := range strings.SplitSeq(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		r, err := parseResolver(entry)
		if err != nil {
			return nil, fmt.Errorf("resolver %q: %w", entry, err)
		}
		for _, other := range list {
			if other.Name == r.Name {
				return nil, fmt.Errorf("resolver name %q is used twice", r.Name)
			}
		}
		list = append(list, r)
	}
	if len(list) == 0 {
		return nil, errors.New("no resolvers configured")
	}
	return list, nil
}

func parseResolver(entry string) (Resolver, error) {
	name, rest, ok := strings.Cut(entry, "=")
	if !ok {
		return Resolver{}, errors.New("expected name=host:port@protocol")
	}
	r := Resolver{Name: strings.ToLower(strings.TrimSpace(name))}
	if !resolverName.MatchString(r.Name) {
		return Resolver{}, errors.New("the name may only have lowercase letters, digits and hyphens")
	}

	rest, r.TLSServerName, _ = strings.Cut(rest, "#")
	addr, proto, _ := strings.Cut(rest, "@")
	port := "53"
	switch strings.ToLower(proto) {
	case "", "udp":
		r.Net = "udp"
	case "tcp":
		r.Net = "tcp"
	case "tls", "dot", "tcp-tls":
		r.Net = "tcp-tls"
		port = "853"
	default:
		return Resolver{}, fmt.Errorf("unknown protocol %q, use udp, tcp or tls", proto)
	}

	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		// No port given
		host, p = strings.Trim(addr, "[]"), port
	}
	if host == "" {
		return Resolver{}, errors.New("missing address")
	}
	r.Addr = net.JoinHostPort(host, p)

	if r.Net == "tcp-tls" && r.TLSServerName == "" {
		if net.ParseIP(host) != nil {
			return Resolver{}, errors.New("DNS over TLS to an IP address needs #servername to check the certificate")
		}
		r.TLSServerName = host
	}
	if r.Net != "tcp-tls" && r.TLSServerName != "" {
		return Resolver{}, errors.New("#servername only works with tls")
	}
	return r, nil
}
