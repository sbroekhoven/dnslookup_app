// Package dnsquery checks what visitors type in and asks DNS resolvers.
package dnsquery

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

var (
	// ErrInvalidInput is the base of every error about the visitor's input.
	// Its messages are safe to show.
	ErrInvalidInput = errors.New("invalid input")
	// ErrInternalName is returned for private addresses and internal names
	ErrInternalName = fmt.Errorf("%w: internal names and private addresses can't be looked up here", ErrInvalidInput)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidInput}, args...)...)
}

// maxInputLength stops very long input before any parsing
const maxInputLength = 1024

// Target is a checked name to look up
type Target struct {
	// Name is lowercase ASCII with a trailing dot, e.g. "example.com."
	Name string
	// IP is set when the input was an IP address. Name is then its
	// reverse name, e.g. "8.8.8.8.in-addr.arpa.".
	IP netip.Addr
}

// IsReverse reports whether the input was an IP address
func (t Target) IsReverse() bool { return t.IP.IsValid() }

// ParseTarget turns what a visitor typed into a name that is safe to look up.
// It accepts domain names (also internationalized ones), IP addresses and
// pasted URLs. With blockInternal, internal names and private addresses are
// refused, so they can't be looked up through a resolver on a private network.
func ParseTarget(input string, blockInternal bool) (Target, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return Target{}, invalid("enter a domain name or IP address")
	}
	if len(s) > maxInputLength {
		return Target{}, invalid("the input is too long")
	}

	// A pasted URL: use its host
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return Target{}, invalid("not a valid URL")
		}
		s = u.Hostname()
	}

	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		addr = addr.Unmap()
		if addr.Zone() != "" {
			return Target{}, invalid("IPv6 zones like %%eth0 are not allowed")
		}
		if blockInternal && IsInternalAddr(addr) {
			return Target{}, ErrInternalName
		}
		name, err := dns.ReverseAddr(addr.String())
		if err != nil {
			return Target{}, invalid("not a valid IP address")
		}
		return Target{Name: name, IP: addr}, nil
	}

	name, err := toASCII(s)
	if err != nil {
		return Target{}, err
	}
	if blockInternal && isInternalName(name) {
		return Target{}, ErrInternalName
	}
	return Target{Name: name}, nil
}

// toASCII checks a domain name and returns it in lowercase ASCII with a
// trailing dot. Internationalized names are converted to punycode.
func toASCII(s string) (string, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return ".", nil // the root zone
	}
	if !isASCII(s) {
		a, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", invalid("not a valid internationalized domain name")
		}
		s = a
	}
	s = strings.ToLower(s)
	if len(s) > 253 {
		return "", invalid("the name is longer than 253 characters")
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" {
			return "", invalid("the name has an empty label, like two dots in a row")
		}
		if len(label) > 63 {
			return "", invalid("the label %q is longer than 63 characters", label)
		}
		for _, c := range []byte(label) {
			// Letters, digits and hyphens, plus underscores for names
			// like _dmarc.example.com and _sip._tcp.example.com
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
				return "", invalid("the character %q is not allowed in a domain name", c)
			}
		}
	}
	return s + ".", nil
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// internalSuffixes are names that only exist on private networks
var internalSuffixes = []string{
	"localhost", "local", "localdomain", "internal", "intranet", "private",
	"lan", "home", "corp", "home.arpa",
}

func isInternalName(fqdn string) bool {
	n := strings.TrimSuffix(fqdn, ".")
	for _, suffix := range internalSuffixes {
		if n == suffix || strings.HasSuffix(n, "."+suffix) {
			return true
		}
	}
	if p, ok := reversePrefix(n); ok {
		return prefixIsInternal(p)
	}
	return false
}

// reversePrefix returns the address range a reverse name like
// "168.192.in-addr.arpa" is about. Labels that aren't numbers stop the
// parsing, so "x.10.in-addr.arpa" still counts as 10.0.0.0/8.
func reversePrefix(n string) (netip.Prefix, bool) {
	switch {
	case n == "in-addr.arpa" || strings.HasSuffix(n, ".in-addr.arpa"):
		labels := reverseLabels(n, "in-addr.arpa")
		var b [4]byte
		count := 0
		for _, l := range labels {
			v, err := strconv.ParseUint(l, 10, 8)
			if err != nil || count == 4 {
				break
			}
			b[count] = byte(v)
			count++
		}
		return netip.PrefixFrom(netip.AddrFrom4(b), count*8), true

	case n == "ip6.arpa" || strings.HasSuffix(n, ".ip6.arpa"):
		labels := reverseLabels(n, "ip6.arpa")
		var b [16]byte
		count := 0
		for _, l := range labels {
			v, err := strconv.ParseUint(l, 16, 4)
			if len(l) != 1 || err != nil || count == 32 {
				break
			}
			if count%2 == 0 {
				b[count/2] = byte(v) << 4
			} else {
				b[count/2] |= byte(v)
			}
			count++
		}
		return netip.PrefixFrom(netip.AddrFrom16(b), count*4), true
	}
	return netip.Prefix{}, false
}

// reverseLabels returns the labels before zone, starting with the one
// closest to it
func reverseLabels(n, zone string) []string {
	rest := strings.TrimSuffix(strings.TrimSuffix(n, zone), ".")
	if rest == "" {
		return nil
	}
	labels := strings.Split(rest, ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	return labels
}

// internalPrefixes are address ranges that aren't on the public internet
var internalPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("10.0.0.0/8"),      // private
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("127.0.0.0/8"),     // loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // link-local
	netip.MustParsePrefix("172.16.0.0/12"),   // private
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("192.168.0.0/16"),  // private
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("224.0.0.0/4"),     // multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved and broadcast
	netip.MustParsePrefix("::/127"),          // unspecified and loopback
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local NAT64
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local
	netip.MustParsePrefix("ff00::/8"),        // multicast
}

// IsInternalAddr reports whether addr is not a public internet address
func IsInternalAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return true
	}
	for _, p := range internalPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// prefixIsInternal reports whether all of q lies in an internal range.
// Wider ranges like 192.0.0.0/8 hold public addresses too, so they're allowed.
func prefixIsInternal(q netip.Prefix) bool {
	for _, p := range internalPrefixes {
		if p.Addr().Is4() == q.Addr().Is4() && p.Bits() <= q.Bits() && p.Contains(q.Addr()) {
			return true
		}
	}
	return false
}
