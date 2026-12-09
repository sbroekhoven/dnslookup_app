package dnsquery

import (
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// MaxTypes is the most record types one request can ask for
const MaxTypes = 8

// allowedTypes are the record types that can be looked up. ANY, AXFR and
// IXFR are left out on purpose: they are used for amplification attacks
// and zone transfers.
var allowedTypes = []uint16{
	dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS,
	dns.TypeTXT, dns.TypeSOA, dns.TypeCAA, dns.TypeSRV, dns.TypePTR,
	dns.TypeDS, dns.TypeDNSKEY, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTLSA,
}

// CommonTypes are looked up when no type is given
var CommonTypes = []uint16{
	dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS,
	dns.TypeTXT, dns.TypeSOA, dns.TypeCAA,
}

// TypeName returns the name of a record type, like "MX"
func TypeName(t uint16) string { return dns.TypeToString[t] }

// TypeNames returns the names of all types that can be looked up
func TypeNames() []string {
	names := make([]string, len(allowedTypes))
	for i, t := range allowedTypes {
		names[i] = TypeName(t)
	}
	return names
}

// ParseTypes reads a list of record types like "mx", "MX,TXT" or "common".
// It returns nil for empty input, so the caller can pick a default.
func ParseTypes(s string) ([]uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if strings.EqualFold(s, "common") || strings.EqualFold(s, "all") {
		return slices.Clone(CommonTypes), nil
	}
	var types []uint16
	for _, name := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '+' }) {
		t, ok := dns.StringToType[strings.ToUpper(name)]
		if !ok || !slices.Contains(allowedTypes, t) {
			if len(name) > 16 {
				name = name[:16] + "..."
			}
			return nil, invalid("the record type %q is not supported; use one of %s", name, strings.Join(TypeNames(), ", "))
		}
		if !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	if len(types) == 0 {
		return nil, nil
	}
	if len(types) > MaxTypes {
		return nil, invalid("ask for at most %d record types at once", MaxTypes)
	}
	return types, nil
}
