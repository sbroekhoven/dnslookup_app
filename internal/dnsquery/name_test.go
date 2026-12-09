package dnsquery

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		input string
		want  string
		ip    string
	}{
		{"example.com", "example.com.", ""},
		{"  Example.COM.  ", "example.com.", ""},
		{"_dmarc.example.com", "_dmarc.example.com.", ""},
		{"_sip._tcp.example.com", "_sip._tcp.example.com.", ""},
		{"bücher.de", "xn--bcher-kva.de.", ""},
		{"com", "com.", ""},
		{".", ".", ""},
		{"https://www.example.com/path?q=1", "www.example.com.", ""},
		{"8.8.8.8", "8.8.8.8.in-addr.arpa.", "8.8.8.8"},
		{"2001:4860:4860::8888", "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.", "2001:4860:4860::8888"},
		{"[2606:4700:4700::1111]", "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa.", "2606:4700:4700::1111"},
		{"::ffff:1.1.1.1", "1.1.1.1.in-addr.arpa.", "1.1.1.1"},
		{"8.8.8.8.in-addr.arpa", "8.8.8.8.in-addr.arpa.", ""},
		{"192.in-addr.arpa", "192.in-addr.arpa.", ""},
		{"in-addr.arpa", "in-addr.arpa.", ""},
	}
	for _, tt := range tests {
		got, err := ParseTarget(tt.input, true)
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", tt.input, err)
			continue
		}
		if got.Name != tt.want {
			t.Errorf("ParseTarget(%q) = %q, want %q", tt.input, got.Name, tt.want)
		}
		if ip := tt.ip; (ip == "") == got.IsReverse() || (ip != "" && got.IP != netip.MustParseAddr(ip)) {
			t.Errorf("ParseTarget(%q).IP = %v, want %q", tt.input, got.IP, tt.ip)
		}
	}
}

func TestParseTargetInvalid(t *testing.T) {
	for _, input := range []string{
		"",
		"   ",
		"exa mple.com",
		"example..com",
		".example.com",
		"..",
		"ex*ample.com",
		"example.com/path",
		"ex\x1bample.com",
		"<script>",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("abcdefghi.", 26) + "com",
		strings.Repeat("a", maxInputLength+1),
		"fe80::1%eth0",
		"http://",
	} {
		_, err := ParseTarget(input, true)
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ParseTarget(%q): got %v, want an invalid input error", input, err)
		}
	}
}

func TestParseTargetInternal(t *testing.T) {
	internal := []string{
		"localhost", "printer.local", "nas.home.arpa", "intranet.corp", "router.lan",
		"db.internal", "x.localdomain",
		"10.1.2.3", "127.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "::", "fd00::1", "fe80::1",
		"::ffff:10.0.0.1",
		"1.0.0.10.in-addr.arpa", "10.in-addr.arpa", "168.192.in-addr.arpa",
		"x.10.in-addr.arpa", "254.169.in-addr.arpa",
		"d.f.ip6.arpa", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
	}
	for _, input := range internal {
		if _, err := ParseTarget(input, true); !errors.Is(err, ErrInternalName) {
			t.Errorf("ParseTarget(%q): got %v, want ErrInternalName", input, err)
		}
		// With blocking off they are allowed
		if _, err := ParseTarget(input, false); err != nil {
			t.Errorf("ParseTarget(%q) without blocking: %v", input, err)
		}
	}
}

func TestReversePrefix(t *testing.T) {
	tests := []struct{ name, want string }{
		{"in-addr.arpa", "0.0.0.0/0"},
		{"10.in-addr.arpa", "10.0.0.0/8"},
		{"2.1.168.192.in-addr.arpa", "192.168.1.2/32"},
		{"d.f.ip6.arpa", "fd00::/8"},
	}
	for _, tt := range tests {
		got, ok := reversePrefix(tt.name)
		if !ok || got.String() != tt.want {
			t.Errorf("reversePrefix(%q) = %v, %v; want %s", tt.name, got, ok, tt.want)
		}
	}
}

func TestParseTypes(t *testing.T) {
	tests := []struct {
		input string
		want  []uint16
	}{
		{"", nil},
		{"mx", []uint16{dns.TypeMX}},
		{"MX,txt", []uint16{dns.TypeMX, dns.TypeTXT}},
		{"a aaaa a", []uint16{dns.TypeA, dns.TypeAAAA}},
		{"a+aaaa", []uint16{dns.TypeA, dns.TypeAAAA}},
		{"common", CommonTypes},
		{"ALL", CommonTypes},
	}
	for _, tt := range tests {
		got, err := ParseTypes(tt.input)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("ParseTypes(%q) = %v, %v; want %v", tt.input, got, err, tt.want)
		}
	}

	for _, input := range []string{"ANY", "axfr", "IXFR", "OPT", "foo", "a,b", "a,aaaa,mx,ns,txt,soa,caa,srv,ptr"} {
		if _, err := ParseTypes(input); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ParseTypes(%q): got %v, want an error", input, err)
		}
	}

	// The common set must not be changed through the returned slice
	got, _ := ParseTypes("common")
	got[0] = dns.TypeANY
	if CommonTypes[0] != dns.TypeA {
		t.Error("ParseTypes returned the CommonTypes slice itself")
	}
}

func TestPrintable(t *testing.T) {
	tests := []struct{ in, want string }{
		{`"v=spf1 -all"`, `"v=spf1 -all"`},
		{"tab\there", "tab here"},
		{"esc\x1b[31mred", `esc\u001B[31mred`},
		{"bell\a", `bell\u0007`},
		{"rtl" + string(rune(0x202E)) + "evil", "rtl" + `\` + "u202Eevil"},
		{"zero" + string(rune(0x200B)) + "width", "zero" + `\` + "u200Bwidth"},
		{"café", "café"},
	}
	for _, tt := range tests {
		if got := printable(tt.in); got != tt.want {
			t.Errorf("printable(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
