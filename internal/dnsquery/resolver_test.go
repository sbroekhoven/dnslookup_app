package dnsquery

import (
	"slices"
	"testing"
)

func TestParseResolvers(t *testing.T) {
	got, err := ParseResolvers(" cloudflare=1.1.1.1:853@tls#one.one.one.one, Local=127.0.0.1@udp ,tcp6=[2606:4700:4700::1111]@tcp,dot=dns.example.net@tls ")
	if err != nil {
		t.Fatal(err)
	}
	want := []Resolver{
		{Name: "cloudflare", Addr: "1.1.1.1:853", Net: "tcp-tls", TLSServerName: "one.one.one.one"},
		{Name: "local", Addr: "127.0.0.1:53", Net: "udp"},
		{Name: "tcp6", Addr: "[2606:4700:4700::1111]:53", Net: "tcp"},
		{Name: "dot", Addr: "dns.example.net:853", Net: "tcp-tls", TLSServerName: "dns.example.net"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseResolversInvalid(t *testing.T) {
	for _, s := range []string{
		"",
		" , ",
		"1.1.1.1",
		"=1.1.1.1",
		"bad name=1.1.1.1",
		"x=@udp",
		"x=1.1.1.1@quic",
		"x=1.1.1.1@tls",           // TLS to an IP needs a server name
		"x=1.1.1.1@udp#dns.x.net", // server name without TLS
		"x=1.1.1.1,x=8.8.8.8",
	} {
		if _, err := ParseResolvers(s); err == nil {
			t.Errorf("ParseResolvers(%q): expected an error", s)
		}
	}
}

func TestDefaultResolvers(t *testing.T) {
	if !DefaultResolvers[0].Encrypted() {
		t.Error("the first resolver is the default, and should use DNS over TLS")
	}
	plain := 0
	for _, r := range DefaultResolvers {
		if r.Encrypted() && r.TLSServerName == "" {
			t.Errorf("%s: DNS over TLS needs a server name to check the certificate", r.Name)
		}
		if !r.Encrypted() {
			plain++
		}
		// Each entry must survive the RESOLVERS format
		s := r.Name + "=" + r.Addr + "@" + map[string]string{"udp": "udp", "tcp-tls": "tls"}[r.Net]
		if r.TLSServerName != "" {
			s += "#" + r.TLSServerName
		}
		if got, err := ParseResolvers(s); err != nil || got[0] != r {
			t.Errorf("%s: round trip gave %+v, %v", r.Name, got, err)
		}
	}
	if plain == 0 {
		t.Error("expected plain DNS resolvers too")
	}
}
