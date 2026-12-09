package dnsquery

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// startServer runs a DNS server on 127.0.0.1 for UDP and TCP on the same
// port, and returns a resolver for it
func startServer(t *testing.T, udp, tcp dns.HandlerFunc) Resolver {
	t.Helper()
	for range 10 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			pc.Close() // port taken for TCP, try another one
			continue
		}
		for _, srv := range []*dns.Server{
			{PacketConn: pc, Handler: udp},
			{Listener: l, Handler: tcp},
		} {
			started := make(chan struct{})
			srv.NotifyStartedFunc = func() { close(started) }
			go srv.ActivateAndServe()
			<-started
			t.Cleanup(func() { srv.Shutdown() })
		}
		return Resolver{Name: "test", Addr: pc.LocalAddr().String(), Net: "udp"}
	}
	t.Fatal("no free port for UDP and TCP")
	return Resolver{}
}

func answer(records ...string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		for _, s := range records {
			rr, err := dns.NewRR(s)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	}
}

func TestLookup(t *testing.T) {
	handler := func(w dns.ResponseWriter, req *dns.Msg) {
		q := req.Question[0]
		if !req.AuthenticatedData || !req.RecursionDesired {
			panic("query should ask for recursion and the AD flag")
		}
		m := new(dns.Msg)
		m.SetReply(req)
		m.AuthenticatedData = true
		switch {
		case q.Name == "missing.example.":
			m.Rcode = dns.RcodeNameError
			soa, _ := dns.NewRR("example. 300 IN SOA ns.example. host.example. 1 2 3 4 5")
			m.Ns = append(m.Ns, soa)
		case q.Qtype == dns.TypeA:
			rr, _ := dns.NewRR("example.com. 60 IN A 192.0.2.1")
			m.Answer = append(m.Answer, rr)
		case q.Qtype == dns.TypeTXT:
			rr, _ := dns.NewRR(`example.com. 60 IN TXT "hello\027[31m world"`)
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	}
	r := startServer(t, handler, handler)
	c := &Client{Timeout: 2 * time.Second}

	results := c.Lookup(context.Background(), "example.com.", []uint16{dns.TypeA, dns.TypeTXT, dns.TypeMX}, r)
	if len(results) != 3 {
		t.Fatalf("got %d results", len(results))
	}
	a, txt, mx := results[0], results[1], results[2]
	if a.Type != "A" || a.Status != "NOERROR" || !a.Authenticated || len(a.Answer) != 1 {
		t.Fatalf("A result: %+v", a)
	}
	if got := a.Answer[0]; got != (Record{Name: "example.com.", TTL: 60, Type: "A", Value: "192.0.2.1"}) {
		t.Errorf("A record: %+v", got)
	}
	if v := txt.Answer[0].Value; strings.ContainsRune(v, 0x1b) {
		t.Errorf("TXT value has a raw escape character: %q", v)
	}
	if mx.Type != "MX" || mx.Status != "NOERROR" || mx.Answer == nil || len(mx.Answer) != 0 {
		t.Errorf("MX result: %+v", mx)
	}

	nx := c.Lookup(context.Background(), "missing.example.", []uint16{dns.TypeA}, r)[0]
	if nx.Status != "NXDOMAIN" || len(nx.Authority) != 1 || nx.Authority[0].Type != "SOA" {
		t.Errorf("NXDOMAIN result: %+v", nx)
	}
}

func TestLookupTruncatedRetriesOverTCP(t *testing.T) {
	truncated := func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Truncated = true
		w.WriteMsg(m)
	}
	r := startServer(t, truncated, answer("example.com. 60 IN A 192.0.2.7"))
	c := &Client{Timeout: 2 * time.Second}

	res := c.Lookup(context.Background(), "example.com.", []uint16{dns.TypeA}, r)[0]
	if res.Error != "" || len(res.Answer) != 1 || res.Answer[0].Value != "192.0.2.7" {
		t.Errorf("expected the TCP answer, got %+v", res)
	}
}

func TestLookupTimeout(t *testing.T) {
	silent := func(w dns.ResponseWriter, req *dns.Msg) {} // never answers
	r := startServer(t, silent, silent)
	c := &Client{Timeout: 200 * time.Millisecond}

	start := time.Now()
	res := c.Lookup(context.Background(), "example.com.", []uint16{dns.TypeA}, r)[0]
	if !strings.Contains(res.Error, "no answer") {
		t.Errorf("expected a timeout error, got %+v", res)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("the timeout took %s", time.Since(start))
	}
}

func TestLookupWrongQuestion(t *testing.T) {
	other := func(w dns.ResponseWriter, req *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Question[0].Name = "evil.example."
		w.WriteMsg(m)
	}
	r := startServer(t, other, other)
	c := &Client{Timeout: time.Second}

	res := c.Lookup(context.Background(), "example.com.", []uint16{dns.TypeA}, r)[0]
	if res.Error == "" {
		t.Errorf("an answer to another question should be refused: %+v", res)
	}
}
