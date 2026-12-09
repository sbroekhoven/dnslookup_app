package dnsquery

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

// Record is one DNS record in an answer
type Record struct {
	Name  string `json:"name"`
	TTL   uint32 `json:"ttl"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Result is the answer for one record type
type Result struct {
	Type string `json:"type"`
	// Status is the response code, like NOERROR or NXDOMAIN
	Status string `json:"status,omitempty"`
	// Authenticated means the resolver validated the answer with DNSSEC
	Authenticated bool     `json:"authenticated"`
	DurationMS    int64    `json:"duration_ms"`
	Answer        []Record `json:"answer"`
	// Authority holds the SOA record when the name or type doesn't exist
	Authority []Record `json:"authority,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Client asks resolvers for records
type Client struct {
	// Timeout is the time limit for one query
	Timeout time.Duration
}

// Lookup asks r for all types of name at the same time. The results are in
// the same order as types.
func (c *Client) Lookup(ctx context.Context, name string, types []uint16, r Resolver) []Result {
	results := make([]Result, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Go(func() {
			results[i] = c.query(ctx, name, t, r)
		})
	}
	wg.Wait()
	return results
}

func (c *Client) query(ctx context.Context, name string, qtype uint16, r Resolver) Result {
	res := Result{Type: TypeName(qtype), Answer: []Record{}}

	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = true
	// Asks the resolver to say whether it validated the answer with
	// DNSSEC, without sending all the signatures along (RFC 6840)
	m.AuthenticatedData = true
	m.SetEdns0(1232, false)

	start := time.Now()
	resp, err := c.exchange(ctx, m, r.Net, r)
	if err == nil && resp.Truncated && r.Net == "udp" {
		// Too big for UDP: ask again over TCP
		resp, err = c.exchange(ctx, m, "tcp", r)
	}
	res.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		slog.Debug("DNS query failed", "resolver", r.Name, "type", res.Type, "error", err)
		res.Error = c.friendlyError(err)
		return res
	}
	if len(resp.Question) != 1 || !strings.EqualFold(resp.Question[0].Name, name) || resp.Question[0].Qtype != qtype {
		res.Error = "the resolver answered a different question"
		return res
	}

	res.Status = dns.RcodeToString[resp.Rcode]
	res.Authenticated = resp.AuthenticatedData
	for _, rr := range resp.Answer {
		res.Answer = append(res.Answer, newRecord(rr))
	}
	for _, rr := range resp.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			res.Authority = append(res.Authority, newRecord(rr))
		}
	}
	return res
}

func (c *Client) exchange(ctx context.Context, m *dns.Msg, network string, r Resolver) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	client := &dns.Client{Net: network, Timeout: c.Timeout}
	if network == "tcp-tls" {
		client.TLSConfig = &tls.Config{ServerName: r.TLSServerName, MinVersion: tls.VersionTLS12}
	}
	resp, _, err := client.ExchangeContext(ctx, m, r.Addr)
	return resp, err
}

// friendlyError gives a short message without internal details
func (c *Client) friendlyError(err error) string {
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return fmt.Sprintf("no answer from the resolver within %s", c.Timeout)
	}
	if errors.Is(err, context.Canceled) {
		return "the lookup was cancelled"
	}
	return "could not get an answer from the resolver"
}

func newRecord(rr dns.RR) Record {
	h := rr.Header()
	return Record{
		Name:  printable(h.Name),
		TTL:   h.Ttl,
		Type:  TypeName(h.Rrtype),
		Value: printable(strings.TrimPrefix(rr.String(), h.String())),
	}
}

// printable replaces control and formatting characters, like terminal
// escape codes and right-to-left overrides, with a visible \uXXXX form. A
// TXT record is free text chosen by whoever owns the domain; without this
// it could change a curl user's terminal or make text look different from
// what it is. miekg/dns already escapes most bytes; this catches the rest.
func printable(s string) string {
	ok := true
	for _, r := range s {
		if !unicode.IsPrint(r) {
			ok = false
			break
		}
	}
	if ok {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, "\\u%04X", r)
		}
	}
	return b.String()
}
