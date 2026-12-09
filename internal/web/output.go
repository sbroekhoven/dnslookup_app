package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

type format int

const (
	formatText format = iota
	formatJSON
	formatHTML
)

// outputFormat picks the format: ?format= first, then the Accept header.
// Browsers get HTML. curl, wget and scripts send no Accept or */*, so they
// get plain text, like dig.
func outputFormat(r *http.Request) format {
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "json":
		return formatJSON
	case "text", "txt":
		return formatText
	case "html":
		return formatHTML
	}
	accept := r.Header.Get("Accept")
	switch {
	case strings.Contains(accept, "text/html"):
		return formatHTML
	case strings.Contains(accept, "application/json"):
		return formatJSON
	default:
		return formatText
	}
}

// pageData is everything the HTML template shows
type pageData struct {
	PageTitle      string
	SiteURL        string
	BaseURL        string
	TinylyticsSite string
	ResolverGroups []resolverGroup

	// What was entered in the form
	Input    string
	Type     string
	Resolver string

	Error  string
	Result *resultView
}

// render fills in the fields every page needs and renders the template.
// It renders into a buffer first, so a template error never sends half a page.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, data pageData) {
	data.PageTitle = s.cfg.SiteTitle
	data.SiteURL = s.cfg.SiteURL
	data.TinylyticsSite = s.cfg.TinylyticsSite
	data.ResolverGroups = s.resolverGroups()
	data.BaseURL = s.baseURL(r)
	if data.Resolver == "" {
		data.Resolver = s.cfg.DefaultResolver
	}

	var buf bytes.Buffer
	if err := s.templates.ExecuteTemplate(&buf, "index", data); err != nil {
		slog.Error("rendering template", "error", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	buf.WriteTo(w)
}

// resolverGroup is a group in the resolver dropdown
type resolverGroup struct {
	Label     string
	Resolvers []dnsquery.Resolver
}

// resolverGroups splits the resolvers into encrypted and plain DNS, and
// leaves out a group that has none
func (s *Server) resolverGroups() []resolverGroup {
	encrypted := resolverGroup{Label: "DNS over TLS (encrypted)"}
	plain := resolverGroup{Label: "Plain DNS (not encrypted)"}
	for _, r := range s.cfg.Resolvers {
		if r.Encrypted() {
			encrypted.Resolvers = append(encrypted.Resolvers, r)
		} else {
			plain.Resolvers = append(plain.Resolvers, r)
		}
	}
	var groups []resolverGroup
	for _, g := range []resolverGroup{encrypted, plain} {
		if len(g.Resolvers) > 0 {
			groups = append(groups, g)
		}
	}
	return groups
}

// baseURL is the site's address for links and examples: SITE_URL, or else
// the address the request came in on
func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.SiteURL != "" {
		return s.cfg.SiteURL
	}
	scheme := "http"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// resultView is a lookup result, prepared for the HTML page
type resultView struct {
	Name      string
	IP        string
	Resolver  dnsquery.Resolver
	Records   []dnsquery.Record
	Authority []dnsquery.Record
	Statuses  []statusView
	NXDomain  bool
	Validated bool
	ShareURL  string
	Curl      string
}

type statusView struct {
	Type    string
	Text    string
	Problem bool
}

func (s *Server) newResultView(r *http.Request, req lookupRequest, results []dnsquery.Result) *resultView {
	v := &resultView{
		Name:     req.target.Name,
		Resolver: req.resolver,
		Records:  uniqueRecords(results, false),
	}
	if req.target.IsReverse() {
		v.IP = req.target.IP.String()
	}
	if len(v.Records) == 0 {
		v.Authority = uniqueRecords(results, true)
	}

	ok := 0
	v.Validated = true
	for _, res := range results {
		v.Statuses = append(v.Statuses, statusView{
			Type:    res.Type,
			Text:    statusText(res),
			Problem: res.Error != "" || (res.Status != "NOERROR" && res.Status != "NXDOMAIN"),
		})
		if res.Status == "NXDOMAIN" {
			v.NXDomain = true
		}
		if res.Error == "" {
			ok++
			v.Validated = v.Validated && res.Authenticated
		}
	}
	v.Validated = v.Validated && ok > 0

	base := s.baseURL(r)
	v.ShareURL = base + "/lookup?" + url.Values{
		"name":     {req.input},
		"type":     {req.typeList()},
		"resolver": {req.resolver.Name},
	}.Encode()
	v.Curl = "curl " + s.curlURL(base, req)
	return v
}

// curlURL is the short API address for a request, like
// https://dns.example.com/example.com/mx
func (s *Server) curlURL(base string, req lookupRequest) string {
	name := strings.TrimSuffix(req.target.Name, ".")
	if req.target.IsReverse() {
		name = req.target.IP.String()
	}
	u := base + "/" + url.PathEscape(name)
	if !slices.Equal(req.types, dnsquery.CommonTypes) && !req.target.IsReverse() {
		u += "/" + strings.ToLower(req.typeList())
	}
	if req.resolver.Name != s.cfg.DefaultResolver {
		u = `"` + u + "?resolver=" + req.resolver.Name + `"`
	}
	return u
}

// statusText describes one result, like "NOERROR, 12 ms, DNSSEC validated"
func statusText(res dnsquery.Result) string {
	if res.Error != "" {
		return "error: " + res.Error
	}
	parts := []string{res.Status}
	if res.Status == "NOERROR" && len(res.Answer) == 0 {
		parts = append(parts, "no records")
	}
	parts = append(parts, fmt.Sprintf("%d ms", res.DurationMS))
	if res.Authenticated {
		parts = append(parts, "DNSSEC validated")
	}
	return strings.Join(parts, ", ")
}

// uniqueRecords combines the records of all results. A name with a CNAME
// returns it for every type, so duplicates are left out.
func uniqueRecords(results []dnsquery.Result, authority bool) []dnsquery.Record {
	var out []dnsquery.Record
	seen := map[string]bool{}
	for _, res := range results {
		list := res.Answer
		if authority {
			list = res.Authority
		}
		for _, rec := range list {
			key := rec.Name + " " + rec.Type + " " + rec.Value
			if !seen[key] {
				seen[key] = true
				out = append(out, rec)
			}
		}
	}
	return out
}

type jsonQuery struct {
	Input           string   `json:"input"`
	Name            string   `json:"name"`
	IP              string   `json:"ip,omitempty"`
	Types           []string `json:"types"`
	Resolver        string   `json:"resolver"`
	ResolverAddress string   `json:"resolver_address"`
	Protocol        string   `json:"protocol"`
}

type jsonResponse struct {
	Query   jsonQuery         `json:"query"`
	Results []dnsquery.Result `json:"results"`
}

func newJSONResponse(req lookupRequest, results []dnsquery.Result) jsonResponse {
	q := jsonQuery{
		Input:           req.input,
		Name:            req.target.Name,
		Types:           strings.Split(req.typeList(), ","),
		Resolver:        req.resolver.Name,
		ResolverAddress: req.resolver.Addr,
		Protocol:        req.resolver.Protocol(),
	}
	if req.target.IsReverse() {
		q.IP = req.target.IP.String()
	}
	return jsonResponse{Query: q, Results: results}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

// writeText writes the results like dig does, one record per line. With
// short, only the values are written, like dig +short.
//
// Record values are already cleaned of control characters by dnsquery, so a
// TXT record can't send escape codes to the terminal of a curl user.
func writeText(w http.ResponseWriter, req lookupRequest, results []dnsquery.Result, short bool) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	records := uniqueRecords(results, false)

	if short {
		for _, rec := range records {
			fmt.Fprintln(w, rec.Value)
		}
		return
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "; %s via %s (%s, %s)\n", req.target.Name, req.resolver.Name, req.resolver.Addr, req.resolver.Protocol())
	for _, res := range results {
		fmt.Fprintf(tw, ";; %s\t%s\n", res.Type, statusText(res))
	}
	fmt.Fprintln(tw)

	if len(records) == 0 {
		records = uniqueRecords(results, true)
		if len(records) > 0 {
			fmt.Fprintln(tw, ";; no records found; authority:")
		}
	}
	for _, rec := range records {
		fmt.Fprintf(tw, "%s\t%d\tIN\t%s\t%s\n", rec.Name, rec.TTL, rec.Type, rec.Value)
	}
	tw.Flush()
}

// writeUsage explains the API to curl users who open the home page
func (s *Server) writeUsage(w http.ResponseWriter, r *http.Request, status int) {
	base := s.baseURL(r)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)

	resolvers := make([]string, len(s.cfg.Resolvers))
	for i, res := range s.cfg.Resolvers {
		resolvers[i] = res.Name
		if res.Name == s.cfg.DefaultResolver {
			resolvers[i] += " (default)"
		}
	}

	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	fmt.Fprintf(tw, "%s: %s\n\n", s.cfg.SiteTitle, base)
	fmt.Fprintf(tw, "  curl %s/example.com\tcommon records (%s)\n", base, strings.Join(typeNames(dnsquery.CommonTypes), ", "))
	fmt.Fprintf(tw, "  curl %s/example.com/mx\tone record type\n", base)
	fmt.Fprintf(tw, "  curl %s/example.com/mx,txt\tseveral types, at most %d\n", base, dnsquery.MaxTypes)
	fmt.Fprintf(tw, "  curl %s/8.8.8.8\treverse lookup (PTR)\n", base)
	fmt.Fprintf(tw, "  curl \"%s/example.com/a?short\"\tonly the values, like dig +short\n", base)
	fmt.Fprintf(tw, "  curl \"%s/example.com/a?resolver=%s\"\tpick a resolver\n", base, s.cfg.Resolvers[len(s.cfg.Resolvers)-1].Name)
	fmt.Fprintf(tw, "  curl -H \"Accept: application/json\" %s/example.com\tJSON\n", base)
	tw.Flush()
	fmt.Fprintf(w, "\nRecord types: %s\n", strings.Join(dnsquery.TypeNames(), ", "))
	fmt.Fprintf(w, "Resolvers: %s\n", strings.Join(resolvers, ", "))
}

func typeNames(types []uint16) []string {
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = dnsquery.TypeName(t)
	}
	return names
}
