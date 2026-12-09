package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/miekg/dns"
	"github.com/sbroekhoven/dnslookup_app/internal/dnsquery"
)

// lookupRequest is a checked request, ready to send to a resolver
type lookupRequest struct {
	input    string
	target   dnsquery.Target
	types    []uint16
	resolver dnsquery.Resolver
}

// typeList returns the types as text, like "MX,TXT"
func (q lookupRequest) typeList() string {
	return strings.Join(typeNames(q.types), ",")
}

// home shows the form in a browser, and how to use the API with curl
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	if outputFormat(r) == formatHTML {
		s.render(w, r, http.StatusOK, pageData{})
		return
	}
	s.writeUsage(w, r, http.StatusOK)
}

// lookupFromQuery handles the form: /lookup?name=example.com&type=MX
func (s *Server) lookupFromQuery(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if strings.TrimSpace(q.Get("name")) == "" && outputFormat(r) == formatHTML {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.lookup(w, r, q.Get("name"), q.Get("type"))
}

// lookupFromPath handles /example.com and /example.com/mx
func (s *Server) lookupFromPath(w http.ResponseWriter, r *http.Request) {
	s.lookup(w, r, r.PathValue("name"), r.PathValue("type"))
}

func (s *Server) lookup(w http.ResponseWriter, r *http.Request, name, types string) {
	w.Header().Set("Vary", "Accept")
	w.Header().Set("Cache-Control", "no-store")
	f := outputFormat(r)
	resolverName := r.URL.Query().Get("resolver")
	form := pageData{Input: name, Type: strings.ToUpper(types), Resolver: resolverName}

	req, err := s.parseRequest(name, types, resolverName)
	if err != nil {
		s.fail(w, r, f, http.StatusBadRequest, err, form)
		return
	}
	form.Resolver = req.resolver.Name

	if s.limiter != nil && !s.limiter.allow(s.clientIP(r).String()) {
		w.Header().Set("Retry-After", "60")
		s.fail(w, r, f, http.StatusTooManyRequests, errors.New("too many lookups, please wait a minute and try again"), form)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.fail(w, r, f, http.StatusServiceUnavailable, errors.New("the server is busy, please try again in a moment"), form)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.requestTimeout())
	defer cancel()
	results := s.dns.Lookup(ctx, req.target.Name, req.types, req.resolver)

	switch f {
	case formatJSON:
		writeJSON(w, http.StatusOK, newJSONResponse(req, results))
	case formatText:
		writeText(w, req, results, r.URL.Query().Has("short"))
	default:
		form.Result = s.newResultView(r, req, results)
		s.render(w, r, http.StatusOK, form)
	}
}

// parseRequest checks the name, record types and resolver
func (s *Server) parseRequest(name, types, resolverName string) (lookupRequest, error) {
	target, err := dnsquery.ParseTarget(name, s.cfg.BlockInternalNames)
	if err != nil {
		return lookupRequest{}, err
	}
	typeList, err := dnsquery.ParseTypes(types)
	if err != nil {
		return lookupRequest{}, err
	}
	if typeList == nil {
		typeList = dnsquery.CommonTypes
		if target.IsReverse() {
			typeList = []uint16{dns.TypePTR}
		}
	}
	if resolverName == "" {
		resolverName = s.cfg.DefaultResolver
	}
	resolver, ok := s.cfg.Resolver(resolverName)
	if !ok {
		return lookupRequest{}, fmt.Errorf("%w: unknown resolver; use one of %s",
			dnsquery.ErrInvalidInput, strings.Join(s.cfg.ResolverNames(), ", "))
	}
	return lookupRequest{input: strings.TrimSpace(name), target: target, types: typeList, resolver: resolver}, nil
}

// fail sends an error in the format the client asked for
func (s *Server) fail(w http.ResponseWriter, r *http.Request, f format, status int, err error, form pageData) {
	msg := err.Error()
	// "invalid input: " adds nothing for the visitor
	msg = strings.TrimPrefix(msg, dnsquery.ErrInvalidInput.Error()+": ")
	switch f {
	case formatJSON:
		writeJSON(w, status, map[string]string{"error": msg})
	case formatText:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, "error: %s\n", msg)
	default:
		form.Error = msg
		s.render(w, r, status, form)
	}
}
