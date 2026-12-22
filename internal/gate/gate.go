// Package gate validates bearer JWTs for Traefik's ForwardAuth middleware and
// serves OAuth 2.0 Protected Resource Metadata (RFC 9728) for each route.
package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

const metadataPathPrefix = "/.well-known/oauth-protected-resource"

// Gate is the HTTP handler. Create it with New and start key loading with Run.
type Gate struct {
	cfg        *Config
	log        *slog.Logger
	client     *http.Client
	keys       atomic.Pointer[keySet]
	refreshSem chan struct{}
	unknownKID *rate.Limiter
	kidMu      sync.Mutex
	kidDone    chan struct{}
	// foregroundWait bounds how long a request waits for an unknown-kid
	// refresh, well inside the server's write timeout.
	foregroundWait time.Duration
	now            func() time.Time
	mux            *http.ServeMux
}

// New returns a Gate for a validated configuration. client is used for the
// discovery and JWKS requests; nil means a client with a 10 second timeout.
// Redirects are never followed, whatever the client's own policy: a redirect
// could move the key source to plain HTTP or to another host.
func New(cfg *Config, log *slog.Logger, client *http.Client) *Gate {
	c := http.Client{Timeout: httpTimeout}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	g := &Gate{
		cfg: cfg, log: log, client: &c, mux: http.NewServeMux(), now: time.Now,
		unknownKID: rate.NewLimiter(rate.Every(unknownKIDRefresh), 1),
		refreshSem: make(chan struct{}, 1), foregroundWait: foregroundWait,
	}
	g.mux.HandleFunc("GET /healthz", g.healthz)
	g.mux.HandleFunc("GET /readyz", g.readyz)
	g.mux.HandleFunc("/verify/{route}", g.verify)
	g.mux.HandleFunc("GET "+metadataPathPrefix+"/{rest...}", g.metadata)
	g.mux.HandleFunc("GET "+metadataPathPrefix, g.metadata)
	return g
}

// ServeHTTP implements http.Handler.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	g.mux.ServeHTTP(w, r)
}

func (g *Gate) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// readyz reports 200 while the signing keys are loaded and not too stale.
func (g *Gate) readyz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if g.currentKeys() == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("signing keys not loaded or stale\n"))
		return
	}
	_, _ = w.Write([]byte("ready\n"))
}

// verify is the ForwardAuth endpoint. Traefik forwards the original request
// headers; any non-2xx response, with its headers, goes back to the client.
func (g *Gate) verify(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("route")
	// Checked first: only the proxy that runs the ForwardAuth middleware may
	// ask, so a direct caller learns nothing about routes or tokens.
	if !g.fromTrustedProxy(r) {
		g.deny(w, r, name, nil, http.StatusForbidden, "", "request not from a trusted proxy", nil)
		return
	}
	route, ok := g.cfg.Routes[name]
	if !ok {
		g.deny(w, r, name, nil, http.StatusNotFound, "", "unknown route", nil)
		return
	}
	if err := checkForwarded(r.Header, route); err != nil {
		// A new token would not help, so no challenge.
		g.deny(w, r, name, nil, http.StatusForbidden, "", err.Error(), nil)
		return
	}
	ks := g.currentKeys()
	if ks == nil {
		g.deny(w, r, name, nil, http.StatusServiceUnavailable, "", "signing keys not loaded or stale", nil)
		return
	}
	raw, err := bearerToken(r.Header.Values("Authorization"))
	if errors.Is(err, errNoToken) {
		g.deny(w, r, name, route, http.StatusUnauthorized, "", err.Error(), nil)
		return
	}
	if err != nil {
		g.deny(w, r, name, route, http.StatusUnauthorized, "invalid_request", err.Error(), nil)
		return
	}
	claims, err := g.validate(raw, route, g.keyFor(ks))
	if errors.Is(err, errKeysUnavailable) {
		// The keys went stale while this request waited for a refresh: an
		// outage, not a bad token, so no challenge.
		g.deny(w, r, name, nil, http.StatusServiceUnavailable, "", err.Error(), nil)
		return
	}
	if err != nil {
		// Claims of a token that failed verification are not trusted or logged.
		g.deny(w, r, name, route, http.StatusUnauthorized, "invalid_token", "invalid token: "+err.Error(), nil)
		return
	}
	ok, err = hasScope(claims, route.Scope)
	if err != nil {
		g.deny(w, r, name, route, http.StatusUnauthorized, "invalid_token", "invalid token: "+err.Error(), claims)
		return
	}
	if !ok {
		g.deny(w, r, name, route, http.StatusForbidden, "insufficient_scope", "missing scope "+route.Scope, claims)
		return
	}
	w.Header().Set("Authorization", "Bearer "+route.upstreamToken)
	g.log.Info("allowed", append(requestAttrs(r, name), claimAttrs(claims)...)...)
	w.WriteHeader(http.StatusOK)
}

// deny writes the refusal. 401 and 403 carry an RFC 6750 challenge that
// points at the route's RFC 9728 metadata. code is the RFC 6750 error code;
// a request without credentials gets none (section 3.1).
func (g *Gate) deny(w http.ResponseWriter, r *http.Request, name string, route *Route, status int, code, reason string,
	claims jwt.MapClaims) {
	attrs := append(requestAttrs(r, name), "status", status, "reason", reason)
	g.log.Info("denied", append(attrs, claimAttrs(claims)...)...)
	if route != nil && (status == http.StatusUnauthorized || status == http.StatusForbidden) {
		challenge := fmt.Sprintf(`Bearer resource_metadata="%s", scope="%s"`, metadataURL(route.Resource), route.Scope)
		if code != "" {
			challenge += fmt.Sprintf(`, error="%s"`, code)
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "5")
	}
	http.Error(w, http.StatusText(status), status)
}

// fromTrustedProxy reports whether the connection comes from one of the
// configured trusted proxies. The peer address is used, never a header.
func (g *Gate) fromTrustedProxy(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr := ap.Addr().Unmap().WithZone("")
	for _, p := range g.cfg.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// checkForwarded cross-checks the headers Traefik adds to every ForwardAuth
// request. The route comes from the forwardAuth URL, so a forwarded host that
// is not the route's host means the middleware is attached to the wrong
// router. Both headers are required: a request without them did not come
// through the ForwardAuth middleware, so it fails closed.
func checkForwarded(h http.Header, route *Route) error {
	hosts := h.Values("X-Forwarded-Host")
	if len(hosts) == 0 {
		return errors.New("missing X-Forwarded-Host")
	}
	// A comma means a coalesced list, whose first part could be read as the
	// host and the rest as a port.
	if len(hosts) > 1 || strings.Contains(hosts[0], ",") {
		return errors.New("repeated X-Forwarded-Host")
	}
	if normalizeHost(hosts[0]) != route.host {
		return errors.New("forwarded host does not match the route")
	}
	protos := h.Values("X-Forwarded-Proto")
	if len(protos) == 0 {
		return errors.New("missing X-Forwarded-Proto")
	}
	if len(protos) > 1 || !strings.EqualFold(protos[0], "https") {
		return errors.New("forwarded scheme is not https")
	}
	return nil
}

// normalizeHost lowercases a host and drops a port, IPv6 brackets and a
// trailing dot, to compare it with url.URL.Hostname of the resource.
func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.TrimSuffix(host, ".")
}

// metadata serves RFC 9728 metadata. The resource is rebuilt from the Host
// header and the path after the well-known prefix, so one gate answers for
// every host that Traefik routes here.
func (g *Gate) metadata(w http.ResponseWriter, r *http.Request) {
	// Resources are validated to a canonical form: lowercase host, no port,
	// unescaped path. A request for any other form matches nothing.
	// Only the default port is dropped; IPv6 brackets stay.
	host := strings.TrimSuffix(strings.ToLower(r.Host), ":443")
	resource := (&url.URL{Scheme: "https", Host: host, Path: "/" + r.PathValue("rest")}).String()
	resource = strings.TrimSuffix(resource, "/")
	for _, route := range g.cfg.Routes {
		if route.Resource != resource {
			continue
		}
		doc := map[string]any{
			"resource":                 route.Resource,
			"authorization_servers":    []string{g.cfg.Issuer},
			"bearer_methods_supported": []string{"header"},
			"scopes_supported":         []string{route.Scope},
		}
		if route.ResourceName != "" {
			doc["resource_name"] = route.ResourceName
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		// The document is public; browser-based MCP clients fetch it cross-origin.
		w.Header().Set("Access-Control-Allow-Origin", "*")
		_ = json.NewEncoder(w).Encode(doc)
		return
	}
	http.NotFound(w, r)
}

func requestAttrs(r *http.Request, route string) []any {
	return []any{
		"route", route,
		"method", r.Header.Get("X-Forwarded-Method"),
		"host", r.Header.Get("X-Forwarded-Host"),
		"uri", withoutQuery(r.Header.Get("X-Forwarded-Uri")),
		"client_ip", firstForwardedFor(r),
		"peer", peerIP(r),
	}
}

// peerIP is the address of the connection, which for an allowed request is
// the trusted proxy.
func peerIP(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return ""
}

func firstForwardedFor(r *http.Request) string {
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
	return strings.TrimSpace(first)
}

// withoutQuery drops the query string and fragment, which can carry
// credentials such as access_token, before the URI is logged.
func withoutQuery(uri string) string {
	uri, _, _ = strings.Cut(uri, "#")
	uri, _, _ = strings.Cut(uri, "?")
	return uri
}

// claimAttrs logs identifying claims only; the token itself is never logged.
func claimAttrs(claims jwt.MapClaims) []any {
	var attrs []any
	for _, key := range []string{"sub", "client_id", "jti"} {
		if v, ok := claims[key].(string); ok && v != "" {
			attrs = append(attrs, key, v)
		}
	}
	return attrs
}
