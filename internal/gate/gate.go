// Package gate validates bearer JWTs for Traefik's ForwardAuth middleware and
// serves OAuth 2.0 Protected Resource Metadata (RFC 9728) for each route.
package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/time/rate"
)

const (
	maxTokenSize       = 8 << 10
	discoveryPath      = "/.well-known/openid-configuration"
	metadataPathPrefix = "/.well-known/oauth-protected-resource"
	httpTimeout        = 10 * time.Second
	jwksRefresh        = 15 * time.Minute
	unknownKIDRefresh  = time.Minute
	startupRetryMax    = time.Minute
)

// Gate is the HTTP handler. Create it with New and start key loading with Run.
type Gate struct {
	cfg    *Config
	log    *slog.Logger
	client *http.Client
	keys   atomic.Pointer[keyfunc.Keyfunc]
	store  atomic.Pointer[jwkset.Storage]
	mux    *http.ServeMux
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
	g := &Gate{cfg: cfg, log: log, client: &c, mux: http.NewServeMux()}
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

// Run discovers the JWKS URL and loads the keys, retrying until it succeeds
// or ctx ends. Until then every verification fails with 503.
func (g *Gate) Run(ctx context.Context) error {
	wait := time.Second
	for {
		err := g.loadKeys(ctx)
		if err == nil {
			g.log.Info("signing keys loaded", "issuer", g.cfg.Issuer)
			return nil
		}
		g.log.Error("loading signing keys failed; retrying", "error", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, startupRetryMax)
	}
}

// loadKeys makes one attempt. Its refresh goroutines run on a child context
// that is cancelled when the attempt fails, so failed retries leave nothing
// behind.
func (g *Gate) loadKeys(ctx context.Context) (err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer func() {
		if err != nil {
			cancel()
		}
	}()
	jwksURL := g.cfg.JWKSURL
	if jwksURL == "" {
		if jwksURL, err = g.discover(ctx); err != nil {
			return err
		}
	}
	storage, err := jwkset.NewStorageFromHTTP(jwksURL, jwkset.HTTPClientStorageOptions{
		Client:          g.client,
		Ctx:             ctx,
		HTTPTimeout:     httpTimeout,
		RefreshInterval: jwksRefresh,
		RefreshErrorHandler: func(_ context.Context, err error) {
			g.log.Warn("refreshing signing keys failed", "error", err)
		},
	})
	if err != nil {
		return fmt.Errorf("jwks %s: %w", jwksURL, err)
	}
	// A token signed with a new key ID triggers one refetch, at most once a
	// minute, so a key rotation does not wait for the periodic refresh.
	// RateLimitWaitMax bounds the limiter wait and that refetch together, so
	// it covers the HTTP timeout.
	store, err := jwkset.NewHTTPClient(jwkset.HTTPClientOptions{
		HTTPURLs:          map[string]jwkset.Storage{jwksURL: storage},
		RefreshUnknownKID: rate.NewLimiter(rate.Every(unknownKIDRefresh), 1),
		RateLimitWaitMax:  httpTimeout + time.Second,
	})
	if err != nil {
		return fmt.Errorf("jwks client: %w", err)
	}
	keys, err := store.KeyReadAll(ctx)
	if err != nil {
		return fmt.Errorf("jwks %s: %w", jwksURL, err)
	}
	if len(keys) == 0 {
		return fmt.Errorf("jwks %s holds no keys", jwksURL)
	}
	// Without a whitelist keyfunc ignores "use", so an encryption key could
	// verify tokens. Signing keys and keys without "use" are allowed.
	kf, err := keyfunc.New(keyfunc.Options{Ctx: ctx, Storage: store, UseWhitelist: []jwkset.USE{jwkset.UseSig, ""}})
	if err != nil {
		return fmt.Errorf("keyfunc: %w", err)
	}
	s := store
	g.store.Store(&s)
	g.keys.Store(&kf)
	return nil
}

func (g *Gate) discover(ctx context.Context) (string, error) {
	endpoint := strings.TrimSuffix(g.cfg.Issuer, "/") + discoveryPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("discovery %s: status %d", endpoint, resp.StatusCode)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&doc); err != nil {
		return "", fmt.Errorf("discovery %s: %w", endpoint, err)
	}
	if doc.Issuer != g.cfg.Issuer {
		return "", fmt.Errorf("discovery %s: issuer %q does not match %q", endpoint, doc.Issuer, g.cfg.Issuer)
	}
	if err := checkURL("jwks_uri", doc.JWKSURI, g.cfg.AllowHTTPIssuer); err != nil {
		return "", fmt.Errorf("discovery %s: %w", endpoint, err)
	}
	return doc.JWKSURI, nil
}

func (g *Gate) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

// readyz reports 200 once signing keys are loaded and still present.
func (g *Gate) readyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if s := g.store.Load(); s != nil {
		if keys, err := (*s).KeyReadAll(r.Context()); err == nil && len(keys) > 0 {
			_, _ = w.Write([]byte("ready\n"))
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("signing keys not loaded\n"))
}

// verify is the ForwardAuth endpoint. Traefik forwards the original request
// headers; any non-2xx response, with its headers, goes back to the client.
func (g *Gate) verify(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("route")
	route, ok := g.cfg.Routes[name]
	if !ok {
		g.deny(w, r, name, nil, http.StatusNotFound, "", "unknown route", nil)
		return
	}
	kf := g.keys.Load()
	if kf == nil {
		g.deny(w, r, name, nil, http.StatusServiceUnavailable, "", "signing keys not loaded", nil)
		return
	}
	raw, err := bearerToken(r)
	if errors.Is(err, errNoToken) {
		g.deny(w, r, name, route, http.StatusUnauthorized, "", err.Error(), nil)
		return
	}
	if err != nil {
		g.deny(w, r, name, route, http.StatusUnauthorized, "invalid_request", err.Error(), nil)
		return
	}
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods(g.cfg.Algorithms),
		jwt.WithIssuer(g.cfg.Issuer),
		jwt.WithAudience(route.Resource),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(time.Duration(*g.cfg.Leeway)),
	)
	if _, err := parser.ParseWithClaims(raw, claims, (*kf).Keyfunc); err != nil {
		// Claims of a token that failed verification are not trusted or logged.
		g.deny(w, r, name, route, http.StatusUnauthorized, "invalid_token", "invalid token: "+err.Error(), nil)
		return
	}
	if !hasScope(claims, route.Scope) {
		g.deny(w, r, name, route, http.StatusForbidden, "insufficient_scope", "missing scope "+route.Scope, claims)
		return
	}
	if route.upstreamToken != "" {
		w.Header().Set("Authorization", "Bearer "+route.upstreamToken)
	}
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
	http.Error(w, http.StatusText(status), status)
}

var errNoToken = errors.New("no bearer token")

// bearerToken returns the token from the only Authorization header. Tokens in
// query strings, form bodies or cookies are never read.
func bearerToken(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) == 0 {
		return "", errNoToken
	}
	if len(values) > 1 {
		return "", errors.New("more than one Authorization header")
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", errors.New("authorization scheme is not Bearer")
	}
	// RFC 6750 section 2.1: one or more spaces separate the scheme and token.
	token = strings.TrimLeft(token, " ")
	if token == "" || len(token) > maxTokenSize || strings.ContainsAny(token, " \t") {
		return "", errors.New("malformed bearer token")
	}
	return token, nil
}

// hasScope accepts the scope in scp (a string array, or a space-separated
// string) or in scope (a space-separated string).
func hasScope(claims jwt.MapClaims, want string) bool {
	for _, key := range []string{"scp", "scope"} {
		switch v := claims[key].(type) {
		case string:
			if slices.Contains(strings.Fields(v), want) {
				return true
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && s == want {
					return true
				}
			}
		}
	}
	return false
}

// metadata serves RFC 9728 metadata. The resource is rebuilt from the Host
// header and the path after the well-known prefix, so one gate answers for
// every host that Traefik routes here.
func (g *Gate) metadata(w http.ResponseWriter, r *http.Request) {
	// Resources are validated to a canonical form: lowercase host, no port,
	// unescaped path. A request for any other form matches nothing.
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil && strings.HasSuffix(host, ":443") {
		host = h
	}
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
	}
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
