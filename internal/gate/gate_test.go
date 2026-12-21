package gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	metricsResource = "https://metrics.example.test/mcp"
	logsResource    = "https://logs.example.test/mcp"
)

// A fixed test value, built at runtime so secret scanners do not flag it.
var upstreamToken = strings.Repeat("0123456789abcdef", 4)

// issuer is a fake OIDC provider that serves discovery and a JWKS.
type issuer struct {
	srv  *httptest.Server
	mu   sync.Mutex
	keys map[string]*rsa.PrivateKey
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	is := &issuer{keys: map[string]*rsa.PrivateKey{}}
	is.addKey(t, "k1")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   is.srv.URL,
			"jwks_uri": is.srv.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		is.mu.Lock()
		defer is.mu.Unlock()
		keys := make([]map[string]string, 0, len(is.keys))
		for kid, k := range is.keys {
			keys = append(keys, map[string]string{
				"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	is.srv = httptest.NewServer(mux)
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) addKey(t *testing.T, kid string) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is.mu.Lock()
	is.keys[kid] = k
	is.mu.Unlock()
	return k
}

func (is *issuer) key(kid string) *rsa.PrivateKey {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.keys[kid]
}

// token returns a token signed with key kid, with claims merged over valid
// defaults for the metrics route.
func (is *issuer) token(t *testing.T, kid string, claims jwt.MapClaims) string {
	t.Helper()
	now := time.Now()
	base := jwt.MapClaims{
		"iss":       is.srv.URL,
		"sub":       "user-1",
		"client_id": "copilot-app",
		"aud":       []string{metricsResource},
		"scp":       []string{"read:metrics"},
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
		"jti":       "jti-1",
	}
	for k, v := range claims {
		if v == nil {
			delete(base, k)
			continue
		}
		base[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, base)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(is.key(kid))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testConfig(t *testing.T, iss string) *Config {
	t.Helper()
	raw := `{
		"issuer": "` + iss + `",
		"allow_http_issuer": true,
		"routes": {
			"metrics": {"resource": "` + metricsResource + `", "scope": "read:metrics",
				"resource_name": "Metrics", "upstream_token_env": "UPSTREAM"},
			"logs": {"resource": "` + logsResource + `", "scope": "read:logs"}
		}
	}`
	cfg, err := ParseConfig([]byte(raw), func(k string) string {
		if k == "UPSTREAM" {
			return upstreamToken
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newGate(t *testing.T, is *issuer) *Gate {
	t.Helper()
	g := New(testConfig(t, is.srv.URL), slog.New(slog.NewTextHandler(io.Discard, nil)), is.srv.Client())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := g.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	return g
}

func do(g *Gate, target string, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func bearer(tok string) http.Header {
	return http.Header{"Authorization": {"Bearer " + tok}}
}

func TestVerifyAllowsAndSwapsToken(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	rec := do(g, "/verify/metrics", bearer(is.token(t, "k1", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, body %q", rec.Code, rec.Body)
	}
	if got := rec.Header().Get("Authorization"); got != "Bearer "+upstreamToken {
		t.Fatalf("upstream Authorization = %q", got)
	}
}

func TestVerifyAcceptsSpaceSeparatedScope(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	tok := is.token(t, "k1", jwt.MapClaims{"scp": nil, "scope": "openid read:metrics"})
	if rec := do(g, "/verify/metrics", bearer(tok)); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestVerifyWithoutUpstreamTokenSetsNoAuthorization(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	tok := is.token(t, "k1", jwt.MapClaims{"aud": logsResource, "scp": []string{"read:logs"}})
	rec := do(g, "/verify/logs", bearer(tok))
	if rec.Code != http.StatusOK || rec.Header().Get("Authorization") != "" {
		t.Fatalf("status %d, Authorization %q", rec.Code, rec.Header().Get("Authorization"))
	}
}

func TestVerifyRejects(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	other := newIssuer(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(method jwt.SigningMethod, key any, claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(method, claims)
		tok.Header["kid"] = "k1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	valid := jwt.MapClaims{
		"iss": is.srv.URL, "aud": metricsResource, "scp": "read:metrics",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
	}
	n := len(is.key("k1").N.Bytes())
	hmacWithPublicKey := signed(jwt.SigningMethodHS256, is.key("k1").N.Bytes()[:n], valid)

	tests := []struct {
		name    string
		route   string
		header  http.Header
		status  int
		errCode string
	}{
		{"no token", "metrics", nil, 401, ""},
		{"basic auth", "metrics", http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}}, 401, "invalid_request"},
		{"two headers", "metrics", http.Header{"Authorization": {"Bearer a.b.c", "Bearer a.b.c"}}, 401, "invalid_request"},
		{"garbage", "metrics", bearer("not-a-jwt"), 401, "invalid_token"},
		{"wrong audience", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"aud": logsResource})), 401, "invalid_token"},
		{"metrics token on logs", "logs", bearer(is.token(t, "k1", jwt.MapClaims{"scp": []string{"read:metrics", "read:logs"}})), 401, "invalid_token"},
		{"missing scope", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scp": []string{"read:logs"}})), 403, "insufficient_scope"},
		{"no scope", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scp": nil})), 403, "insufficient_scope"},
		{"expired", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})), 401, "invalid_token"},
		{"no expiry", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"exp": nil})), 401, "invalid_token"},
		{"not yet valid", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"nbf": time.Now().Add(time.Hour).Unix()})), 401, "invalid_token"},
		{"issued in the future", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iat": time.Now().Add(time.Hour).Unix()})), 401, "invalid_token"},
		{"wrong issuer claim", "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iss": "https://evil.example.test"})), 401, "invalid_token"},
		{"other issuer's key", "metrics", bearer(other.token(t, "k1", jwt.MapClaims{"iss": is.srv.URL})), 401, "invalid_token"},
		{"alg none", "metrics", bearer(signed(jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, valid)), 401, "invalid_token"},
		{"HMAC with the public key", "metrics", bearer(hmacWithPublicKey), 401, "invalid_token"},
		{"ES256 not allowed", "metrics", bearer(signed(jwt.SigningMethodES256, ecKey, valid)), 401, "invalid_token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(g, "/verify/"+tc.route, tc.header)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			if rec.Header().Get("Authorization") != "" {
				t.Fatal("a refused request must not get the upstream token")
			}
			challenge := rec.Header().Get("WWW-Authenticate")
			wantMeta := `resource_metadata="https://metrics.example.test/.well-known/oauth-protected-resource/mcp"`
			if tc.route == "logs" {
				wantMeta = `resource_metadata="https://logs.example.test/.well-known/oauth-protected-resource/mcp"`
			}
			if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, wantMeta) {
				t.Fatalf("challenge %q", challenge)
			}
			hasCode := strings.Contains(challenge, "error=")
			if tc.errCode == "" && hasCode || tc.errCode != "" && !strings.Contains(challenge, `error="`+tc.errCode+`"`) {
				t.Fatalf("challenge %q, want error code %q", challenge, tc.errCode)
			}
		})
	}
}

func TestBearerSeparator(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	tok := is.token(t, "k1", nil)
	for _, tc := range []struct {
		header string
		status int
	}{
		{"Bearer  " + tok, http.StatusOK},
		{"bearer   " + tok, http.StatusOK},
		{"Bearer\t" + tok, http.StatusUnauthorized},
		{"Bearer " + tok + " x", http.StatusUnauthorized},
		{"Bearer   ", http.StatusUnauthorized},
	} {
		rec := do(g, "/verify/metrics", http.Header{"Authorization": {tc.header}})
		if rec.Code != tc.status {
			t.Errorf("%q: status %d, want %d", strings.ReplaceAll(tc.header, tok, "<token>"), rec.Code, tc.status)
		}
	}
}

// jwksServer serves keys as given, with discovery pointing at them.
func jwksServer(t *testing.T, keys []map[string]string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func rsaJWK(k *rsa.PrivateKey, kid, use string) map[string]string {
	m := map[string]string{
		"kty": "RSA", "kid": kid, "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
	}
	if use != "" {
		m["use"] = use
	}
	return m
}

func TestKeyUse(t *testing.T) {
	enc, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	noUse, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := jwksServer(t, []map[string]string{rsaJWK(enc, "enc", "enc"), rsaJWK(noUse, "plain", "")})
	g := New(testConfig(t, srv.URL), slog.New(slog.NewTextHandler(io.Discard, nil)), srv.Client())
	if err := g.loadKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := jwt.MapClaims{"iss": srv.URL, "aud": metricsResource, "scp": "read:metrics", "sub": "u",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	sign := func(key *rsa.PrivateKey, kid string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if rec := do(g, "/verify/metrics", bearer(sign(enc, "enc"))); rec.Code != http.StatusUnauthorized {
		t.Errorf("encryption-only key: status %d, want 401", rec.Code)
	}
	if rec := do(g, "/verify/metrics", bearer(sign(noUse, "plain"))); rec.Code != http.StatusOK {
		t.Errorf("key without use: status %d, want 200", rec.Code)
	}
}

func TestKeyLoadingDoesNotFollowRedirects(t *testing.T) {
	is := newIssuer(t)
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, is.srv.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	cfg := testConfig(t, is.srv.URL)
	cfg.JWKSURL = redirect.URL + "/.well-known/jwks.json"
	g := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), redirect.Client())
	if err := g.loadKeys(t.Context()); err == nil {
		t.Fatal("JWKS behind a redirect loaded")
	}

	cfg = testConfig(t, is.srv.URL)
	cfg.Issuer = redirect.URL
	g = New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), redirect.Client())
	if err := g.loadKeys(t.Context()); err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("discovery behind a redirect: err = %v", err)
	}
}

func TestVerifyIgnoresTokensOutsideTheHeader(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	tok := is.token(t, "k1", nil)
	req := httptest.NewRequest(http.MethodGet, "/verify/metrics?access_token="+tok, nil)
	req.AddCookie(&http.Cookie{Name: "access_token", Value: tok})
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestVerifyUnknownRoute(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	rec := do(g, "/verify/nope", bearer(is.token(t, "k1", nil)))
	if rec.Code != http.StatusNotFound || rec.Header().Get("Authorization") != "" {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestVerifyFailsClosedBeforeKeysLoad(t *testing.T) {
	is := newIssuer(t)
	g := New(testConfig(t, is.srv.URL), slog.New(slog.NewTextHandler(io.Discard, nil)), is.srv.Client())
	if rec := do(g, "/verify/metrics", bearer(is.token(t, "k1", nil))); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
	if rec := do(g, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz %d", rec.Code)
	}
	if rec := do(g, "/healthz", nil); rec.Code != http.StatusOK {
		t.Fatalf("healthz %d", rec.Code)
	}
}

func TestKeyRotationRefetchesUnknownKeyID(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	is.addKey(t, "k2")
	if rec := do(g, "/verify/metrics", bearer(is.token(t, "k2", nil))); rec.Code != http.StatusOK {
		t.Fatalf("token with a new key ID: status %d", rec.Code)
	}
}

func TestDiscoveryRejectsIssuerMismatch(t *testing.T) {
	is := newIssuer(t)
	cfg := testConfig(t, is.srv.URL)
	cfg.Issuer = is.srv.URL + "/"
	g := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), is.srv.Client())
	if err := g.loadKeys(context.Background()); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v", err)
	}
}

func TestMetadata(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
	req.Host = "metrics.example.test"
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var doc struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		BearerMethods        []string `json:"bearer_methods_supported"`
		Scopes               []string `json:"scopes_supported"`
		Name                 string   `json:"resource_name"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Resource != metricsResource || len(doc.AuthorizationServers) != 1 || doc.AuthorizationServers[0] != is.srv.URL ||
		strings.Join(doc.Scopes, ",") != "read:metrics" || strings.Join(doc.BearerMethods, ",") != "header" || doc.Name != "Metrics" {
		t.Fatalf("metadata %+v", doc)
	}
	for _, tc := range []struct{ host, path string }{
		{"metrics.example.test", "/.well-known/oauth-protected-resource"},
		{"metrics.example.test", "/.well-known/oauth-protected-resource/other"},
		{"evil.example.test", "/.well-known/oauth-protected-resource/mcp"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s%s: status %d", tc.host, tc.path, rec.Code)
		}
	}
}

func TestParseConfigRejects(t *testing.T) {
	env := func(k string) string {
		if k == "SHORT" {
			return "short"
		}
		return ""
	}
	route := `"r": {"resource": "https://a.example.test/mcp", "scope": "read:a"}`
	tests := map[string]string{
		"http issuer":      `{"issuer": "http://id.example.test", "routes": {` + route + `}}`,
		"empty issuer":     `{"issuer": "${MISSING}", "routes": {` + route + `}}`,
		"no routes":        `{"issuer": "https://id.example.test", "routes": {}}`,
		"HMAC algorithm":   `{"issuer": "https://id.example.test", "algorithms": ["HS256"], "routes": {` + route + `}}`,
		"none algorithm":   `{"issuer": "https://id.example.test", "algorithms": ["none"], "routes": {` + route + `}}`,
		"unknown field":    `{"issuer": "https://id.example.test", "typo": 1, "routes": {` + route + `}}`,
		"http resource":    `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "http://a.example.test/mcp", "scope": "x"}}}`,
		"trailing slash":   `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp/", "scope": "x"}}}`,
		"explicit port":    `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test:443/mcp", "scope": "x"}}}`,
		"escaped path":     `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp%2Frpc", "scope": "x"}}}`,
		"dot segment":      `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/x/../mcp", "scope": "x"}}}`,
		"uppercase host":   `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://A.example.test/mcp", "scope": "x"}}}`,
		"two scopes":       `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "a b"}}}`,
		"bad route name":   `{"issuer": "https://id.example.test", "routes": {"R/x": {"resource": "https://a.example.test/mcp", "scope": "x"}}}`,
		"missing upstream": `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "MISSING"}}}`,
		"short upstream":   `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "SHORT"}}}`,
		"leeway too long":  `{"issuer": "https://id.example.test", "leeway": "1h", "routes": {` + route + `}}`,
		"trailing object":  `{"issuer": "https://id.example.test", "routes": {` + route + `}} {"issuer": "https://other.example.test"}`,
		"trailing garbage": `{"issuer": "https://id.example.test", "routes": {` + route + `}} garbage`,
		"duplicate resource": `{"issuer": "https://id.example.test", "routes": {"a": {"resource": "https://a.example.test/mcp", "scope": "x"},
			"b": {"resource": "https://a.example.test/mcp", "scope": "y"}}}`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseConfig([]byte(raw), env); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseConfigExpandsEnvironment(t *testing.T) {
	raw := `{"issuer": "https://id.${DOMAIN}", "routes": {"r": {"resource": "https://a.${DOMAIN}/mcp", "scope": "x"}}}`
	cfg, err := ParseConfig([]byte(raw), func(k string) string {
		if k == "DOMAIN" {
			return "example.test"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Issuer != "https://id.example.test" || cfg.Routes["r"].Resource != "https://a.example.test/mcp" {
		t.Fatalf("%+v", cfg)
	}
	if strings.Join(cfg.Algorithms, ",") != "RS256" || *cfg.Leeway != Duration(30*time.Second) {
		t.Fatalf("defaults %v %v", cfg.Algorithms, *cfg.Leeway)
	}
}

func TestParseConfigKeepsZeroLeeway(t *testing.T) {
	raw := `{"issuer": "https://id.example.test", "leeway": "0s", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x"}}}`
	cfg, err := ParseConfig([]byte(raw), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if *cfg.Leeway != 0 {
		t.Fatalf("leeway %v", *cfg.Leeway)
	}
}

func TestDecisionLogOmitsQueryAndTokens(t *testing.T) {
	is := newIssuer(t)
	var buf strings.Builder
	g := New(testConfig(t, is.srv.URL), slog.New(slog.NewJSONHandler(&syncWriter{w: &buf}, nil)), is.srv.Client())
	if err := g.loadKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	tok := is.token(t, "k1", nil)
	h := bearer(tok)
	h.Set("X-Forwarded-Uri", "/mcp?access_token=secret-in-query#frag")
	if rec := do(g, "/verify/metrics", h); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	logged := buf.String()
	for _, leak := range []string{"secret-in-query", tok, upstreamToken} {
		if strings.Contains(logged, leak) {
			t.Fatalf("log contains %q: %s", leak, logged)
		}
	}
	if !strings.Contains(logged, `"uri":"/mcp"`) || !strings.Contains(logged, `"sub":"user-1"`) {
		t.Fatalf("log %s", logged)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
