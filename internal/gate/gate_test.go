package gate

import (
	"context"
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
	metricsMetadata = "https://metrics.example.test/.well-known/oauth-protected-resource/mcp"
	logsMetadata    = "https://logs.example.test/.well-known/oauth-protected-resource/mcp"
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
			keys = append(keys, rsaJWK(k, kid, "sig"))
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

// claims returns valid access token claims for the metrics route, with
// overrides merged in; a nil override deletes the claim.
func (is *issuer) claims(overrides jwt.MapClaims) jwt.MapClaims {
	now := time.Now()
	c := jwt.MapClaims{
		"iss":       is.srv.URL,
		"sub":       "user-1",
		"client_id": "copilot-app",
		"aud":       []string{metricsResource},
		"scope":     "read:metrics",
		"iat":       now.Unix(),
		"exp":       now.Add(5 * time.Minute).Unix(),
		"jti":       "jti-1",
	}
	for k, v := range overrides {
		if v == nil {
			delete(c, k)
			continue
		}
		c[k] = v
	}
	return c
}

// sign signs claims with method and key. The header starts as an RFC 9068
// access token header with kid; overrides are merged in, nil deletes.
func sign(t *testing.T, method jwt.SigningMethod, key any, kid string, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	tok.Header["typ"] = "at+jwt"
	tok.Header["kid"] = kid
	for k, v := range header {
		if v == nil {
			delete(tok.Header, k)
			continue
		}
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// token returns a valid RS256 token signed with key kid, with claim overrides.
func (is *issuer) token(t *testing.T, kid string, overrides jwt.MapClaims) string {
	t.Helper()
	return sign(t, jwt.SigningMethodRS256, is.key(kid), kid, nil, is.claims(overrides))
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

func testConfigJSON(iss, extra string) string {
	return `{
		"issuer": "` + iss + `",
		"allow_http_issuer": true` + extra + `,
		"routes": {
			"metrics": {"resource": "` + metricsResource + `", "scope": "read:metrics",
				"resource_name": "Metrics", "upstream_token_env": "UPSTREAM"},
			"logs": {"resource": "` + logsResource + `", "scope": "read:logs",
				"allowed_clients": ["copilot-app"], "upstream_token_env": "UPSTREAM"}
		}
	}`
}

func testEnv(k string) string {
	if k == "UPSTREAM" {
		return upstreamToken
	}
	return ""
}

func testConfig(t *testing.T, iss string) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(testConfigJSON(iss, "")), testEnv)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func loadedGate(t *testing.T, cfg *Config, client *http.Client) *Gate {
	t.Helper()
	g := New(cfg, discard(), client)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := g.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	return g
}

func newGate(t *testing.T, is *issuer) *Gate {
	t.Helper()
	return loadedGate(t, testConfig(t, is.srv.URL), is.srv.Client())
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

// with returns a copy of h with key set to values.
func with(h http.Header, key string, values ...string) http.Header {
	c := h.Clone()
	c[http.CanonicalHeaderKey(key)] = values
	return c
}

func TestVerifyAllowsAndSwapsToken(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	for name, tok := range map[string]string{
		"aud list":                 is.token(t, "k1", nil),
		"aud string":               is.token(t, "k1", jwt.MapClaims{"aud": metricsResource}),
		"aud with the issuer":      is.token(t, "k1", jwt.MapClaims{"aud": []string{is.srv.URL, metricsResource}}),
		"several scopes":           is.token(t, "k1", jwt.MapClaims{"scope": "openid read:metrics"}),
		"application/at+jwt":       sign(t, jwt.SigningMethodRS256, is.key("k1"), "k1", map[string]any{"typ": "application/at+JWT"}, is.claims(nil)),
		"lifetime at the 1h limit": is.token(t, "k1", jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()}),
		"allowed client on logs":   is.token(t, "k1", jwt.MapClaims{"aud": logsResource, "scope": "read:logs"}),
	} {
		t.Run(name, func(t *testing.T) {
			target := "/verify/metrics"
			if strings.Contains(name, "logs") {
				target = "/verify/logs"
			}
			rec := do(g, target, bearer(tok))
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, body %q", rec.Code, rec.Body)
			}
			if got := rec.Header().Get("Authorization"); got != "Bearer "+upstreamToken {
				t.Fatalf("upstream Authorization = %q", got)
			}
		})
	}
}

func TestVerifyWithoutUpstreamTokenSetsNoAuthorization(t *testing.T) {
	is := newIssuer(t)
	cfg := testConfig(t, is.srv.URL)
	cfg.Routes["logs"].upstreamToken = ""
	g := loadedGate(t, cfg, is.srv.Client())
	tok := is.token(t, "k1", jwt.MapClaims{"aud": logsResource, "scope": "read:logs"})
	rec := do(g, "/verify/logs", bearer(tok))
	if rec.Code != http.StatusOK || rec.Header().Get("Authorization") != "" {
		t.Fatalf("status %d, Authorization %q", rec.Code, rec.Header().Get("Authorization"))
	}
}

// TestRoutingThreats covers threat-model.md T30 to T36.
func TestRoutingThreats(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	ok := bearer(is.token(t, "k1", nil))
	tests := []struct {
		name   string
		target string
		header http.Header
		status int
	}{
		{"T30_unknown_route", "/verify/nope", ok, http.StatusNotFound},
		{"T31_forwarded_host_of_another_route", "/verify/metrics", with(ok, "X-Forwarded-Host", "logs.example.test"), http.StatusForbidden},
		{"T31_forwarded_host_suffix", "/verify/metrics", with(ok, "X-Forwarded-Host", "metrics.example.test.evil.example"), http.StatusForbidden},
		{"T32_repeated_forwarded_host", "/verify/metrics", with(ok, "X-Forwarded-Host", "metrics.example.test", "metrics.example.test"), http.StatusForbidden},
		{"T32_comma_joined_forwarded_host", "/verify/metrics", with(ok, "X-Forwarded-Host", "metrics.example.test:443, logs.example.test"), http.StatusForbidden},
		{"T32_repeated_forwarded_proto", "/verify/metrics", with(ok, "X-Forwarded-Proto", "https", "https"), http.StatusForbidden},
		{"T33_host_uppercase", "/verify/metrics", with(ok, "X-Forwarded-Host", "METRICS.example.test"), http.StatusOK},
		{"T33_host_with_port", "/verify/metrics", with(ok, "X-Forwarded-Host", "metrics.example.test:443"), http.StatusOK},
		{"T33_host_trailing_dot", "/verify/metrics", with(ok, "X-Forwarded-Host", "metrics.example.test."), http.StatusOK},
		{"T34_plain_http", "/verify/metrics", with(ok, "X-Forwarded-Proto", "http"), http.StatusForbidden},
		{"T34_https", "/verify/metrics", with(ok, "X-Forwarded-Proto", "HTTPS"), http.StatusOK},
		{"T35_uppercase_route", "/verify/METRICS", ok, http.StatusNotFound},
		{"T35_encoded_slash", "/verify/metrics%2Fx", ok, http.StatusNotFound},
		{"T35_dot_segment", "/verify/x/../metrics", ok, http.StatusTemporaryRedirect},
		{"T36_forwarded_uri_and_method", "/verify/metrics", with(with(ok, "X-Forwarded-Uri", "/admin/../../x?a=b"), "X-Forwarded-Method", "DELETE"), http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(g, tc.target, tc.header)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			if tc.status != http.StatusOK {
				if rec.Header().Get("Authorization") != "" {
					t.Fatal("a refused request must not get the upstream token")
				}
				if c := rec.Header().Get("WWW-Authenticate"); c != "" {
					t.Fatalf("challenge %q on a routing denial", c)
				}
			}
		})
	}
	t.Run("T33_host_forms", func(t *testing.T) {
		for in, want := range map[string]string{
			"[2001:db8::1]":             "2001:db8::1",
			"[2001:DB8::1]:443":         "2001:db8::1",
			"Metrics.Example.Test.:443": "metrics.example.test",
			" metrics.example.test ":    "metrics.example.test",
		} {
			if got := normalizeHost(in); got != want {
				t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
			}
		}
	})
	t.Run("T36_invalid_token_stays_invalid", func(t *testing.T) {
		h := with(bearer("a.b.c"), "X-Forwarded-Uri", "/mcp")
		if rec := do(g, "/verify/metrics", h); rec.Code != http.StatusUnauthorized {
			t.Fatalf("status %d", rec.Code)
		}
	})
}

// TestAvailabilityThreats covers T41.
func TestAvailabilityThreats(t *testing.T) {
	t.Run("T41_before_keys_load", func(t *testing.T) {
		is := newIssuer(t)
		g := New(testConfig(t, is.srv.URL), discard(), is.srv.Client())
		rec := do(g, "/verify/metrics", bearer(is.token(t, "k1", nil)))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" ||
			rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("Authorization") != "" {
			t.Fatalf("status %d, headers %v", rec.Code, rec.Header())
		}
		if rec := do(g, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("readyz %d", rec.Code)
		}
		if rec := do(g, "/healthz", nil); rec.Code != http.StatusOK {
			t.Fatalf("healthz %d", rec.Code)
		}
	})
}

// TestSecretThreats covers T38; T37 is asserted on every denial in the
// other threat tables.
func TestSecretThreats(t *testing.T) {
	is := newIssuer(t)
	var buf strings.Builder
	g := New(testConfig(t, is.srv.URL), slog.New(slog.NewJSONHandler(&syncWriter{w: &buf}, nil)), is.srv.Client())
	if err := g.loadKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	tok := is.token(t, "k1", nil)
	h := with(bearer(tok), "X-Forwarded-Uri", "/mcp?access_token=secret-in-query#frag")
	if rec := do(g, "/verify/metrics", h); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	expired := is.token(t, "k1", jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()})
	if rec := do(g, "/verify/metrics", with(bearer(expired), "X-Forwarded-Uri", "/mcp?code=secret-in-query")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", rec.Code)
	}
	t.Run("T38_logs_without_secrets", func(t *testing.T) {
		logged := buf.String()
		for _, leak := range []string{"secret-in-query", tok, expired, upstreamToken} {
			if strings.Contains(logged, leak) {
				t.Fatalf("log contains a secret: %s", logged)
			}
		}
		if !strings.Contains(logged, `"uri":"/mcp"`) || !strings.Contains(logged, `"sub":"user-1"`) {
			t.Fatalf("log %s", logged)
		}
	})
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
	g := loadedGate(t, testConfig(t, srv.URL), srv.Client())
	claims := jwt.MapClaims{"iss": srv.URL, "aud": metricsResource, "scope": "read:metrics", "sub": "u",
		"client_id": "c", "jti": "j", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	if rec := do(g, "/verify/metrics", bearer(sign(t, jwt.SigningMethodRS256, enc, "enc", nil, claims))); rec.Code != http.StatusUnauthorized {
		t.Errorf("encryption-only key: status %d, want 401", rec.Code)
	}
	if rec := do(g, "/verify/metrics", bearer(sign(t, jwt.SigningMethodRS256, noUse, "plain", nil, claims))); rec.Code != http.StatusOK {
		t.Errorf("key without use: status %d, want 200", rec.Code)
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

func TestKeyLoadingDoesNotFollowRedirects(t *testing.T) {
	is := newIssuer(t)
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, is.srv.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	cfg := testConfig(t, is.srv.URL)
	cfg.JWKSURL = redirect.URL + "/.well-known/jwks.json"
	g := New(cfg, discard(), redirect.Client())
	if err := g.loadKeys(t.Context()); err == nil {
		t.Fatal("JWKS behind a redirect loaded")
	}

	cfg = testConfig(t, is.srv.URL)
	cfg.Issuer = redirect.URL
	g = New(cfg, discard(), redirect.Client())
	if err := g.loadKeys(t.Context()); err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("discovery behind a redirect: err = %v", err)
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
	g := New(cfg, discard(), is.srv.Client())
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
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" ||
		rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("status %d, headers %v", rec.Code, rec.Header())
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
	// The URL in a challenge is the URL served here.
	challenge := do(g, "/verify/metrics", nil).Header().Get("WWW-Authenticate")
	if !strings.Contains(challenge, `resource_metadata="`+metricsMetadata+`"`) {
		t.Fatalf("challenge %q", challenge)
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
		"http issuer":        `{"issuer": "http://id.example.test", "routes": {` + route + `}}`,
		"empty issuer":       `{"issuer": "${MISSING}", "routes": {` + route + `}}`,
		"no routes":          `{"issuer": "https://id.example.test", "routes": {}}`,
		"HMAC algorithm":     `{"issuer": "https://id.example.test", "algorithms": ["HS256"], "routes": {` + route + `}}`,
		"none algorithm":     `{"issuer": "https://id.example.test", "algorithms": ["none"], "routes": {` + route + `}}`,
		"unknown field":      `{"issuer": "https://id.example.test", "typo": 1, "routes": {` + route + `}}`,
		"http resource":      `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "http://a.example.test/mcp", "scope": "x"}}}`,
		"trailing slash":     `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp/", "scope": "x"}}}`,
		"explicit port":      `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test:443/mcp", "scope": "x"}}}`,
		"escaped path":       `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp%2Frpc", "scope": "x"}}}`,
		"dot segment":        `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/x/../mcp", "scope": "x"}}}`,
		"uppercase host":     `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://A.example.test/mcp", "scope": "x"}}}`,
		"two scopes":         `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "a b"}}}`,
		"bad route name":     `{"issuer": "https://id.example.test", "routes": {"R/x": {"resource": "https://a.example.test/mcp", "scope": "x"}}}`,
		"missing upstream":   `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "MISSING"}}}`,
		"short upstream":     `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "SHORT"}}}`,
		"leeway too long":    `{"issuer": "https://id.example.test", "leeway": "1h", "routes": {` + route + `}}`,
		"lifetime too short": `{"issuer": "https://id.example.test", "max_token_lifetime": "30s", "routes": {` + route + `}}`,
		"lifetime too long":  `{"issuer": "https://id.example.test", "max_token_lifetime": "25h", "routes": {` + route + `}}`,
		"empty client":       `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "allowed_clients": [""]}}}`,
		"duplicate client":   `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "allowed_clients": ["a", "a"]}}}`,
		"trailing object":    `{"issuer": "https://id.example.test", "routes": {` + route + `}} {"issuer": "https://other.example.test"}`,
		"trailing garbage":   `{"issuer": "https://id.example.test", "routes": {` + route + `}} garbage`,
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
	if strings.Join(cfg.Algorithms, ",") != "RS256" || *cfg.Leeway != Duration(30*time.Second) ||
		*cfg.MaxTokenLifetime != Duration(time.Hour) {
		t.Fatalf("defaults %v %v %v", cfg.Algorithms, *cfg.Leeway, *cfg.MaxTokenLifetime)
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

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}
