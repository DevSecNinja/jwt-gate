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
	"sync/atomic"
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
	srv     *httptest.Server
	mu      sync.Mutex
	keys    map[string]*rsa.PrivateKey
	fetches atomic.Int64
}

func newIssuer(t testing.TB) *issuer {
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
		is.fetches.Add(1)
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

func (is *issuer) addKey(t testing.TB, kid string) *rsa.PrivateKey {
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
func sign(t testing.TB, method jwt.SigningMethod, key any, kid string, header map[string]any, claims jwt.MapClaims) string {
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
func (is *issuer) token(t testing.TB, kid string, overrides jwt.MapClaims) string {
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

func testConfigJSON(iss string) string {
	return `{
		"issuer": "` + iss + `",
		"allow_http_issuer": true,
		"trusted_proxies": ["192.0.2.1", "127.0.0.1", "2001:db8::/64"],
		"routes": {
			"metrics": {"resource": "` + metricsResource + `", "scope": "read:metrics",
				"resource_name": "Metrics", "allowed_clients": ["copilot-app", "c"], "upstream_token_env": "UPSTREAM"},
			"logs": {"resource": "` + logsResource + `", "scope": "read:logs",
				"allowed_clients": ["copilot-app"], "upstream_token_env": "UPSTREAM"}
		}
	}`
}

func testEnv(k string) (string, bool) {
	if k == "UPSTREAM" {
		return upstreamToken, true
	}
	return "", false
}

func testConfig(t testing.TB, iss string) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(testConfigJSON(iss)), testEnv)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func loadedGate(t testing.TB, cfg *Config, client *http.Client) *Gate {
	t.Helper()
	g := New(cfg, discard(), client)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := g.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	return g
}

func newGate(t testing.TB, is *issuer) *Gate {
	t.Helper()
	return loadedGate(t, testConfig(t, is.srv.URL), is.srv.Client())
}

// do sends a request from 192.0.2.1, a trusted proxy. Like Traefik, it adds
// X-Forwarded-Host for the target's route and X-Forwarded-Proto https,
// unless header has the key; a key without values sends no header.
func do(g *Gate, target string, header http.Header) *httptest.ResponseRecorder {
	return doFrom(g, "192.0.2.1:41000", target, header)
}

func doFrom(g *Gate, remote, target string, header http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	req.RemoteAddr = remote
	for k, vs := range forwarded(target, header) {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

// forwarded returns a copy of header with Traefik's forwarded headers for
// the target's route added where header does not have the key.
func forwarded(target string, header http.Header) http.Header {
	h := header.Clone()
	if h == nil {
		h = http.Header{}
	}
	host := "metrics.example.test"
	if strings.HasPrefix(target, "/verify/logs") {
		host = "logs.example.test"
	}
	for k, v := range map[string]string{"X-Forwarded-Host": host, "X-Forwarded-Proto": "https"} {
		if _, ok := h[k]; !ok {
			h.Set(k, v)
		}
	}
	return h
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
		{"T47_missing_forwarded_host", "/verify/metrics", with(ok, "X-Forwarded-Host"), http.StatusForbidden},
		{"T47_empty_forwarded_host", "/verify/metrics", with(ok, "X-Forwarded-Host", ""), http.StatusForbidden},
		{"T47_missing_forwarded_proto", "/verify/metrics", with(ok, "X-Forwarded-Proto"), http.StatusForbidden},
		{"T47_missing_both_forwarded_headers", "/verify/metrics", with(with(ok, "X-Forwarded-Host"), "X-Forwarded-Proto"), http.StatusForbidden},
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

// TestSecretThreats covers T37 and T38. T37 is also asserted on every denial
// in the other threat tables.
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
	t.Run("T37_upstream_token_only_on_allow", func(t *testing.T) {
		for _, h := range []http.Header{nil, bearer(expired), with(bearer(tok), "X-Forwarded-Host", "logs.example.test")} {
			if rec := do(g, "/verify/metrics", h); rec.Code == http.StatusOK || rec.Header().Get("Authorization") != "" {
				t.Fatalf("status %d, Authorization %q", rec.Code, rec.Header().Get("Authorization"))
			}
		}
		if rec := do(g, "/verify/metrics", bearer(tok)); rec.Header().Get("Authorization") != "Bearer "+upstreamToken {
			t.Fatal("allowed request without the upstream token")
		}
	})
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
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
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
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s%s: status %d", tc.host, tc.path, rec.Code)
		}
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

// TestUntrustedSource covers threat-model.md T46: a caller that reaches the
// gate directly, not through the trusted proxy, is refused whatever it sends,
// and never receives the upstream token.
func TestUntrustedSource(t *testing.T) {
	is := newIssuer(t)
	g := newGate(t, is)
	ok := bearer(is.token(t, "k1", nil))
	for _, tc := range []struct {
		name, remote, target string
		status               int
	}{
		{"T46_trusted_proxy", "192.0.2.1:41000", "/verify/metrics", http.StatusOK},
		{"T46_trusted_proxy_prefix", "[2001:db8::7]:41000", "/verify/metrics", http.StatusOK},
		{"T46_trusted_proxy_ipv4_mapped", "[::ffff:192.0.2.1]:41000", "/verify/metrics", http.StatusOK},
		{"T46_other_source", "198.51.100.7:41000", "/verify/metrics", http.StatusForbidden},
		{"T46_neighbour_address", "192.0.2.2:41000", "/verify/metrics", http.StatusForbidden},
		{"T46_outside_prefix", "[2001:db8:0:1::7]:41000", "/verify/metrics", http.StatusForbidden},
		{"T46_unparsable_peer", "proxy", "/verify/metrics", http.StatusForbidden},
		{"T46_unknown_route_hidden", "198.51.100.7:41000", "/verify/nope", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doFrom(g, tc.remote, tc.target, ok)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			if tc.status != http.StatusOK {
				if got := rec.Header().Get("Authorization"); got != "" {
					t.Fatalf("upstream Authorization leaked: %q", got)
				}
				if got := rec.Header().Get("WWW-Authenticate"); got != "" {
					t.Fatalf("challenge on a refused source: %q", got)
				}
			}
		})
	}
}

// TestEmptyAllowedClientsDeny covers threat-model.md T48 at request time: a
// route whose allowed_clients is empty, which validation never lets through,
// still refuses an otherwise valid token instead of allowing every client.
func TestEmptyAllowedClientsDeny(t *testing.T) {
	is := newIssuer(t)
	for name, clients := range map[string][]string{"T48_nil_allowed_clients": nil, "T48_empty_allowed_clients": {}} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(t, is.srv.URL)
			cfg.Routes["metrics"].AllowedClients = clients
			g := loadedGate(t, cfg, is.srv.Client())
			rec := do(g, "/verify/metrics", bearer(is.token(t, "k1", nil)))
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status %d, want 401", rec.Code)
			}
			if got := rec.Header().Get("Authorization"); got != "" {
				t.Fatalf("upstream Authorization leaked: %q", got)
			}
		})
	}
}
