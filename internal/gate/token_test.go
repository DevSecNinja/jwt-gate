package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestTokenThreats covers threat-model.md T01 to T09, T12 to T25 and T27 to
// T29. Every case must deny with the given status and RFC 6750 error code,
// carry a challenge for its route, and never return the upstream token (T37).
func TestTokenThreats(t *testing.T) {
	is := newIssuer(t)
	other := newIssuer(t)
	g := newGate(t, is)
	cfg := testConfig(t, is.srv.URL)
	cfg.Algorithms = []string{"RS256", "RS384"}
	twoAlgs := loadedGate(t, cfg, is.srv.Client())

	k1 := is.key("k1")
	attacker, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	valid := is.token(t, "k1", nil)
	parts := strings.Split(valid, ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+is.srv.URL+`","scope":"read:metrics read:logs"}`)) + "." + parts[2]
	// An RSA-2048 signature leaves four unused bits in its last base64url
	// character. Setting one keeps the decoded bytes, so only strict decoding
	// refuses the token.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	sig := parts[2]
	nonCanonical := parts[0] + "." + parts[1] + "." + sig[:len(sig)-1] + string(alphabet[strings.IndexByte(alphabet, sig[len(sig)-1])+1])
	rs := func(header map[string]any) string {
		return sign(t, jwt.SigningMethodRS256, k1, "k1", header, is.claims(nil))
	}

	tests := []struct {
		name    string
		gate    *Gate
		route   string
		header  http.Header
		status  int
		errCode string
	}{
		{"T01_alg_none", g, "metrics", bearer(sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "k1", nil, is.claims(nil))), 401, "invalid_token"},
		{"T02_hmac_with_public_key", g, "metrics", bearer(sign(t, jwt.SigningMethodHS256, k1.N.Bytes(), "k1", nil, is.claims(nil))), 401, "invalid_token"},
		{"T03_attacker_key_with_real_kid", g, "metrics", bearer(sign(t, jwt.SigningMethodRS256, attacker, "k1", nil, is.claims(nil))), 401, "invalid_token"},
		{"T04_modified_payload", g, "metrics", bearer(tampered), 401, "invalid_token"},
		{"T05_es256_not_allowed", g, "metrics", bearer(sign(t, jwt.SigningMethodES256, ecKey, "k1", nil, is.claims(nil))), 401, "invalid_token"},
		{"T06_alg_differs_from_key_alg", twoAlgs, "metrics", bearer(sign(t, jwt.SigningMethodRS384, k1, "k1", nil, is.claims(nil))), 401, "invalid_token"},
		{"T07_jwk_header", g, "metrics", bearer(rs(map[string]any{"jwk": map[string]string{"kty": "RSA"}})), 401, "invalid_token"},
		{"T07_jku_header", g, "metrics", bearer(rs(map[string]any{"jku": "https://evil.example.test/jwks"})), 401, "invalid_token"},
		{"T07_x5u_header", g, "metrics", bearer(rs(map[string]any{"x5u": "https://evil.example.test/cert"})), 401, "invalid_token"},
		{"T07_x5c_header", g, "metrics", bearer(rs(map[string]any{"x5c": []string{"MIIB"}})), 401, "invalid_token"},
		{"T08_crit_header", g, "metrics", bearer(rs(map[string]any{"crit": []string{"exp"}})), 401, "invalid_token"},
		{"T09_no_kid", g, "metrics", bearer(rs(map[string]any{"kid": nil})), 401, "invalid_token"},
		{"T09_empty_kid", g, "metrics", bearer(rs(map[string]any{"kid": ""})), 401, "invalid_token"},
		{"T09_kid_not_a_string", g, "metrics", bearer(rs(map[string]any{"kid": 1})), 401, "invalid_token"},
		{"T12_jwe_shape", g, "metrics", bearer(parts[0] + ".." + parts[1] + "." + parts[2] + ".tag"), 401, "invalid_token"},
		{"T12_padded_base64", g, "metrics", bearer(parts[0] + "=." + parts[1] + "." + parts[2]), 401, "invalid_token"},
		{"T12_non_canonical_base64", g, "metrics", bearer(nonCanonical), 401, "invalid_token"},
		{"T13_oversized_token", g, "metrics", bearer(strings.Repeat("a", maxTokenSize+1)), 401, "invalid_request"},
		{"T14_id_token_typ", g, "metrics", bearer(rs(map[string]any{"typ": "JWT"})), 401, "invalid_token"},
		{"T15_logout_token_typ", g, "metrics", bearer(rs(map[string]any{"typ": "logout+jwt"})), 401, "invalid_token"},
		{"T15_no_typ", g, "metrics", bearer(rs(map[string]any{"typ": nil})), 401, "invalid_token"},
		{"T16_wrong_issuer_claim", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iss": "https://evil.example.test"})), 401, "invalid_token"},
		{"T16_issuer_with_trailing_slash", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iss": is.srv.URL + "/"})), 401, "invalid_token"},
		{"T16_other_issuers_key", g, "metrics", bearer(other.token(t, "k1", jwt.MapClaims{"iss": is.srv.URL})), 401, "invalid_token"},
		{"T17_metrics_token_on_logs", g, "logs", bearer(is.token(t, "k1", jwt.MapClaims{"scope": "read:metrics read:logs"})), 401, "invalid_token"},
		{"T17_logs_token_on_metrics", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"aud": logsResource})), 401, "invalid_token"},
		{"T18_audience_prefix", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"aud": metricsResource + "x"})), 401, "invalid_token"},
		{"T18_audience_parent", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"aud": "https://metrics.example.test"})), 401, "invalid_token"},
		{"T19_missing_scope", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": "read:logs"})), 403, "insufficient_scope"},
		{"T19_no_scope_claim", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": nil})), 403, "insufficient_scope"},
		{"T19_scope_substring", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": "read:metricsx xread:metrics"})), 403, "insufficient_scope"},
		{"T19_scope_tab_separated", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": "openid\tread:metrics"})), 403, "insufficient_scope"},
		{"T19_scope_only_in_scp", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": nil, "scp": []string{"read:metrics"}})), 403, "insufficient_scope"},
		{"T19_scope_not_a_string", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"scope": []string{"read:metrics"}})), 401, "invalid_token"},
		{"T20_no_sub", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"sub": nil})), 401, "invalid_token"},
		{"T20_no_jti", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"jti": nil})), 401, "invalid_token"},
		{"T20_jti_not_a_string", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"jti": 42})), 401, "invalid_token"},
		{"T20_no_client_id", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"client_id": nil})), 401, "invalid_token"},
		{"T20_client_id_not_a_string", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"client_id": 7})), 401, "invalid_token"},
		{"T20_client_not_allowed", g, "logs", bearer(is.token(t, "k1", jwt.MapClaims{"aud": logsResource, "scope": "read:logs", "client_id": "other-app"})), 401, "invalid_token"},
		{"T21_expired", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iat": now.Add(-2 * time.Hour).Unix(), "exp": now.Add(-time.Hour).Unix()})), 401, "invalid_token"},
		{"T22_no_exp", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"exp": nil})), 401, "invalid_token"},
		{"T23_nbf_in_the_future", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"nbf": now.Add(time.Hour).Unix()})), 401, "invalid_token"},
		{"T24_iat_in_the_future", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iat": now.Add(time.Hour).Unix(), "exp": now.Add(90 * time.Minute).Unix()})), 401, "invalid_token"},
		{"T24_no_iat", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"iat": nil})), 401, "invalid_token"},
		{"T25_lifetime_over_the_cap", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"exp": now.Add(time.Hour + time.Minute).Unix()})), 401, "invalid_token"},
		{"T25_ten_year_token", g, "metrics", bearer(is.token(t, "k1", jwt.MapClaims{"exp": now.AddDate(10, 0, 0).Unix()})), 401, "invalid_token"},
		{"T27_no_token", g, "metrics", nil, 401, ""},
		{"T28_two_authorization_headers", g, "metrics", http.Header{"Authorization": {"Bearer " + valid, "Bearer " + valid}}, 401, "invalid_request"},
		{"T29_basic_scheme", g, "metrics", http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}}, 401, "invalid_request"},
		{"T29_tab_separator", g, "metrics", http.Header{"Authorization": {"Bearer\t" + valid}}, 401, "invalid_request"},
		{"T29_trailing_data", g, "metrics", http.Header{"Authorization": {"Bearer " + valid + " x"}}, 401, "invalid_request"},
		{"T29_only_spaces", g, "metrics", http.Header{"Authorization": {"Bearer   "}}, 401, "invalid_request"},
		{"T29_garbage", g, "metrics", bearer("not-a-jwt"), 401, "invalid_token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(tc.gate, "/verify/"+tc.route, tc.header)
			if rec.Code != tc.status {
				t.Fatalf("status %d, want %d", rec.Code, tc.status)
			}
			if rec.Header().Get("Authorization") != "" {
				t.Fatal("T37: a refused request must not get the upstream token")
			}
			challenge := rec.Header().Get("WWW-Authenticate")
			wantMeta := metricsMetadata
			if tc.route == "logs" {
				wantMeta = logsMetadata
			}
			if !strings.HasPrefix(challenge, "Bearer ") || !strings.Contains(challenge, `resource_metadata="`+wantMeta+`"`) {
				t.Fatalf("challenge %q", challenge)
			}
			hasCode := strings.Contains(challenge, "error=")
			if tc.errCode == "" && hasCode || tc.errCode != "" && !strings.Contains(challenge, `error="`+tc.errCode+`"`) {
				t.Fatalf("challenge %q, want error code %q", challenge, tc.errCode)
			}
		})
	}

	t.Run("T27_query_and_cookie_tokens", func(t *testing.T) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/verify/metrics?access_token="+valid, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "access_token", Value: valid})
		req.Header.Set("X-Access-Token", valid)
		rec := do(g, req.URL.String(), req.Header)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("Authorization") != "" {
			t.Fatalf("status %d", rec.Code)
		}
	})

	t.Run("T29_several_spaces_and_lowercase_scheme", func(t *testing.T) {
		for _, h := range []string{"Bearer  " + valid, "bearer   " + valid} {
			if rec := do(g, "/verify/metrics", http.Header{"Authorization": {h}}); rec.Code != http.StatusOK {
				t.Fatalf("status %d", rec.Code)
			}
		}
	})
}
