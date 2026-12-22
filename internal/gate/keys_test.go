package gate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/golang-jwt/jwt/v5"
)

// jwksServer serves body at /jwks, with discovery pointing at it.
func jwksServer(t *testing.T, body func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) { body(w) })
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func keysJSON(keys ...map[string]any) func(w http.ResponseWriter) {
	return func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(map[string]any{"keys": keys}) }
}

func rsaKeyJWK(t *testing.T, bits int, fields map[string]any) (*rsa.PrivateKey, map[string]any) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"kty": "RSA", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
	}
	for f, v := range fields {
		if v == nil {
			delete(m, f)
			continue
		}
		m[f] = v
	}
	return k, m
}

func ecKeyJWK(t *testing.T, curve elliptic.Curve, fields map[string]any) (*ecdsa.PrivateKey, map[string]any) {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (curve.Params().BitSize + 7) / 8
	m := map[string]any{
		"kty": "EC", "crv": curve.Params().Name, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(k.X.FillBytes(make([]byte, size))),
		"y": base64.RawURLEncoding.EncodeToString(k.Y.FillBytes(make([]byte, size))),
	}
	for f, v := range fields {
		m[f] = v
	}
	return k, m
}

// TestKeyRefreshThreats covers threat-model.md T10 and T26.
func TestKeyRefreshThreats(t *testing.T) {
	t.Run("T10_unknown_kid_flood", func(t *testing.T) {
		is := newIssuer(t)
		g := newGate(t, is)
		before := is.fetches.Load()
		var wg sync.WaitGroup
		for i := range 50 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tok := sign(t, jwt.SigningMethodRS256, is.key("k1"), fmt.Sprintf("random-%d", i), nil, is.claims(nil))
				if rec := do(g, "/verify/metrics", bearer(tok)); rec.Code != http.StatusUnauthorized {
					t.Errorf("status %d", rec.Code)
				}
			}()
		}
		wg.Wait()
		if n := is.fetches.Load() - before; n > 1 {
			t.Fatalf("%d key set fetches for 50 unknown kids, want at most 1", n)
		}
	})

	t.Run("T10_concurrent_rotation", func(t *testing.T) {
		is := newIssuer(t)
		g := newGate(t, is)
		is.addKey(t, "k2")
		tok := is.token(t, "k2", nil)
		before := is.fetches.Load()
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if rec := do(g, "/verify/metrics", bearer(tok)); rec.Code != http.StatusOK {
					t.Errorf("token with the rotated key: status %d", rec.Code)
				}
			}()
		}
		wg.Wait()
		if n := is.fetches.Load() - before; n != 1 {
			t.Fatalf("%d key set fetches for one rotation, want 1", n)
		}
	})

	t.Run("T10_overlapping_periodic_refresh", func(t *testing.T) {
		is := newIssuer(t)
		g := newGate(t, is)
		is.addKey(t, "k2")
		tok := is.token(t, "k2", nil)
		before := is.fetches.Load()
		g.refreshSem <- struct{}{} // a periodic refresh is running
		res := make(chan int, 1)
		go func() { res <- do(g, "/verify/metrics", bearer(tok)).Code }()
		time.Sleep(100 * time.Millisecond)
		if err := g.load(t.Context()); err != nil {
			t.Fatal(err)
		}
		<-g.refreshSem
		if code := <-res; code != http.StatusOK {
			t.Fatalf("status %d", code)
		}
		if n := is.fetches.Load() - before; n != 1 {
			t.Fatalf("%d fetches, want 1: the unknown-kid refresh must reuse the periodic one", n)
		}
	})

	t.Run("T10_foreground_wait_bounded", func(t *testing.T) {
		key, keyJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "good"})
		var slow atomic.Bool
		srv := jwksServer(t, func(w http.ResponseWriter) {
			if slow.Load() {
				time.Sleep(2 * time.Second)
			}
			keysJSON(keyJWK)(w)
		})
		g := loadedGate(t, testConfig(t, srv.URL), srv.Client())
		g.foregroundWait = 200 * time.Millisecond
		slow.Store(true)
		front := httptest.NewServer(g)
		t.Cleanup(front.Close)
		claims := jwt.MapClaims{"iss": srv.URL, "aud": metricsResource, "scope": "read:metrics", "sub": "u",
			"client_id": "c", "jti": "j", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, front.URL+"/verify/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+sign(t, jwt.SigningMethodRS256, key, "unknown", nil, claims))
		req.Header.Set("X-Forwarded-Host", "metrics.example.test")
		req.Header.Set("X-Forwarded-Proto", "https")
		start := time.Now()
		resp, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if d := time.Since(start); d > time.Second || resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status %d after %s, want 401 within the foreground wait", resp.StatusCode, d)
		}
	})

	t.Run("T26_keys_expire_during_failed_refresh", func(t *testing.T) {
		is := newIssuer(t)
		g := newGate(t, is)
		tok := sign(t, jwt.SigningMethodRS256, is.key("k1"), "unknown", nil, is.claims(nil))
		is.srv.Close()
		var calls atomic.Int64
		g.now = func() time.Time {
			if calls.Add(1) > 1 {
				return time.Now().Add(2 * time.Hour)
			}
			return time.Now()
		}
		rec := do(g, "/verify/metrics", bearer(tok))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || rec.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("status %d, headers %v", rec.Code, rec.Header())
		}
	})

	t.Run("T26_periodic_refresh_lifecycle", func(t *testing.T) {
		_, keyJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "good"})
		var failing atomic.Bool
		var fetches atomic.Int64
		srv := jwksServer(t, func(w http.ResponseWriter) {
			fetches.Add(1)
			if failing.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			keysJSON(keyJWK)(w)
		})
		g := New(testConfig(t, srv.URL), discard(), srv.Client())
		d := Duration(200 * time.Millisecond) // refresh every 100 ms
		g.cfg.JWKSMaxStaleness = &d
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errc := make(chan error, 1)
		go func() { errc <- g.Run(ctx) }()
		waitFor := func(what string, cond func() bool) {
			t.Helper()
			for deadline := time.Now().Add(3 * time.Second); !cond(); {
				if time.Now().After(deadline) {
					t.Fatalf("timed out waiting for %s", what)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		waitFor("the first load", func() bool { return g.currentKeys() != nil })
		first := g.keys.Load()
		waitFor("a periodic replacement", func() bool { return g.keys.Load() != first })

		failing.Store(true)
		waitFor("the keys to go stale", func() bool { return g.currentKeys() == nil })
		if rec := do(g, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("readyz while refreshes fail: %d", rec.Code)
		}
		failing.Store(false)
		waitFor("recovery after failed refreshes", func() bool { return g.currentKeys() != nil })

		cancel()
		select {
		case err := <-errc:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("Run did not stop after cancellation")
		}
		stopped := fetches.Load()
		time.Sleep(300 * time.Millisecond)
		if fetches.Load() != stopped {
			t.Fatal("refreshes continued after cancellation")
		}
	})

	t.Run("T26_refresh_before_stale", func(t *testing.T) {
		for staleness, want := range map[time.Duration]time.Duration{15 * time.Minute: 450 * time.Second, time.Hour: 15 * time.Minute} {
			g := New(testConfig(t, "https://id.example.test"), discard(), nil)
			d := Duration(staleness)
			g.cfg.JWKSMaxStaleness = &d
			if got := g.refreshInterval(); got != want {
				t.Errorf("staleness %s: refresh every %s, want %s", staleness, got, want)
			}
		}
	})

}

// TestKeySetThreats covers threat-model.md T11, T26 (stale keys) and T42.
func TestKeySetThreats(t *testing.T) {
	t.Run("T11_unusable_keys", func(t *testing.T) {
		weak, weakJWK := rsaKeyJWK(t, 1024, map[string]any{"kid": "weak"})
		enc, encJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "enc", "use": "enc"})
		noAlg, noAlgJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "no-alg", "alg": nil})
		ps, psJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "ps", "alg": "PS256"})
		ops, opsJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "ops", "key_ops": []string{"encrypt"}})
		x5u, x5uJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "x5u", "x5u": "https://evil.example.test/cert"})
		_, ecJWK := ecKeyJWK(t, elliptic.P384(), map[string]any{"kid": "ec-wrong-curve", "alg": "ES256"})
		emptyOps, emptyOpsJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "empty-ops", "key_ops": []string{}})
		private, privateJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "private", "p": "AQAB"})
		good, goodJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "good", "use": nil, "key_ops": []string{"verify"}})
		hmac := map[string]any{"kty": "oct", "kid": "hmac", "alg": "HS256", "k": base64.RawURLEncoding.EncodeToString([]byte("secret"))}
		srv := jwksServer(t, keysJSON(weakJWK, encJWK, noAlgJWK, psJWK, opsJWK, emptyOpsJWK, privateJWK, x5uJWK, ecJWK, goodJWK, hmac))
		cfg := testConfig(t, srv.URL)
		cfg.Algorithms = []string{"RS256", "ES256"}
		g := loadedGate(t, cfg, srv.Client())
		claims := jwt.MapClaims{"iss": srv.URL, "aud": metricsResource, "scope": "read:metrics", "sub": "u",
			"client_id": "c", "jti": "j", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
		for kid, key := range map[string]*rsa.PrivateKey{"weak": weak, "enc": enc, "no-alg": noAlg, "ps": ps, "ops": ops, "empty-ops": emptyOps, "private": private, "x5u": x5u} {
			if rec := do(g, "/verify/metrics", bearer(sign(t, jwt.SigningMethodRS256, key, kid, nil, claims))); rec.Code != http.StatusUnauthorized {
				t.Errorf("key %s: status %d, want 401", kid, rec.Code)
			}
		}
		if rec := do(g, "/verify/metrics", bearer(sign(t, jwt.SigningMethodRS256, good, "good", nil, claims))); rec.Code != http.StatusOK {
			t.Errorf("usable key: status %d, want 200", rec.Code)
		}
	})

	t.Run("T26_stale_keys", func(t *testing.T) {
		is := newIssuer(t)
		g := newGate(t, is)
		tok := is.token(t, "k1", nil)
		is.srv.Close()
		// A failed refresh keeps the last good keys.
		if err := g.loadKeys(t.Context()); err == nil {
			t.Fatal("refresh against a closed issuer succeeded")
		}
		if rec := do(g, "/verify/metrics", bearer(tok)); rec.Code != http.StatusOK {
			t.Fatalf("within the staleness limit: status %d", rec.Code)
		}
		g.now = func() time.Time { return time.Now().Add(time.Hour + time.Minute) }
		rec := do(g, "/verify/metrics", bearer(tok))
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Authorization") != "" {
			t.Fatalf("stale keys: status %d", rec.Code)
		}
		if rec := do(g, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("readyz with stale keys: %d", rec.Code)
		}
	})

	_, goodJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "good"})
	_, dupJWK := rsaKeyJWK(t, 2048, map[string]any{"kid": "good"})
	t.Run("T11_filter_reasons", func(t *testing.T) {
		// Each of these is also stopped later (keyfunc's use whitelist,
		// golang-jwt's key type check); the filter must stop them first.
		g := New(testConfig(t, "https://id.example.test"), discard(), nil)
		g.cfg.Algorithms = []string{"RS256", "ES256"}
		_, enc := rsaKeyJWK(t, 2048, map[string]any{"kid": "enc", "use": "enc"})
		_, ecAsRSA := ecKeyJWK(t, elliptic.P256(), map[string]any{"kid": "ec-rs", "alg": "RS256"})
		_, rsaAsEC := rsaKeyJWK(t, 2048, map[string]any{"kid": "rs-ec", "alg": "ES256"})
		_, wrongCurve := ecKeyJWK(t, elliptic.P384(), map[string]any{"kid": "p384", "alg": "ES256"})
		_, emptyOps := rsaKeyJWK(t, 2048, map[string]any{"kid": "empty-ops", "key_ops": []string{}})
		_, rsaPrivate := rsaKeyJWK(t, 2048, map[string]any{"kid": "rsa-private", "qi": "AQAB"})
		_, good := rsaKeyJWK(t, 2048, map[string]any{"kid": "good"})
		for name, m := range map[string]map[string]any{"enc": enc, "ec as RS256": ecAsRSA, "rsa as ES256": rsaAsEC, "P-384 as ES256": wrongCurve,
			"empty key_ops": emptyOps, "RSA private field": rsaPrivate} {
			if _, err := g.usableKey(toMarshal(t, m)); err == nil {
				t.Errorf("%s: key accepted", name)
			}
		}
		if _, err := g.usableKey(toMarshal(t, good)); err != nil {
			t.Fatalf("good key: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		body func(w http.ResponseWriter)
		want string
	}{
		{"T42_oversized", func(w http.ResponseWriter) {
			good, _ := json.Marshal(goodJWK)
			_, _ = w.Write([]byte(`{"keys": [` + string(good) + `], "pad": "` + strings.Repeat("a", maxFetchSize) + `"}`))
		}, "larger than"},
		{"T42_not_json", func(w http.ResponseWriter) { _, _ = w.Write([]byte("<html>")) }, "parse"},
		{"T42_empty_set", keysJSON(), "no usable signing key"},
		{"T42_duplicate_kid", keysJSON(goodJWK, dupJWK), "no usable signing key"},
		{"T42_server_error", func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) }, "status 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := jwksServer(t, tc.body)
			g := New(testConfig(t, srv.URL), discard(), srv.Client())
			if err := g.loadKeys(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if rec := do(g, "/readyz", nil); rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("readyz %d", rec.Code)
			}
		})
	}

	t.Run("T42_redirects", func(t *testing.T) {
		is := newIssuer(t)
		redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, is.srv.URL+r.URL.Path, http.StatusFound)
		}))
		t.Cleanup(redirect.Close)
		cfg := testConfig(t, is.srv.URL)
		cfg.JWKSURL = redirect.URL + "/.well-known/jwks.json"
		if err := New(cfg, discard(), redirect.Client()).loadKeys(t.Context()); err == nil {
			t.Fatal("JWKS behind a redirect loaded")
		}
		cfg = testConfig(t, is.srv.URL)
		cfg.Issuer = redirect.URL
		if err := New(cfg, discard(), redirect.Client()).loadKeys(t.Context()); err == nil || !strings.Contains(err.Error(), "status 302") {
			t.Fatalf("discovery behind a redirect: err = %v", err)
		}
	})
}

func toMarshal(t *testing.T, m map[string]any) jwkset.JWKMarshal {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var jm jwkset.JWKMarshal
	if err := json.Unmarshal(b, &jm); err != nil {
		t.Fatal(err)
	}
	return jm
}

func TestKeySetAlgorithms(t *testing.T) {
	ecKey, ecJWK := ecKeyJWK(t, elliptic.P256(), map[string]any{"kid": "ec", "alg": "ES256"})
	srv := jwksServer(t, keysJSON(ecJWK))
	cfg := testConfig(t, srv.URL)
	cfg.Algorithms = []string{"ES256"}
	g := loadedGate(t, cfg, srv.Client())
	claims := jwt.MapClaims{"iss": srv.URL, "aud": metricsResource, "scope": "read:metrics", "sub": "u",
		"client_id": "c", "jti": "j", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
	if rec := do(g, "/verify/metrics", bearer(sign(t, jwt.SigningMethodES256, ecKey, "ec", nil, claims))); rec.Code != http.StatusOK {
		t.Fatalf("ES256: status %d", rec.Code)
	}
}
