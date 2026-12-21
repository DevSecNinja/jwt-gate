package gate

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const (
	discoveryPath     = "/.well-known/openid-configuration"
	httpTimeout       = 10 * time.Second
	jwksRefresh       = 15 * time.Minute
	unknownKIDRefresh = time.Minute
	foregroundWait    = 5 * time.Second
	startupRetryMax   = time.Minute
	maxFetchSize      = 1 << 20
	minRSABits        = 2048
)

// keySet is an immutable snapshot of the usable signing keys.
type keySet struct {
	kf       keyfunc.Keyfunc
	loadedAt time.Time
}

// currentKeys returns the key set if it is loaded and not older than
// jwks_max_staleness; otherwise the gate is not ready.
func (g *Gate) currentKeys() *keySet {
	ks := g.keys.Load()
	if ks == nil || g.now().Sub(ks.loadedAt) > time.Duration(*g.cfg.JWKSMaxStaleness) {
		return nil
	}
	return ks
}

// refreshInterval is 15 minutes, or half of jwks_max_staleness when that is
// sooner, so healthy refreshes always land before the keys go stale.
func (g *Gate) refreshInterval() time.Duration {
	return min(jwksRefresh, time.Duration(*g.cfg.JWKSMaxStaleness)/2)
}

// Run loads the keys, retrying with backoff until the first success, then
// refreshes them every refreshInterval until ctx ends. A failed refresh keeps
// the last good keys until they are too stale.
func (g *Gate) Run(ctx context.Context) error {
	wait := time.Second
	for {
		err := g.loadKeys(ctx)
		if err == nil {
			g.log.Info("signing keys loaded", "issuer", g.cfg.Issuer)
			break
		}
		g.log.Error("loading signing keys failed; retrying", "error", err, "retry_in", wait.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait = min(wait*2, startupRetryMax)
	}
	ticker := time.NewTicker(g.refreshInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := g.loadKeys(ctx); err != nil {
				g.log.Warn("refreshing signing keys failed; keeping the last good keys", "error", err)
			}
		}
	}
}

var errKeysUnavailable = errors.New("signing keys not loaded or stale")

// loadKeys fetches, filters and installs the key set.
func (g *Gate) loadKeys(ctx context.Context) error {
	return g.refresh(ctx, nil)
}

// refresh loads the key set. Loads are serialised. When seen is set and
// another load replaced that snapshot while this one waited, the newer keys
// are kept and nothing is fetched, so an unknown-kid refresh that overlaps a
// periodic one costs no second fetch.
func (g *Gate) refresh(ctx context.Context, seen *keySet) error {
	select {
	case g.refreshSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-g.refreshSem }()
	if seen != nil && g.keys.Load() != seen {
		return nil
	}
	return g.load(ctx)
}

// load fetches, filters and installs the key set; the caller holds
// refreshSem.
func (g *Gate) load(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*httpTimeout)
	defer cancel()
	jwksURL := g.cfg.JWKSURL
	if jwksURL == "" {
		var err error
		if jwksURL, err = g.discover(ctx); err != nil {
			return err
		}
	}
	body, err := g.fetch(ctx, jwksURL)
	if err != nil {
		return fmt.Errorf("jwks: %w", err)
	}
	keys, err := g.usableKeys(body)
	if err != nil {
		return fmt.Errorf("jwks %s: %w", jwksURL, err)
	}
	store := jwkset.NewMemoryStorage()
	for _, k := range keys {
		if err := store.KeyWrite(ctx, k); err != nil {
			return fmt.Errorf("jwks %s: %w", jwksURL, err)
		}
	}
	// The whitelist makes keyfunc check "use" as well; filtering already
	// dropped encryption keys.
	kf, err := keyfunc.New(keyfunc.Options{Ctx: context.Background(), Storage: store, UseWhitelist: []jwkset.USE{jwkset.UseSig, ""}})
	if err != nil {
		return fmt.Errorf("keyfunc: %w", err)
	}
	g.keys.Store(&keySet{kf: kf, loadedAt: g.now()})
	return nil
}

// fetch GETs url without following redirects and reads at most 1 MiB.
func (g *Gate) fetch(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: status %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(body) > maxFetchSize {
		return nil, fmt.Errorf("%s: response larger than %d bytes", url, maxFetchSize)
	}
	return body, nil
}

func (g *Gate) discover(ctx context.Context) (string, error) {
	endpoint := strings.TrimSuffix(g.cfg.Issuer, "/") + discoveryPath
	body, err := g.fetch(ctx, endpoint)
	if err != nil {
		return "", fmt.Errorf("discovery: %w", err)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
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

// usableKeys parses a JWK Set and keeps only keys that can verify tokens
// with an allowed algorithm. A set without a usable key is an error.
func (g *Gate) usableKeys(body []byte) ([]jwkset.JWK, error) {
	var set jwkset.JWKSMarshal
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	kids := map[string]int{}
	for _, m := range set.Keys {
		kids[m.KID]++
	}
	var keys []jwkset.JWK
	for _, m := range set.Keys {
		if kids[m.KID] > 1 {
			g.log.Warn("ignoring signing key", "kid", m.KID, "reason", "duplicate kid")
			continue
		}
		k, err := g.usableKey(m)
		if err != nil {
			g.log.Warn("ignoring signing key", "kid", m.KID, "reason", err.Error())
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable signing key")
	}
	return keys, nil
}

// curveFor maps an elliptic-curve algorithm to its required curve.
var curveFor = map[string]jwkset.CRV{"ES256": jwkset.CrvP256, "ES384": jwkset.CrvP384, "ES512": jwkset.CrvP521}

func (g *Gate) usableKey(m jwkset.JWKMarshal) (jwkset.JWK, error) {
	alg := m.ALG.String()
	switch {
	case m.KID == "":
		return jwkset.JWK{}, errors.New("no kid")
	case m.USE != "" && m.USE != jwkset.UseSig:
		return jwkset.JWK{}, fmt.Errorf("use %q", m.USE)
	// Present but empty key_ops permits nothing, so presence is what counts.
	case m.KEYOPS != nil && !slices.Contains(m.KEYOPS, jwkset.KeyOpsVerify):
		return jwkset.JWK{}, errors.New("key_ops without verify")
	case m.X5U != "":
		return jwkset.JWK{}, errors.New("x5u is not supported")
	case m.D != "" || m.P != "" || m.Q != "" || m.DP != "" || m.DQ != "" || m.QI != "" || len(m.OTH) > 0 ||
		m.K != "" || m.PRIV != "":
		return jwkset.JWK{}, errors.New("private or symmetric key material")
	case !slices.Contains(g.cfg.Algorithms, alg):
		return jwkset.JWK{}, fmt.Errorf("alg %q is not allowed", alg)
	}
	switch {
	case strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS"):
		if m.KTY != jwkset.KtyRSA {
			return jwkset.JWK{}, fmt.Errorf("kty %q does not fit %s", m.KTY, alg)
		}
	case strings.HasPrefix(alg, "ES"):
		if m.KTY != jwkset.KtyEC || m.CRV != curveFor[alg] {
			return jwkset.JWK{}, fmt.Errorf("kty %q crv %q does not fit %s", m.KTY, m.CRV, alg)
		}
	case alg == "EdDSA":
		if m.KTY != jwkset.KtyOKP || m.CRV != jwkset.CrvEd25519 {
			return jwkset.JWK{}, fmt.Errorf("kty %q crv %q does not fit %s", m.KTY, m.CRV, alg)
		}
	}
	k, err := jwkset.NewJWKFromMarshal(m, jwkset.JWKMarshalOptions{}, jwkset.JWKValidateOptions{})
	if err != nil {
		return jwkset.JWK{}, fmt.Errorf("invalid key: %w", err)
	}
	if rk, ok := k.Key().(*rsa.PublicKey); ok && rk.N.BitLen() < minRSABits {
		return jwkset.JWK{}, fmt.Errorf("RSA key of %d bits", rk.N.BitLen())
	}
	return k, nil
}

// keyFor resolves the verification key of a token. An unknown kid triggers
// refreshForUnknownKID, then one more lookup in the newest keys.
func (g *Gate) keyFor(ks *keySet) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		key, err := ks.kf.Keyfunc(t)
		if err == nil || !errors.Is(err, jwkset.ErrKeyNotFound) {
			return key, err
		}
		g.refreshForUnknownKID(ks)
		fresh := g.currentKeys()
		if fresh == nil {
			return nil, errKeysUnavailable
		}
		if fresh != ks {
			return fresh.kf.Keyfunc(t)
		}
		return nil, err
	}
}

// refreshForUnknownKID refreshes the key set at most once a minute. The
// limiter decision and the in-flight registration happen under one lock, so
// each caller either starts the refresh, waits for the one in flight, or,
// when rate limited with nothing in flight, goes on with the current keys. A
// flood of random kids therefore costs at most one fetch a minute. The
// refresh runs in the background with its own timeout; callers wait for it
// at most foregroundWait, so a slow issuer cannot push a response past the
// server's write timeout.
func (g *Gate) refreshForUnknownKID(seen *keySet) {
	g.kidMu.Lock()
	done := g.kidDone
	if done == nil {
		if !g.unknownKID.Allow() {
			g.kidMu.Unlock()
			return
		}
		done = make(chan struct{})
		g.kidDone = done
		go func() {
			defer func() {
				g.kidMu.Lock()
				g.kidDone = nil
				g.kidMu.Unlock()
				close(done)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 2*httpTimeout)
			defer cancel()
			if err := g.refresh(ctx, seen); err != nil {
				g.log.Warn("refreshing signing keys for an unknown kid failed", "error", err)
			}
		}()
	}
	g.kidMu.Unlock()
	timer := time.NewTimer(g.foregroundWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}
