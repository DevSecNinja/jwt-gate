package gate

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const maxTokenSize = 8 << 10

var errNoToken = errors.New("no bearer token")

// bearerToken returns the token from the only Authorization header. Tokens in
// query strings, form bodies or cookies are never read.
func bearerToken(values []string) (string, error) {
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

// forbiddenHeaders would make a verifier trust a key from the token itself
// (jwk, jku, x5u, x5c) or require extensions the gate does not implement
// (crit, RFC 7515 section 4.1.11).
var forbiddenHeaders = []string{"crit", "jwk", "jku", "x5u", "x5c"}

// checkHeader enforces the RFC 9068 JOSE header before any key is looked up.
func checkHeader(h map[string]any) error {
	typ, _ := h["typ"].(string)
	if !strings.EqualFold(typ, "at+jwt") && !strings.EqualFold(typ, "application/at+jwt") {
		return errors.New("typ is not at+jwt")
	}
	for _, name := range forbiddenHeaders {
		if _, ok := h[name]; ok {
			return fmt.Errorf("%s header is not allowed", name)
		}
	}
	// Without a kid, keyfunc would try every key in the set.
	if kid, ok := h["kid"].(string); !ok || kid == "" {
		return errors.New("kid is missing")
	}
	return nil
}

// validate verifies a token for a route and returns its claims. Claims of a
// token that fails here are not trusted.
func (g *Gate) validate(raw string, route *Route, keyFor jwt.Keyfunc) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods(g.cfg.Algorithms),
		jwt.WithIssuer(g.cfg.Issuer),
		jwt.WithAudience(route.Resource),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(time.Duration(*g.cfg.Leeway)),
		jwt.WithStrictDecoding(),
	)
	_, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if err := checkHeader(t.Header); err != nil {
			return nil, err
		}
		return keyFor(t)
	})
	if err != nil {
		return nil, err
	}
	iat, err := claims.GetIssuedAt()
	if err != nil || iat == nil {
		return nil, errors.New("iat is missing")
	}
	exp, _ := claims.GetExpirationTime()
	if exp.Sub(iat.Time) > time.Duration(*g.cfg.MaxTokenLifetime) {
		return nil, errors.New("token lifetime exceeds max_token_lifetime")
	}
	// RFC 9068 section 2.2 requires all three. jti is not tracked: replay is
	// bounded by the lifetime cap instead of a cache.
	for _, key := range []string{"sub", "client_id", "jti"} {
		if v, ok := claims[key].(string); !ok || v == "" {
			return nil, fmt.Errorf("%s is missing", key)
		}
	}
	// Config validation requires allowed_clients; an empty list still denies.
	if !slices.Contains(route.AllowedClients, claims["client_id"].(string)) {
		return nil, errors.New("client is not allowed on this route")
	}
	return claims, nil
}

// hasScope reports whether want is one of the space-delimited values of the
// scope claim (RFC 9068 section 2.2.3). scp is not read: two sources could
// disagree. A scope claim that is not a string is an invalid token.
func hasScope(claims jwt.MapClaims, want string) (bool, error) {
	v, ok := claims["scope"]
	if !ok {
		return false, nil
	}
	s, ok := v.(string)
	if !ok {
		return false, errors.New("scope claim is not a string")
	}
	return slices.Contains(strings.Split(s, " "), want), nil
}
