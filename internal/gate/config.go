package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

// Config is the JSON configuration file. ${VAR} references are expanded from
// the environment before parsing.
type Config struct {
	// Issuer is the exact iss claim, for example https://id.example.com.
	Issuer string `json:"issuer"`
	// JWKSURL overrides the jwks_uri from the issuer's discovery document.
	JWKSURL string `json:"jwks_url,omitempty"`
	// Algorithms is the allowlist of signing algorithms. Default RS256.
	Algorithms []string `json:"algorithms,omitempty"`
	// Leeway is the allowed clock skew for exp, nbf and iat. Default 30s; an
	// explicit "0s" means no tolerance.
	Leeway *Duration `json:"leeway,omitempty"`
	// MaxTokenLifetime caps exp - iat, so a long-lived token cannot widen the
	// replay window. Default 1h.
	MaxTokenLifetime *Duration `json:"max_token_lifetime,omitempty"`
	// JWKSMaxStaleness is how long the last good key set stays in use when
	// refreshes fail. After that the gate is not ready. Default 1h.
	JWKSMaxStaleness *Duration `json:"jwks_max_staleness,omitempty"`
	// AllowHTTPIssuer permits a plain-HTTP issuer and JWKS URL. Tests only.
	AllowHTTPIssuer bool `json:"allow_http_issuer,omitempty"`
	// Routes maps a route name, used in /verify/<name>, to its rules.
	Routes map[string]*Route `json:"routes"`
}

// Route is one protected resource.
type Route struct {
	// Resource is the protected resource URL. Tokens must carry it in aud,
	// and it is the resource in the RFC 9728 metadata.
	Resource string `json:"resource"`
	// Scope is the scope the token must carry in scp or scope.
	Scope string `json:"scope"`
	// ResourceName is the human-readable name in the metadata.
	ResourceName string `json:"resource_name,omitempty"`
	// AllowedClients, when set, limits the route to these client_id values.
	AllowedClients []string `json:"allowed_clients,omitempty"`
	// UpstreamTokenEnv names an environment variable whose value replaces the
	// client's bearer token on the way upstream.
	UpstreamTokenEnv string `json:"upstream_token_env,omitempty"`

	upstreamToken string
	host          string
}

// Duration is a time.Duration that reads Go duration strings from JSON.
type Duration time.Duration

// UnmarshalJSON parses a string such as "30s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

const (
	defaultLeeway        = 30 * time.Second
	maxLeeway            = 5 * time.Minute
	defaultMaxLifetime   = time.Hour
	minMaxLifetime       = time.Minute
	maxMaxLifetime       = 24 * time.Hour
	defaultMaxStaleness  = time.Hour
	maxMaxStaleness      = 24 * time.Hour
	minUpstreamTokenSize = 32
)

var (
	routeNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// One RFC 6749 scope token: printable ASCII without space, " or \.
	scopePattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+$`)
	// Asymmetric algorithms only: HMAC would let anyone holding the shared
	// secret mint tokens, and "none" is never acceptable.
	allowedAlgorithms = map[string]bool{
		"RS256": true, "RS384": true, "RS512": true,
		"PS256": true, "PS384": true, "PS512": true,
		"ES256": true, "ES384": true, "ES512": true,
		"EdDSA": true,
	}
)

// LoadConfig reads, expands and validates a configuration file.
func LoadConfig(file string) (*Config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw, os.Getenv)
}

// ParseConfig expands ${VAR} references with getenv, parses and validates.
// Upstream tokens are read through getenv too.
func ParseConfig(raw []byte, getenv func(string) string) (*Config, error) {
	expanded := os.Expand(string(raw), getenv)
	dec := json.NewDecoder(strings.NewReader(expanded))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	// Anything after the object, even a second valid one, is an error.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse config: unexpected data after the JSON object")
	}
	if err := cfg.validate(getenv); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) validate(getenv func(string) string) error {
	var errs []error
	if err := checkURL("issuer", c.Issuer, c.AllowHTTPIssuer); err != nil {
		errs = append(errs, err)
	}
	if c.JWKSURL != "" {
		if err := checkURL("jwks_url", c.JWKSURL, c.AllowHTTPIssuer); err != nil {
			errs = append(errs, err)
		}
	}
	if len(c.Algorithms) == 0 {
		c.Algorithms = []string{"RS256"}
	}
	for _, alg := range c.Algorithms {
		if !allowedAlgorithms[alg] {
			errs = append(errs, fmt.Errorf("algorithm %q is not allowed", alg))
		}
	}
	if c.Leeway == nil {
		d := Duration(defaultLeeway)
		c.Leeway = &d
	}
	if *c.Leeway < 0 || time.Duration(*c.Leeway) > maxLeeway {
		errs = append(errs, fmt.Errorf("leeway must be between 0 and %s", maxLeeway))
	}
	if c.MaxTokenLifetime == nil {
		d := Duration(defaultMaxLifetime)
		c.MaxTokenLifetime = &d
	}
	if l := time.Duration(*c.MaxTokenLifetime); l < minMaxLifetime || l > maxMaxLifetime {
		errs = append(errs, fmt.Errorf("max_token_lifetime must be between %s and %s", minMaxLifetime, maxMaxLifetime))
	}
	if c.JWKSMaxStaleness == nil {
		d := Duration(defaultMaxStaleness)
		c.JWKSMaxStaleness = &d
	}
	if l := time.Duration(*c.JWKSMaxStaleness); l < jwksRefresh || l > maxMaxStaleness {
		errs = append(errs, fmt.Errorf("jwks_max_staleness must be between %s and %s", jwksRefresh, maxMaxStaleness))
	}
	if len(c.Routes) == 0 {
		errs = append(errs, errors.New("at least one route is required"))
	}
	seen := map[string]string{}
	for name, r := range c.Routes {
		if r == nil {
			errs = append(errs, fmt.Errorf("route %q is empty", name))
			continue
		}
		if !routeNamePattern.MatchString(name) {
			errs = append(errs, fmt.Errorf("route name %q must match %s", name, routeNamePattern))
		}
		if err := checkResource(r.Resource); err != nil {
			errs = append(errs, fmt.Errorf("route %q: %w", name, err))
		} else if other, dup := seen[r.Resource]; dup {
			errs = append(errs, fmt.Errorf("routes %q and %q share resource %s", other, name, r.Resource))
		} else {
			seen[r.Resource] = name
			u, _ := url.Parse(r.Resource)
			r.host = u.Hostname()
		}
		clients := map[string]bool{}
		for _, c := range r.AllowedClients {
			if c == "" || clients[c] {
				errs = append(errs, fmt.Errorf("route %q: allowed_clients entries must be non-empty and unique", name))
				break
			}
			clients[c] = true
		}
		if !scopePattern.MatchString(r.Scope) {
			errs = append(errs, fmt.Errorf("route %q: scope must be one non-empty scope token", name))
		}
		if r.UpstreamTokenEnv != "" {
			r.upstreamToken = getenv(r.UpstreamTokenEnv)
			if len(r.upstreamToken) < minUpstreamTokenSize || strings.ContainsAny(r.upstreamToken, " \t\r\n") {
				errs = append(errs, fmt.Errorf("route %q: %s must hold a token of at least %d characters without whitespace",
					name, r.UpstreamTokenEnv, minUpstreamTokenSize))
			}
		}
	}
	return errors.Join(errs...)
}

func checkURL(field, raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
		return fmt.Errorf("%s must be an absolute URL without credentials, query or fragment", field)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !allowHTTP) {
		return fmt.Errorf("%s must use https", field)
	}
	return nil
}

// checkResource accepts only the canonical form that the metadata lookup can
// rebuild from a request: lowercase host, no explicit port, no escaped path
// characters, no trailing slash.
func checkResource(raw string) error {
	if err := checkURL("resource", raw, false); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	switch {
	case !strings.HasPrefix(raw, "https://"):
		return errors.New("resource must start with lowercase https://")
	case strings.HasSuffix(u.Hostname(), "."):
		return errors.New("resource host must not end with a dot")
	case strings.HasSuffix(raw, "/"):
		return errors.New("resource must not end with a slash")
	case u.Port() != "":
		return errors.New("resource must not have an explicit port")
	case u.Host != strings.ToLower(u.Host):
		return errors.New("resource host must be lowercase")
	case u.RawPath != "" || strings.Contains(u.Path, "//") || path.Clean("/"+u.Path) != "/"+strings.TrimPrefix(u.Path, "/"):
		return errors.New("resource path must be clean and unescaped")
	}
	return nil
}

// metadataURL returns the RFC 9728 metadata URL of a resource: the
// well-known segment goes between the host and the resource path.
func metadataURL(resource string) string {
	u, _ := url.Parse(resource)
	u.Path = "/.well-known/oauth-protected-resource" + u.Path
	u.RawPath = ""
	return u.String()
}
