package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Config is the JSON configuration file. After parsing, ${VAR} references in
// string values are replaced from the environment; an unset variable is an
// error.
type Config struct {
	// Issuer is the exact iss claim, for example https://id.example.com.
	Issuer string `json:"issuer"`
	// JWKSURL overrides the jwks_uri from the issuer's discovery document.
	JWKSURL string `json:"jwks_url,omitempty"`
	// Algorithms is the allowlist of signing algorithms. Default RS256.
	Algorithms []string `json:"algorithms,omitempty"`
	// Leeway is the allowed clock skew for exp, nbf and iat. Default 30s; an
	// explicit "0s" means no tolerance.
	Leeway *Duration `json:"-"`
	// MaxTokenLifetime caps exp - iat, so a long-lived token cannot widen the
	// replay window. Default 1h.
	MaxTokenLifetime *Duration `json:"-"`
	// JWKSMaxStaleness is how long the last good key set stays in use when
	// refreshes fail. After that the gate is not ready. Default 1h.
	JWKSMaxStaleness *Duration `json:"-"`
	// The duration fields are read as strings and parsed after ${VAR}
	// expansion, so a duration can come from a variable.
	// A nil field was omitted and takes its default; a present but empty
	// one is an error.
	LeewayRaw           *string `json:"leeway,omitempty"`
	MaxTokenLifetimeRaw *string `json:"max_token_lifetime,omitempty"`
	JWKSMaxStalenessRaw *string `json:"jwks_max_staleness,omitempty"`
	// AllowHTTPIssuer permits a plain-HTTP issuer and JWKS URL. Tests only.
	AllowHTTPIssuer bool `json:"allow_http_issuer,omitempty"`
	// TrustedProxies lists the IP addresses or CIDR prefixes of the reverse
	// proxy that calls /verify. A request from any other source is refused,
	// so a caller that reaches the gate directly cannot trade a token for an
	// upstream token, whatever headers it sends.
	TrustedProxies []string `json:"trusted_proxies"`
	// Routes maps a route name, used in /verify/<name>, to its rules.
	Routes map[string]*Route `json:"routes"`

	trustedProxies []netip.Prefix
}

// Route is one protected resource.
type Route struct {
	// Resource is the protected resource URL. Tokens must carry it in aud,
	// and it is the resource in the RFC 9728 metadata.
	Resource string `json:"resource"`
	// Scope is the scope the token must carry in its scope claim.
	Scope string `json:"scope"`
	// ResourceName is the human-readable name in the metadata.
	ResourceName string `json:"resource_name,omitempty"`
	// AllowedClients limits the route to these client_id values. Required:
	// any other client of the issuer that obtains a token for the resource
	// is refused.
	AllowedClients []string `json:"allowed_clients"`
	// UpstreamTokenFile and UpstreamTokenEnv name the file (a Docker secret)
	// or environment variable holding the token that replaces the client's
	// bearer token on the way upstream. Exactly one is required: the client's
	// token is never passed through.
	UpstreamTokenFile string `json:"upstream_token_file,omitempty"`
	UpstreamTokenEnv  string `json:"upstream_token_env,omitempty"`

	upstreamToken string
	host          string
}

// Duration is a time.Duration that reads Go duration strings from JSON.
type Duration time.Duration

// parseDuration parses a Go duration string; nil keeps the default. Errors
// never include the value, which may have come from a secret variable.
func parseDuration(field string, raw *string, def time.Duration) (*Duration, error) {
	d := Duration(def)
	if raw == nil {
		return &d, nil
	}
	v, err := time.ParseDuration(*raw)
	if err != nil {
		return &d, fmt.Errorf("%s must be a duration such as \"30s\"", field)
	}
	d = Duration(v)
	return &d, nil
}

const (
	defaultLeeway        = 30 * time.Second
	maxLeeway            = 5 * time.Minute
	defaultMaxLifetime   = time.Hour
	minMaxLifetime       = time.Minute
	maxMaxLifetime       = 24 * time.Hour
	defaultMaxStaleness  = time.Hour
	maxMaxStaleness      = 24 * time.Hour
	maxUpstreamFileSize  = 64 << 10
	minUpstreamTokenSize = 32
)

var (
	varRef           = regexp.MustCompile(`\$\{([^}]*)\}`)
	varName          = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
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
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the operator chooses the config path.
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw, os.LookupEnv)
}

// ParseConfig parses, expands ${VAR} references with lookup, and validates.
// Upstream tokens are read through lookup or from their files.
func ParseConfig(raw []byte, lookup func(string) (string, bool)) (*Config, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	// Anything after the object, even a second valid one, is an error.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse config: unexpected data after the JSON object")
	}
	if err := cfg.expand(lookup); err != nil {
		return nil, err
	}
	if err := cfg.validate(lookup); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// expand replaces ${VAR} in every string value. Expanding after parsing means
// a variable's value can never change the JSON structure.
func (c *Config) expand(lookup func(string) (string, bool)) error {
	var errs []error
	ex := func(field string, s *string) {
		v, err := expandString(field, *s, lookup)
		errs = append(errs, err)
		*s = v
	}
	exOpt := func(field string, s *string) {
		if s != nil {
			ex(field, s)
		}
	}
	ex("issuer", &c.Issuer)
	ex("jwks_url", &c.JWKSURL)
	exOpt("leeway", c.LeewayRaw)
	exOpt("max_token_lifetime", c.MaxTokenLifetimeRaw)
	exOpt("jwks_max_staleness", c.JWKSMaxStalenessRaw)
	for i := range c.Algorithms {
		ex("algorithms", &c.Algorithms[i])
	}
	for i := range c.TrustedProxies {
		ex("trusted_proxies", &c.TrustedProxies[i])
	}
	for name, r := range c.Routes {
		if r == nil {
			continue
		}
		f := "routes." + name + "."
		ex(f+"resource", &r.Resource)
		ex(f+"scope", &r.Scope)
		ex(f+"resource_name", &r.ResourceName)
		ex(f+"upstream_token_file", &r.UpstreamTokenFile)
		ex(f+"upstream_token_env", &r.UpstreamTokenEnv)
		for i := range r.AllowedClients {
			ex(f+"allowed_clients", &r.AllowedClients[i])
		}
	}
	return errors.Join(errs...)
}

// expandString replaces ${NAME} references. Errors name the field and the
// variable, never a value. A bare $NAME is left as it is.
func expandString(field, s string, lookup func(string) (string, bool)) (string, error) {
	var errs []error
	if strings.Count(s, "${") != len(varRef.FindAllStringIndex(s, -1)) {
		errs = append(errs, fmt.Errorf("%s: unterminated ${ reference", field))
	}
	out := varRef.ReplaceAllStringFunc(s, func(ref string) string {
		name := ref[2 : len(ref)-1]
		if !varName.MatchString(name) {
			errs = append(errs, fmt.Errorf("%s: %q is not a valid variable name", field, name))
			return ref
		}
		v, ok := lookup(name)
		if !ok {
			errs = append(errs, fmt.Errorf("%s: environment variable %s is not set", field, name))
			return ref
		}
		return v
	})
	return out, errors.Join(errs...)
}

func (c *Config) validate(lookup func(string) (string, bool)) error {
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
	for _, f := range []struct {
		name string
		raw  *string
		def  time.Duration
		dst  **Duration
	}{
		{"leeway", c.LeewayRaw, defaultLeeway, &c.Leeway},
		{"max_token_lifetime", c.MaxTokenLifetimeRaw, defaultMaxLifetime, &c.MaxTokenLifetime},
		{"jwks_max_staleness", c.JWKSMaxStalenessRaw, defaultMaxStaleness, &c.JWKSMaxStaleness},
	} {
		d, err := parseDuration(f.name, f.raw, f.def)
		errs = append(errs, err)
		*f.dst = d
	}
	if *c.Leeway < 0 || time.Duration(*c.Leeway) > maxLeeway {
		errs = append(errs, fmt.Errorf("leeway must be between 0 and %s", maxLeeway))
	}
	if l := time.Duration(*c.MaxTokenLifetime); l < minMaxLifetime || l > maxMaxLifetime {
		errs = append(errs, fmt.Errorf("max_token_lifetime must be between %s and %s", minMaxLifetime, maxMaxLifetime))
	}
	if l := time.Duration(*c.JWKSMaxStaleness); l < jwksRefresh || l > maxMaxStaleness {
		errs = append(errs, fmt.Errorf("jwks_max_staleness must be between %s and %s", jwksRefresh, maxMaxStaleness))
	}
	if len(c.TrustedProxies) == 0 {
		errs = append(errs, errors.New("trusted_proxies is required: the addresses of the reverse proxy that calls /verify"))
	}
	c.trustedProxies = nil
	for i, s := range c.TrustedProxies {
		p, err := parseTrustedProxy(s)
		if err != nil {
			errs = append(errs, fmt.Errorf("trusted_proxies entry %d: %w", i+1, err))
			continue
		}
		c.trustedProxies = append(c.trustedProxies, p)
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
		} else if strings.TrimSuffix(r.Resource, "/") == strings.TrimSuffix(c.Issuer, "/") {
			// Issuers may put their own URL in aud; a route whose resource is
			// the issuer would then accept tokens meant for the issuer itself.
			errs = append(errs, fmt.Errorf("route %q: resource must not be the issuer", name))
		} else if other, dup := seen[r.Resource]; dup {
			errs = append(errs, fmt.Errorf("routes %q and %q share resource %s", other, name, r.Resource))
		} else {
			seen[r.Resource] = name
			u, _ := url.Parse(r.Resource)
			r.host = u.Hostname()
		}
		if len(r.AllowedClients) == 0 {
			errs = append(errs, fmt.Errorf("route %q: allowed_clients is required: the client_id values that may use the route", name))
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
		if err := r.loadUpstreamToken(lookup); err != nil {
			errs = append(errs, fmt.Errorf("route %q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

// parseTrustedProxy reads one IP address or CIDR prefix. Errors never
// include the value, which may have come from a variable.
func parseTrustedProxy(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, errors.New("must be an IP address or a CIDR prefix")
		}
		if p.Addr().Is4In6() {
			return netip.Prefix{}, errors.New("must not be an IPv4-mapped IPv6 prefix; use the IPv4 prefix")
		}
		if p.Bits() == 0 {
			return netip.Prefix{}, errors.New("must not trust every address")
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("must be an IP address or a CIDR prefix")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// loadUpstreamToken reads the route's upstream token. Errors name the field,
// never its value: after ${VAR} expansion a path or variable name could hold
// the token itself.
func (r *Route) loadUpstreamToken(lookup func(string) (string, bool)) error {
	var source string
	switch {
	case r.UpstreamTokenFile != "" && r.UpstreamTokenEnv != "":
		return errors.New("set upstream_token_file or upstream_token_env, not both")
	case r.UpstreamTokenEnv != "":
		source = "upstream_token_env"
		v, ok := lookup(r.UpstreamTokenEnv)
		if !ok {
			return errors.New("upstream_token_env names a variable that is not set")
		}
		r.upstreamToken = v
	case r.UpstreamTokenFile != "":
		source = "upstream_token_file"
		v, err := readTokenFile(r.UpstreamTokenFile)
		if err != nil {
			return fmt.Errorf("%s: %w", source, err)
		}
		r.upstreamToken = v
	default:
		return errors.New("upstream_token_file or upstream_token_env is required; the client's token is never passed through")
	}
	if !validUpstreamToken(r.upstreamToken) {
		r.upstreamToken = ""
		return fmt.Errorf("%s must hold at least %d visible ASCII characters without whitespace", source, minUpstreamTokenSize)
	}
	return nil
}

func readTokenFile(file string) (string, error) {
	if !filepath.IsAbs(file) {
		return "", errors.New("path must be absolute")
	}
	f, err := os.Open(file) //nolint:gosec // G304: the operator chooses the secret path.
	if err != nil {
		return "", errors.New("cannot be read")
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxUpstreamFileSize+1))
	if err != nil {
		return "", errors.New("cannot be read")
	}
	if len(b) > maxUpstreamFileSize {
		return "", fmt.Errorf("is larger than %d bytes", maxUpstreamFileSize)
	}
	s := strings.TrimSuffix(string(b), "\n")
	return strings.TrimSuffix(s, "\r"), nil
}

// validUpstreamToken accepts only visible ASCII, so the token cannot break
// the Authorization header.
func validUpstreamToken(s string) bool {
	if len(s) < minUpstreamTokenSize {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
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
