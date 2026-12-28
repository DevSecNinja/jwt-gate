package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cfgWith builds a config whose only problem, if any, is the given part.
func cfgWith(root, route string) string {
	if route == "" {
		route = `"resource": "https://a.example.test/mcp", "scope": "read:a", "allowed_clients": ["app"], "upstream_token_env": "UP"`
	}
	if !strings.Contains(root, `"trusted_proxies"`) {
		if root != "" {
			root = ", " + root
		}
		root = `"trusted_proxies": ["172.20.0.2"]` + root
	}
	return `{` + root + `, "issuer": "https://id.example.test", "routes": {"r": {` + route + `}}}`
}

func lookupFrom(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

var goodEnv = map[string]string{"UP": upstreamToken, "DOMAIN": "example.test", "EMPTY": "", "PROXY": "172.20.0.2", "CLIENT": "app"}

// TestConfigThreats covers threat-model.md T39, T40, T44 and T45.
func TestConfigThreats(t *testing.T) {
	secret := "do-not-print-" + strings.Repeat("x", 32)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	big := write("big", strings.Repeat("a", maxUpstreamFileSize+1))
	spaced := write("spaced", secret+" tail")
	env := map[string]string{"UP": upstreamToken, "EMPTY": "", "SECRET": secret, "CRLF": secret + "\r\n", "SHORT": "short", "SPACE": secret + " x", "UTF8": secret + "é"}

	tests := []struct {
		name, raw, want string
	}{
		{"T39_value_not_in_error", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "`+spaced+`"`), "visible ASCII"},
		{"T40_crlf_in_upstream_token", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "CRLF"`), "visible ASCII"},
		{"T40_space_in_upstream_token", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "SPACE"`), "visible ASCII"},
		{"T40_non_ascii_upstream_token", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UTF8"`), "visible ASCII"},
		{"T40_short_upstream_token", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "SHORT"`), "at least 32"},
		{"T40_oversized_token_file", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "`+big+`"`), "larger than"},
		{"T40_relative_token_file", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "token"`), "absolute"},
		{"T40_missing_token_file", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "`+filepath.Join(dir, "none")+`"`), "cannot be read"},
		{"T44_http_issuer", `{"issuer": "http://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"}}}`, "https"},
		{"T44_unknown_field", cfgWith(`"typo": 1`, ""), "unknown field"},
		{"T44_trailing_object", cfgWith("", "") + ` {"issuer": "https://other.example.test"}`, "after the JSON object"},
		{"T44_trailing_garbage", cfgWith("", "") + ` garbage`, "after the JSON object"},
		{"T44_unset_variable", cfgWith(`"jwks_url": "https://id.${UNSET}/jwks"`, ""), "UNSET is not set"},
		{"T44_unterminated_variable", cfgWith(`"jwks_url": "https://id.${DOMAIN/jwks"`, ""), "unterminated"},
		{"T44_invalid_variable_name", cfgWith(`"jwks_url": "https://id.${1X}/jwks"`, ""), "not a valid variable name"},
		{"T44_unset_upstream_env", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "NOPE"`), "names a variable that is not set"},
		{"T39_secret_in_token_file_path_not_in_error", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "${SECRET}"`), "upstream_token_file: path must be absolute"},
		{"T39_secret_in_token_env_name_not_in_error", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "${SECRET}"`), "names a variable that is not set"},
		{"T44_hmac_algorithm", cfgWith(`"algorithms": ["HS256"]`, ""), "not allowed"},
		{"T44_none_algorithm", cfgWith(`"algorithms": ["none"]`, ""), "not allowed"},
		{"T44_bad_duration", cfgWith(`"leeway": "30 seconds"`, ""), "must be a duration"},
		{"T44_empty_duration", cfgWith(`"leeway": ""`, ""), "leeway must be a duration"},
		{"T44_duration_from_empty_variable", cfgWith(`"max_token_lifetime": "${EMPTY}"`, ""), "max_token_lifetime must be a duration"},
		{"T39_secret_in_duration_not_in_error", cfgWith(`"jwks_max_staleness": "${SECRET}"`, ""), "jwks_max_staleness must be a duration"},
		{"T44_duration_from_unset_variable", cfgWith(`"leeway": "${UNSET}"`, ""), "UNSET is not set"},
		{"T44_leeway_too_long", cfgWith(`"leeway": "1h"`, ""), "leeway"},
		{"T44_lifetime_too_short", cfgWith(`"max_token_lifetime": "30s"`, ""), "max_token_lifetime"},
		{"T44_lifetime_too_long", cfgWith(`"max_token_lifetime": "25h"`, ""), "max_token_lifetime"},
		{"T44_staleness_below_refresh", cfgWith(`"jwks_max_staleness": "5m"`, ""), "jwks_max_staleness"},
		{"T44_staleness_too_long", cfgWith(`"jwks_max_staleness": "48h"`, ""), "jwks_max_staleness"},
		{"T44_no_routes", `{"issuer": "https://id.example.test", "routes": {}}`, "at least one route"},
		{"T44_http_resource", cfgWith("", `"resource": "http://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"`), "https"},
		{"T44_resource_trailing_slash", cfgWith("", `"resource": "https://a.example.test/mcp/", "scope": "x", "upstream_token_env": "UP"`), "slash"},
		{"T44_resource_port", cfgWith("", `"resource": "https://a.example.test:443/mcp", "scope": "x", "upstream_token_env": "UP"`), "port"},
		{"T44_resource_escaped", cfgWith("", `"resource": "https://a.example.test/mcp%2Frpc", "scope": "x", "upstream_token_env": "UP"`), "unescaped"},
		{"T44_resource_dot_segment", cfgWith("", `"resource": "https://a.example.test/x/../mcp", "scope": "x", "upstream_token_env": "UP"`), "clean"},
		{"T44_resource_uppercase", cfgWith("", `"resource": "https://A.example.test/mcp", "scope": "x", "upstream_token_env": "UP"`), "lowercase"},
		{"T44_two_scopes", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "a b", "upstream_token_env": "UP"`), "scope"},
		{"T44_empty_client", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP", "allowed_clients": [""]`), "allowed_clients"},
		{"T44_duplicate_client", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP", "allowed_clients": ["a", "a"]`), "allowed_clients"},
		{"T44_bad_route_name", `{"issuer": "https://id.example.test", "routes": {"R/x": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"}}}`, "route name"},
		{"T44_duplicate_resource", `{"issuer": "https://id.example.test", "routes": {
			"a": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"},
			"b": {"resource": "https://a.example.test/mcp", "scope": "y", "upstream_token_env": "UP"}}}`, "share resource"},
		{"T49_resource_is_the_issuer", cfgWith("", `"resource": "https://id.example.test", "scope": "x", "allowed_clients": ["app"], "upstream_token_env": "UP"`), "must not be the issuer"},
		{"T49_resource_is_the_issuer_with_trailing_slash", `{"trusted_proxies": ["172.20.0.2"], "issuer": "https://id.example.test/", "routes": {"r": {"resource": "https://id.example.test", "scope": "x", "allowed_clients": ["app"], "upstream_token_env": "UP"}}}`, "must not be the issuer"},
		{"T46_no_trusted_proxies", `{"issuer": "https://id.example.test", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "allowed_clients": ["app"], "upstream_token_env": "UP"}}}`, "trusted_proxies is required"},
		{"T46_empty_trusted_proxies", cfgWith(`"trusted_proxies": []`, ""), "trusted_proxies is required"},
		{"T46_trust_every_ipv4_address", cfgWith(`"trusted_proxies": ["0.0.0.0/0"]`, ""), "every address"},
		{"T46_trust_every_ipv6_address", cfgWith(`"trusted_proxies": ["::/0"]`, ""), "every address"},
		{"T46_hostname_proxy", cfgWith(`"trusted_proxies": ["traefik"]`, ""), "IP address or a CIDR prefix"},
		{"T46_zoned_proxy", cfgWith(`"trusted_proxies": ["fe80::1%eth0"]`, ""), "IP address or a CIDR prefix"},
		{"T46_mapped_prefix", cfgWith(`"trusted_proxies": ["::ffff:172.20.0.0/120"]`, ""), "IPv4-mapped"},
		{"T39_secret_in_trusted_proxy_not_in_error", cfgWith(`"trusted_proxies": ["${SECRET}"]`, ""), "trusted_proxies entry 1"},
		{"T48_no_allowed_clients", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"`), "allowed_clients is required"},
		{"T48_empty_allowed_clients", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "allowed_clients": [], "upstream_token_env": "UP"`), "allowed_clients is required"},
		{"T45_no_upstream_token", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x"`), "never passed through"},
		{"T45_both_upstream_sources", cfgWith("", `"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP", "upstream_token_file": "/run/secrets/x"`), "not both"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.raw), lookupFrom(env))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), upstreamToken) {
				t.Fatalf("T39: error contains a secret: %q", err)
			}
		})
	}
}

func TestParseConfigExpandsEnvironment(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte(upstreamToken+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `{"issuer": "https://id.${DOMAIN}", "trusted_proxies": ["${PROXY}"], "routes": {
		"r": {"resource": "https://a.${DOMAIN}/mcp", "scope": "x", "resource_name": "$DOMAIN${EMPTY}",
			"allowed_clients": ["${CLIENT}"], "upstream_token_file": "` + token + `"}}}`
	cfg, err := ParseConfig([]byte(raw), lookupFrom(goodEnv))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Routes["r"]
	if cfg.Issuer != "https://id.example.test" || r.Resource != "https://a.example.test/mcp" || r.host != "a.example.test" {
		t.Fatalf("%+v", cfg)
	}
	if r.ResourceName != "$DOMAIN" {
		t.Fatalf("a bare $VAR must stay literal: %q", r.ResourceName)
	}
	if len(cfg.trustedProxies) != 1 || cfg.trustedProxies[0].String() != "172.20.0.2/32" || strings.Join(r.AllowedClients, ",") != "app" {
		t.Fatalf("trusted proxies %v, allowed clients %v", cfg.trustedProxies, r.AllowedClients)
	}
	if r.upstreamToken != upstreamToken {
		t.Fatal("the token file's trailing newline was not trimmed")
	}
	if strings.Join(cfg.Algorithms, ",") != "RS256" || *cfg.Leeway != Duration(30*time.Second) ||
		*cfg.MaxTokenLifetime != Duration(time.Hour) || *cfg.JWKSMaxStaleness != Duration(time.Hour) {
		t.Fatalf("defaults %v %v %v %v", cfg.Algorithms, *cfg.Leeway, *cfg.MaxTokenLifetime, *cfg.JWKSMaxStaleness)
	}
}

func TestParseConfigDurationsFromVariables(t *testing.T) {
	env := map[string]string{"UP": upstreamToken, "LEEWAY": "10s", "LIFETIME": "10m", "STALE": "2h"}
	cfg, err := ParseConfig([]byte(cfgWith(`"leeway": "${LEEWAY}", "max_token_lifetime": "${LIFETIME}", "jwks_max_staleness": "${STALE}"`, "")), lookupFrom(env))
	if err != nil {
		t.Fatal(err)
	}
	if *cfg.Leeway != Duration(10*time.Second) || *cfg.MaxTokenLifetime != Duration(10*time.Minute) || *cfg.JWKSMaxStaleness != Duration(2*time.Hour) {
		t.Fatalf("durations %v %v %v", *cfg.Leeway, *cfg.MaxTokenLifetime, *cfg.JWKSMaxStaleness)
	}
}

func TestParseConfigCannotBeInjectedThroughVariables(t *testing.T) {
	env := map[string]string{"UP": upstreamToken, "DOMAIN": `example.test", "jwks_url": "http://evil.example.test`}
	raw := `{"issuer": "https://id.${DOMAIN}", "routes": {"r": {"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_env": "UP"}}}`
	cfg, err := ParseConfig([]byte(raw), lookupFrom(env))
	if err == nil {
		t.Fatalf("issuer with an injected value accepted: %q, jwks_url %q", cfg.Issuer, cfg.JWKSURL)
	}
}

// TestParseConfigAllowsResourceOnIssuerHost covers T49's boundary: only the
// issuer URL itself is refused, not another path on the issuer's host.
func TestParseConfigAllowsResourceOnIssuerHost(t *testing.T) {
	raw := cfgWith("", `"resource": "https://id.example.test/mcp", "scope": "x", "allowed_clients": ["app"], "upstream_token_env": "UP"`)
	if _, err := ParseConfig([]byte(raw), lookupFrom(goodEnv)); err != nil {
		t.Fatal(err)
	}
}

func TestParseConfigKeepsZeroLeeway(t *testing.T) {
	cfg, err := ParseConfig([]byte(cfgWith(`"leeway": "0s"`, "")), lookupFrom(goodEnv))
	if err != nil {
		t.Fatal(err)
	}
	if *cfg.Leeway != 0 {
		t.Fatalf("leeway %v", *cfg.Leeway)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	raw, err := os.ReadFile("../../examples/jwt-gate.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := map[string]string{"DOMAINNAME": "example.com", "COPILOT_APP_CLIENT_ID": "copilot-app"}
	for _, name := range []string{"victoria_metrics_mcp_token", "victoria_logs_mcp_token"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(upstreamToken), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw = []byte(strings.ReplaceAll(string(raw), "/run/secrets/", dir+"/"))
	if _, err := ParseConfig(raw, lookupFrom(env)); err != nil {
		t.Fatal(err)
	}
}
