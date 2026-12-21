package gate

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestResourceCanonicalForm rejects resources whose metadata URL the gate
// could not rebuild from a request, which would make them undiscoverable.
func TestResourceCanonicalForm(t *testing.T) {
	for name, resource := range map[string]string{
		"uppercase scheme":  "HTTPS://a.example.test/mcp",
		"empty query":       "https://a.example.test/mcp?",
		"empty fragment":    "https://a.example.test/mcp#",
		"trailing dot host": "https://a.example.test./mcp",
	} {
		if err := checkResource(resource); err == nil {
			t.Errorf("%s: %s accepted", name, resource)
		}
	}
	if err := checkResource("https://[2001:db8::1]/mcp"); err != nil {
		t.Fatalf("IPv6 resource: %v", err)
	}
}

func TestMetadataIPv6Host(t *testing.T) {
	cfg := &Config{Issuer: "https://id.example.test", Routes: map[string]*Route{
		"v6": {Resource: "https://[2001:db8::1]/mcp", Scope: "read:x"},
	}}
	g := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	for _, host := range []string{"[2001:db8::1]", "[2001:db8::1]:443", "[2001:DB8::1]:443"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %s: status %d", host, rec.Code)
		}
	}
}
