package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckConfig(t *testing.T) {
	secret := strings.Repeat("s3cr3t", 8)
	token := writeFile(t, "token", secret+"\n")
	valid := writeFile(t, "ok.json", `{"issuer": "https://id.example.test",
		"trusted_proxies": ["172.20.0.2"], "routes": {"r": {"resource": "https://a.example.test/mcp",
		"scope": "x", "allowed_clients": ["app"], "upstream_token_file": "`+token+`"}}}`)
	badToken := writeFile(t, "bad-token", "short "+secret)
	invalid := writeFile(t, "bad.json", `{"issuer": "https://id.example.test", "routes": {"r": {
		"resource": "https://a.example.test/mcp", "scope": "x", "upstream_token_file": "`+badToken+`"}}}`)
	tests := []struct {
		name string
		args []string
		code int
	}{
		{"valid", []string{"-config", valid}, 0},
		{"invalid upstream token", []string{"-config", invalid}, 1},
		{"missing file", []string{"-config", filepath.Join(t.TempDir(), "none.json")}, 1},
		{"bad flag", []string{"-nope"}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			if code := checkConfig(tc.args, &stdout, &stderr); code != tc.code {
				t.Fatalf("exit %d, want %d; stderr %q", code, tc.code, stderr.String())
			}
			if out := stdout.String() + stderr.String(); strings.Contains(out, secret) {
				t.Fatalf("output contains the upstream token: %q", out)
			}
		})
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	var stderr strings.Builder
	if code := healthcheck([]string{"-url", srv.URL}, &stderr); code != 0 {
		t.Fatalf("healthy: exit %d, %s", code, stderr.String())
	}
	status = http.StatusServiceUnavailable
	if code := healthcheck([]string{"-url", srv.URL}, &stderr); code != 1 {
		t.Fatalf("unhealthy: exit %d", code)
	}
	srv.Close()
	if code := healthcheck([]string{"-url", srv.URL}, &stderr); code != 1 {
		t.Fatalf("down: exit %d", code)
	}
	if code := healthcheck([]string{"-nope"}, &stderr); code != 2 {
		t.Fatalf("bad flag: exit %d", code)
	}
}
