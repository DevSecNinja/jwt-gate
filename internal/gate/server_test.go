package gate

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestServerThreats covers threat-model.md T43.
func TestServerThreats(t *testing.T) {
	t.Run("T43_timeouts_and_header_limit", func(t *testing.T) {
		srv := NewServer(":0", nil)
		if srv.ReadHeaderTimeout <= 0 || srv.ReadHeaderTimeout > 10*time.Second || srv.ReadTimeout <= 0 ||
			srv.WriteTimeout <= 2*httpTimeout || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 || srv.MaxHeaderBytes > 64<<10 {
			t.Fatalf("server limits %+v", srv)
		}
	})
}

// TestThreatModelCoverage checks that every threat ID in the threat model has
// a test named after it (SC-001).
func TestThreatModelCoverage(t *testing.T) {
	model, err := os.ReadFile("../../specs/001-jwt-gate-first-version/threat-model.md")
	if err != nil {
		t.Fatal(err)
	}
	var sources strings.Builder
	for _, dir := range []string{".", "../../cmd/jwt-gate"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), "_test.go") {
				b, err := os.ReadFile(dir + "/" + e.Name())
				if err != nil {
					t.Fatal(err)
				}
				sources.Write(b)
			}
		}
	}
	ids := regexp.MustCompile(`(?m)^\| (T\d\d) +\|`).FindAllStringSubmatch(string(model), -1)
	if len(ids) < 40 {
		t.Fatalf("found only %d threat IDs in the threat model", len(ids))
	}
	for _, m := range ids {
		if !strings.Contains(sources.String(), `"`+m[1]+`_`) {
			t.Errorf("threat %s has no test named %s_...", m[1], m[1])
		}
	}
}

// BenchmarkVerify measures one allowed decision with a cached key (SC-004).
func BenchmarkVerify(b *testing.B) {
	is := newIssuer(b)
	g := newGate(b, is)
	h := bearer(is.token(b, "k1", nil))
	b.ReportAllocs()
	for b.Loop() {
		if rec := do(g, "/verify/metrics", h); rec.Code != 200 {
			b.Fatalf("status %d", rec.Code)
		}
	}
}
