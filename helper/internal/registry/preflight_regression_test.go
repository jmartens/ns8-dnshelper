package registry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/dnsops"
)

func TestLinodeUnsupportedCAAIsRejectedBeforeWritesAndInDryRuns(t *testing.T) {
	if os.Getenv("DNSHELPER_REGRESSION_170") != "1" {
		t.Skip("set DNSHELPER_REGRESSION_170=1 to run pending validation regressions")
	}
	for _, dry := range []bool{false, true} {
		name := "write"
		if dry {
			name = "dry-run"
		}
		t.Run(name, func(t *testing.T) {
			f := &fakeLinode{
				domains: []lnDomain{{ID: 7, Domain: "example.com", Type: "master"}},
				nextID:  1,
				recs: []map[string]any{{
					"id": 1, "type": "CAA", "name": "", "target": "letsencrypt.org",
					"tag": "issue", "ttl_sec": 300,
				}},
			}
			var mu sync.Mutex
			var writes []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					mu.Lock()
					writes = append(writes, r.Method)
					mu.Unlock()
				}
				f.ServeHTTP(w, r)
			}))
			defer server.Close()
			p := &linodeProvider{APIToken: "tok", baseURL: server.URL, pageSize: 2}
			o := &dnsops.Ops{Provider: p, Zone: "example.com"}
			_, err := o.SetRecords(context.Background(), []contract.Record{{
				Name: "@", Type: "CAA", Data: `128 issue "letsencrypt.org"`, TTL: 300,
			}}, contract.ModeRRset, nil, dry)
			var ce *contract.Error
			if !errors.As(err, &ce) || ce.Code != contract.CodeUnsupported {
				t.Fatalf("want unsupported CAA error, got %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(writes) != 0 {
				t.Fatalf("unsupported CAA caused provider writes: %v", writes)
			}
		})
	}
}
