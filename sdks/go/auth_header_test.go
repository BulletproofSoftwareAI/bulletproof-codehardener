package codehardener

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// The backend authenticates an API key only as `Authorization: ApiKey <key>`
// (backend/src/middleware/auth.ts). `Bearer` is the JWT scheme: a key sent as
// `Bearer` is verified as a JWT, fails, and every call answers 401. The SDK sent
// `Bearer`, so no SDK call could ever authenticate with an API key.
const testKey = "ah_0123abcd_000000000000000000000000000000000000000000000000"

func TestEveryRequestSendsTheKeyWithTheApiKeyScheme(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"data":{"id":"s1","status":"queued"}}`))
	}))
	defer srv.Close()

	c := NewClient(testKey, WithBaseURL(srv.URL))
	ctx := context.Background()
	if _, err := c.Scans.Get(ctx, "s1"); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, err := c.Scans.Create(ctx, CreateScanParams{RepositoryURL: "https://example.com/r.git"}); err != nil {
		t.Fatalf("Create: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("want 2 requests, got %d: %v", len(seen), seen)
	}
	for _, s := range seen {
		if !strings.HasSuffix(s, " ApiKey "+testKey) {
			t.Errorf("request %q does not carry Authorization: ApiKey <key>", s)
		}
		if strings.Contains(s, "Bearer") {
			t.Errorf("request %q sends the key as a Bearer token", s)
		}
	}
}
