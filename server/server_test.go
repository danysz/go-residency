package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/auth"
	"github.com/danysz/go-residency/hmacauth"
	"github.com/danysz/go-residency/store"
)

func testRegistry(t *testing.T) *residency.Registry {
	t.Helper()
	reg, err := residency.NewRegistry([]residency.Region{
		{
			ID:         "us",
			Name:       "United States",
			APIURL:     "https://us.api.example.com",
			BookingURL: "https://us.book.example.com/",
			Active:     true,
			Default:    true,
		},
		{
			ID:         "eu",
			Name:       "European Union",
			APIURL:     "https://eu.api.example.com",
			BookingURL: "https://eu.book.example.com",
			Active:     true,
		},
		{
			ID:         "legacy",
			Name:       "Legacy Inactive",
			APIURL:     "https://legacy.api.example.com",
			BookingURL: "https://legacy.book.example.com",
			Active:     false,
		},
		{
			ID:     "nobook",
			Name:   "No Booking Region",
			APIURL: "https://nobook.api.example.com",
			Active: true,
		},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return reg
}

func newTestServer(t *testing.T, opts ...func(*Config)) (*Server, *store.MemoryStore, *hmacauth.Signer) {
	t.Helper()
	reg := testRegistry(t)
	st := store.NewMemoryStore()
	verifier := auth.NewStaticVerifier(map[string]string{
		"tok-u1": "uid-1",
		"tok-u2": "uid-2",
	})
	signer, err := hmacauth.NewSigner([]byte("test-super-secret-key"))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	cfg := Config{
		Registry: reg,
		Store:    st,
		Verifier: verifier,
		HMAC:     signer,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	for _, opt := range opts {
		opt(&cfg)
	}

	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv, st, signer
}

func signedPutRequest(t *testing.T, signer *hmacauth.Signer, path string, payload any) *http.Request {
	t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
	}
	req := httptest.NewRequest(http.MethodPut, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if signer != nil {
		if err := signer.SignRequest(req, body); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
	}
	return req
}

func TestNewValidation(t *testing.T) {
	reg := testRegistry(t)
	st := store.NewMemoryStore()

	if _, err := New(Config{Store: st}); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil Registry, got %v", err)
	}
	if _, err := New(Config{Registry: reg}); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for nil Store, got %v", err)
	}

	srv, err := New(Config{Registry: reg, Store: st})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.regionsCacheTTL != 5*time.Minute {
		t.Fatalf("expected default RegionsCacheTTL 5m, got %v", srv.regionsCacheTTL)
	}
	if srv.logger == nil {
		t.Fatal("expected non-nil default logger")
	}
}

func TestHealthz(t *testing.T) {
	srv, _, _ := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var resp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if resp["status"] != "ok" {
		t.Fatalf("status field = %q, want ok", resp["status"])
	}
}

func TestRegions(t *testing.T) {
	t.Run("active regions only and cache header", func(t *testing.T) {
		srv, _, _ := newTestServer(t)

		req := httptest.NewRequest(http.MethodGet, "/v1/regions", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=300" {
			t.Fatalf("Cache-Control = %q, want %q", cc, "public, max-age=300")
		}

		var resp struct {
			Regions []residency.Region `json:"regions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if len(resp.Regions) != 3 {
			t.Fatalf("got %d active regions, want 3", len(resp.Regions))
		}
		for _, r := range resp.Regions {
			if !r.Active {
				t.Fatalf("returned inactive region %q", r.ID)
			}
			if r.ID == "legacy" {
				t.Fatal("returned legacy inactive region")
			}
		}
	})

	t.Run("empty active regions returns [] not null and custom TTL", func(t *testing.T) {
		emptyReg, err := residency.NewRegistry([]residency.Region{
			{ID: "off", Name: "Off", APIURL: "https://off.example.com", Active: false},
		})
		if err != nil {
			t.Fatalf("NewRegistry: %v", err)
		}
		srv, _, _ := newTestServer(t, func(c *Config) {
			c.Registry = emptyReg
			c.RegionsCacheTTL = 2 * time.Minute
		})

		req := httptest.NewRequest(http.MethodGet, "/v1/regions", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=120" {
			t.Fatalf("Cache-Control = %q, want %q", cc, "public, max-age=120")
		}
		if strings.Contains(rec.Body.String(), "null") {
			t.Fatalf("response contained null instead of []: %s", rec.Body.String())
		}
		if strings.TrimSpace(rec.Body.String()) != `{"regions":[]}` {
			t.Fatalf("body = %s, want {\"regions\":[]}", rec.Body.String())
		}
	})
}

func TestResolveUser(t *testing.T) {
	t.Run("nil verifier returns 503", func(t *testing.T) {
		srv, _, _ := newTestServer(t, func(c *Config) {
			c.Verifier = nil
		})

		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil)
		req.Header.Set("Authorization", "Bearer tok-u1")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("missing or invalid bearer returns 401", func(t *testing.T) {
		srv, _, _ := newTestServer(t)

		cases := []string{
			"",
			"Basic dXNlcjpwYXNz",
			"Bearer",
			"Bearer   ",
			"Bearer invalid-token",
			"Bearer tok-u1 extra",
		}
		for _, authHeader := range cases {
			req := httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil)
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("Authorization=%q: status = %d, want 401", authHeader, rec.Code)
			}
		}
	})

	t.Run("valid token without binding returns empty regions array", func(t *testing.T) {
		srv, _, _ := newTestServer(t)

		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil)
		req.Header.Set("Authorization", "bearer tok-u2")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "null") {
			t.Fatalf("response contained null: %s", rec.Body.String())
		}
		var resp resolveUserResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if resp.UID != "uid-2" || len(resp.Regions) != 0 || resp.Primary != "" {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("valid token with binding returns regions and primary", func(t *testing.T) {
		srv, st, _ := newTestServer(t)
		ctx := context.Background()
		if _, err := st.BindUserRegion(ctx, "uid-1", "eu", true); err != nil {
			t.Fatalf("BindUserRegion: %v", err)
		}
		if _, err := st.BindUserRegion(ctx, "uid-1", "us", false); err != nil {
			t.Fatalf("BindUserRegion: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil)
		req.Header.Set("Authorization", "Bearer tok-u1")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp resolveUserResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if resp.UID != "uid-1" || resp.Primary != "eu" || len(resp.Regions) != 2 {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})
}

func TestResolveDomain(t *testing.T) {
	srv, st, _ := newTestServer(t)
	if _, err := st.PutDomainBinding(context.Background(), "app.example.com", "eu"); err != nil {
		t.Fatalf("PutDomainBinding: %v", err)
	}

	t.Run("found exact", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/domain?host=app.example.com", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp resolveDomainResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if resp.Host != "app.example.com" || resp.Region != "eu" ||
			resp.APIURL != "https://eu.api.example.com" ||
			resp.BookingURL != "https://eu.book.example.com" {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("normalized uppercase and port", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/domain?host=APP.EXAMPLE.COM:8443", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp resolveDomainResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if resp.Host != "app.example.com" || resp.Region != "eu" {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("missing host returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/domain", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("not found returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/domain?host=unknown.example.com", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})
}

func TestResolveLink(t *testing.T) {
	srv, st, _ := newTestServer(t)

	t.Run("prefixed code redirects 302 to region bookingUrl", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/eu_abc123", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		if loc := rec.Header().Get("Location"); loc != "https://eu.book.example.com/s/eu_abc123" {
			t.Fatalf("Location = %q, want https://eu.book.example.com/s/eu_abc123", loc)
		}
	})

	t.Run("legacy unprefixed code redirects 302 to default region bookingUrl", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/legacycode", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		if loc := rec.Header().Get("Location"); loc != "https://us.book.example.com/s/legacycode" {
			t.Fatalf("Location = %q, want https://us.book.example.com/s/legacycode", loc)
		}
	})

	t.Run("link redirect override takes precedence over prefix", func(t *testing.T) {
		if _, err := st.PutLinkRedirect(context.Background(), "eu_moved99", "us"); err != nil {
			t.Fatalf("PutLinkRedirect: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/eu_moved99", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("status = %d, want 302", rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", cc)
		}
		if loc := rec.Header().Get("Location"); loc != "https://us.book.example.com/s/eu_moved99" {
			t.Fatalf("Location = %q, want https://us.book.example.com/s/eu_moved99", loc)
		}
	})

	t.Run("region without bookingUrl returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/nobook_xyz", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})

	t.Run("unknown region with no default returns 404", func(t *testing.T) {
		noDefaultReg, err := residency.NewRegistry([]residency.Region{
			{ID: "eu", Name: "EU", APIURL: "https://eu.api.example.com", BookingURL: "https://eu.book.example.com", Active: true},
		})
		if err != nil {
			t.Fatalf("NewRegistry: %v", err)
		}
		noDefSrv, _, _ := newTestServer(t, func(c *Config) {
			c.Registry = noDefaultReg
		})

		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/unknowncode", nil)
		rec := httptest.NewRecorder()
		noDefSrv.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
	})

	t.Run("whitespace code returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/resolve/link/%20%20", nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestPutUserBinding(t *testing.T) {
	srv, _, signer := newTestServer(t)

	t.Run("unsigned returns 401", func(t *testing.T) {
		req := signedPutRequest(t, nil, "/v1/bindings/user/u1", map[string]any{
			"region": "eu",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("nil HMAC returns 503", func(t *testing.T) {
		noHMAC, _, _ := newTestServer(t, func(c *Config) {
			c.HMAC = nil
		})
		req := signedPutRequest(t, nil, "/v1/bindings/user/u1", map[string]any{
			"region": "eu",
		})
		rec := httptest.NewRecorder()
		noHMAC.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
	})

	t.Run("invalid region returns 400", func(t *testing.T) {
		req := signedPutRequest(t, signer, "/v1/bindings/user/u1", map[string]any{
			"region": "ap-unknown",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("add, add second primary=true, remove", func(t *testing.T) {
		// 1. Add first region (default action = "add")
		req1 := signedPutRequest(t, signer, "/v1/bindings/user/u1", map[string]any{
			"region": "eu",
		})
		rec1 := httptest.NewRecorder()
		srv.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("add 1 status = %d, want 200: %s", rec1.Code, rec1.Body.String())
		}
		var b1 residency.UserBinding
		if err := json.Unmarshal(rec1.Body.Bytes(), &b1); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if b1.UID != "u1" || b1.Primary != "eu" || len(b1.Regions) != 1 || b1.Regions[0] != "eu" {
			t.Fatalf("unexpected binding 1: %+v", b1)
		}

		// 2. Add second region with primary=true
		req2 := signedPutRequest(t, signer, "/v1/bindings/user/u1", map[string]any{
			"region":  "us",
			"action":  "add",
			"primary": true,
		})
		rec2 := httptest.NewRecorder()
		srv.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("add 2 status = %d, want 200: %s", rec2.Code, rec2.Body.String())
		}
		var b2 residency.UserBinding
		if err := json.Unmarshal(rec2.Body.Bytes(), &b2); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if b2.Primary != "us" || len(b2.Regions) != 2 {
			t.Fatalf("unexpected binding 2: %+v", b2)
		}

		// 3. Remove region
		req3 := signedPutRequest(t, signer, "/v1/bindings/user/u1", map[string]any{
			"region": "us",
			"action": "remove",
		})
		rec3 := httptest.NewRecorder()
		srv.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusOK {
			t.Fatalf("remove status = %d, want 200: %s", rec3.Code, rec3.Body.String())
		}
		var b3 residency.UserBinding
		if err := json.Unmarshal(rec3.Body.Bytes(), &b3); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if b3.Primary != "eu" || len(b3.Regions) != 1 || b3.Regions[0] != "eu" {
			t.Fatalf("unexpected binding 3: %+v", b3)
		}

		// 4. Remove non-existent user -> 404
		req4 := signedPutRequest(t, signer, "/v1/bindings/user/missing-user", map[string]any{
			"region": "eu",
			"action": "remove",
		})
		rec4 := httptest.NewRecorder()
		srv.ServeHTTP(rec4, req4)
		if rec4.Code != http.StatusNotFound {
			t.Fatalf("remove missing status = %d, want 404", rec4.Code)
		}
	})

	t.Run("invalid action and malformed json", func(t *testing.T) {
		req := signedPutRequest(t, signer, "/v1/bindings/user/u1", map[string]any{
			"region": "eu",
			"action": "replace",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid action status = %d, want 400", rec.Code)
		}

		badBody := []byte(`{"region":"eu"}{"extra":true}`)
		reqBad := httptest.NewRequest(http.MethodPut, "/v1/bindings/user/u1", bytes.NewReader(badBody))
		if err := signer.SignRequest(reqBad, badBody); err != nil {
			t.Fatalf("SignRequest: %v", err)
		}
		recBad := httptest.NewRecorder()
		srv.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("trailing json status = %d, want 400", recBad.Code)
		}
	})
}

func TestPutDomainBinding(t *testing.T) {
	srv, _, signer := newTestServer(t)

	t.Run("unsigned returns 401", func(t *testing.T) {
		req := signedPutRequest(t, nil, "/v1/bindings/domain/acme.example.com", map[string]any{
			"region": "eu",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("add and remove", func(t *testing.T) {
		reqAdd := signedPutRequest(t, signer, "/v1/bindings/domain/ACME.EXAMPLE.COM:8443", map[string]any{
			"region": "eu",
		})
		recAdd := httptest.NewRecorder()
		srv.ServeHTTP(recAdd, reqAdd)
		if recAdd.Code != http.StatusOK {
			t.Fatalf("add status = %d, want 200: %s", recAdd.Code, recAdd.Body.String())
		}
		var b residency.DomainBinding
		if err := json.Unmarshal(recAdd.Body.Bytes(), &b); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if b.Host != "acme.example.com" || b.Region != "eu" {
			t.Fatalf("unexpected domain binding: %+v", b)
		}

		reqDel := signedPutRequest(t, signer, "/v1/bindings/domain/acme.example.com", map[string]any{
			"action": "remove",
		})
		recDel := httptest.NewRecorder()
		srv.ServeHTTP(recDel, reqDel)
		if recDel.Code != http.StatusNoContent {
			t.Fatalf("remove status = %d, want 204", recDel.Code)
		}

		// Removing again returns 404
		reqDel2 := signedPutRequest(t, signer, "/v1/bindings/domain/acme.example.com", map[string]any{
			"action": "remove",
		})
		recDel2 := httptest.NewRecorder()
		srv.ServeHTTP(recDel2, reqDel2)
		if recDel2.Code != http.StatusNotFound {
			t.Fatalf("second remove status = %d, want 404", recDel2.Code)
		}
	})

	t.Run("invalid region returns 400", func(t *testing.T) {
		req := signedPutRequest(t, signer, "/v1/bindings/domain/acme.example.com", map[string]any{
			"region": "unknown",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestPutLinkRedirect(t *testing.T) {
	srv, _, signer := newTestServer(t)

	t.Run("unsigned returns 401", func(t *testing.T) {
		req := signedPutRequest(t, nil, "/v1/bindings/link-redirect/eu_code1", map[string]any{
			"targetRegion": "us",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("add and remove", func(t *testing.T) {
		reqAdd := signedPutRequest(t, signer, "/v1/bindings/link-redirect/eu_code1", map[string]any{
			"targetRegion": "us",
		})
		recAdd := httptest.NewRecorder()
		srv.ServeHTTP(recAdd, reqAdd)
		if recAdd.Code != http.StatusOK {
			t.Fatalf("add status = %d, want 200: %s", recAdd.Code, recAdd.Body.String())
		}
		var redir residency.LinkRedirect
		if err := json.Unmarshal(recAdd.Body.Bytes(), &redir); err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if redir.Code != "eu_code1" || redir.TargetRegion != "us" {
			t.Fatalf("unexpected link redirect: %+v", redir)
		}

		reqDel := signedPutRequest(t, signer, "/v1/bindings/link-redirect/eu_code1", map[string]any{
			"action": "remove",
		})
		recDel := httptest.NewRecorder()
		srv.ServeHTTP(recDel, reqDel)
		if recDel.Code != http.StatusNoContent {
			t.Fatalf("remove status = %d, want 204", recDel.Code)
		}

		// Removing again returns 404
		reqDel2 := signedPutRequest(t, signer, "/v1/bindings/link-redirect/eu_code1", map[string]any{
			"action": "remove",
		})
		recDel2 := httptest.NewRecorder()
		srv.ServeHTTP(recDel2, reqDel2)
		if recDel2.Code != http.StatusNotFound {
			t.Fatalf("second remove status = %d, want 404", recDel2.Code)
		}
	})

	t.Run("invalid targetRegion returns 400", func(t *testing.T) {
		req := signedPutRequest(t, signer, "/v1/bindings/link-redirect/eu_code1", map[string]any{
			"targetRegion": "missing",
		})
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})
}

func TestRequestBodySizeLimit(t *testing.T) {
	largeSigner, err := hmacauth.NewSigner([]byte("test-secret"), hmacauth.WithMaxBodyBytes(2<<20))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	srv, _, _ := newTestServer(t, func(c *Config) {
		c.HMAC = largeSigner
	})

	oversized := []byte(`{"region":"` + strings.Repeat("a", 1<<20) + `"}`)
	req := httptest.NewRequest(http.MethodPut, "/v1/bindings/user/u1", bytes.NewReader(oversized))
	if err := largeSigner.SignRequest(req, oversized); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	var resp errorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if resp.Error == "" {
		t.Fatal("expected non-empty error message")
	}
}

func TestConcurrentEndpointsRace(t *testing.T) {
	srv, st, signer := newTestServer(t)
	ctx := context.Background()

	if _, err := st.BindUserRegion(ctx, "uid-1", "us", true); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := st.PutDomainBinding(ctx, "seed.example.com", "eu"); err != nil {
		t.Fatalf("seed domain: %v", err)
	}

	const workers = 12
	const iterations = 20

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				// Health check
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("healthz status = %d", rec.Code)
				}

				// Regions
				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/regions", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("regions status = %d", rec.Code)
				}

				// Write & read user binding
				region := "eu"
				if (id+i)%2 == 0 {
					region = "us"
				}
				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, signedPutRequest(t, signer, "/v1/bindings/user/uid-1", map[string]any{
					"region":  region,
					"action":  "add",
					"primary": true,
				}))
				if rec.Code != http.StatusOK {
					t.Errorf("put user binding status = %d", rec.Code)
				}

				reqUser := httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil)
				reqUser.Header.Set("Authorization", "Bearer tok-u1")
				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, reqUser)
				if rec.Code != http.StatusOK {
					t.Errorf("resolve user status = %d", rec.Code)
				}

				// Write & read domain binding
				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, signedPutRequest(t, signer, "/v1/bindings/domain/seed.example.com", map[string]any{
					"region": region,
				}))
				if rec.Code != http.StatusOK {
					t.Errorf("put domain status = %d", rec.Code)
				}

				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resolve/domain?host=seed.example.com", nil))
				if rec.Code != http.StatusOK {
					t.Errorf("resolve domain status = %d", rec.Code)
				}

				// Write & read link redirect
				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, signedPutRequest(t, signer, "/v1/bindings/link-redirect/eu_shared", map[string]any{
					"targetRegion": region,
				}))
				if rec.Code != http.StatusOK {
					t.Errorf("put link redirect status = %d", rec.Code)
				}

				rec = httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resolve/link/eu_shared", nil))
				if rec.Code != http.StatusFound {
					t.Errorf("resolve link status = %d", rec.Code)
				}
			}
		}(w)
	}
	wg.Wait()
}
