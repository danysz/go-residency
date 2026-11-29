package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/client"
)

const testRegionsJSON = `[
  {"id":"eu","name":"Europe","apiUrl":"https://eu.api.example.com","bookingUrl":"https://eu.book.example.com","active":true,"default":true},
  {"id":"us","name":"United States","apiUrl":"https://us.api.example.com","bookingUrl":"https://us.book.example.com","active":true},
  {"id":"ap","name":"Asia Pacific","apiUrl":"https://ap.api.example.com","bookingUrl":"https://ap.book.example.com","active":false}
]`

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func handlerHTTPClient(h http.Handler) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			resp := rec.Result()
			resp.Request = req
			return resp, nil
		}),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func mapGetenv(env map[string]string) func(string) string {
	return func(key string) string {
		return env[key]
	}
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestLoadConfigAndBuildHandlerSuccess(t *testing.T) {
	t.Run("REGIONS_JSON defaults and memory backend", func(t *testing.T) {
		cfg, err := loadConfig(mapGetenv(map[string]string{
			"REGIONS_JSON": testRegionsJSON,
		}))
		if err != nil {
			t.Fatalf("loadConfig() unexpected error: %v", err)
		}
		if cfg.Port != "8080" {
			t.Errorf("Port = %q, want %q", cfg.Port, "8080")
		}
		if cfg.StoreBackend != "memory" {
			t.Errorf("StoreBackend = %q, want %q", cfg.StoreBackend, "memory")
		}
		if cfg.RegionsCacheTTL != 5*time.Minute {
			t.Errorf("RegionsCacheTTL = %v, want %v", cfg.RegionsCacheTTL, 5*time.Minute)
		}
		if len(cfg.Regions) != 3 {
			t.Errorf("len(Regions) = %d, want 3", len(cfg.Regions))
		}

		h, err := buildHandler(cfg, discardLogger())
		if err != nil {
			t.Fatalf("buildHandler() unexpected error: %v", err)
		}

		// Read-only mode: healthz and regions work; PUT returns 503 because HMAC_SECRET is unset.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET /healthz status = %d, want %d", rec.Code, http.StatusOK)
		}

		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/v1/bindings/domain/acme.example.com", strings.NewReader(`{"region":"eu"}`)))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("PUT without HMAC status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
		}

		// No verifier configured: GET /v1/resolve/user returns 503.
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET /v1/resolve/user without verifier status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
		}
	})

	t.Run("REGIONS_FILE with custom port, TTL, HMAC, and memory backend", func(t *testing.T) {
		regionsPath := filepath.Join(t.TempDir(), "regions.json")
		if err := os.WriteFile(regionsPath, []byte(testRegionsJSON), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		cfg, err := loadConfig(mapGetenv(map[string]string{
			"PORT":              "9090",
			"REGIONS_FILE":      regionsPath,
			"HMAC_SECRET":       "super-secret-hmac-key-for-testing",
			"STORE_BACKEND":     "MEMORY",
			"REGIONS_CACHE_TTL": "2m30s",
		}))
		if err != nil {
			t.Fatalf("loadConfig() unexpected error: %v", err)
		}
		if cfg.Port != "9090" {
			t.Errorf("Port = %q, want %q", cfg.Port, "9090")
		}
		if cfg.StoreBackend != "memory" {
			t.Errorf("StoreBackend = %q, want %q", cfg.StoreBackend, "memory")
		}
		if cfg.RegionsCacheTTL != 150*time.Second {
			t.Errorf("RegionsCacheTTL = %v, want %v", cfg.RegionsCacheTTL, 150*time.Second)
		}
		if cfg.HMACSecret != "super-secret-hmac-key-for-testing" {
			t.Errorf("HMACSecret mismatch")
		}

		h, err := buildHandler(cfg, nil)
		if err != nil {
			t.Fatalf("buildHandler() unexpected error: %v", err)
		}

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/regions", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/regions status = %d, want %d", rec.Code, http.StatusOK)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=150" {
			t.Errorf("Cache-Control = %q, want %q", got, "public, max-age=150")
		}
	})

	t.Run("STORE_BACKEND=firestore with FIRESTORE_PROJECT_ID and FIREBASE_PROJECT_ID", func(t *testing.T) {
		cfg, err := loadConfig(mapGetenv(map[string]string{
			"REGIONS_JSON":                testRegionsJSON,
			"STORE_BACKEND":               "firestore",
			"FIRESTORE_PROJECT_ID":        "my-gcp-project",
			"FIRESTORE_DATABASE_ID":       "residency-db",
			"FIRESTORE_COLLECTION_PREFIX": "prod_",
			"FIREBASE_PROJECT_ID":         "my-firebase-project",
			"HMAC_SECRET":                 "test-secret",
		}))
		if err != nil {
			t.Fatalf("loadConfig() unexpected error: %v", err)
		}
		if cfg.FirestoreProjectID != "my-gcp-project" {
			t.Errorf("FirestoreProjectID = %q, want %q", cfg.FirestoreProjectID, "my-gcp-project")
		}
		if cfg.FirestoreDatabaseID != "residency-db" {
			t.Errorf("FirestoreDatabaseID = %q, want %q", cfg.FirestoreDatabaseID, "residency-db")
		}
		if cfg.FirestoreCollectionPrefix != "prod_" {
			t.Errorf("FirestoreCollectionPrefix = %q, want %q", cfg.FirestoreCollectionPrefix, "prod_")
		}
		if cfg.FirebaseProjectID != "my-firebase-project" {
			t.Errorf("FirebaseProjectID = %q, want %q", cfg.FirebaseProjectID, "my-firebase-project")
		}

		h, err := buildHandler(cfg, discardLogger())
		if err != nil {
			t.Fatalf("buildHandler() unexpected error: %v", err)
		}

		// Verifier is configured, so missing Authorization returns 401 rather than 503.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET /v1/resolve/user without token status = %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})

	t.Run("STORE_BACKEND=firestore defaults database ID and JWKS_URL verifier", func(t *testing.T) {
		cfg, err := loadConfig(mapGetenv(map[string]string{
			"REGIONS_JSON":         testRegionsJSON,
			"STORE_BACKEND":        "firestore",
			"FIRESTORE_PROJECT_ID": "my-gcp-project",
			"JWKS_URL":             "https://auth.example.com/.well-known/jwks.json",
			"JWT_ISSUER":           "https://auth.example.com/",
			"JWT_AUDIENCE":         "residency-api",
		}))
		if err != nil {
			t.Fatalf("loadConfig() unexpected error: %v", err)
		}
		if cfg.FirestoreDatabaseID != "(default)" {
			t.Errorf("FirestoreDatabaseID = %q, want %q", cfg.FirestoreDatabaseID, "(default)")
		}
		if cfg.JWKSURL != "https://auth.example.com/.well-known/jwks.json" {
			t.Errorf("JWKSURL = %q", cfg.JWKSURL)
		}
		if cfg.JWTIssuer != "https://auth.example.com/" {
			t.Errorf("JWTIssuer = %q", cfg.JWTIssuer)
		}
		if cfg.JWTAudience != "residency-api" {
			t.Errorf("JWTAudience = %q", cfg.JWTAudience)
		}

		h, err := buildHandler(cfg, discardLogger())
		if err != nil {
			t.Fatalf("buildHandler() unexpected error: %v", err)
		}

		// Verifier is configured, so missing Authorization returns 401 rather than 503.
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/resolve/user", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET /v1/resolve/user without token status = %d, want %d", rec.Code, http.StatusUnauthorized)
		}
	})
}

func TestLoadConfigErrors(t *testing.T) {
	missingFile := filepath.Join(t.TempDir(), "does-not-exist.json")

	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "missing regions",
			env:  map[string]string{},
		},
		{
			name: "missing regions file",
			env: map[string]string{
				"REGIONS_FILE": missingFile,
			},
		},
		{
			name: "invalid regions JSON",
			env: map[string]string{
				"REGIONS_JSON": `{not-json`,
			},
		},
		{
			name: "empty regions array",
			env: map[string]string{
				"REGIONS_JSON": `[]`,
			},
		},
		{
			name: "invalid region entry",
			env: map[string]string{
				"REGIONS_JSON": `[{"id":"INVALID_ID","name":"Bad","apiUrl":"https://bad.example.com","active":true}]`,
			},
		},
		{
			name: "invalid store backend",
			env: map[string]string{
				"REGIONS_JSON":  testRegionsJSON,
				"STORE_BACKEND": "sqlite",
			},
		},
		{
			name: "firestore missing project id",
			env: map[string]string{
				"REGIONS_JSON":  testRegionsJSON,
				"STORE_BACKEND": "firestore",
			},
		},
		{
			name: "invalid port non-numeric",
			env: map[string]string{
				"REGIONS_JSON": testRegionsJSON,
				"PORT":         "abc",
			},
		},
		{
			name: "invalid port out of range",
			env: map[string]string{
				"REGIONS_JSON": testRegionsJSON,
				"PORT":         "70000",
			},
		},
		{
			name: "invalid cache ttl",
			env: map[string]string{
				"REGIONS_JSON":      testRegionsJSON,
				"REGIONS_CACHE_TTL": "not-a-duration",
			},
		},
		{
			name: "non-positive cache ttl",
			env: map[string]string{
				"REGIONS_JSON":      testRegionsJSON,
				"REGIONS_CACHE_TTL": "0s",
			},
		},
		{
			name: "both firebase project id and jwks url",
			env: map[string]string{
				"REGIONS_JSON":        testRegionsJSON,
				"FIREBASE_PROJECT_ID": "proj-1",
				"JWKS_URL":            "https://auth.example.com/jwks.json",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadConfig(mapGetenv(tc.env)); err == nil {
				t.Fatalf("loadConfig() expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuildHandlerErrors(t *testing.T) {
	validRegions := []residency.Region{
		{ID: "eu", Name: "Europe", APIURL: "https://eu.api.example.com", Active: true},
	}

	tests := []struct {
		name string
		cfg  config
	}{
		{
			name: "empty regions",
			cfg:  config{StoreBackend: "memory"},
		},
		{
			name: "invalid region",
			cfg: config{
				Regions:      []residency.Region{{ID: "bad!", APIURL: "https://bad.example.com", Active: true}},
				StoreBackend: "memory",
			},
		},
		{
			name: "invalid backend",
			cfg: config{
				Regions:      validRegions,
				StoreBackend: "unknown",
			},
		},
		{
			name: "firestore missing project id",
			cfg: config{
				Regions:      validRegions,
				StoreBackend: "firestore",
			},
		},
		{
			name: "invalid JWKS URL",
			cfg: config{
				Regions:      validRegions,
				StoreBackend: "memory",
				JWKSURL:      "ftp://invalid.example.com/jwks.json",
			},
		},
		{
			name: "both firebase and jwks configured",
			cfg: config{
				Regions:           validRegions,
				StoreBackend:      "memory",
				FirebaseProjectID: "proj-1",
				JWKSURL:           "https://auth.example.com/jwks.json",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildHandler(tc.cfg, discardLogger()); err == nil {
				t.Fatalf("buildHandler() expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestEndToEndClientAndServer(t *testing.T) {
	const hmacSecret = "e2e-shared-hmac-secret-32-bytes!"

	cfg, err := loadConfig(mapGetenv(map[string]string{
		"REGIONS_JSON":  testRegionsJSON,
		"HMAC_SECRET":   hmacSecret,
		"STORE_BACKEND": "memory",
	}))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}

	handler, err := buildHandler(cfg, discardLogger())
	if err != nil {
		t.Fatalf("buildHandler: %v", err)
	}

	httpClient := handlerHTTPClient(handler)
	c, err := client.New(client.Config{
		BaseURL:    "https://residency.example.com",
		HMACSecret: []byte(hmacSecret),
		HTTPClient: httpClient,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()

	// 1. ListRegions returns active regions sorted by ID.
	regions, err := c.ListRegions(ctx)
	if err != nil {
		t.Fatalf("ListRegions: %v", err)
	}
	if len(regions) != 2 {
		t.Fatalf("len(ListRegions) = %d, want 2 active regions", len(regions))
	}
	if regions[0].ID != "eu" || regions[1].ID != "us" {
		t.Fatalf("ListRegions IDs = [%s, %s], want [eu, us]", regions[0].ID, regions[1].ID)
	}

	// 2. BindUser (primary + secondary) and UnbindUser.
	ub, err := c.BindUser(ctx, "user-opaque-123", "eu", true)
	if err != nil {
		t.Fatalf("BindUser primary: %v", err)
	}
	if ub.UID != "user-opaque-123" || ub.Primary != "eu" || !reflect.DeepEqual(ub.Regions, []string{"eu"}) {
		t.Fatalf("BindUser primary got %+v", ub)
	}

	ub, err = c.BindUser(ctx, "user-opaque-123", "us", false)
	if err != nil {
		t.Fatalf("BindUser secondary: %v", err)
	}
	if ub.Primary != "eu" || !reflect.DeepEqual(ub.Regions, []string{"eu", "us"}) {
		t.Fatalf("BindUser secondary got %+v", ub)
	}

	ub, err = c.UnbindUser(ctx, "user-opaque-123", "eu")
	if err != nil {
		t.Fatalf("UnbindUser: %v", err)
	}
	if ub.Primary != "us" || !reflect.DeepEqual(ub.Regions, []string{"us"}) {
		t.Fatalf("UnbindUser got %+v", ub)
	}

	// 3. BindDomain and resolve domain via GET /v1/resolve/domain.
	db, err := c.BindDomain(ctx, "Booking.Acme.Example.com", "us")
	if err != nil {
		t.Fatalf("BindDomain: %v", err)
	}
	if db.Host != "booking.acme.example.com" || db.Region != "us" {
		t.Fatalf("BindDomain got %+v", db)
	}

	domReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://residency.example.com/v1/resolve/domain?host=BOOKING.ACME.EXAMPLE.COM:443", nil)
	if err != nil {
		t.Fatalf("NewRequest domain: %v", err)
	}
	domResp, err := httpClient.Do(domReq)
	if err != nil {
		t.Fatalf("resolve domain request: %v", err)
	}
	defer domResp.Body.Close()

	if domResp.StatusCode != http.StatusOK {
		t.Fatalf("resolve domain status = %d, want %d", domResp.StatusCode, http.StatusOK)
	}
	var resolvedDomain struct {
		Host       string `json:"host"`
		Region     string `json:"region"`
		APIURL     string `json:"apiUrl"`
		BookingURL string `json:"bookingUrl"`
	}
	if err := json.NewDecoder(domResp.Body).Decode(&resolvedDomain); err != nil {
		t.Fatalf("decode resolve domain: %v", err)
	}
	if resolvedDomain.Host != "booking.acme.example.com" ||
		resolvedDomain.Region != "us" ||
		resolvedDomain.APIURL != "https://us.api.example.com" ||
		resolvedDomain.BookingURL != "https://us.book.example.com" {
		t.Fatalf("resolved domain = %+v", resolvedDomain)
	}

	// 4. BindLinkRedirect and resolve link via GET /v1/resolve/link/{code}.
	lr, err := c.BindLinkRedirect(ctx, "promo2026", "eu")
	if err != nil {
		t.Fatalf("BindLinkRedirect: %v", err)
	}
	if lr.Code != "promo2026" || lr.TargetRegion != "eu" {
		t.Fatalf("BindLinkRedirect got %+v", lr)
	}

	linkReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://residency.example.com/v1/resolve/link/promo2026", nil)
	if err != nil {
		t.Fatalf("NewRequest link: %v", err)
	}
	linkResp, err := httpClient.Do(linkReq)
	if err != nil {
		t.Fatalf("resolve link request: %v", err)
	}
	defer linkResp.Body.Close()

	if linkResp.StatusCode != http.StatusFound {
		t.Fatalf("resolve link status = %d, want %d", linkResp.StatusCode, http.StatusFound)
	}
	if got := linkResp.Header.Get("Location"); got != "https://eu.book.example.com/s/promo2026" {
		t.Errorf("resolve link Location = %q, want %q", got, "https://eu.book.example.com/s/promo2026")
	}
	if got := linkResp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("resolve link Cache-Control = %q, want %q", got, "no-store")
	}

	// Prefixed link code falls back to region prefix decoding when not explicitly stored.
	prefixedReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://residency.example.com/v1/resolve/link/us_xyz789", nil)
	if err != nil {
		t.Fatalf("NewRequest prefixed link: %v", err)
	}
	prefixedResp, err := httpClient.Do(prefixedReq)
	if err != nil {
		t.Fatalf("resolve prefixed link request: %v", err)
	}
	defer prefixedResp.Body.Close()

	if prefixedResp.StatusCode != http.StatusFound {
		t.Fatalf("resolve prefixed link status = %d, want %d", prefixedResp.StatusCode, http.StatusFound)
	}
	if got := prefixedResp.Header.Get("Location"); got != "https://us.book.example.com/s/us_xyz789" {
		t.Errorf("resolve prefixed link Location = %q, want %q", got, "https://us.book.example.com/s/us_xyz789")
	}

	// Verify unauthorized client without HMAC secret gets 401 when signing fails / headers missing.
	unauthClient, err := client.New(client.Config{
		BaseURL:    "https://residency.example.com",
		HTTPClient: httpClient,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatalf("unauth client.New: %v", err)
	}
	if _, err := unauthClient.BindDomain(ctx, "x.example.com", "eu"); !errors.Is(err, client.ErrMissingHMACSecret) {
		t.Errorf("unauth BindDomain error = %v, want ErrMissingHMACSecret", err)
	}
}
