package middleware_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/danysz/go-residency/middleware"
)

func TestMiddleware_NoExpectedHeader(t *testing.T) {
	called := false
	h := middleware.New(" EU ")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !called {
		t.Fatalf("expected next handler to be called")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
		t.Fatalf("%s = %q, want %q", middleware.HeaderDataRegion, got, "eu")
	}
}

func TestMiddleware_MatchingExpectedHeader(t *testing.T) {
	for _, headerVal := range []string{"eu", " EU ", "  "} {
		called := false
		h := middleware.New("eu")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusNoContent)
		}))

		req := httptest.NewRequest(http.MethodPost, "/api/data", nil)
		req.Header.Set(middleware.HeaderExpectedRegion, headerVal)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if !called {
			t.Fatalf("header %q: expected next handler to be called", headerVal)
		}
		if rec.Code != http.StatusNoContent {
			t.Fatalf("header %q: status = %d, want %d", headerVal, rec.Code, http.StatusNoContent)
		}
		if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
			t.Fatalf("header %q: %s = %q, want %q", headerVal, middleware.HeaderDataRegion, got, "eu")
		}
	}
}

func TestMiddleware_MismatchDefault(t *testing.T) {
	called := false
	h := middleware.New("EU")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.Header.Set(middleware.HeaderExpectedRegion, " US-East-1 ")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if called {
		t.Fatalf("next handler must not be called on mismatch")
	}
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
	if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
		t.Fatalf("%s = %q, want %q", middleware.HeaderDataRegion, got, "eu")
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}

	var body struct {
		Error    string `json:"error"`
		Expected string `json:"expected"`
		Actual   string `json:"actual"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal body %q: %v", rec.Body.String(), err)
	}
	if body.Error != "region_mismatch" || body.Expected != "us-east-1" || body.Actual != "eu" {
		t.Fatalf("unexpected body: %+v (raw: %s)", body, rec.Body.String())
	}
}

func TestMiddleware_SkipPaths(t *testing.T) {
	var called int
	h := middleware.New(
		"eu",
		middleware.WithSkipPaths("/healthz"),
		middleware.WithSkipPaths("/readyz", "/metrics"),
	)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set(middleware.HeaderExpectedRegion, "us")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want %d", path, rec.Code, http.StatusOK)
		}
		if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
			t.Fatalf("%s: %s = %q, want %q", path, middleware.HeaderDataRegion, got, "eu")
		}
	}
	if called != 3 {
		t.Fatalf("called = %d, want 3", called)
	}

	// Non-skipped path still rejects mismatch.
	req := httptest.NewRequest(http.MethodGet, "/api/bookings", nil)
	req.Header.Set(middleware.HeaderExpectedRegion, "us")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("non-skipped path status = %d, want %d", rec.Code, http.StatusConflict)
	}
	if called != 3 {
		t.Fatalf("called = %d, want 3 (next must not run on mismatch)", called)
	}
}

func TestMiddleware_WithOnMismatch(t *testing.T) {
	var gotExpected, gotActual string
	var nextCalled bool

	h := middleware.New(
		"EU",
		middleware.WithOnMismatch(func(w http.ResponseWriter, r *http.Request, expected, actual string) {
			gotExpected = expected
			gotActual = actual
			w.WriteHeader(http.StatusMisdirectedRequest)
		}),
	)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	req.Header.Set(middleware.HeaderExpectedRegion, " AP ")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if nextCalled {
		t.Fatalf("next handler must not be called")
	}
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMisdirectedRequest)
	}
	if gotExpected != "ap" || gotActual != "eu" {
		t.Fatalf("onMismatch got (%q, %q), want (%q, %q)", gotExpected, gotActual, "ap", "eu")
	}
	if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
		t.Fatalf("%s = %q, want %q", middleware.HeaderDataRegion, got, "eu")
	}

	// Nil WithOnMismatch does not panic and retains default handler.
	hNil := middleware.New("eu", middleware.WithOnMismatch(nil))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec2 := httptest.NewRecorder()
	hNil.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("nil WithOnMismatch status = %d, want %d", rec2.Code, http.StatusConflict)
	}
}

func TestMiddleware_Concurrent(t *testing.T) {
	h := middleware.New("eu", middleware.WithSkipPaths("/healthz"))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := range 50 {
				var req *http.Request
				var wantCode int
				switch (idx + j) % 3 {
				case 0:
					req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
					req.Header.Set(middleware.HeaderExpectedRegion, "eu")
					wantCode = http.StatusOK
				case 1:
					req = httptest.NewRequest(http.MethodGet, "/api/test", nil)
					req.Header.Set(middleware.HeaderExpectedRegion, "us")
					wantCode = http.StatusConflict
				default:
					req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
					req.Header.Set(middleware.HeaderExpectedRegion, "us")
					wantCode = http.StatusOK
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != wantCode {
					t.Errorf("code = %d, want %d", rec.Code, wantCode)
				}
				if got := rec.Header().Get(middleware.HeaderDataRegion); got != "eu" {
					t.Errorf("X-Data-Region = %q, want eu", got)
				}
			}
		}(i)
	}
	wg.Wait()
}
