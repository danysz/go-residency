package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/client"
	"github.com/danysz/go-residency/hmacauth"
)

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
	}
}

func newTestSigner(t *testing.T) (*hmacauth.Signer, []byte) {
	t.Helper()
	secret := []byte("test-hmac-secret-key-32-bytes-ok")
	signer, err := hmacauth.NewSigner(secret)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return signer, secret
}

func TestNewConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		baseURL string
		wantErr bool
	}{
		{name: "empty", baseURL: "", wantErr: true},
		{name: "whitespace", baseURL: "   ", wantErr: true},
		{name: "invalid scheme", baseURL: "ftp://residency.example.com", wantErr: true},
		{name: "missing host", baseURL: "https://", wantErr: true},
		{name: "query in url", baseURL: "https://residency.example.com?a=1", wantErr: true},
		{name: "fragment in url", baseURL: "https://residency.example.com#frag", wantErr: true},
		{name: "spaces in url", baseURL: "https://residency.example.com/with space", wantErr: true},
		{name: "valid https with trailing slash", baseURL: "https://residency.example.com/", wantErr: false},
		{name: "valid http with path prefix", baseURL: "http://localhost:8080/api/", wantErr: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := client.New(client.Config{BaseURL: tc.baseURL})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for BaseURL %q, got nil", tc.baseURL)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for BaseURL %q: %v", tc.baseURL, err)
			}
			if c == nil {
				t.Fatal("expected non-nil client")
			}
		})
	}
}

func TestAllMethodsAndHMACVerification(t *testing.T) {
	signer, secret := newTestSigner(t)
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/regions", func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua != "custom-agent/2.0" {
			t.Errorf("User-Agent = %q, want %q", ua, "custom-agent/2.0")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"regions": []residency.Region{
				{ID: "eu", Name: "Europe", APIURL: "https://eu.example.com", Active: true, Default: true},
				{ID: "us", Name: "United States", APIURL: "https://us.example.com", Active: true},
			},
		})
	})

	mux.Handle("PUT /v1/bindings/user/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := strings.TrimPrefix(r.URL.Path, "/v1/bindings/user/")
		var payload struct {
			Region  string `json:"region"`
			Action  string `json:"action"`
			Primary bool   `json:"primary"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		switch payload.Action {
		case "add":
			_ = json.NewEncoder(w).Encode(residency.UserBinding{
				UID:       uid,
				Regions:   []string{payload.Region},
				Primary:   payload.Region,
				UpdatedAt: now,
			})
		case "remove":
			_ = json.NewEncoder(w).Encode(residency.UserBinding{
				UID:       uid,
				Regions:   []string{"us"},
				Primary:   "us",
				UpdatedAt: now,
			})
		default:
			http.Error(w, `{"error":"invalid action"}`, http.StatusBadRequest)
		}
	})))

	mux.Handle("PUT /v1/bindings/domain/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimPrefix(r.URL.Path, "/v1/bindings/domain/")
		var payload struct {
			Region string `json:"region"`
			Action string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if payload.Action != "add" {
			http.Error(w, `{"error":"invalid action"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(residency.DomainBinding{
			Host:      host,
			Region:    payload.Region,
			UpdatedAt: now,
		})
	})))

	mux.Handle("PUT /v1/bindings/link-redirect/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := strings.TrimPrefix(r.URL.Path, "/v1/bindings/link-redirect/")
		var payload struct {
			TargetRegion string `json:"targetRegion"`
			Action       string `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if payload.Action != "add" {
			http.Error(w, `{"error":"invalid action"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(residency.LinkRedirect{
			Code:         code,
			TargetRegion: payload.TargetRegion,
			UpdatedAt:    now,
		})
	})))

	c, err := client.New(client.Config{
		BaseURL:    "https://residency.example.com///",
		HMACSecret: secret,
		HTTPClient: handlerHTTPClient(mux),
		UserAgent:  "custom-agent/2.0",
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()

	regions, err := c.ListRegions(ctx)
	if err != nil {
		t.Fatalf("ListRegions: %v", err)
	}
	if len(regions) != 2 || regions[0].ID != "eu" || regions[1].ID != "us" {
		t.Fatalf("unexpected regions: %+v", regions)
	}

	ub, err := c.BindUser(ctx, "usr/123+abc", "eu", true)
	if err != nil {
		t.Fatalf("BindUser: %v", err)
	}
	if ub.UID != "usr/123+abc" || ub.Primary != "eu" || len(ub.Regions) != 1 || ub.Regions[0] != "eu" {
		t.Fatalf("unexpected BindUser result: %+v", ub)
	}

	ub2, err := c.UnbindUser(ctx, "usr_456", "eu")
	if err != nil {
		t.Fatalf("UnbindUser: %v", err)
	}
	if ub2.UID != "usr_456" || ub2.Primary != "us" {
		t.Fatalf("unexpected UnbindUser result: %+v", ub2)
	}

	db, err := c.BindDomain(ctx, "tenant.example.com", "eu")
	if err != nil {
		t.Fatalf("BindDomain: %v", err)
	}
	if db.Host != "tenant.example.com" || db.Region != "eu" {
		t.Fatalf("unexpected BindDomain result: %+v", db)
	}

	lr, err := c.BindLinkRedirect(ctx, "lnk_abc123", "us")
	if err != nil {
		t.Fatalf("BindLinkRedirect: %v", err)
	}
	if lr.Code != "lnk_abc123" || lr.TargetRegion != "us" {
		t.Fatalf("unexpected BindLinkRedirect result: %+v", lr)
	}
}

func TestMissingHMACSecret(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/regions", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"regions":[{"id":"eu","name":"EU","apiUrl":"https://eu.example.com","active":true}]}`))
	})

	c, err := client.New(client.Config{
		BaseURL:    "https://residency.example.com",
		HTTPClient: handlerHTTPClient(mux),
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx := context.Background()

	// ListRegions should succeed without HMACSecret.
	regions, err := c.ListRegions(ctx)
	if err != nil {
		t.Fatalf("ListRegions without secret: %v", err)
	}
	if len(regions) != 1 || regions[0].ID != "eu" {
		t.Fatalf("unexpected regions: %+v", regions)
	}

	if _, err := c.BindUser(ctx, "usr_1", "eu", true); !errors.Is(err, client.ErrMissingHMACSecret) {
		t.Fatalf("BindUser err = %v, want ErrMissingHMACSecret", err)
	}
	if _, err := c.UnbindUser(ctx, "usr_1", "eu"); !errors.Is(err, client.ErrMissingHMACSecret) {
		t.Fatalf("UnbindUser err = %v, want ErrMissingHMACSecret", err)
	}
	if _, err := c.BindDomain(ctx, "app.example.com", "eu"); !errors.Is(err, client.ErrMissingHMACSecret) {
		t.Fatalf("BindDomain err = %v, want ErrMissingHMACSecret", err)
	}
	if _, err := c.BindLinkRedirect(ctx, "lnk_1", "eu"); !errors.Is(err, client.ErrMissingHMACSecret) {
		t.Fatalf("BindLinkRedirect err = %v, want ErrMissingHMACSecret", err)
	}
}

func TestRetriesOn503And429AndNetworkError(t *testing.T) {
	signer, secret := newTestSigner(t)

	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var attempts atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := signer.VerifyRequest(r); err != nil {
					t.Errorf("VerifyRequest on attempt %d: %v", attempts.Load()+1, err)
					http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
					return
				}
				n := attempts.Add(1)
				if n < 3 {
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"error":"temporary failure"}`))
					return
				}
				_ = json.NewEncoder(w).Encode(residency.DomainBinding{
					Host:   "retry.example.com",
					Region: "eu",
				})
			})

			c, err := client.New(client.Config{
				BaseURL:        "https://residency.example.com",
				HMACSecret:     secret,
				HTTPClient:     handlerHTTPClient(h),
				MaxRetries:     3,
				InitialBackoff: 1 * time.Millisecond,
				MaxBackoff:     5 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("client.New: %v", err)
			}

			got, err := c.BindDomain(context.Background(), "retry.example.com", "eu")
			if err != nil {
				t.Fatalf("BindDomain: %v", err)
			}
			if got.Host != "retry.example.com" || got.Region != "eu" {
				t.Fatalf("unexpected response: %+v", got)
			}
			if attempts.Load() != 3 {
				t.Fatalf("attempts = %d, want 3", attempts.Load())
			}
		})
	}

	t.Run("transient network error", func(t *testing.T) {
		var attempts atomic.Int32
		httpClient := &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				if _, err := signer.VerifyRequest(req); err != nil {
					return nil, err
				}
				n := attempts.Add(1)
				if n < 3 {
					return nil, errors.New("connection reset by peer")
				}
				rec := httptest.NewRecorder()
				_ = json.NewEncoder(rec).Encode(residency.LinkRedirect{
					Code:         "lnk_retry",
					TargetRegion: "us",
				})
				resp := rec.Result()
				resp.Request = req
				return resp, nil
			}),
		}

		c, err := client.New(client.Config{
			BaseURL:        "https://residency.example.com",
			HMACSecret:     secret,
			HTTPClient:     httpClient,
			MaxRetries:     3,
			InitialBackoff: 1 * time.Millisecond,
			MaxBackoff:     5 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("client.New: %v", err)
		}

		got, err := c.BindLinkRedirect(context.Background(), "lnk_retry", "us")
		if err != nil {
			t.Fatalf("BindLinkRedirect: %v", err)
		}
		if got.Code != "lnk_retry" || got.TargetRegion != "us" {
			t.Fatalf("unexpected response: %+v", got)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3", attempts.Load())
		}
	})
}

func TestNoRetryOnNonRetryable4xx(t *testing.T) {
	_, secret := newTestSigner(t)

	for _, tc := range []struct {
		status int
		body   string
		msg    string
	}{
		{status: http.StatusBadRequest, body: `{"error":"invalid_region","message":"unknown region"}`, msg: "unknown region"},
		{status: http.StatusUnauthorized, body: `{"error":"unauthorized"}`, msg: "unauthorized"},
		{status: http.StatusNotFound, body: `not found`, msg: "not found"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			var attempts atomic.Int32
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})

			c, err := client.New(client.Config{
				BaseURL:        "https://residency.example.com",
				HMACSecret:     secret,
				HTTPClient:     handlerHTTPClient(h),
				MaxRetries:     3,
				InitialBackoff: 1 * time.Millisecond,
				MaxBackoff:     5 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("client.New: %v", err)
			}

			_, err = c.BindUser(context.Background(), "usr_1", "xx", false)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var apiErr *client.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("expected *client.APIError, got %T: %v", err, err)
			}
			if apiErr.StatusCode != tc.status {
				t.Fatalf("StatusCode = %d, want %d", apiErr.StatusCode, tc.status)
			}
			if apiErr.Message != tc.msg {
				t.Fatalf("Message = %q, want %q", apiErr.Message, tc.msg)
			}
			if apiErr.Body != tc.body {
				t.Fatalf("Body = %q, want %q", apiErr.Body, tc.body)
			}
			if attempts.Load() != 1 {
				t.Fatalf("attempts = %d, want 1 (no retries)", attempts.Load())
			}
		})
	}
}

func TestRetryExhaustionAndDisabledRetries(t *testing.T) {
	_, secret := newTestSigner(t)

	t.Run("exhausted retries", func(t *testing.T) {
		var attempts atomic.Int32
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"down"}`))
		})

		c, err := client.New(client.Config{
			BaseURL:        "https://residency.example.com",
			HMACSecret:     secret,
			HTTPClient:     handlerHTTPClient(h),
			MaxRetries:     2,
			InitialBackoff: 1 * time.Millisecond,
			MaxBackoff:     2 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("client.New: %v", err)
		}

		_, err = c.BindDomain(context.Background(), "down.example.com", "eu")
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *client.APIError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("StatusCode = %d, want 503", apiErr.StatusCode)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts = %d, want 3 (1 initial + 2 retries)", attempts.Load())
		}
	})

	t.Run("disabled retries with negative MaxRetries", func(t *testing.T) {
		var attempts atomic.Int32
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		})

		c, err := client.New(client.Config{
			BaseURL:    "https://residency.example.com",
			HMACSecret: secret,
			HTTPClient: handlerHTTPClient(h),
			MaxRetries: -1,
		})
		if err != nil {
			t.Fatalf("client.New: %v", err)
		}

		_, err = c.ListRegions(context.Background())
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *client.APIError, got %T: %v", err, err)
		}
		if attempts.Load() != 1 {
			t.Fatalf("attempts = %d, want 1", attempts.Load())
		}
	})
}

func TestContextCancellationDuringBackoff(t *testing.T) {
	_, secret := newTestSigner(t)
	var attempts atomic.Int32

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	})

	c, err := client.New(client.Config{
		BaseURL:        "https://residency.example.com",
		HMACSecret:     secret,
		HTTPClient:     handlerHTTPClient(h),
		MaxRetries:     3,
		InitialBackoff: 500 * time.Millisecond,
		MaxBackoff:     2 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = c.BindUser(ctx, "usr_cancel", "eu", true)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
	if attempts.Load() != 1 {
		t.Fatalf("attempts = %d, want 1", attempts.Load())
	}
}

type trackingBody struct {
	reader io.Reader
	closed atomic.Bool
}

func (b *trackingBody) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestResponseBodyDrainedAndClosed(t *testing.T) {
	var bodies []*trackingBody
	httpClient := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var status int
			var payload string
			if len(bodies) == 0 {
				status = http.StatusServiceUnavailable
				payload = `{"error":"busy"}` + strings.Repeat(" ", 1024)
			} else {
				status = http.StatusOK
				payload = `{"regions":[]}`
			}
			tb := &trackingBody{reader: strings.NewReader(payload)}
			bodies = append(bodies, tb)
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       tb,
				Request:    req,
			}, nil
		}),
	}

	c, err := client.New(client.Config{
		BaseURL:        "https://residency.example.com",
		HTTPClient:     httpClient,
		MaxRetries:     2,
		InitialBackoff: 1 * time.Millisecond,
		MaxBackoff:     2 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	regions, err := c.ListRegions(context.Background())
	if err != nil {
		t.Fatalf("ListRegions: %v", err)
	}
	if len(regions) != 0 {
		t.Fatalf("expected 0 regions, got %d", len(regions))
	}
	if len(bodies) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(bodies))
	}
	for i, b := range bodies {
		if !b.closed.Load() {
			t.Fatalf("response body %d was not closed", i)
		}
		buf := make([]byte, 1)
		if n, err := b.reader.Read(buf); n != 0 || err != io.EOF {
			t.Fatalf("response body %d not fully drained: n=%d err=%v", i, n, err)
		}
	}
}

func TestConcurrentCalls(t *testing.T) {
	signer, secret := newTestSigner(t)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/regions", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"regions":[{"id":"eu","name":"Europe","apiUrl":"https://eu.example.com","active":true}]}`))
	})
	mux.Handle("PUT /v1/bindings/user/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid := strings.TrimPrefix(r.URL.Path, "/v1/bindings/user/")
		_ = json.NewEncoder(w).Encode(residency.UserBinding{UID: uid, Regions: []string{"eu"}, Primary: "eu"})
	})))
	mux.Handle("PUT /v1/bindings/domain/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimPrefix(r.URL.Path, "/v1/bindings/domain/")
		_ = json.NewEncoder(w).Encode(residency.DomainBinding{Host: host, Region: "eu"})
	})))
	mux.Handle("PUT /v1/bindings/link-redirect/", signer.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := strings.TrimPrefix(r.URL.Path, "/v1/bindings/link-redirect/")
		_ = json.NewEncoder(w).Encode(residency.LinkRedirect{Code: code, TargetRegion: "eu"})
	})))

	c, err := client.New(client.Config{
		BaseURL:        "https://residency.example.com",
		HMACSecret:     secret,
		HTTPClient:     handlerHTTPClient(mux),
		InitialBackoff: 1 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers*5)

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ctx := context.Background()
			if _, err := c.ListRegions(ctx); err != nil {
				errs <- err
			}
			if _, err := c.BindUser(ctx, "usr_concurrent", "eu", id%2 == 0); err != nil {
				errs <- err
			}
			if _, err := c.UnbindUser(ctx, "usr_concurrent", "us"); err != nil {
				errs <- err
			}
			if _, err := c.BindDomain(ctx, "concurrent.example.com", "eu"); err != nil {
				errs <- err
			}
			if _, err := c.BindLinkRedirect(ctx, "lnk_concurrent", "eu"); err != nil {
				errs <- err
			}
		}(i)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent call failed: %v", err)
	}
}
