package hmacauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewSigner_EmptySecretAndDefensiveCopy(t *testing.T) {
	if _, err := NewSigner(nil); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("NewSigner(nil) error = %v, want ErrEmptySecret", err)
	}
	if _, err := NewSigner([]byte{}); !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("NewSigner(empty) error = %v, want ErrEmptySecret", err)
	}

	secret := []byte("top-secret-key")
	now := time.Unix(1700000000, 0)
	s, err := NewSigner(secret, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() unexpected error: %v", err)
	}

	// Mutate original secret slice after construction.
	for i := range secret {
		secret[i] = 'X'
	}

	s2, err := NewSigner([]byte("top-secret-key"), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() unexpected error: %v", err)
	}

	ts, sig := s.Sign("POST", "/v1/residency", []byte(`{"uid":"u123"}`))
	if err := s2.Verify("POST", "/v1/residency", []byte(`{"uid":"u123"}`), ts, sig); err != nil {
		t.Fatalf("Verify() after caller mutated secret failed: %v", err)
	}
}

func TestSignAndVerify_RoundTripAndCanonicalFormat(t *testing.T) {
	now := time.Unix(1700000000, 0)
	secret := []byte("shared-secret")
	s, err := NewSigner(secret, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	body := []byte(`{"uid":"u_42","region":"eu-west"}`)
	ts, sig := s.Sign("post", "/v1/users/lookup", body)

	if ts != "1700000000" {
		t.Fatalf("timestamp = %q, want %q", ts, "1700000000")
	}

	// Verify exact canonical format independently.
	bodyHash := sha256.Sum256(body)
	canonical := "1700000000\nPOST\n/v1/users/lookup\n" + hex.EncodeToString(bodyHash[:])
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonical))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	if sig != wantSig {
		t.Fatalf("signature = %q, want %q", sig, wantSig)
	}

	if err := s.Verify("POST", "/v1/users/lookup", body, ts, sig); err != nil {
		t.Fatalf("Verify() error = %v", err)
	}
	if err := s.Verify("post", "/v1/users/lookup", body, ts, sig); err != nil {
		t.Fatalf("Verify() lowercase method error = %v", err)
	}
}

func TestVerify_TamperingAndMismatches(t *testing.T) {
	now := time.Unix(1700000000, 0)
	s, err := NewSigner([]byte("secret-1"), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	body := []byte(`{"uid":"u1"}`)
	ts, sig := s.Sign(http.MethodPost, "/v1/assign", body)

	cases := []struct {
		name      string
		method    string
		path      string
		body      []byte
		timestamp string
		signature string
		wantErr   error
	}{
		{
			name:      "tampered body",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      []byte(`{"uid":"u2"}`),
			timestamp: ts,
			signature: sig,
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "tampered method",
			method:    http.MethodPut,
			path:      "/v1/assign",
			body:      body,
			timestamp: ts,
			signature: sig,
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "tampered path",
			method:    http.MethodPost,
			path:      "/v1/other",
			body:      body,
			timestamp: ts,
			signature: sig,
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "wrong signature same length",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: ts,
			signature: strings.Repeat("0", len(sig)),
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "malformed hex signature",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: ts,
			signature: "not-valid-hex!",
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "odd length hex signature",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: ts,
			signature: "abc",
			wantErr:   ErrInvalidSignature,
		},
		{
			name:      "missing timestamp",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: "",
			signature: sig,
			wantErr:   ErrMissingHeaders,
		},
		{
			name:      "missing signature",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: ts,
			signature: "",
			wantErr:   ErrMissingHeaders,
		},
		{
			name:      "missing both headers",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: "",
			signature: "",
			wantErr:   ErrMissingHeaders,
		},
		{
			name:      "malformed timestamp text",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: "not-a-number",
			signature: sig,
			wantErr:   ErrInvalidTimestamp,
		},
		{
			name:      "malformed timestamp float",
			method:    http.MethodPost,
			path:      "/v1/assign",
			body:      body,
			timestamp: "1700000000.5",
			signature: sig,
			wantErr:   ErrInvalidTimestamp,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.Verify(tc.method, tc.path, tc.body, tc.timestamp, tc.signature)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Different secret must fail with ErrInvalidSignature.
	other, err := NewSigner([]byte("secret-2"), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}
	if err := other.Verify(http.MethodPost, "/v1/assign", body, ts, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("Verify() with different secret error = %v, want ErrInvalidSignature", err)
	}
}

func TestVerify_ReplayWindowAndBoundaries(t *testing.T) {
	base := time.Unix(1700000000, 0)
	current := base
	s, err := NewSigner([]byte("secret"), WithClock(func() time.Time { return current }))
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	body := []byte("payload")
	ts, sig := s.Sign(http.MethodGet, "/v1/region", body)

	// Exact boundary in the past: now = base + 5m (diff = +5m <= 5m)
	current = base.Add(DefaultReplayWindow)
	if err := s.Verify(http.MethodGet, "/v1/region", body, ts, sig); err != nil {
		t.Fatalf("Verify() at +5m boundary error = %v, want nil", err)
	}

	// Just past boundary in the past: now = base + 5m + 1s
	current = base.Add(DefaultReplayWindow + time.Second)
	if err := s.Verify(http.MethodGet, "/v1/region", body, ts, sig); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("Verify() at +5m1s error = %v, want ErrTimestampExpired", err)
	}

	// Exact boundary in the future: now = base - 5m (diff = -5m, |diff| <= 5m)
	current = base.Add(-DefaultReplayWindow)
	if err := s.Verify(http.MethodGet, "/v1/region", body, ts, sig); err != nil {
		t.Fatalf("Verify() at -5m boundary error = %v, want nil", err)
	}

	// Beyond boundary in the future: now = base - 5m - 1s
	current = base.Add(-DefaultReplayWindow - time.Second)
	if err := s.Verify(http.MethodGet, "/v1/region", body, ts, sig); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("Verify() at -5m1s error = %v, want ErrTimestampExpired", err)
	}

	// Extreme int64 timestamps must not overflow duration math.
	current = base
	for _, extreme := range []int64{math.MaxInt64, math.MinInt64} {
		extTS := strconv.FormatInt(extreme, 10)
		if err := s.Verify(http.MethodGet, "/v1/region", body, extTS, sig); !errors.Is(err, ErrTimestampExpired) {
			t.Fatalf("Verify() with extreme ts %d error = %v, want ErrTimestampExpired", extreme, err)
		}
	}

	// Custom replay window option.
	custom, err := NewSigner(
		[]byte("secret"),
		WithClock(func() time.Time { return base.Add(11 * time.Second) }),
		WithReplayWindow(10*time.Second),
	)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}
	if err := custom.Verify(http.MethodGet, "/v1/region", body, ts, sig); !errors.Is(err, ErrTimestampExpired) {
		t.Fatalf("Verify() with custom 10s window at +11s error = %v, want ErrTimestampExpired", err)
	}
}

func TestSignRequestAndVerifyRequest(t *testing.T) {
	now := time.Unix(1700000100, 0)
	s, err := NewSigner(
		[]byte("req-secret"),
		WithClock(func() time.Time { return now }),
		WithMaxBodyBytes(16),
	)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	body := []byte(`{"id":"123"}`)
	req := httptest.NewRequest(http.MethodPost, "https://example.invalid/v1/link?foo=bar", bytes.NewReader(body))
	if err := s.SignRequest(req, body); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}

	gotBody, err := s.VerifyRequest(req)
	if err != nil {
		t.Fatalf("VerifyRequest() error = %v", err)
	}
	if !bytes.Equal(gotBody, body) {
		t.Fatalf("VerifyRequest() body = %q, want %q", gotBody, body)
	}

	// Ensure r.Body was restored for downstream reads.
	reread, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("io.ReadAll(req.Body) error = %v", err)
	}
	if !bytes.Equal(reread, body) {
		t.Fatalf("restored req.Body = %q, want %q", reread, body)
	}

	// Body exceeding maxBodyBytes must return ErrBodyTooLarge.
	tooBig := bytes.Repeat([]byte("a"), 17)
	reqTooBig := httptest.NewRequest(http.MethodPost, "https://example.invalid/v1/link", bytes.NewReader(tooBig))
	if err := s.SignRequest(reqTooBig, tooBig); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	if _, err := s.VerifyRequest(reqTooBig); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("VerifyRequest() oversized body error = %v, want ErrBodyTooLarge", err)
	}

	// Nil body request (e.g. GET) works cleanly.
	getReq, err := http.NewRequest(http.MethodGet, "https://example.invalid/v1/status", nil)
	if err != nil {
		t.Fatalf("http.NewRequest() error = %v", err)
	}
	if err := s.SignRequest(getReq, nil); err != nil {
		t.Fatalf("SignRequest(GET) error = %v", err)
	}
	getBody, err := s.VerifyRequest(getReq)
	if err != nil {
		t.Fatalf("VerifyRequest(GET) error = %v", err)
	}
	if len(getBody) != 0 {
		t.Fatalf("VerifyRequest(GET) body len = %d, want 0", len(getBody))
	}
}

func TestMiddleware(t *testing.T) {
	now := time.Unix(1700000200, 0)
	s, err := NewSigner(
		[]byte("mw-secret"),
		WithClock(func() time.Time { return now }),
		WithMaxBodyBytes(32),
	)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	var downstreamCalled bool
	var downstreamBody []byte
	handler := s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalled = true
		var readErr error
		downstreamBody, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			t.Fatalf("downstream ReadAll error = %v", readErr)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	// 1. Valid signed request reaches downstream with restored body.
	downstreamCalled = false
	payload := []byte(`{"uid":"u_99"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/residency", bytes.NewReader(payload))
	if err := s.SignRequest(req, payload); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if !downstreamCalled {
		t.Fatal("downstream handler was not called")
	}
	if !bytes.Equal(downstreamBody, payload) {
		t.Fatalf("downstream body = %q, want %q", downstreamBody, payload)
	}

	// 2. Missing headers -> 401 JSON.
	downstreamCalled = false
	unauthReq := httptest.NewRequest(http.MethodPost, "/v1/residency", bytes.NewReader(payload))
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)

	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", unauthRec.Code, http.StatusUnauthorized)
	}
	if ct := unauthRec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got := strings.TrimSpace(unauthRec.Body.String()); got != `{"error":"unauthorized"}` {
		t.Fatalf("body = %q, want %q", got, `{"error":"unauthorized"}`)
	}
	if downstreamCalled {
		t.Fatal("downstream handler must not be called on 401")
	}

	// 3. Oversized body -> 413 Request Entity Too Large.
	downstreamCalled = false
	largePayload := bytes.Repeat([]byte("z"), 33)
	largeReq := httptest.NewRequest(http.MethodPost, "/v1/residency", bytes.NewReader(largePayload))
	if err := s.SignRequest(largeReq, largePayload); err != nil {
		t.Fatalf("SignRequest() error = %v", err)
	}
	largeRec := httptest.NewRecorder()
	handler.ServeHTTP(largeRec, largeReq)

	if largeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", largeRec.Code, http.StatusRequestEntityTooLarge)
	}
	if downstreamCalled {
		t.Fatal("downstream handler must not be called on 413")
	}
}

func TestSigner_ConcurrentAccess(t *testing.T) {
	now := time.Unix(1700000500, 0)
	s, err := NewSigner([]byte("concurrent-secret"), WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}

	handler := s.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))

	const goroutines = 32
	const iterations = 50

	var wg sync.WaitGroup
	errs := make(chan error, goroutines*iterations)

	for g := range goroutines {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			body := []byte(`{"worker":` + strconv.Itoa(id) + `}`)
			for range iterations {
				ts, sig := s.Sign(http.MethodPost, "/v1/concurrent", body)
				if err := s.Verify(http.MethodPost, "/v1/concurrent", body, ts, sig); err != nil {
					errs <- err
					return
				}

				req := httptest.NewRequest(http.MethodPost, "/v1/concurrent", bytes.NewReader(body))
				if err := s.SignRequest(req, body); err != nil {
					errs <- err
					return
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), body) {
					errs <- errors.New("unexpected middleware response")
					return
				}
			}
		}(g)
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent test error: %v", err)
	}
}
