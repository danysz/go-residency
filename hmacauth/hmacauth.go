// Package hmacauth provides HMAC-SHA256 request signing and verification
// middleware with replay-window protection and bounded body reading.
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
	"strconv"
	"strings"
	"time"
)

const (
	// HeaderTimestamp is the HTTP header carrying the Unix timestamp in seconds.
	HeaderTimestamp = "X-Residency-Timestamp"

	// HeaderSignature is the HTTP header carrying the hex-encoded HMAC-SHA256 signature.
	HeaderSignature = "X-Residency-Signature"

	// DefaultReplayWindow is the default allowed clock skew and replay window.
	DefaultReplayWindow = 5 * time.Minute

	// DefaultMaxBodyBytes is the default maximum request body size read during verification (1 MiB).
	DefaultMaxBodyBytes = 1 << 20
)

var (
	// ErrEmptySecret indicates NewSigner was called with an empty secret.
	ErrEmptySecret = errors.New("hmacauth: secret must not be empty")

	// ErrMissingHeaders indicates one or both required authentication headers are missing.
	ErrMissingHeaders = errors.New("hmacauth: missing authentication headers")

	// ErrInvalidTimestamp indicates the timestamp header is not a valid base-10 Unix timestamp.
	ErrInvalidTimestamp = errors.New("hmacauth: invalid timestamp")

	// ErrTimestampExpired indicates the request timestamp is outside the allowed replay window.
	ErrTimestampExpired = errors.New("hmacauth: timestamp outside replay window")

	// ErrInvalidSignature indicates the signature header is malformed or does not match.
	ErrInvalidSignature = errors.New("hmacauth: invalid signature")

	// ErrBodyTooLarge indicates the request body exceeds the configured maximum size.
	ErrBodyTooLarge = errors.New("hmacauth: request body too large")
)

// Option configures a Signer.
type Option func(*Signer)

// WithClock overrides the time source used by the Signer. Nil functions are ignored.
func WithClock(fn func() time.Time) Option {
	return func(s *Signer) {
		if fn != nil {
			s.clock = fn
		}
	}
}

// WithReplayWindow sets the maximum allowed absolute time difference between the
// request timestamp and the current time. Negative durations are ignored.
func WithReplayWindow(d time.Duration) Option {
	return func(s *Signer) {
		if d >= 0 {
			s.replayWindow = d
		}
	}
}

// WithMaxBodyBytes sets the maximum number of request body bytes read by VerifyRequest.
// Negative values are ignored.
func WithMaxBodyBytes(n int64) Option {
	return func(s *Signer) {
		if n >= 0 {
			s.maxBodyBytes = n
		}
	}
}

// Signer signs and verifies HTTP requests and payloads using HMAC-SHA256.
type Signer struct {
	secret       []byte
	clock        func() time.Time
	replayWindow time.Duration
	maxBodyBytes int64
}

// NewSigner creates a Signer using a defensive copy of secret and the provided options.
// It returns ErrEmptySecret if secret is empty.
func NewSigner(secret []byte, opts ...Option) (*Signer, error) {
	if len(secret) == 0 {
		return nil, ErrEmptySecret
	}

	copied := make([]byte, len(secret))
	copy(copied, secret)

	s := &Signer{
		secret:       copied,
		clock:        time.Now,
		replayWindow: DefaultReplayWindow,
		maxBodyBytes: DefaultMaxBodyBytes,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// Sign computes the Unix timestamp string and lowercase hex-encoded HMAC-SHA256
// signature for the given HTTP method, request path, and body.
func (s *Signer) Sign(method, path string, body []byte) (timestamp, signature string) {
	timestamp = strconv.FormatInt(s.clock().Unix(), 10)
	signature = hex.EncodeToString(s.computeMAC(method, path, body, timestamp))
	return timestamp, signature
}

// SignRequest sets HeaderTimestamp and HeaderSignature on req using req.Method,
// req.URL.Path, and body.
func (s *Signer) SignRequest(req *http.Request, body []byte) error {
	if req == nil || req.URL == nil {
		return errors.New("hmacauth: request and URL must not be nil")
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	ts, sig := s.Sign(req.Method, req.URL.Path, body)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)
	return nil
}

// Verify validates the timestamp and HMAC-SHA256 signature for the given method,
// path, and body.
func (s *Signer) Verify(method, path string, body []byte, timestamp, signature string) error {
	if timestamp == "" || signature == "" {
		return ErrMissingHeaders
	}

	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}

	nowSec := time.Unix(s.clock().Unix(), 0)
	tsSec := time.Unix(ts, 0)
	diff := nowSec.Sub(tsSec)
	if diff < 0 {
		if diff == math.MinInt64 || -diff > s.replayWindow {
			return ErrTimestampExpired
		}
	} else if diff > s.replayWindow {
		return ErrTimestampExpired
	}

	gotMAC, err := hex.DecodeString(signature)
	if err != nil {
		return ErrInvalidSignature
	}

	expectedMAC := s.computeMAC(method, path, body, timestamp)
	if !hmac.Equal(gotMAC, expectedMAC) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyRequest reads r.Body up to the configured maxBodyBytes, restores r.Body
// so downstream handlers can read it again, and verifies the request headers.
func (s *Signer) VerifyRequest(r *http.Request) ([]byte, error) {
	if r == nil || r.URL == nil {
		return nil, errors.New("hmacauth: request and URL must not be nil")
	}

	var body []byte
	if r.Body != nil {
		limit := int64(math.MaxInt64)
		if s.maxBodyBytes < math.MaxInt64 {
			limit = s.maxBodyBytes + 1
		}
		rawBody := r.Body
		var err error
		body, err = io.ReadAll(io.LimitReader(rawBody, limit))
		_ = rawBody.Close()
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > s.maxBodyBytes {
			return nil, ErrBodyTooLarge
		}
	}

	r.Body = io.NopCloser(bytes.NewReader(body))

	if err := s.Verify(
		r.Method,
		r.URL.Path,
		body,
		r.Header.Get(HeaderTimestamp),
		r.Header.Get(HeaderSignature),
	); err != nil {
		return nil, err
	}
	return body, nil
}

// Middleware returns an HTTP middleware that authenticates incoming requests
// using VerifyRequest before delegating to next.
func (s *Signer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.VerifyRequest(r); err != nil {
			if errors.Is(err, ErrBodyTooLarge) {
				http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

func (s *Signer) computeMAC(method, path string, body []byte, timestamp string) []byte {
	bodySum := sha256.Sum256(body)
	canonical := timestamp + "\n" + strings.ToUpper(method) + "\n" + path + "\n" + hex.EncodeToString(bodySum[:])

	mac := hmac.New(sha256.New, s.secret)
	_, _ = mac.Write([]byte(canonical))
	return mac.Sum(nil)
}
