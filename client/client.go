// Package client provides a resilient HTTP client for the residency control-plane
// API with HMAC-SHA256 request signing and exponential backoff retries.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/danysz/go-residency"
	"github.com/danysz/go-residency/hmacauth"
)

const (
	defaultHTTPTimeout    = 10 * time.Second
	defaultMaxRetries     = 3
	defaultInitialBackoff = 100 * time.Millisecond
	defaultMaxBackoff     = 2 * time.Second
	defaultUserAgent      = "go-residency-client/1.0"

	maxResponseBodyBytes = 4 << 20  // 4 MiB
	maxErrorBodyBytes    = 64 << 10 // 64 KiB
	maxDrainBodyBytes    = 64 << 10 // 64 KiB
)

var (
	// ErrMissingHMACSecret indicates a write operation was called on a Client
	// configured without an HMAC secret.
	ErrMissingHMACSecret = errors.New("client: HMAC secret is required for write operations")
)

// APIError represents an unexpected non-2xx HTTP response from the residency API.
type APIError struct {
	StatusCode int
	Message    string
	Body       string
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Message != "" {
		return fmt.Sprintf("client: API error (status %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("client: API error (status %d)", e.StatusCode)
}

// Config configures a residency API Client.
type Config struct {
	// BaseURL is the base HTTP/HTTPS URL of the residency service (required).
	// Any trailing slashes are trimmed.
	BaseURL string

	// HMACSecret is the shared HMAC-SHA256 secret used to sign write requests
	// (Bind* and Unbind*). It is optional if only ListRegions is called.
	HMACSecret []byte

	// HTTPClient is the underlying HTTP client used for requests.
	// Defaults to &http.Client{Timeout: 10 * time.Second}.
	HTTPClient *http.Client

	// MaxRetries controls how many times a failed request is retried on
	// transient network errors, HTTP 429, or HTTP 5xx responses.
	// A value of 0 uses the default of 3 retries; a negative value (< 0)
	// disables retries completely (0 retries).
	MaxRetries int

	// InitialBackoff is the base delay before the first retry.
	// Defaults to 100ms when <= 0.
	InitialBackoff time.Duration

	// MaxBackoff caps the exponential backoff delay between retries.
	// Defaults to 2s when <= 0.
	MaxBackoff time.Duration

	// UserAgent sets the User-Agent header sent on every request.
	// Defaults to "go-residency-client/1.0".
	UserAgent string
}

// Client is a concurrency-safe HTTP client for the residency service API.
type Client struct {
	baseURL        string
	signer         *hmacauth.Signer
	httpClient     *http.Client
	maxRetries     int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	userAgent      string
}

// New validates cfg and constructs a new Client.
func New(cfg Config) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if !validHTTPURL(baseURL) {
		return nil, fmt.Errorf("%w: invalid base URL %q", residency.ErrInvalidInput, cfg.BaseURL)
	}

	var signer *hmacauth.Signer
	if len(cfg.HMACSecret) > 0 {
		var err error
		signer, err = hmacauth.NewSigner(cfg.HMACSecret)
		if err != nil {
			return nil, err
		}
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	maxRetries := defaultMaxRetries
	if cfg.MaxRetries < 0 {
		maxRetries = 0
	} else if cfg.MaxRetries > 0 {
		maxRetries = cfg.MaxRetries
	}

	initialBackoff := cfg.InitialBackoff
	if initialBackoff <= 0 {
		initialBackoff = defaultInitialBackoff
	}

	maxBackoff := cfg.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMaxBackoff
	}

	userAgent := strings.TrimSpace(cfg.UserAgent)
	if userAgent == "" {
		userAgent = defaultUserAgent
	}

	return &Client{
		baseURL:        baseURL,
		signer:         signer,
		httpClient:     httpClient,
		maxRetries:     maxRetries,
		initialBackoff: initialBackoff,
		maxBackoff:     maxBackoff,
		userAgent:      userAgent,
	}, nil
}

func validHTTPURL(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return u.Host != "" && u.RawQuery == "" && u.Fragment == ""
}

// ListRegions fetches all configured residency regions via GET /v1/regions.
func (c *Client) ListRegions(ctx context.Context) ([]residency.Region, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client must not be nil", residency.ErrInvalidInput)
	}
	var resp struct {
		Regions []residency.Region `json:"regions"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/regions", nil, false, &resp); err != nil {
		return nil, err
	}
	return resp.Regions, nil
}

// BindUser associates uid with region via HMAC-signed PUT /v1/bindings/user/{uid}.
// If setPrimary is true, region is also designated as the user's primary region.
func (c *Client) BindUser(ctx context.Context, uid, region string, setPrimary bool) (*residency.UserBinding, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client must not be nil", residency.ErrInvalidInput)
	}
	if c.signer == nil {
		return nil, ErrMissingHMACSecret
	}
	if strings.TrimSpace(uid) == "" {
		return nil, fmt.Errorf("%w: uid must not be empty", residency.ErrInvalidInput)
	}
	reqBody := struct {
		Region  string `json:"region"`
		Action  string `json:"action"`
		Primary bool   `json:"primary"`
	}{
		Region:  region,
		Action:  "add",
		Primary: setPrimary,
	}
	var binding residency.UserBinding
	path := "/v1/bindings/user/" + url.PathEscape(uid)
	if err := c.doJSON(ctx, http.MethodPut, path, reqBody, true, &binding); err != nil {
		return nil, err
	}
	return &binding, nil
}

// UnbindUser removes region from uid's bindings via HMAC-signed PUT /v1/bindings/user/{uid}.
func (c *Client) UnbindUser(ctx context.Context, uid, region string) (*residency.UserBinding, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client must not be nil", residency.ErrInvalidInput)
	}
	if c.signer == nil {
		return nil, ErrMissingHMACSecret
	}
	if strings.TrimSpace(uid) == "" {
		return nil, fmt.Errorf("%w: uid must not be empty", residency.ErrInvalidInput)
	}
	reqBody := struct {
		Region string `json:"region"`
		Action string `json:"action"`
	}{
		Region: region,
		Action: "remove",
	}
	var binding residency.UserBinding
	path := "/v1/bindings/user/" + url.PathEscape(uid)
	if err := c.doJSON(ctx, http.MethodPut, path, reqBody, true, &binding); err != nil {
		return nil, err
	}
	return &binding, nil
}

// BindDomain associates host with region via HMAC-signed PUT /v1/bindings/domain/{host}.
func (c *Client) BindDomain(ctx context.Context, host, region string) (*residency.DomainBinding, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client must not be nil", residency.ErrInvalidInput)
	}
	if c.signer == nil {
		return nil, ErrMissingHMACSecret
	}
	if strings.TrimSpace(host) == "" {
		return nil, fmt.Errorf("%w: host must not be empty", residency.ErrInvalidInput)
	}
	reqBody := struct {
		Region string `json:"region"`
		Action string `json:"action"`
	}{
		Region: region,
		Action: "add",
	}
	var binding residency.DomainBinding
	path := "/v1/bindings/domain/" + url.PathEscape(host)
	if err := c.doJSON(ctx, http.MethodPut, path, reqBody, true, &binding); err != nil {
		return nil, err
	}
	return &binding, nil
}

// BindLinkRedirect associates an opaque link code with targetRegion via
// HMAC-signed PUT /v1/bindings/link-redirect/{code}.
func (c *Client) BindLinkRedirect(ctx context.Context, code, targetRegion string) (*residency.LinkRedirect, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client must not be nil", residency.ErrInvalidInput)
	}
	if c.signer == nil {
		return nil, ErrMissingHMACSecret
	}
	if strings.TrimSpace(code) == "" {
		return nil, fmt.Errorf("%w: code must not be empty", residency.ErrInvalidInput)
	}
	reqBody := struct {
		TargetRegion string `json:"targetRegion"`
		Action       string `json:"action"`
	}{
		TargetRegion: targetRegion,
		Action:       "add",
	}
	var redirect residency.LinkRedirect
	path := "/v1/bindings/link-redirect/" + url.PathEscape(code)
	if err := c.doJSON(ctx, http.MethodPut, path, reqBody, true, &redirect); err != nil {
		return nil, err
	}
	return &redirect, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, payload any, signed bool, out any) error {
	if ctx == nil {
		return fmt.Errorf("%w: context must not be nil", residency.ErrInvalidInput)
	}
	if signed && c.signer == nil {
		return ErrMissingHMACSecret
	}

	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("client: marshal request: %w", err)
		}
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		if attempt > 0 {
			if err := sleepWithContext(ctx, c.backoffDuration(attempt-1)); err != nil {
				return err
			}
		}

		req, err := c.buildRequest(ctx, method, path, body, signed)
		if err != nil {
			return err
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = err
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			data, truncated, readErr := readBoundedAndClose(resp.Body, maxResponseBodyBytes)
			if readErr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				lastErr = readErr
				continue
			}
			if truncated {
				return fmt.Errorf("client: response body exceeds %d bytes", maxResponseBodyBytes)
			}
			if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("client: decode response: %w", err)
				}
			}
			return nil
		}

		errBody, _, _ := readBoundedAndClose(resp.Body, maxErrorBodyBytes)
		apiErr := parseAPIError(resp.StatusCode, errBody)
		if !isRetryableStatus(resp.StatusCode) {
			return apiErr
		}
		lastErr = apiErr
	}

	return lastErr
}

func (c *Client) buildRequest(ctx context.Context, method, path string, body []byte, signed bool) (*http.Request, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("client: build request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if signed {
		if err := c.signer.SignRequest(req, body); err != nil {
			return nil, err
		}
	}
	return req, nil
}

func (c *Client) backoffDuration(attempt int) time.Duration {
	if c.initialBackoff <= 0 || c.maxBackoff <= 0 {
		return 0
	}
	d := c.initialBackoff
	for i := 0; i < attempt; i++ {
		if d > c.maxBackoff/2 {
			d = c.maxBackoff
			break
		}
		d *= 2
	}
	if d > c.maxBackoff {
		d = c.maxBackoff
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || (status >= 500 && status <= 599)
}

func readBoundedAndClose(body io.ReadCloser, maxBytes int64) ([]byte, bool, error) {
	if body == nil {
		return nil, false, nil
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(body, maxDrainBodyBytes))
		_ = body.Close()
	}()

	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, nil
	}
	return data, false, nil
}

func parseAPIError(statusCode int, body []byte) *APIError {
	raw := string(body)
	var parsed struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	var msg string
	if len(body) > 0 && json.Unmarshal(body, &parsed) == nil {
		if parsed.Message != "" {
			msg = parsed.Message
		} else if parsed.Error != "" {
			msg = parsed.Error
		}
	}
	if msg == "" {
		trimmed := strings.TrimSpace(raw)
		if trimmed != "" {
			msg = trimmed
		} else {
			msg = http.StatusText(statusCode)
		}
	}
	return &APIError{
		StatusCode: statusCode,
		Message:    msg,
		Body:       raw,
	}
}
