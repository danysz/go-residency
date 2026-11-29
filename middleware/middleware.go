// Package middleware provides HTTP middleware for enforcing and advertising
// data residency regions on requests and responses.
package middleware

import (
	"encoding/json"
	"net/http"

	"github.com/danysz/go-residency"
)

const (
	// HeaderDataRegion is the response header advertising the serving region.
	HeaderDataRegion = "X-Data-Region"

	// HeaderExpectedRegion is the request header specifying the caller's expected region.
	HeaderExpectedRegion = "X-Expected-Region"
)

// MismatchFunc handles requests where X-Expected-Region does not match the serving region.
type MismatchFunc func(w http.ResponseWriter, r *http.Request, expected, actual string)

type config struct {
	onMismatch MismatchFunc
	skipPaths  map[string]struct{}
}

// Option configures the residency middleware.
type Option func(*config)

// WithOnMismatch overrides the default 409 Conflict JSON handler invoked when
// X-Expected-Region does not match the configured region. A nil fn is ignored.
func WithOnMismatch(fn func(w http.ResponseWriter, r *http.Request, expected, actual string)) Option {
	return func(c *config) {
		if fn != nil {
			c.onMismatch = fn
		}
	}
}

// WithSkipPaths configures request URL paths that bypass expected-region checking.
// X-Data-Region is still set on responses for skipped paths.
func WithSkipPaths(paths ...string) Option {
	return func(c *config) {
		if c.skipPaths == nil {
			c.skipPaths = make(map[string]struct{}, len(paths))
		}
		for _, p := range paths {
			if p != "" {
				c.skipPaths[p] = struct{}{}
			}
		}
	}
}

type mismatchBody struct {
	Error    string `json:"error"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

func defaultOnMismatch(w http.ResponseWriter, _ *http.Request, expected, actual string) {
	body, _ := json.Marshal(mismatchBody{
		Error:    "region_mismatch",
		Expected: expected,
		Actual:   actual,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	_, _ = w.Write(body)
}

// New returns an HTTP middleware that sets X-Data-Region to the normalized
// region on every response and rejects requests whose X-Expected-Region header
// does not match region (unless the request path is skipped).
func New(region string, opts ...Option) func(http.Handler) http.Handler {
	actual := residency.NormalizeRegionID(region)
	cfg := config{
		onMismatch: defaultOnMismatch,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(HeaderDataRegion, actual)

			var path string
			if r.URL != nil {
				path = r.URL.Path
			}
			if _, skipped := cfg.skipPaths[path]; !skipped {
				if rawExpected := r.Header.Get(HeaderExpectedRegion); rawExpected != "" {
					if expected := residency.NormalizeRegionID(rawExpected); expected != "" && expected != actual {
						cfg.onMismatch(w, r, expected, actual)
						return
					}
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}
