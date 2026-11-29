// Package residency provides core types, normalization, validation, token coding,
// and registry primitives for multi-region data residency.
package residency

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"
)

var (
	// ErrNotFound indicates a requested residency record or region was not found.
	ErrNotFound = errors.New("residency: not found")

	// ErrInvalidRegion indicates a region identifier is invalid or unknown.
	ErrInvalidRegion = errors.New("residency: invalid region")

	// ErrInvalidInput indicates invalid configuration or input parameters.
	ErrInvalidInput = errors.New("residency: invalid input")
)

// Region describes a configured data residency region and its service endpoints.
type Region struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	APIURL     string `json:"apiUrl"`
	BookingURL string `json:"bookingUrl,omitempty"`
	Active     bool   `json:"active"`
	Default    bool   `json:"default,omitempty"`
}

// UserBinding associates an opaque user identifier with its residency regions.
type UserBinding struct {
	UID       string    `json:"uid"`
	Regions   []string  `json:"regions"`
	Primary   string    `json:"primary"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// DomainBinding associates a normalized host name with a residency region.
type DomainBinding struct {
	Host      string    `json:"host"`
	Region    string    `json:"region"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// LinkRedirect maps an opaque link code to a target residency region.
type LinkRedirect struct {
	Code         string    `json:"code"`
	TargetRegion string    `json:"targetRegion"`
	UpdatedAt    time.Time `json:"updatedAt"`
}

// NormalizeRegionID trims surrounding whitespace and lowercases a region ID.
func NormalizeRegionID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

// ValidRegionID reports whether id is a valid region identifier:
// 1 to 32 ASCII characters, starting with [a-z0-9] and containing only [a-z0-9-].
func ValidRegionID(id string) bool {
	if len(id) < 1 || len(id) > 32 {
		return false
	}
	if !isAlphaNumLower(id[0]) {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !isAlphaNumLower(c) && c != '-' {
			return false
		}
	}
	return true
}

func isAlphaNumLower(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// NormalizeHost trims surrounding whitespace, lowercases, strips a port if
// present (preserving bare IPv6 addresses), and strips a trailing dot.
func NormalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return ""
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.TrimSuffix(h, ".")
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
	return u.Host != ""
}

// Registry is an immutable, concurrency-safe collection of configured regions.
type Registry struct {
	regions    []Region
	byID       map[string]Region
	defaultID  string
	hasDefault bool
}

// NewRegistry validates and stores immutable copies of regions sorted by ID.
// Region IDs are normalized before validation. NewRegistry rejects invalid
// region IDs, duplicate IDs, multiple default regions, empty or invalid API
// URLs, and invalid non-empty booking URLs.
func NewRegistry(regions []Region) (*Registry, error) {
	byID := make(map[string]Region, len(regions))
	stored := make([]Region, 0, len(regions))
	var defaultID string
	var hasDefault bool

	for _, r := range regions {
		id := NormalizeRegionID(r.ID)
		if !ValidRegionID(id) {
			return nil, fmt.Errorf("%w: invalid region id %q", ErrInvalidRegion, r.ID)
		}
		if _, exists := byID[id]; exists {
			return nil, fmt.Errorf("%w: duplicate region id %q", ErrInvalidInput, id)
		}
		if !validHTTPURL(r.APIURL) {
			return nil, fmt.Errorf("%w: invalid apiUrl for region %q", ErrInvalidInput, id)
		}
		if r.BookingURL != "" && !validHTTPURL(r.BookingURL) {
			return nil, fmt.Errorf("%w: invalid bookingUrl for region %q", ErrInvalidInput, id)
		}
		if r.Default {
			if hasDefault {
				return nil, fmt.Errorf("%w: multiple default regions (%q and %q)", ErrInvalidInput, defaultID, id)
			}
			defaultID = id
			hasDefault = true
		}

		r.ID = id
		byID[id] = r
		stored = append(stored, r)
	}

	slices.SortFunc(stored, func(a, b Region) int {
		return strings.Compare(a.ID, b.ID)
	})

	return &Registry{
		regions:    stored,
		byID:       byID,
		defaultID:  defaultID,
		hasDefault: hasDefault,
	}, nil
}

// Get returns the region with the given ID (normalized) and whether it exists.
func (r *Registry) Get(id string) (Region, bool) {
	if r == nil {
		return Region{}, false
	}
	reg, ok := r.byID[NormalizeRegionID(id)]
	return reg, ok
}

// GetActive returns the region with the given ID (normalized) if it exists and is active.
func (r *Registry) GetActive(id string) (Region, bool) {
	reg, ok := r.Get(id)
	if !ok || !reg.Active {
		return Region{}, false
	}
	return reg, true
}

// All returns a copy of all registered regions sorted by ID.
func (r *Registry) All() []Region {
	if r == nil || len(r.regions) == 0 {
		return nil
	}
	out := make([]Region, len(r.regions))
	copy(out, r.regions)
	return out
}

// Active returns a copy of all active registered regions sorted by ID.
func (r *Registry) Active() []Region {
	if r == nil || len(r.regions) == 0 {
		return nil
	}
	var out []Region
	for _, reg := range r.regions {
		if reg.Active {
			out = append(out, reg)
		}
	}
	return out
}

// Default returns the default region, if one is configured.
func (r *Registry) Default() (Region, bool) {
	if r == nil || !r.hasDefault {
		return Region{}, false
	}
	reg, ok := r.byID[r.defaultID]
	return reg, ok
}

// Has reports whether a region with the given ID (normalized) is registered.
func (r *Registry) Has(id string) bool {
	_, ok := r.Get(id)
	return ok
}

// IsActive reports whether a region with the given ID (normalized) is registered and active.
func (r *Registry) IsActive(id string) bool {
	_, ok := r.GetActive(id)
	return ok
}
