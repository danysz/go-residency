// Package store defines persistence abstractions and implementations for
// multi-region data residency bindings and link redirects.
package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/danysz/go-residency"
)

// Store defines concurrency-safe persistence operations for user bindings,
// domain bindings, and link redirects.
type Store interface {
	GetUserBinding(ctx context.Context, uid string) (*residency.UserBinding, error)
	BindUserRegion(ctx context.Context, uid, region string, setPrimary bool) (*residency.UserBinding, error)
	UnbindUserRegion(ctx context.Context, uid, region string) (*residency.UserBinding, error)

	GetDomainBinding(ctx context.Context, host string) (*residency.DomainBinding, error)
	PutDomainBinding(ctx context.Context, host, region string) (*residency.DomainBinding, error)
	DeleteDomainBinding(ctx context.Context, host string) error

	GetLinkRedirect(ctx context.Context, code string) (*residency.LinkRedirect, error)
	PutLinkRedirect(ctx context.Context, code, targetRegion string) (*residency.LinkRedirect, error)
	DeleteLinkRedirect(ctx context.Context, code string) error
}

// ValidateID trims whitespace from id and returns residency.ErrInvalidInput if empty.
func ValidateID(id, field string) (string, error) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s must not be empty", residency.ErrInvalidInput, field)
	}
	return trimmed, nil
}

// ValidateHost normalizes host using residency.NormalizeHost and returns
// residency.ErrInvalidInput if the result is empty.
func ValidateHost(host string) (string, error) {
	norm := residency.NormalizeHost(host)
	if norm == "" {
		return "", fmt.Errorf("%w: host must not be empty", residency.ErrInvalidInput)
	}
	return norm, nil
}

// ValidateRegion normalizes region using residency.NormalizeRegionID and validates
// it with residency.ValidRegionID, returning residency.ErrInvalidRegion on failure.
func ValidateRegion(region string) (string, error) {
	norm := residency.NormalizeRegionID(region)
	if !residency.ValidRegionID(norm) {
		return "", fmt.Errorf("%w: invalid region %q", residency.ErrInvalidRegion, region)
	}
	return norm, nil
}

func cloneUserBinding(b *residency.UserBinding) *residency.UserBinding {
	if b == nil {
		return nil
	}
	regions := make([]string, len(b.Regions))
	copy(regions, b.Regions)
	return &residency.UserBinding{
		UID:       b.UID,
		Regions:   regions,
		Primary:   b.Primary,
		UpdatedAt: b.UpdatedAt,
	}
}

func cloneDomainBinding(b *residency.DomainBinding) *residency.DomainBinding {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

func cloneLinkRedirect(r *residency.LinkRedirect) *residency.LinkRedirect {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

func applyBindUserRegion(existing *residency.UserBinding, uid, region string, setPrimary bool, now time.Time) *residency.UserBinding {
	now = now.UTC()
	if existing == nil {
		return &residency.UserBinding{
			UID:       uid,
			Regions:   []string{region},
			Primary:   region,
			UpdatedAt: now,
		}
	}

	next := cloneUserBinding(existing)
	if !slices.Contains(next.Regions, region) {
		next.Regions = append(next.Regions, region)
	}
	if next.Primary == "" || setPrimary {
		next.Primary = region
	}
	next.UpdatedAt = now
	return next
}

func applyUnbindUserRegion(existing *residency.UserBinding, region string, now time.Time) *residency.UserBinding {
	now = now.UTC()
	next := cloneUserBinding(existing)
	filtered := make([]string, 0, len(next.Regions))
	for _, r := range next.Regions {
		if r != region {
			filtered = append(filtered, r)
		}
	}
	next.Regions = filtered
	if next.Primary == region {
		if len(next.Regions) > 0 {
			next.Primary = next.Regions[0]
		} else {
			next.Primary = ""
		}
	}
	next.UpdatedAt = now
	return next
}
