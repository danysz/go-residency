package store

import (
	"context"
	"sync"
	"time"

	"github.com/danysz/go-residency"
)

var _ Store = (*MemoryStore)(nil)

// MemoryOption configures a MemoryStore.
type MemoryOption func(*MemoryStore)

// WithClock overrides the clock used by MemoryStore to set UpdatedAt timestamps.
// A nil function is ignored.
func WithClock(fn func() time.Time) MemoryOption {
	return func(s *MemoryStore) {
		if fn != nil {
			s.now = fn
		}
	}
}

// MemoryStore is an in-memory, concurrency-safe implementation of Store.
type MemoryStore struct {
	mu      sync.RWMutex
	now     func() time.Time
	users   map[string]*residency.UserBinding
	domains map[string]*residency.DomainBinding
	links   map[string]*residency.LinkRedirect
}

// NewMemoryStore creates a new MemoryStore configured with opts.
func NewMemoryStore(opts ...MemoryOption) *MemoryStore {
	s := &MemoryStore{
		now:     time.Now,
		users:   make(map[string]*residency.UserBinding),
		domains: make(map[string]*residency.DomainBinding),
		links:   make(map[string]*residency.LinkRedirect),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// GetUserBinding returns the user residency binding for uid, or residency.ErrNotFound.
func (s *MemoryStore) GetUserBinding(ctx context.Context, uid string) (*residency.UserBinding, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.users[normUID]
	if !ok {
		return nil, residency.ErrNotFound
	}
	return cloneUserBinding(b), nil
}

// BindUserRegion idempotently binds region to uid and returns the updated binding.
func (s *MemoryStore) BindUserRegion(ctx context.Context, uid, region string, setPrimary bool) (*residency.UserBinding, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	updated := applyBindUserRegion(s.users[normUID], normUID, normRegion, setPrimary, s.now())
	s.users[normUID] = updated
	return cloneUserBinding(updated), nil
}

// UnbindUserRegion removes region from uid's binding and returns the updated binding.
// It returns residency.ErrNotFound if uid has no binding.
func (s *MemoryStore) UnbindUserRegion(ctx context.Context, uid, region string) (*residency.UserBinding, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normUID, err := ValidateID(uid, "uid")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.users[normUID]
	if !ok {
		return nil, residency.ErrNotFound
	}
	updated := applyUnbindUserRegion(existing, normRegion, s.now())
	s.users[normUID] = updated
	return cloneUserBinding(updated), nil
}

// GetDomainBinding returns the domain binding for host, or residency.ErrNotFound.
func (s *MemoryStore) GetDomainBinding(ctx context.Context, host string) (*residency.DomainBinding, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	b, ok := s.domains[normHost]
	if !ok {
		return nil, residency.ErrNotFound
	}
	return cloneDomainBinding(b), nil
}

// PutDomainBinding creates or replaces the domain binding for host.
func (s *MemoryStore) PutDomainBinding(ctx context.Context, host, region string) (*residency.DomainBinding, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(region)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	b := &residency.DomainBinding{
		Host:      normHost,
		Region:    normRegion,
		UpdatedAt: s.now().UTC(),
	}
	s.domains[normHost] = b
	return cloneDomainBinding(b), nil
}

// DeleteDomainBinding deletes the domain binding for host, returning
// residency.ErrNotFound if no binding exists.
func (s *MemoryStore) DeleteDomainBinding(ctx context.Context, host string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	normHost, err := ValidateHost(host)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.domains[normHost]; !ok {
		return residency.ErrNotFound
	}
	delete(s.domains, normHost)
	return nil
}

// GetLinkRedirect returns the link redirect for code, or residency.ErrNotFound.
func (s *MemoryStore) GetLinkRedirect(ctx context.Context, code string) (*residency.LinkRedirect, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	r, ok := s.links[normCode]
	if !ok {
		return nil, residency.ErrNotFound
	}
	return cloneLinkRedirect(r), nil
}

// PutLinkRedirect creates or replaces the link redirect for code.
func (s *MemoryStore) PutLinkRedirect(ctx context.Context, code, targetRegion string) (*residency.LinkRedirect, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return nil, err
	}
	normRegion, err := ValidateRegion(targetRegion)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	r := &residency.LinkRedirect{
		Code:         normCode,
		TargetRegion: normRegion,
		UpdatedAt:    s.now().UTC(),
	}
	s.links[normCode] = r
	return cloneLinkRedirect(r), nil
}

// DeleteLinkRedirect deletes the link redirect for code, returning
// residency.ErrNotFound if no redirect exists.
func (s *MemoryStore) DeleteLinkRedirect(ctx context.Context, code string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	normCode, err := ValidateID(code, "code")
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.links[normCode]; !ok {
		return residency.ErrNotFound
	}
	delete(s.links, normCode)
	return nil
}
