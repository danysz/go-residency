package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/danysz/go-residency"
)

func TestMemoryStore_UserBindingLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	s := NewMemoryStore(
		WithClock(func() time.Time {
			cur := now
			now = now.Add(time.Minute)
			return cur
		}),
		WithClock(nil), // nil option must be ignored
	)

	// Missing user returns ErrNotFound.
	if _, err := s.GetUserBinding(ctx, "usr_1"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetUserBinding missing error = %v, want ErrNotFound", err)
	}
	if _, err := s.UnbindUserRegion(ctx, "usr_1", "eu"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("UnbindUserRegion missing error = %v, want ErrNotFound", err)
	}

	// First bind sets primary automatically even when setPrimary=false.
	b, err := s.BindUserRegion(ctx, " usr_1 ", " EU ", false)
	if err != nil {
		t.Fatalf("BindUserRegion: %v", err)
	}
	if b.UID != "usr_1" || b.Primary != "eu" || !slices.Equal(b.Regions, []string{"eu"}) {
		t.Fatalf("unexpected first binding: %+v", b)
	}
	if !b.UpdatedAt.Equal(time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)) {
		t.Fatalf("unexpected UpdatedAt: %v", b.UpdatedAt)
	}

	// Idempotent bind preserves order and primary.
	b, err = s.BindUserRegion(ctx, "usr_1", "eu", false)
	if err != nil {
		t.Fatalf("BindUserRegion duplicate: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu"}) || b.Primary != "eu" {
		t.Fatalf("unexpected duplicate binding: %+v", b)
	}

	// Second region without setPrimary keeps "eu" primary.
	b, err = s.BindUserRegion(ctx, "usr_1", "us", false)
	if err != nil {
		t.Fatalf("BindUserRegion us: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu", "us"}) || b.Primary != "eu" {
		t.Fatalf("unexpected binding after adding us: %+v", b)
	}

	// Third region with setPrimary=true promotes "ap".
	b, err = s.BindUserRegion(ctx, "usr_1", "ap", true)
	if err != nil {
		t.Fatalf("BindUserRegion ap primary: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu", "us", "ap"}) || b.Primary != "ap" {
		t.Fatalf("unexpected binding after adding ap: %+v", b)
	}

	// Binding existing region with setPrimary=true updates Primary without duplicating.
	b, err = s.BindUserRegion(ctx, "usr_1", "us", true)
	if err != nil {
		t.Fatalf("BindUserRegion promote us: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu", "us", "ap"}) || b.Primary != "us" {
		t.Fatalf("unexpected binding after promoting us: %+v", b)
	}

	// Unbind non-primary region keeps primary.
	b, err = s.UnbindUserRegion(ctx, "usr_1", "ap")
	if err != nil {
		t.Fatalf("UnbindUserRegion ap: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu", "us"}) || b.Primary != "us" {
		t.Fatalf("unexpected binding after unbinding ap: %+v", b)
	}

	// Unbind primary promotes first remaining region ("eu").
	b, err = s.UnbindUserRegion(ctx, "usr_1", "us")
	if err != nil {
		t.Fatalf("UnbindUserRegion us: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu"}) || b.Primary != "eu" {
		t.Fatalf("unexpected binding after unbinding primary us: %+v", b)
	}

	// Unbind region not currently bound is a no-op on Regions/Primary.
	b, err = s.UnbindUserRegion(ctx, "usr_1", "ap")
	if err != nil {
		t.Fatalf("UnbindUserRegion unbound ap: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"eu"}) || b.Primary != "eu" {
		t.Fatalf("unexpected binding after unbinding absent ap: %+v", b)
	}

	// Unbind last remaining region leaves empty Regions and Primary="".
	b, err = s.UnbindUserRegion(ctx, "usr_1", "eu")
	if err != nil {
		t.Fatalf("UnbindUserRegion last eu: %v", err)
	}
	if len(b.Regions) != 0 || b.Primary != "" {
		t.Fatalf("expected empty regions and primary, got %+v", b)
	}

	// Rebinding when Primary=="" sets Primary.
	b, err = s.BindUserRegion(ctx, "usr_1", "us", false)
	if err != nil {
		t.Fatalf("BindUserRegion after empty: %v", err)
	}
	if !slices.Equal(b.Regions, []string{"us"}) || b.Primary != "us" {
		t.Fatalf("unexpected binding after rebind: %+v", b)
	}
}

func TestMemoryStore_DomainAndLinkLifecycle(t *testing.T) {
	ctx := context.Background()
	fixed := time.Date(2026, 11, 29, 9, 30, 0, 0, time.UTC)
	s := NewMemoryStore(WithClock(func() time.Time { return fixed }))

	// Domain not found.
	if _, err := s.GetDomainBinding(ctx, "example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding missing error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteDomainBinding(ctx, "example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteDomainBinding missing error = %v, want ErrNotFound", err)
	}

	db, err := s.PutDomainBinding(ctx, "BOOK.Example.COM:8443.", " EU ")
	if err != nil {
		t.Fatalf("PutDomainBinding: %v", err)
	}
	if db.Host != "book.example.com" || db.Region != "eu" || !db.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected DomainBinding: %+v", db)
	}

	gotDB, err := s.GetDomainBinding(ctx, "book.example.com")
	if err != nil {
		t.Fatalf("GetDomainBinding: %v", err)
	}
	if *gotDB != *db {
		t.Fatalf("GetDomainBinding = %+v, want %+v", gotDB, db)
	}

	// Overwrite domain binding.
	db, err = s.PutDomainBinding(ctx, "book.example.com", "us")
	if err != nil {
		t.Fatalf("PutDomainBinding overwrite: %v", err)
	}
	if db.Region != "us" {
		t.Fatalf("expected updated region us, got %q", db.Region)
	}

	if err := s.DeleteDomainBinding(ctx, "BOOK.example.com"); err != nil {
		t.Fatalf("DeleteDomainBinding: %v", err)
	}
	if _, err := s.GetDomainBinding(ctx, "book.example.com"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetDomainBinding after delete = %v, want ErrNotFound", err)
	}

	// Link redirect not found.
	if _, err := s.GetLinkRedirect(ctx, "eu_abc"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect missing error = %v, want ErrNotFound", err)
	}
	if err := s.DeleteLinkRedirect(ctx, "eu_abc"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("DeleteLinkRedirect missing error = %v, want ErrNotFound", err)
	}

	lr, err := s.PutLinkRedirect(ctx, " eu_abc ", " EU ")
	if err != nil {
		t.Fatalf("PutLinkRedirect: %v", err)
	}
	if lr.Code != "eu_abc" || lr.TargetRegion != "eu" || !lr.UpdatedAt.Equal(fixed) {
		t.Fatalf("unexpected LinkRedirect: %+v", lr)
	}

	gotLR, err := s.GetLinkRedirect(ctx, "eu_abc")
	if err != nil {
		t.Fatalf("GetLinkRedirect: %v", err)
	}
	if *gotLR != *lr {
		t.Fatalf("GetLinkRedirect = %+v, want %+v", gotLR, lr)
	}

	if err := s.DeleteLinkRedirect(ctx, "eu_abc"); err != nil {
		t.Fatalf("DeleteLinkRedirect: %v", err)
	}
	if _, err := s.GetLinkRedirect(ctx, "eu_abc"); !errors.Is(err, residency.ErrNotFound) {
		t.Fatalf("GetLinkRedirect after delete = %v, want ErrNotFound", err)
	}
}

func TestMemoryStore_DefensiveCopies(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	ub, err := s.BindUserRegion(ctx, "usr_1", "eu", true)
	if err != nil {
		t.Fatalf("BindUserRegion: %v", err)
	}
	ub.Regions[0] = "mutated"
	ub.Primary = "mutated"

	gotUB, err := s.GetUserBinding(ctx, "usr_1")
	if err != nil {
		t.Fatalf("GetUserBinding: %v", err)
	}
	if !slices.Equal(gotUB.Regions, []string{"eu"}) || gotUB.Primary != "eu" {
		t.Fatalf("stored UserBinding was mutated via returned copy: %+v", gotUB)
	}
	gotUB.Regions[0] = "mutated2"

	gotUB2, err := s.GetUserBinding(ctx, "usr_1")
	if err != nil {
		t.Fatalf("GetUserBinding second: %v", err)
	}
	if !slices.Equal(gotUB2.Regions, []string{"eu"}) {
		t.Fatalf("stored UserBinding was mutated via GetUserBinding copy: %+v", gotUB2)
	}

	db, err := s.PutDomainBinding(ctx, "a.example.com", "eu")
	if err != nil {
		t.Fatalf("PutDomainBinding: %v", err)
	}
	db.Region = "mutated"
	gotDB, err := s.GetDomainBinding(ctx, "a.example.com")
	if err != nil {
		t.Fatalf("GetDomainBinding: %v", err)
	}
	if gotDB.Region != "eu" {
		t.Fatalf("stored DomainBinding was mutated: %+v", gotDB)
	}

	lr, err := s.PutLinkRedirect(ctx, "c1", "eu")
	if err != nil {
		t.Fatalf("PutLinkRedirect: %v", err)
	}
	lr.TargetRegion = "mutated"
	gotLR, err := s.GetLinkRedirect(ctx, "c1")
	if err != nil {
		t.Fatalf("GetLinkRedirect: %v", err)
	}
	if gotLR.TargetRegion != "eu" {
		t.Fatalf("stored LinkRedirect was mutated: %+v", gotLR)
	}
}

func TestMemoryStore_ValidationAndContextErrors(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()

	if _, err := s.GetUserBinding(ctx, "   "); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("GetUserBinding empty uid = %v, want ErrInvalidInput", err)
	}
	if _, err := s.BindUserRegion(ctx, "", "eu", false); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("BindUserRegion empty uid = %v, want ErrInvalidInput", err)
	}
	if _, err := s.BindUserRegion(ctx, "u1", "bad region!", false); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("BindUserRegion bad region = %v, want ErrInvalidRegion", err)
	}
	if _, err := s.UnbindUserRegion(ctx, "", "eu"); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("UnbindUserRegion empty uid = %v, want ErrInvalidInput", err)
	}
	if _, err := s.UnbindUserRegion(ctx, "u1", "-bad"); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("UnbindUserRegion bad region = %v, want ErrInvalidRegion", err)
	}

	if _, err := s.GetDomainBinding(ctx, "  "); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("GetDomainBinding empty host = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutDomainBinding(ctx, "", "eu"); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("PutDomainBinding empty host = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutDomainBinding(ctx, "ex.com", "!!!"); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("PutDomainBinding bad region = %v, want ErrInvalidRegion", err)
	}
	if err := s.DeleteDomainBinding(ctx, ""); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("DeleteDomainBinding empty host = %v, want ErrInvalidInput", err)
	}

	if _, err := s.GetLinkRedirect(ctx, ""); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("GetLinkRedirect empty code = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutLinkRedirect(ctx, "  ", "eu"); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("PutLinkRedirect empty code = %v, want ErrInvalidInput", err)
	}
	if _, err := s.PutLinkRedirect(ctx, "c1", ""); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("PutLinkRedirect empty region = %v, want ErrInvalidRegion", err)
	}
	if err := s.DeleteLinkRedirect(ctx, ""); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("DeleteLinkRedirect empty code = %v, want ErrInvalidInput", err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.GetUserBinding(canceledCtx, "u1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("GetUserBinding canceled = %v, want context.Canceled", err)
	}
	if _, err := s.BindUserRegion(canceledCtx, "u1", "eu", true); !errors.Is(err, context.Canceled) {
		t.Fatalf("BindUserRegion canceled = %v, want context.Canceled", err)
	}
}

func TestMemoryStore_ConcurrentStress(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	regions := []string{"eu", "us", "ap"}

	const workers = 16
	const iterations = 50

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			uid := fmt.Sprintf("usr_%d", id%4)
			host := fmt.Sprintf("tenant-%d.example.com", id%4)
			code := fmt.Sprintf("code_%d", id%4)

			for i := 0; i < iterations; i++ {
				reg := regions[(id+i)%len(regions)]
				if _, err := s.BindUserRegion(ctx, uid, reg, i%3 == 0); err != nil {
					t.Errorf("BindUserRegion: %v", err)
					return
				}
				if _, err := s.GetUserBinding(ctx, uid); err != nil && !errors.Is(err, residency.ErrNotFound) {
					t.Errorf("GetUserBinding: %v", err)
					return
				}
				if i%5 == 0 {
					if _, err := s.UnbindUserRegion(ctx, uid, reg); err != nil && !errors.Is(err, residency.ErrNotFound) {
						t.Errorf("UnbindUserRegion: %v", err)
						return
					}
				}

				if _, err := s.PutDomainBinding(ctx, host, reg); err != nil {
					t.Errorf("PutDomainBinding: %v", err)
					return
				}
				if _, err := s.GetDomainBinding(ctx, host); err != nil && !errors.Is(err, residency.ErrNotFound) {
					t.Errorf("GetDomainBinding: %v", err)
					return
				}

				if _, err := s.PutLinkRedirect(ctx, code, reg); err != nil {
					t.Errorf("PutLinkRedirect: %v", err)
					return
				}
				if _, err := s.GetLinkRedirect(ctx, code); err != nil && !errors.Is(err, residency.ErrNotFound) {
					t.Errorf("GetLinkRedirect: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
