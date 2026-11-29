package residency_test

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danysz/go-residency"
)

func TestJSONTags(t *testing.T) {
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)

	reg := residency.Region{
		ID:     "eu",
		Name:   "Europe",
		APIURL: "https://eu.api.example.com",
		Active: true,
	}
	b, err := json.Marshal(reg)
	if err != nil {
		t.Fatalf("marshal Region: %v", err)
	}
	s := string(b)
	if strings.Contains(s, "bookingUrl") || strings.Contains(s, "default") {
		t.Fatalf("expected omitempty on bookingUrl and default, got %s", s)
	}
	if !strings.Contains(s, `"apiUrl":"https://eu.api.example.com"`) {
		t.Fatalf("expected apiUrl JSON tag, got %s", s)
	}

	regFull := residency.Region{
		ID:         "us",
		Name:       "United States",
		APIURL:     "https://us.api.example.com",
		BookingURL: "https://us.book.example.com",
		Active:     true,
		Default:    true,
	}
	b, err = json.Marshal(regFull)
	if err != nil {
		t.Fatalf("marshal full Region: %v", err)
	}
	var decodedReg residency.Region
	if err := json.Unmarshal(b, &decodedReg); err != nil {
		t.Fatalf("unmarshal Region: %v", err)
	}
	if decodedReg != regFull {
		t.Fatalf("got %+v, want %+v", decodedReg, regFull)
	}

	ub := residency.UserBinding{
		UID:       "usr_123",
		Regions:   []string{"eu", "us"},
		Primary:   "eu",
		UpdatedAt: now,
	}
	b, err = json.Marshal(ub)
	if err != nil {
		t.Fatalf("marshal UserBinding: %v", err)
	}
	if !strings.Contains(string(b), `"uid":"usr_123"`) || !strings.Contains(string(b), `"updatedAt":`) {
		t.Fatalf("unexpected UserBinding JSON: %s", string(b))
	}

	db := residency.DomainBinding{
		Host:      "booking.example.com",
		Region:    "eu",
		UpdatedAt: now,
	}
	b, err = json.Marshal(db)
	if err != nil {
		t.Fatalf("marshal DomainBinding: %v", err)
	}
	if !strings.Contains(string(b), `"host":"booking.example.com"`) || !strings.Contains(string(b), `"region":"eu"`) {
		t.Fatalf("unexpected DomainBinding JSON: %s", string(b))
	}

	lr := residency.LinkRedirect{
		Code:         "eu_abc123",
		TargetRegion: "eu",
		UpdatedAt:    now,
	}
	b, err = json.Marshal(lr)
	if err != nil {
		t.Fatalf("marshal LinkRedirect: %v", err)
	}
	if !strings.Contains(string(b), `"targetRegion":"eu"`) || !strings.Contains(string(b), `"code":"eu_abc123"`) {
		t.Fatalf("unexpected LinkRedirect JSON: %s", string(b))
	}
}

func TestNormalizeRegionID(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"eu", "eu"},
		{"  EU-West-1 \t\n", "eu-west-1"},
		{"US", "us"},
	}
	for _, tc := range tests {
		if got := residency.NormalizeRegionID(tc.in); got != tc.want {
			t.Errorf("NormalizeRegionID(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidRegionID(t *testing.T) {
	max32 := strings.Repeat("a", 32)
	over32 := strings.Repeat("a", 33)

	tests := []struct {
		id   string
		want bool
	}{
		{"a", true},
		{"0", true},
		{"eu", true},
		{"us-east-1", true},
		{"ap-southeast-2", true},
		{max32, true},
		{"", false},
		{over32, false},
		{"-eu", false},
		{"EU", false},
		{"eu_west", false},
		{"eu.west", false},
		{"eu west", false},
		{" eu", false},
		{"eu ", false},
		{"é", false},
	}
	for _, tc := range tests {
		if got := residency.ValidRegionID(tc.id); got != tc.want {
			t.Errorf("ValidRegionID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{"Example.COM", "example.com"},
		{"  API.EU.Example.COM:8443 \t", "api.eu.example.com"},
		{"example.com.", "example.com"},
		{"example.com.:443", "example.com"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"127.0.0.1", "127.0.0.1"},
		{"::1", "::1"},
		{"2001:DB8::1", "2001:db8::1"},
		{"[::1]:8080", "::1"},
		{"[::1]", "::1"},
		{"[2001:DB8::1]:443", "2001:db8::1"},
	}
	for _, tc := range tests {
		if got := residency.NormalizeHost(tc.in); got != tc.want {
			t.Errorf("NormalizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNewRegistry_AndQueries(t *testing.T) {
	input := []residency.Region{
		{
			ID:         " US ",
			Name:       "United States",
			APIURL:     "https://us.api.example.com",
			BookingURL: "https://us.book.example.com",
			Active:     true,
			Default:    true,
		},
		{
			ID:     "eu",
			Name:   "Europe",
			APIURL: "https://eu.api.example.com",
			Active: true,
		},
		{
			ID:     "ap-south",
			Name:   "Asia Pacific",
			APIURL: "http://ap.api.example.com:8080",
			Active: false,
		},
	}

	reg, err := residency.NewRegistry(input)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	// Mutating input slice must not affect Registry.
	input[0].Name = "mutated"
	input[1].Active = false

	all := reg.All()
	if len(all) != 3 {
		t.Fatalf("All() len = %d, want 3", len(all))
	}
	if all[0].ID != "ap-south" || all[1].ID != "eu" || all[2].ID != "us" {
		t.Fatalf("All() not sorted by ID: %+v", all)
	}
	if all[2].Name != "United States" {
		t.Fatalf("Registry mutated via input slice: %+v", all[2])
	}

	// Mutating returned slice must not affect Registry.
	all[0].Active = true
	if reg.IsActive("ap-south") {
		t.Fatalf("Registry mutated via All() slice")
	}

	active := reg.Active()
	if len(active) != 2 || active[0].ID != "eu" || active[1].ID != "us" {
		t.Fatalf("Active() = %+v, want [eu, us]", active)
	}

	if got, ok := reg.Get(" US "); !ok || got.ID != "us" {
		t.Fatalf("Get(' US ') = (%+v, %v), want (us, true)", got, ok)
	}
	if _, ok := reg.Get("unknown"); ok {
		t.Fatalf("Get('unknown') unexpectedly succeeded")
	}
	if got, ok := reg.GetActive("ap-south"); ok || got.ID != "" {
		t.Fatalf("GetActive('ap-south') = (%+v, %v), want inactive", got, ok)
	}
	if got, ok := reg.GetActive("EU"); !ok || got.ID != "eu" {
		t.Fatalf("GetActive('EU') = (%+v, %v), want (eu, true)", got, ok)
	}
	if !reg.Has("AP-SOUTH") || reg.Has("missing") {
		t.Fatalf("Has() returned unexpected results")
	}
	if !reg.IsActive("eu") || reg.IsActive("ap-south") || reg.IsActive("missing") {
		t.Fatalf("IsActive() returned unexpected results")
	}

	def, ok := reg.Default()
	if !ok || def.ID != "us" {
		t.Fatalf("Default() = (%+v, %v), want (us, true)", def, ok)
	}
}

func TestNewRegistry_EmptyAndNoDefault(t *testing.T) {
	reg, err := residency.NewRegistry(nil)
	if err != nil {
		t.Fatalf("NewRegistry(nil): %v", err)
	}
	if len(reg.All()) != 0 || len(reg.Active()) != 0 {
		t.Fatalf("expected empty slices from empty registry")
	}
	if _, ok := reg.Default(); ok {
		t.Fatalf("expected no default region")
	}

	reg2, err := residency.NewRegistry([]residency.Region{
		{ID: "eu", Name: "EU", APIURL: "https://eu.example.com", Active: true},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	if _, ok := reg2.Default(); ok {
		t.Fatalf("expected no default region")
	}

	// Nil registry safety.
	var nilReg *residency.Registry
	if _, ok := nilReg.Get("eu"); ok {
		t.Fatalf("nil.Get should return false")
	}
	if _, ok := nilReg.GetActive("eu"); ok {
		t.Fatalf("nil.GetActive should return false")
	}
	if _, ok := nilReg.Default(); ok {
		t.Fatalf("nil.Default should return false")
	}
	if nilReg.Has("eu") || nilReg.IsActive("eu") {
		t.Fatalf("nil.Has/IsActive should return false")
	}
	if nilReg.All() != nil || nilReg.Active() != nil {
		t.Fatalf("nil.All/Active should return nil")
	}
}

func TestNewRegistry_Errors(t *testing.T) {
	tests := []struct {
		name    string
		regions []residency.Region
		wantErr error
	}{
		{
			name: "invalid region id",
			regions: []residency.Region{
				{ID: "eu_west", APIURL: "https://eu.example.com"},
			},
			wantErr: residency.ErrInvalidRegion,
		},
		{
			name: "empty region id",
			regions: []residency.Region{
				{ID: "   ", APIURL: "https://eu.example.com"},
			},
			wantErr: residency.ErrInvalidRegion,
		},
		{
			name: "duplicate normalized id",
			regions: []residency.Region{
				{ID: "eu", APIURL: "https://eu1.example.com"},
				{ID: " EU ", APIURL: "https://eu2.example.com"},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "multiple defaults",
			regions: []residency.Region{
				{ID: "eu", APIURL: "https://eu.example.com", Default: true},
				{ID: "us", APIURL: "https://us.example.com", Default: true},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "empty apiUrl",
			regions: []residency.Region{
				{ID: "eu", APIURL: ""},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "non-http apiUrl",
			regions: []residency.Region{
				{ID: "eu", APIURL: "ftp://eu.example.com"},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "apiUrl without host",
			regions: []residency.Region{
				{ID: "eu", APIURL: "https://"},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "apiUrl with spaces",
			regions: []residency.Region{
				{ID: "eu", APIURL: "https://eu.example.com/foo bar"},
			},
			wantErr: residency.ErrInvalidInput,
		},
		{
			name: "invalid bookingUrl",
			regions: []residency.Region{
				{ID: "eu", APIURL: "https://eu.example.com", BookingURL: "/relative"},
			},
			wantErr: residency.ErrInvalidInput,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := residency.NewRegistry(tc.regions)
			if err == nil {
				t.Fatalf("expected error wrapping %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestRegistry_ConcurrentReads(t *testing.T) {
	reg, err := residency.NewRegistry([]residency.Region{
		{ID: "eu", Name: "EU", APIURL: "https://eu.example.com", Active: true, Default: true},
		{ID: "us", Name: "US", APIURL: "https://us.example.com", Active: true},
		{ID: "ap", Name: "AP", APIURL: "https://ap.example.com", Active: false},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_, _ = reg.Get("eu")
				_, _ = reg.GetActive("us")
				_, _ = reg.Default()
				_ = reg.All()
				_ = reg.Active()
				_ = reg.Has("ap")
				_ = reg.IsActive("ap")
			}
		}()
	}
	wg.Wait()
}
