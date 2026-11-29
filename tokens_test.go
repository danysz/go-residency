package residency_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/danysz/go-residency"
)

func TestEncodeCode(t *testing.T) {
	if residency.RegionSeparator != "_" {
		t.Fatalf("RegionSeparator = %q, want %q", residency.RegionSeparator, "_")
	}

	got, err := residency.EncodeCode(" EU-West-1 ", "  abc_123  ")
	if err != nil {
		t.Fatalf("EncodeCode: %v", err)
	}
	if got != "eu-west-1_abc_123" {
		t.Fatalf("EncodeCode = %q, want %q", got, "eu-west-1_abc_123")
	}

	if _, err := residency.EncodeCode("bad_region", "abc"); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("expected ErrInvalidRegion, got %v", err)
	}
	if _, err := residency.EncodeCode("", "abc"); !errors.Is(err, residency.ErrInvalidRegion) {
		t.Fatalf("expected ErrInvalidRegion for empty region, got %v", err)
	}
	if _, err := residency.EncodeCode("eu", "   "); !errors.Is(err, residency.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for blank code, got %v", err)
	}
}

func TestDecodeCode(t *testing.T) {
	longInvalid := strings.Repeat("a", 33) + "_abc"

	tests := []struct {
		name          string
		raw           string
		defaultRegion string
		wantRegion    string
		wantCode      string
		wantPrefixed  bool
	}{
		{"valid simple", "eu_abc123", "us", "eu", "abc123", true},
		{"valid with hyphen and underscore in code", "us-east-1_tok_456", "eu", "us-east-1", "tok_456", true},
		{"legacy unprefixed", "legacy99", " US ", "us", "legacy99", false},
		{"empty prefix", "_abc", "eu", "eu", "_abc", false},
		{"empty remainder", "eu_", "us", "us", "eu_", false},
		{"uppercase prefix invalid", "EU_abc", "us", "us", "EU_abc", false},
		{"leading hyphen prefix invalid", "-eu_abc", "us", "us", "-eu_abc", false},
		{"overlong prefix invalid", longInvalid, "us", "us", longInvalid, false},
		{"empty raw", "", " EU ", "eu", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			region, code, prefixed := residency.DecodeCode(tc.raw, tc.defaultRegion)
			if region != tc.wantRegion || code != tc.wantCode || prefixed != tc.wantPrefixed {
				t.Fatalf("DecodeCode(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.raw, tc.defaultRegion, region, code, prefixed, tc.wantRegion, tc.wantCode, tc.wantPrefixed)
			}
		})
	}
}

func TestDecodeCodeWithRegistry(t *testing.T) {
	regWithDefault, err := residency.NewRegistry([]residency.Region{
		{ID: "eu", Name: "EU", APIURL: "https://eu.example.com", Active: true, Default: true},
		{ID: "us-east-1", Name: "US East", APIURL: "https://us.example.com", Active: true},
		{ID: "inactive", Name: "Inactive", APIURL: "https://in.example.com", Active: false},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	regNoDefault, err := residency.NewRegistry([]residency.Region{
		{ID: "eu", Name: "EU", APIURL: "https://eu.example.com", Active: true},
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	tests := []struct {
		name         string
		raw          string
		reg          *residency.Registry
		wantRegion   string
		wantCode     string
		wantPrefixed bool
	}{
		{"registered prefix", "us-east-1_code_1", regWithDefault, "us-east-1", "code_1", true},
		{"registered inactive prefix", "inactive_xyz", regWithDefault, "inactive", "xyz", true},
		{"unregistered valid-format prefix falls back to default", "ap-south_abc", regWithDefault, "eu", "ap-south_abc", false},
		{"uppercase prefix falls back to default", "EU_abc", regWithDefault, "eu", "EU_abc", false},
		{"legacy unprefixed falls back to default", "legacy123", regWithDefault, "eu", "legacy123", false},
		{"empty remainder falls back to default", "eu_", regWithDefault, "eu", "eu_", false},
		{"empty prefix falls back to default", "_abc", regWithDefault, "eu", "_abc", false},
		{"no default fallback empty", "legacy123", regNoDefault, "", "legacy123", false},
		{"no default registered prefix", "eu_abc", regNoDefault, "eu", "abc", true},
		{"nil registry", "eu_abc", nil, "", "eu_abc", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			region, code, prefixed := residency.DecodeCodeWithRegistry(tc.raw, tc.reg)
			if region != tc.wantRegion || code != tc.wantCode || prefixed != tc.wantPrefixed {
				t.Fatalf("DecodeCodeWithRegistry(%q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.raw, region, code, prefixed, tc.wantRegion, tc.wantCode, tc.wantPrefixed)
			}
		})
	}

	// Round-trip test.
	encoded, err := residency.EncodeCode("US-EAST-1", "token-99")
	if err != nil {
		t.Fatalf("EncodeCode: %v", err)
	}
	region, code, prefixed := residency.DecodeCodeWithRegistry(encoded, regWithDefault)
	if !prefixed || region != "us-east-1" || code != "token-99" {
		t.Fatalf("round-trip failed: (%q, %q, %v)", region, code, prefixed)
	}
}
