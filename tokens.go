package residency

import (
	"fmt"
	"strings"
)

// RegionSeparator separates the region ID prefix from the opaque code in
// region-prefixed tokens and link codes.
const RegionSeparator = "_"

// EncodeCode prefixes rawCode with the normalized region ID separated by
// RegionSeparator. It returns ErrInvalidRegion if region is invalid, or
// ErrInvalidInput if rawCode is empty after trimming whitespace.
func EncodeCode(region, rawCode string) (string, error) {
	normRegion := NormalizeRegionID(region)
	if !ValidRegionID(normRegion) {
		return "", fmt.Errorf("%w: invalid region id %q", ErrInvalidRegion, region)
	}
	trimmedCode := strings.TrimSpace(rawCode)
	if trimmedCode == "" {
		return "", fmt.Errorf("%w: code must not be empty", ErrInvalidInput)
	}
	return normRegion + RegionSeparator + trimmedCode, nil
}

// DecodeCode splits raw on the first RegionSeparator. If the prefix is a valid
// region ID and the remainder is non-empty, it returns (prefix, remainder, true).
// Otherwise it treats raw as a legacy unprefixed code and returns
// (NormalizeRegionID(defaultRegion), raw, false).
func DecodeCode(raw, defaultRegion string) (region string, code string, prefixed bool) {
	prefix, remainder, found := strings.Cut(raw, RegionSeparator)
	if found && prefix != "" && ValidRegionID(prefix) && remainder != "" {
		return prefix, remainder, true
	}
	return NormalizeRegionID(defaultRegion), raw, false
}

// DecodeCodeWithRegistry splits raw on the first RegionSeparator and checks
// whether the prefix is a valid, registered region in reg with a non-empty
// remainder. If so, it returns (prefix, remainder, true). Otherwise it returns
// (defaultRegionID, raw, false), where defaultRegionID is the registry's
// default region ID or "" if reg is nil or has no default region.
func DecodeCodeWithRegistry(raw string, reg *Registry) (region string, code string, prefixed bool) {
	if reg != nil {
		prefix, remainder, found := strings.Cut(raw, RegionSeparator)
		if found && prefix != "" && ValidRegionID(prefix) && remainder != "" && reg.Has(prefix) {
			return prefix, remainder, true
		}
		if def, ok := reg.Default(); ok {
			return def.ID, raw, false
		}
	}
	return "", raw, false
}
