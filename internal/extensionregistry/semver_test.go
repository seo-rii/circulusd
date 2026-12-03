package extensionregistry

import "testing"

// The registry must accept exactly the versions the TypeScript manifest
// compiler (packages/extension-manifest SEMVER_PATTERN) accepts. The expected
// values below are that pattern's answers.
func TestSemverPatternMatchesTheManifestCompiler(t *testing.T) {
	t.Parallel()
	for version, valid := range map[string]bool{
		"1.0.0":               true,
		"1.0.0-01":            false,
		"1.0.0-0":             true,
		"1.0.0-1.01":          false,
		"1.0.0-0a":            true,
		"1.0.0-01a":           true,
		"1.0.0-alpha.00":      false,
		"1.0.0-alpha.0":       true,
		"1.0.0-x-y":           true,
		"1.0.0+001":           true,
		"1.0.0-rc.1+build.01": true,
		"01.0.0":              false,
		"1.0.0-":              false,
		"1.0.0-a..b":          false,
		"1.0.0--":             true,
	} {
		if got := semverPattern.MatchString(version); got != valid {
			t.Errorf("semverPattern.MatchString(%q) = %t, want %t", version, got, valid)
		}
	}
}
