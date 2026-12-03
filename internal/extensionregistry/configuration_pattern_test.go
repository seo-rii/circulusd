package extensionregistry

import (
	"encoding/json"
	"os"
	"testing"
)

// testdata/ecmascript-pattern-differential.json records how ECMAScript in
// Unicode mode (new RegExp(pattern, "u"), as Ajv compiles a schema pattern)
// answers each case. The Go validator must give the same answer, so a
// configuration is accepted or refused the same way on both sides.
func TestSchemaPatternsMatchLikeECMAScriptUnicodeMode(t *testing.T) {
	t.Parallel()
	document, err := os.ReadFile("testdata/ecmascript-pattern-differential.json")
	if err != nil {
		t.Fatalf("read differential fixture: %v", err)
	}
	var cases []struct {
		Pattern string `json:"pattern"`
		Input   string `json:"input"`
		Match   bool   `json:"match"`
	}
	if err := json.Unmarshal(document, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("decode differential fixture: %d cases, %v", len(cases), err)
	}
	compiled := &compiledConfigurationSchema{}
	for _, test := range cases {
		expression, err := compiled.compileRegexp(test.Pattern)
		if err != nil {
			t.Errorf("compileRegexp(%q) error = %v", test.Pattern, err)
			continue
		}
		if got := expression.MatchString(test.Input); got != test.Match {
			t.Errorf("pattern %q against %q = %v, ECMAScript says %v", test.Pattern, test.Input, got, test.Match)
		}
		if expression.String() != test.Pattern {
			t.Errorf("String() = %q, want the schema's pattern %q", expression.String(), test.Pattern)
		}
	}
}

// Modifier groups are not in the shared fixture because not every
// ECMAScript runtime accepts them yet. Their dotAll scope follows the
// proposal: s inside the group, inherited otherwise, cleared by -s.
func TestSchemaPatternDotFollowsModifierGroups(t *testing.T) {
	t.Parallel()
	compiled := &compiledConfigurationSchema{}
	for _, test := range []struct {
		pattern string
		input   string
		match   bool
	}{
		{pattern: "^(?s:.)$", input: " ", match: true},
		{pattern: "^(?s:a.c)$", input: "a\nc", match: true},
		{pattern: "^(?s:a)(.)$", input: "a ", match: false},
		{pattern: "^(?s:(?-s:.))$", input: " ", match: false},
		{pattern: "^(?s:(?i:.))$", input: " ", match: true},
		{pattern: "^(?i:.)$", input: " ", match: false},
	} {
		expression, err := compiled.compileRegexp(test.pattern)
		if err != nil {
			t.Errorf("compileRegexp(%q) error = %v", test.pattern, err)
			continue
		}
		if got := expression.MatchString(test.input); got != test.match {
			t.Errorf("pattern %q against %q = %v, want %v", test.pattern, test.input, got, test.match)
		}
	}
}

// A quantified \b or \B is a syntax error in Unicode mode. The rewrite emits a
// group, which could be quantified, so it must not turn a rejected pattern
// into an accepted one.
func TestSchemaPatternQuantifiedWordBoundaryStaysRejected(t *testing.T) {
	t.Parallel()
	compiled := &compiledConfigurationSchema{}
	for _, pattern := range []string{`\b+`, `\b*`, `\b?`, `\b{2}`, `\B{1,2}`, `a\b?c`, `x\B+y`} {
		if _, err := compiled.compileRegexp(pattern); err == nil {
			t.Errorf("compileRegexp(%q) error = nil, want the Unicode-mode syntax error", pattern)
		}
	}
	for _, pattern := range []string{`[\b]+`, `\\b+`, `\b\w+\b`} {
		if _, err := compiled.compileRegexp(pattern); err != nil {
			t.Errorf("compileRegexp(%q) error = %v", pattern, err)
		}
	}
}
