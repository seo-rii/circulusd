package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/config"
)

const (
	specConfigExampleBegin = "<!-- spec:config-example:begin -->"
	specConfigExampleEnd   = "<!-- spec:config-example:end -->"
)

// TestSpecReferenceConfigurationParses keeps the SPEC.md section 45 reference
// configuration and the parser in step: the marked YAML block must be a
// complete document that Parse and the full install profile accept.
func TestSpecReferenceConfigurationParses(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	example := extractSpecConfigExample(t, string(document))

	configuration, err := config.Parse(strings.NewReader(example))
	if err != nil {
		t.Fatalf("SPEC.md reference configuration is rejected by config.Parse: %v", err)
	}
	if err := configuration.ValidateForProfile(config.InstallProfileFull); err != nil {
		t.Fatalf("SPEC.md reference configuration is rejected for the full install profile: %v", err)
	}
}

func extractSpecConfigExample(t *testing.T, document string) string {
	t.Helper()
	if count := strings.Count(document, specConfigExampleBegin); count != 1 {
		t.Fatalf("SPEC.md has %d %q markers, want 1", count, specConfigExampleBegin)
	}
	if count := strings.Count(document, specConfigExampleEnd); count != 1 {
		t.Fatalf("SPEC.md has %d %q markers, want 1", count, specConfigExampleEnd)
	}
	start := strings.Index(document, specConfigExampleBegin) + len(specConfigExampleBegin)
	end := strings.Index(document, specConfigExampleEnd)
	if end < start {
		t.Fatal("SPEC.md config example end marker precedes the begin marker")
	}
	lines := strings.Split(strings.TrimSpace(document[start:end]), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "```yaml" || strings.TrimSpace(lines[len(lines)-1]) != "```" {
		t.Fatal("SPEC.md config example markers must enclose exactly one ```yaml fenced block")
	}
	body := lines[1 : len(lines)-1]
	for _, line := range body {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			t.Fatal("SPEC.md config example contains a nested code fence")
		}
	}
	return strings.Join(body, "\n") + "\n"
}

// TestSpecReservedValuesAreRejected pins the values SPEC.md marks as reserved
// (section 17.7, 25 and 34.1): the body mentions them, but the configuration
// schema of section 45 does not accept them yet.
func TestSpecReservedValuesAreRejected(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	example := extractSpecConfigExample(t, string(document))
	replace := func(old, replacement string) string {
		t.Helper()
		if strings.Count(example, old) != 1 {
			t.Fatalf("SPEC.md reference configuration has %d %q lines, want 1", strings.Count(example, old), old)
		}
		return strings.Replace(example, old, replacement, 1)
	}
	fuse := strings.Replace(
		replace("  projectionMode: materialized-manifest\n", "  projectionMode: fuse-experimental\n"),
		"  workspaceProjection: materialized-manifest\n", "  workspaceProjection: fuse-experimental\n", 1,
	)
	for name, reserved := range map[string]string{
		"workspace.projectionMode fuse-experimental": fuse,
		"execution.sandboxScope workspace":           replace("  sandboxScope: auto ", "  sandboxScope: workspace "),
		"sessions.concurrentTurnPolicy":              example + "\nsessions:\n  concurrentTurnPolicy: queue\n",
	} {
		t.Run(name, func(t *testing.T) {
			if reserved == example {
				t.Fatal("the reserved variant does not differ from the reference configuration")
			}
			if _, err := config.Parse(strings.NewReader(reserved)); err == nil {
				t.Fatal("config.Parse accepted a value SPEC.md marks as reserved")
			}
		})
	}
}
