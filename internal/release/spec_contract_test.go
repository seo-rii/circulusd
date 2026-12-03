package release

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	specManifestExampleBegin = "<!-- spec:release-manifest-example:begin -->"
	specManifestExampleEnd   = "<!-- spec:release-manifest-example:end -->"
)

// TestSchemaRequiresTheValidatorsPromotionSet keeps the JSON Schema and
// Validate in step: a promoted (candidate or production) manifest must name
// the same required components and protocol pairs in both, so a document that
// one accepts is not rejected by the other for a missing entry.
func TestSchemaRequiresTheValidatorsPromotionSet(t *testing.T) {
	encoded, err := os.ReadFile(filepath.Join("..", "..", "api", "json-schema", "v1alpha", "release-manifest.schema.json"))
	if err != nil {
		t.Fatalf("read release manifest schema: %v", err)
	}
	var schema struct {
		AllOf []struct {
			Then struct {
				Properties map[string]struct {
					AllOf []struct {
						Contains struct {
							Properties map[string]struct {
								Const string `json:"const"`
							} `json:"properties"`
						} `json:"contains"`
					} `json:"allOf"`
				} `json:"properties"`
			} `json:"then"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(encoded, &schema); err != nil {
		t.Fatalf("decode release manifest schema: %v", err)
	}
	if len(schema.AllOf) != 1 {
		t.Fatalf("schema has %d top-level allOf branches, want the single promotion gate", len(schema.AllOf))
	}
	for _, check := range []struct {
		property string
		key      string
		want     []string
	}{
		{property: "components", key: "name", want: requiredProductionComponents},
		{property: "protocolCompatibility", key: "pair", want: requiredProtocolPairs},
	} {
		var got []string
		for _, clause := range schema.AllOf[0].Then.Properties[check.property].AllOf {
			got = append(got, clause.Contains.Properties[check.key].Const)
		}
		want := slices.Clone(check.want)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("schema requires %s %v for a promoted release, Validate requires %v", check.property, got, want)
		}
	}
}

// TestSpecReleaseManifestExampleValidates keeps the SPEC.md section 42.1
// example a complete candidate manifest: with its placeholders filled in, the
// marked JSON block must decode strictly and pass Validate.
func TestSpecReleaseManifestExampleValidates(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	text := string(document)
	if strings.Count(text, specManifestExampleBegin) != 1 || strings.Count(text, specManifestExampleEnd) != 1 {
		t.Fatal("SPEC.md must contain exactly one marked release manifest example")
	}
	start := strings.Index(text, specManifestExampleBegin) + len(specManifestExampleBegin)
	end := strings.Index(text, specManifestExampleEnd)
	if end < start {
		t.Fatal("SPEC.md release manifest example end marker precedes the begin marker")
	}
	lines := strings.Split(strings.TrimSpace(text[start:end]), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "```json" || strings.TrimSpace(lines[len(lines)-1]) != "```" {
		t.Fatal("SPEC.md release manifest markers must enclose exactly one ```json fenced block")
	}
	example := strings.Join(lines[1:len(lines)-1], "\n")
	for placeholder, value := range map[string]string{
		"<sha256>":    strings.Repeat("0123456789abcdef", 4),
		"<commit>":    strings.Repeat("0123456789", 4),
		"<signature>": strings.Repeat("A", 86) + "==",
	} {
		if !strings.Contains(example, placeholder) {
			t.Fatalf("SPEC.md release manifest example no longer uses the %s placeholder", placeholder)
		}
		example = strings.ReplaceAll(example, placeholder, value)
	}

	var manifest Manifest
	if err := decodeStrictJSON([]byte(example), "SPEC.md release manifest example", &manifest); err != nil {
		t.Fatalf("SPEC.md release manifest example does not decode: %v", err)
	}
	if err := manifest.Validate(); err != nil {
		t.Fatalf("SPEC.md release manifest example is rejected by Validate: %v", err)
	}
	if manifest.Release.Status != "candidate" {
		t.Fatalf("SPEC.md release manifest example has status %q, want a promoted example", manifest.Release.Status)
	}
	var names []string
	for _, component := range manifest.Components {
		names = append(names, component.Name)
	}
	if !slices.Equal(names, requiredProductionComponents) {
		t.Fatalf("SPEC.md release manifest example lists components %v, want exactly the required set %v", names, requiredProductionComponents)
	}
}
