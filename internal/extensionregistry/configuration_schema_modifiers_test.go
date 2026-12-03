package extensionregistry

import (
	"encoding/json"
	"testing"
)

// ECMAScript modifier groups as Ajv compiles them (new RegExp(pattern, "u")) on
// the pinned Node 24.1: each expectation was checked there. A pattern the
// manifest compiler accepts must not make the registry refuse the install.
func TestSchemaPatternModifierGroupsMatchNode(t *testing.T) {
	t.Parallel()
	for pattern, valid := range map[string]bool{
		`(?i:a)`:       true,
		`(?-i:a)`:      true,
		`(?i-:a)`:      true,
		`(?im-s:a)`:    true,
		`(?s-im:a)`:    true,
		`(?-ims:a)`:    true,
		`(?i:(?-i:a))`: true,
		`(?-:a)`:       false,
		`(?i-i:a)`:     false,
		`(?ii:a)`:      false,
		`(?--i:a)`:     false,
		`(?x:a)`:       false,
		`(?I:a)`:       false,
		`(?i)a`:        false,
	} {
		raw, err := json.Marshal(map[string]any{"type": "object", "properties": map[string]any{"value": map[string]any{"type": "string", "pattern": pattern}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := compileConfigurationSchema(raw); (err == nil) != valid {
			t.Errorf("pattern %q: compile error = %v, want valid %t", pattern, err, valid)
		}
	}
	// An empty removal list keeps the added flag's meaning.
	schema, err := compileConfigurationSchema([]byte(`{"type":"object","properties":{"value":{"type":"string","pattern":"^(?i-:a)b$"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(map[string]any{"value": "Ab"}); err != nil {
		t.Fatalf("(?i-:a) did not match case-insensitively: %v", err)
	}
	if err := schema.Validate(map[string]any{"value": "AB"}); err == nil {
		t.Fatal("(?i-:a) widened past its group")
	}
}
