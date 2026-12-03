package extensionregistry

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fanOutDefinitions returns $defs members in which every level applies the
// next one twice to the same value and the last one rejects everything, so a
// validator has to explore 2^depth paths.
func fanOutDefinitions(depth int) string {
	definitions := make([]string, 0, depth+1)
	for level := 0; level < depth; level++ {
		definitions = append(definitions, fmt.Sprintf(`"a%d":{"anyOf":[{"$ref":"#/$defs/a%d"},{"$ref":"#/$defs/a%d"}]}`, level, level+1, level+1))
	}
	definitions = append(definitions, fmt.Sprintf(`"a%d":false`, depth))
	return strings.Join(definitions, ",")
}

func nestedConfiguration(depth int) map[string]any {
	value := map[string]any{}
	for level := 0; level < depth; level++ {
		value = map[string]any{"child": value}
	}
	return value
}

func TestSchemaWithoutPatternsCannotMultiplyEvaluationOfOneValue(t *testing.T) {
	t.Parallel()
	// 2.7 KB of schema and no pattern keyword: 2^40 evaluations of one value.
	raw := []byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","$ref":"#/$defs/a0","$defs":{` + fanOutDefinitions(40) + `}}`)
	started := time.Now()
	if _, err := compileConfigurationSchema(raw); !errors.Is(err, errSchemaEvaluationBudget) {
		t.Fatalf("compileConfigurationSchema(2^40 fan-out) error = %v, want the evaluation budget error", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("rejecting the schema took %v", elapsed)
	}

	// The same fan-out below the budget still installs and validates.
	validator, err := compileConfigurationSchema([]byte(`{"$ref":"#/$defs/a0","$defs":{` + fanOutDefinitions(8) + `}}`))
	if err != nil {
		t.Fatalf("compileConfigurationSchema(2^8 fan-out) error = %v", err)
	}
	if err := validator.Validate(map[string]any{}); err == nil || errors.Is(err, errSchemaEvaluationBudget) {
		t.Fatalf("Validate(2^8 fan-out) error = %v, want an ordinary schema violation", err)
	}
}

func TestSchemaEvaluationBudgetFollowsConfigurationDepth(t *testing.T) {
	t.Parallel()
	// Both allOf branches descend into the same property, so the work doubles
	// with every level of the configuration, not of the schema.
	validator, err := compileConfigurationSchema([]byte(`{
		"$ref":"#/$defs/node",
		"$defs":{"node":{"type":"object","allOf":[
			{"properties":{"child":{"$ref":"#/$defs/node"}}},
			{"properties":{"child":{"$ref":"#/$defs/node"}}}
		]}}
	}`))
	if err != nil {
		t.Fatalf("compileConfigurationSchema(recursive) error = %v", err)
	}
	if err := validator.Validate(nestedConfiguration(8)); err != nil {
		t.Fatalf("Validate(depth 8) error = %v", err)
	}
	started := time.Now()
	if err := validator.Validate(nestedConfiguration(40)); !errors.Is(err, errSchemaEvaluationBudget) {
		t.Fatalf("Validate(depth 40) error = %v, want the evaluation budget error", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("refusing the configuration took %v", elapsed)
	}
}

func TestSchemaEvaluationBudgetCountsDynamicAnchorsNoReferenceReaches(t *testing.T) {
	t.Parallel()
	// $dynamicRef in the nested resource resolves to the outermost resource's
	// anchor, a definition that no static reference reaches.
	validator, err := compileConfigurationSchema([]byte(`{
		"$id":"https://schemas.invalid/outer",
		"type":"object",
		"properties":{"tree":{"$ref":"#/$defs/tree"}},
		"$defs":{
			"constraint":{"$dynamicAnchor":"node","$ref":"#/$defs/a0"},
			"tree":{"$id":"tree","$dynamicAnchor":"node","type":"object","properties":{"child":{"$dynamicRef":"#node"}}},
			` + fanOutDefinitions(40) + `
		}
	}`))
	if err != nil {
		t.Fatalf("compileConfigurationSchema(unvisited dynamic anchor) error = %v", err)
	}
	if err := validator.Validate(map[string]any{"tree": map[string]any{}}); err != nil {
		t.Fatalf("Validate(no dynamic reference used) error = %v", err)
	}
	if err := validator.Validate(map[string]any{"tree": map[string]any{"child": map[string]any{}}}); !errors.Is(err, errSchemaEvaluationBudget) {
		t.Fatalf("Validate(dynamic reference used) error = %v, want the evaluation budget error", err)
	}
}

func TestSchemaEvaluationBudgetAdmitsLargeOrdinaryConfigurations(t *testing.T) {
	t.Parallel()
	validator, err := compileConfigurationSchema([]byte(`{
		"type":"object",
		"properties":{
			"values":{"type":"array","items":{"anyOf":[{"type":"integer","minimum":0},{"type":"string","enum":["auto","none"]}]}},
			"tree":{"$ref":"#/$defs/tree"}
		},
		"additionalProperties":false,
		"$defs":{"tree":{"type":"object","properties":{"name":{"type":"string"},"children":{"type":"array","items":{"$ref":"#/$defs/tree"}}},"additionalProperties":false}}
	}`))
	if err != nil {
		t.Fatalf("compileConfigurationSchema(ordinary) error = %v", err)
	}
	values := make([]any, 9000)
	for index := range values {
		values[index] = int64(index)
	}
	tree := map[string]any{"name": "leaf"}
	for level := 0; level < 30; level++ {
		tree = map[string]any{"name": "branch", "children": []any{tree, map[string]any{"name": "leaf"}}}
	}
	if err := validator.Validate(map[string]any{"values": values, "tree": tree}); err != nil {
		t.Fatalf("Validate(9000 values and a 60-level tree) error = %v", err)
	}
}

func TestSchemaReferenceCycleOnOneValueIsRejectedAtInstall(t *testing.T) {
	t.Parallel()
	// The second branch applies the same schema to the same value again. The
	// validator stops each such path separately, so the paths are unbounded.
	raw := []byte(`{"$ref":"#/$defs/a","$defs":{"a":{"anyOf":[{"type":"string"},{"$ref":"#/$defs/a"}]}}}`)
	if _, err := compileConfigurationSchema(raw); !errors.Is(err, errSchemaEvaluationBudget) {
		t.Fatalf("compileConfigurationSchema(self reference on one value) error = %v, want the evaluation budget error", err)
	}
}

func TestSchemaEvaluationBudgetAdmitsDeepFreeFormJSON(t *testing.T) {
	t.Parallel()
	// The usual "any JSON value" definition: its array and object branches
	// both recurse, but a value is only one of the two, so the work is linear
	// in the depth of the configuration.
	validator, err := compileConfigurationSchema([]byte(`{
		"type":"object",
		"additionalProperties":{"$ref":"#/$defs/json"},
		"$defs":{"json":{"anyOf":[
			{"type":"null"},{"type":"boolean"},{"type":"number"},{"type":"string"},
			{"type":"array","items":{"$ref":"#/$defs/json"}},
			{"type":"object","additionalProperties":{"$ref":"#/$defs/json"}}
		]}}
	}`))
	if err != nil {
		t.Fatalf("compileConfigurationSchema(free-form JSON) error = %v", err)
	}
	var deep any = "leaf"
	for level := 0; level < 30; level++ {
		deep = map[string]any{"array": []any{deep, int64(level)}}
	}
	wide := map[string]any{}
	for index := 0; index < 500; index++ {
		wide[fmt.Sprintf("entry%d", index)] = nestedConfiguration(12)
	}
	if err := validator.Validate(map[string]any{"deep": nestedConfiguration(60), "tree": deep}); err != nil {
		t.Fatalf("Validate(deep free-form JSON) error = %v", err)
	}
	if err := validator.Validate(wide); err != nil {
		t.Fatalf("Validate(wide free-form JSON) error = %v", err)
	}
}
