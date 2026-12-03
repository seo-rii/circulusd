package extensionregistry

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	// schemaEvaluationBudget bounds one validation in weighted subschema
	// evaluations. It is deterministic, unlike the wall-clock regex budget.
	schemaEvaluationBudget = uint64(1_000_000)
	// maximumConfigurationDepth is the nesting limit of normalizeExtensionJSON.
	maximumConfigurationDepth = 64
	schemaCostSaturated       = uint64(1) << 62
)

var errSchemaEvaluationBudget = errors.New("configuration schema evaluation exceeds its budget")

// schemaEvaluationProfile holds, for each nesting depth, an upper bound on the
// weighted subschema evaluations that one configuration value at that depth
// can receive. The validator applies every branch of an applicator to the
// same value, so nested applicators and references multiply; summing the
// profile over the values of a configuration bounds the whole validation
// before it runs.
type schemaEvaluationProfile [maximumConfigurationDepth + 1]uint64

// schemaValueKind is the kind of the value a schema is applied to. Object
// keywords reach children only of an object and array keywords only of an
// array, so applicators on one value are summed per kind: an anyOf whose
// object branch and array branch both recurse costs one branch per level, not
// two.
type schemaValueKind uint8

const (
	schemaValueSelf schemaValueKind = iota // depth zero: the value itself
	schemaValueObject
	schemaValueArray
)

type schemaCostKey struct {
	schema *jsonschema.Schema
	depth  int
	kind   schemaValueKind
}

type schemaCostAnalysis struct {
	memo    map[schemaCostKey]uint64
	active  map[schemaCostKey]bool
	dynamic map[string][]*jsonschema.Schema
}

func newSchemaEvaluationProfile(root *jsonschema.Schema, dynamicAnchors map[string][]*jsonschema.Schema) schemaEvaluationProfile {
	analysis := &schemaCostAnalysis{
		memo: make(map[schemaCostKey]uint64), active: make(map[schemaCostKey]bool), dynamic: dynamicAnchors,
	}
	var profile schemaEvaluationProfile
	for depth := range profile {
		profile[depth] = analysis.cost(root, depth)
	}
	return profile
}

// exceededBy reports whether validating value could exceed the budget.
func (profile *schemaEvaluationProfile) exceededBy(value any) bool {
	var counts [maximumConfigurationDepth + 1]uint64
	var count func(any, int)
	count = func(value any, depth int) {
		if depth > maximumConfigurationDepth {
			depth = maximumConfigurationDepth
		}
		counts[depth]++
		switch current := value.(type) {
		case map[string]any:
			for _, item := range current {
				count(item, depth+1)
			}
		case []any:
			for _, item := range current {
				count(item, depth+1)
			}
		}
	}
	count(value, 0)
	total := uint64(0)
	for depth, values := range counts {
		if values == 0 || profile[depth] == 0 {
			continue
		}
		if profile[depth] > schemaEvaluationBudget/values {
			return true
		}
		total = addSchemaCost(total, profile[depth]*values)
	}
	return total > schemaEvaluationBudget
}

// cost bounds the evaluations that reach one value depth levels below a value
// that schema is applied to.
func (analysis *schemaCostAnalysis) cost(schema *jsonschema.Schema, depth int) uint64 {
	if depth == 0 {
		return analysis.kindCost(schema, 0, schemaValueSelf)
	}
	return max(analysis.kindCost(schema, depth, schemaValueObject), analysis.kindCost(schema, depth, schemaValueArray))
}

// kindCost is cost when the value schema is applied to has the given kind.
func (analysis *schemaCostAnalysis) kindCost(schema *jsonschema.Schema, depth int, kind schemaValueKind) uint64 {
	if schema == nil {
		return 0
	}
	if schema.Bool != nil {
		if depth == 0 {
			return 1
		}
		return 0
	}
	key := schemaCostKey{schema: schema, depth: depth, kind: kind}
	if known, found := analysis.memo[key]; found {
		return known
	}
	if analysis.active[key] {
		// Applicators that lead back to this schema on the same value never
		// finish on their own; the validator only stops them one path at a time.
		return schemaCostSaturated
	}
	analysis.active[key] = true
	total := uint64(0)
	if depth == 0 {
		total = 1
		if schema.Enum != nil {
			total += uint64(len(schema.Enum.Values) / 64)
		}
	} else {
		total = analysis.childCost(schema, depth-1, kind)
	}
	// Keywords applied to the same value.
	for _, child := range []*jsonschema.Schema{
		schema.Ref, schema.RecursiveRef, schema.Not, schema.If, schema.Then, schema.Else, schema.ContentSchema,
	} {
		total = addSchemaCost(total, analysis.kindCost(child, depth, kind))
	}
	for _, children := range [][]*jsonschema.Schema{schema.AllOf, schema.AnyOf, schema.OneOf} {
		for _, child := range children {
			total = addSchemaCost(total, analysis.kindCost(child, depth, kind))
		}
	}
	for _, child := range schema.DependentSchemas {
		total = addSchemaCost(total, analysis.kindCost(child, depth, kind))
	}
	for _, dependency := range schema.Dependencies {
		if child, isSchema := dependency.(*jsonschema.Schema); isSchema {
			total = addSchemaCost(total, analysis.kindCost(child, depth, kind))
		}
	}
	if reference := schema.DynamicRef; reference != nil {
		// The target is chosen while validating: any schema that declares the
		// anchor, reachable from the root or not, can be the one evaluated.
		target := analysis.kindCost(reference.Ref, depth, kind)
		if reference.Anchor != "" {
			for _, candidate := range analysis.dynamic[reference.Anchor] {
				target = max(target, analysis.kindCost(candidate, depth, kind))
			}
		}
		total = addSchemaCost(total, target)
	}
	delete(analysis.active, key)
	analysis.memo[key] = total
	return total
}

// childCost bounds the evaluations that schema's own keywords send to one
// child of the value, of the given kind: a property value of an object or an
// item of an array.
func (analysis *schemaCostAnalysis) childCost(schema *jsonschema.Schema, depth int, kind schemaValueKind) uint64 {
	if kind == schemaValueObject {
		return analysis.propertyCost(schema, depth)
	}
	return analysis.itemCost(schema, depth)
}

func (analysis *schemaCostAnalysis) propertyCost(schema *jsonschema.Schema, depth int) uint64 {
	// One property name selects at most one entry of properties.
	property := uint64(0)
	for _, child := range schema.Properties {
		property = max(property, analysis.cost(child, depth))
	}
	object := property
	for _, child := range schema.PatternProperties {
		object = addSchemaCost(object, analysis.cost(child, depth))
	}
	if child, isSchema := schema.AdditionalProperties.(*jsonschema.Schema); isSchema {
		object = addSchemaCost(object, analysis.cost(child, depth))
	}
	object = addSchemaCost(object, analysis.cost(schema.UnevaluatedProperties, depth))
	return addSchemaCost(object, analysis.cost(schema.PropertyNames, depth))
}

func (analysis *schemaCostAnalysis) itemCost(schema *jsonschema.Schema, depth int) uint64 {
	// One index selects at most one of the positional schemas.
	item := analysis.cost(schema.Items2020, depth)
	for _, child := range schema.PrefixItems {
		item = max(item, analysis.cost(child, depth))
	}
	switch items := schema.Items.(type) {
	case *jsonschema.Schema:
		item = max(item, analysis.cost(items, depth))
	case []*jsonschema.Schema:
		for _, child := range items {
			item = max(item, analysis.cost(child, depth))
		}
	}
	if child, isSchema := schema.AdditionalItems.(*jsonschema.Schema); isSchema {
		item = max(item, analysis.cost(child, depth))
	}
	array := addSchemaCost(item, analysis.cost(schema.Contains, depth))
	return addSchemaCost(array, analysis.cost(schema.UnevaluatedItems, depth))
}

func addSchemaCost(left uint64, right uint64) uint64 {
	if left >= schemaCostSaturated || right >= schemaCostSaturated || left+right >= schemaCostSaturated {
		return schemaCostSaturated
	}
	return left + right
}

// dynamicAnchorLocations returns the JSON Pointer fragment of every object in
// document that declares $dynamicAnchor, grouped by anchor name.
func dynamicAnchorLocations(document any) map[string][]string {
	locations := make(map[string][]string)
	var visit func(any, string)
	visit = func(value any, pointer string) {
		switch current := value.(type) {
		case map[string]any:
			if anchor, isText := current["$dynamicAnchor"].(string); isText {
				locations[anchor] = append(locations[anchor], pointer)
			}
			for name, item := range current {
				token := strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
				visit(item, pointer+"/"+url.PathEscape(token))
			}
		case []any:
			for index, item := range current {
				visit(item, pointer+"/"+strconv.Itoa(index))
			}
		}
	}
	visit(document, "")
	return locations
}
