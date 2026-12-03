package stateappclient

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// These tables are kept identical to TypeScript by hand. The tests read the
// TypeScript sources so that a change on either side fails here instead of
// surfacing as ErrInvalidResponse or a rejected request at run time.

func readStateAppSource(t *testing.T, path string) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "..", "workers", "state-app", "src", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return string(source)
}

// typeScriptObjectEntries returns the "key: value" lines of the object literal
// that starts at opening, in source order, up to the line that closes it.
func typeScriptObjectEntries(t *testing.T, source, opening string) [][2]string {
	t.Helper()
	start := strings.Index(source, opening)
	if start < 0 || strings.Count(source, opening) != 1 {
		t.Fatalf("TypeScript source has no single %q", opening)
	}
	entry := regexp.MustCompile(`^\s*("[^"]+"|[A-Za-z_][A-Za-z0-9_]*): (.+),$`)
	var entries [][2]string
	for _, line := range strings.Split(source[start+len(opening):], "\n")[1:] {
		if strings.HasPrefix(strings.TrimSpace(line), "}") {
			return entries
		}
		match := entry.FindStringSubmatch(line)
		if match == nil {
			t.Fatalf("unrecognised line in %q: %q", opening, line)
		}
		entries = append(entries, [2]string{strings.Trim(match[1], `"`), match[2]})
	}
	t.Fatalf("%q is not closed", opening)
	return nil
}

// typeScriptStringArray parses a literal such as ["a", ...base, "b"], expanding
// spreads from named.
func typeScriptStringArray(t *testing.T, literal string, named map[string][]string) []string {
	t.Helper()
	literal = strings.TrimSpace(literal)
	if !strings.HasPrefix(literal, "[") || !strings.HasSuffix(literal, "]") {
		t.Fatalf("not an array literal: %q", literal)
	}
	values := []string{}
	for _, element := range strings.Split(strings.Trim(literal, "[]"), ",") {
		element = strings.TrimSpace(element)
		switch {
		case element == "":
		case strings.HasPrefix(element, "..."):
			spread, ok := named[strings.TrimPrefix(element, "...")]
			if !ok {
				t.Fatalf("unknown spread %q", element)
			}
			values = append(values, spread...)
		default:
			var value string
			if err := json.Unmarshal([]byte(element), &value); err != nil {
				t.Fatalf("not a string literal: %q", element)
			}
			values = append(values, value)
		}
	}
	return values
}

func TestSafeHostErrorMessagesMatchTypeScript(t *testing.T) {
	for _, table := range []struct{ path, opening string }{
		{"host/ingress.ts", "const SAFE_HOST_ERROR_MESSAGES = Object.freeze({"},
		{"host/rpc.ts", "const SAFE_ERROR_MESSAGES = Object.freeze({"},
	} {
		messages := map[string]string{}
		for _, entry := range typeScriptObjectEntries(t, readStateAppSource(t, table.path), table.opening) {
			var message string
			if err := json.Unmarshal([]byte(entry[1]), &message); err != nil {
				t.Fatalf("%s %s: message is not a string literal: %s", table.path, entry[0], entry[1])
			}
			messages[entry[0]] = message
		}
		if !reflect.DeepEqual(messages, safeHostErrorMessages) {
			t.Errorf("%s error table differs from safeHostErrorMessages:\n%v\n%v", table.path, messages, safeHostErrorMessages)
		}
	}
}

func TestBrokerBodyFieldsMatchTypeScript(t *testing.T) {
	ingress := map[string][]string{}
	for _, entry := range typeScriptObjectEntries(t, readStateAppSource(t, "host/ingress.ts"), "const BROKER_BODY_FIELDS = Object.freeze({") {
		ingress[entry[0]] = typeScriptStringArray(t, entry[1], nil)
	}
	if !reflect.DeepEqual(ingress, brokerBodyFields) {
		t.Errorf("host/ingress.ts BROKER_BODY_FIELDS differs from brokerBodyFields:\n%v\n%v", ingress, brokerBodyFields)
	}

	// The Session cell validates the same union again after the ingress.
	source := readStateAppSource(t, "session/broker-validation.ts")
	named := map[string][]string{}
	for _, name := range []string{"base", "effectBase"} {
		match := regexp.MustCompile(`(?m)^const ` + name + ` = (\[.*\]);$`).FindStringSubmatch(source)
		if match == nil {
			t.Fatalf("session/broker-validation.ts has no %s", name)
		}
		named[name] = typeScriptStringArray(t, match[1], named)
	}
	// The cell checks each body's member set; its lists are in another order.
	sorted := func(fields []string) []string {
		fields = slices.Clone(fields)
		slices.Sort(fields)
		return fields
	}
	cell, want := map[string][]string{}, map[string][]string{}
	for _, entry := range typeScriptObjectEntries(t, source, "const operationFields: Readonly<Record<string, readonly string[]>> = {") {
		cell[entry[0]] = sorted(typeScriptStringArray(t, entry[1], named))
	}
	for operation, fields := range brokerBodyFields {
		want[operation] = sorted(fields)
	}
	if !reflect.DeepEqual(cell, want) {
		t.Errorf("session/broker-validation.ts operationFields differs from brokerBodyFields:\n%v\n%v", cell, brokerBodyFields)
	}
}
