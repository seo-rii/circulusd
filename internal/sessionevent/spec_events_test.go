package sessionevent_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	specEventNamesBegin = "<!-- spec:event-names:begin -->"
	specEventNamesEnd   = "<!-- spec:event-names:end -->"
)

// TestSpecEventNamesMatchEventTypes keeps the SPEC.md section 36.6 event list
// and the EventType constants in step: every name in the marked block is a
// declared EventType, and every declared EventType is listed.
func TestSpecEventNamesMatchEventTypes(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("..", "..", "SPEC.md"))
	if err != nil {
		t.Fatalf("read SPEC.md: %v", err)
	}
	text := string(document)
	if strings.Count(text, specEventNamesBegin) != 1 || strings.Count(text, specEventNamesEnd) != 1 {
		t.Fatal("SPEC.md must contain exactly one marked event name list")
	}
	block := text[strings.Index(text, specEventNamesBegin)+len(specEventNamesBegin) : strings.Index(text, specEventNamesEnd)]
	var listed []string
	for _, line := range strings.Split(block, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "```") {
			continue
		}
		if len(fields) != 2 || (fields[1] != "durable" && fields[1] != "ephemeral") {
			t.Fatalf("SPEC.md event list line %q is not \"<name> durable|ephemeral\"", line)
		}
		listed = append(listed, fields[0])
	}

	parsed, err := parser.ParseFile(token.NewFileSet(), "types.go", nil, 0)
	if err != nil {
		t.Fatalf("parse types.go: %v", err)
	}
	var declared []string
	for _, declaration := range parsed.Decls {
		general, ok := declaration.(*ast.GenDecl)
		if !ok || general.Tok != token.CONST {
			continue
		}
		for _, spec := range general.Specs {
			value := spec.(*ast.ValueSpec)
			if identifier, ok := value.Type.(*ast.Ident); !ok || identifier.Name != "EventType" {
				continue
			}
			for _, expression := range value.Values {
				literal, ok := expression.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Fatalf("EventType constant %v is not a string literal", value.Names)
				}
				name, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatalf("EventType constant %v: %v", value.Names, err)
				}
				declared = append(declared, name)
			}
		}
	}
	if len(declared) == 0 {
		t.Fatal("no EventType constants found in types.go")
	}
	slices.Sort(listed)
	slices.Sort(declared)
	if !slices.Equal(listed, declared) {
		t.Fatalf("SPEC.md lists events %v, EventType declares %v", listed, declared)
	}
}
