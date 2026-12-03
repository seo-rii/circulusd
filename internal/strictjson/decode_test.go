package strictjson_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hancomac/circulusd/internal/strictjson"
)

func TestDecodeValidatesNestedSchemaAndKeepsMapKeys(t *testing.T) {
	type entry struct {
		Name string `json:"name,omitempty"`
	}
	type document struct {
		Entries []*entry          `json:"entries"`
		Labels  map[string]*entry `json:"labels"`
		Exact   string
		Ignored string `json:"-"`
	}
	for name, input := range map[string]string{
		"slice field":    `{"entries":[{"Name":"x"}]}`,
		"map value":      `{"labels":{"free-key":{"NAME":"x"}}}`,
		"duplicate":      `{"entries":[],"entries":[]}`,
		"escaped repeat": `{"entries":[],"entr\u0069es":[]}`,
		"ignored":        `{"Ignored":"x"}`,
		"untagged alias": `{"exact":"x"}`,
		"wrong shape":    `{"entries":{}}`,
		"trailing":       `{} {}`,
		"malformed":      `{"entries":[}`,
	} {
		t.Run(name, func(t *testing.T) {
			var target document
			if err := strictjson.Decode([]byte(input), &target); err == nil {
				t.Fatal("accepted invalid document")
			}
		})
	}
	var target document
	if err := strictjson.Decode([]byte(`{"entr\u0069es":[null,{"name":"x"}],"labels":{"a":{"name":"lower"},"A":{"name":"upper"}},"Exact":"ok"}`), &target); err != nil {
		t.Fatal(err)
	}
	if len(target.Entries) != 2 || target.Entries[0] != nil || target.Entries[1].Name != "x" ||
		target.Labels["a"].Name != "lower" || target.Labels["A"].Name != "upper" || target.Exact != "ok" {
		t.Fatalf("decoded fields were changed: %#v", target)
	}
}

func TestDecodeBoundsDepthAndRequiresDestination(t *testing.T) {
	var target any
	if err := strictjson.Decode([]byte(strings.Repeat("[", 65)+"0"+strings.Repeat("]", 65)), &target); err == nil {
		t.Fatal("accepted excess depth")
	}
	for _, destination := range []any{nil, (*string)(nil), "not a pointer"} {
		if err := strictjson.Decode([]byte(`"value"`), destination); err == nil {
			t.Fatal("accepted invalid destination")
		}
	}
}

func TestDecodeKeepsIntegersBeyondFloat64Precision(t *testing.T) {
	var loose any
	if err := strictjson.Decode([]byte(`{"n":9007199254740993,"list":[18446744073709551615,-9007199254740993,1.5]}`), &loose); err != nil {
		t.Fatal(err)
	}
	document, ok := loose.(map[string]any)
	if !ok {
		t.Fatalf("decoded %T", loose)
	}
	list, _ := document["list"].([]any)
	if number, ok := document["n"].(json.Number); !ok || number.String() != "9007199254740993" || len(list) != 3 ||
		list[0] != json.Number("18446744073709551615") || list[1] != json.Number("-9007199254740993") || list[2] != json.Number("1.5") {
		t.Fatalf("numbers were not preserved: %#v", loose)
	}
	// Typed destinations are unaffected.
	var typed struct {
		N uint64  `json:"n"`
		F float64 `json:"f"`
	}
	if err := strictjson.Decode([]byte(`{"n":18446744073709551615,"f":1.5}`), &typed); err != nil || typed.N != 18446744073709551615 || typed.F != 1.5 {
		t.Fatalf("typed numbers = %+v, %v", typed, err)
	}
}

func TestDecodeRejectsTextThatWouldBeReplaced(t *testing.T) {
	type document struct {
		Value  string            `json:"value"`
		Labels map[string]string `json:"labels"`
	}
	for name, input := range map[string]string{
		"invalid UTF-8 value":           "{\"value\":\"a\xffb\"}",
		"invalid UTF-8 key":             "{\"labels\":{\"a\xff\":\"x\"}}",
		"truncated UTF-8":               "{\"value\":\"\xe2\x82\"}",
		"lone high surrogate":           `{"value":"\ud800"}`,
		"lone low surrogate":            `{"value":"\udc00"}`,
		"high surrogate then text":      `{"value":"\ud83dx"}`,
		"high surrogate then escape":    `{"value":"\ud83d\n"}`,
		"high surrogate then high":      `{"value":"\ud83d\ud83d"}`,
		"reversed pair":                 `{"value":"\ude00\ud83d"}`,
		"lone surrogate in key":         `{"labels":{"\udfff":"x"}}`,
		"lone surrogate after a quote":  `{"value":"\"\ud800"}`,
		"lone surrogate, upper-case":    `{"value":"\uD800"}`,
		"lone surrogate after a slash":  `{"value":"\\\\\ud800"}`,
		"high surrogate at end of text": `{"value":"\ud83d"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var target document
			if err := strictjson.Decode([]byte(input), &target); err == nil {
				t.Fatalf("accepted %q as %+q", input, target)
			}
		})
	}
	var target document
	input := `{"value":"😀 \\ud800 \\\\ \" � é","labels":{"😀":"\\u"}}`
	if err := strictjson.Decode([]byte(input), &target); err != nil {
		t.Fatal(err)
	}
	if target.Value != "\U0001F600 \\ud800 \\\\ \" � é" || target.Labels["\U0001F600"] != `\u` {
		t.Fatalf("decoded %+q", target)
	}
}

func TestDecodeDepthLimitCountsNestedContainers(t *testing.T) {
	nested := func(open, close string, levels int, innermost string) []byte {
		return []byte(strings.Repeat(open, levels) + innermost + strings.Repeat(close, levels))
	}
	var target any
	for name, input := range map[string][]byte{
		"64 arrays":            nested("[", "]", 64, ""),
		"64 arrays and scalar": nested("[", "]", 64, "0"),
		"64 objects":           nested(`{"k":`, "}", 63, "{}"),
	} {
		if err := strictjson.Decode(input, &target); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, input := range map[string][]byte{
		"65 arrays":            nested("[", "]", 65, ""),
		"65 arrays and scalar": nested("[", "]", 65, "0"),
		"65 objects":           nested(`{"k":`, "}", 64, "{}"),
		"64 arrays, 1 object":  nested("[", "]", 64, "{}"),
	} {
		if err := strictjson.Decode(input, &target); err == nil || !strings.Contains(err.Error(), "maximum depth 64") {
			t.Errorf("%s: %v, want the depth limit", name, err)
		}
	}
}
