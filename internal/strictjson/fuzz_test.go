package strictjson_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hancomac/circulusd/internal/strictjson"
)

type fuzzEntry struct {
	Name   string            `json:"name"`
	Count  uint64            `json:"count"`
	Ratio  float64           `json:"ratio"`
	Labels map[string]string `json:"labels"`
	Next   *fuzzEntry        `json:"next"`
}

type fuzzDocument struct {
	Version int64        `json:"version"`
	Enabled bool         `json:"enabled"`
	Entries []*fuzzEntry `json:"entries"`
	Raw     []int16      `json:"raw"`
	Exact   string
	Ignored string `json:"-"`
}

// FuzzDecode checks that Decode never panics and is only stricter than
// encoding/json: a document it accepts is accepted by json.Unmarshal into the
// same schema with the same result. A counterexample is a document whose
// strict reading differs from the ordinary one.
func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"version":1,"enabled":true,"entries":[{"name":"a","count":18446744073709551615,"ratio":1e-3,"labels":{"k":"v"},"next":{"name":"b"}}],"raw":[-32768,32767],"Exact":"x"}`,
		`{"entries":[null,{"next":null}],"raw":null}`,
		`{"version":1,"version":2}`,
		`{"Version":1}`,
		`{"exact":"x"}`,
		`{"Ignored":"x"}`,
		`{"entr\u0069es":[]}`,
		`{"raw":[32768]}`,
		`{"labels":{}}`,
		`{} {}`,
		`[[[[[[[[[[]]]]]]]]]]`,
		`{"entries":[{"next":{"next":{"next":{"name":"\ud83d\ude00"}}}}]}`,
		"{\"entries\":[{\"name\":\"\xff\"}]}",
		`{"version":1.0}`,
		`{"ratio":1e400}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var strict fuzzDocument
		if strictjson.Decode(data, &strict) != nil {
			return
		}
		var standard fuzzDocument
		if err := json.Unmarshal(data, &standard); err != nil {
			t.Fatalf("Decode accepted a document json.Unmarshal rejects (%v): %q", err, data)
		}
		if !reflect.DeepEqual(strict, standard) {
			t.Fatalf("Decode and json.Unmarshal disagree on %q:\n%+v\n%+v", data, strict, standard)
		}
		var loose any
		if err := strictjson.Decode(data, &loose); err != nil {
			t.Fatalf("Decode accepted %q for a schema but not for an interface value: %v", data, err)
		}
	})
}
