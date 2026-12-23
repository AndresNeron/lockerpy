package clipboard

import "testing"

func TestExtractLastValue(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{`{"a":1,"z":"last\n"}`, "last", false},                                                         // one trailing newline dropped
		{`{"z":"x","a":"first-alpha-key-but-last-in-file"}`, "first-alpha-key-but-last-in-file", false}, // document order, not sorted
		{`["a","b","c"]`, "c", false},
		{`{"a":{"b":[1,2]}}`, "{\n  \"b\": [\n    1,\n    2\n  ]\n}", false},
		{`{"a":42}`, "42", false},
		{"\xef\xbb\xbf{\"a\":\"bom\"}", "bom", false},
		{`{}`, "", true},
		{`[]`, "", true},
		{`"str"`, "", true},
		{`{"a":1} trailing`, "", true},
		{`not json`, "", true},
		{"{\"a\":\"\xff\"}", "", true},
	}
	for _, c := range cases {
		got, err := ExtractLastValue([]byte(c.in))
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%q -> %q, %v (want %q, err=%v)", c.in, got, err, c.want, c.wantErr)
		}
	}
}
