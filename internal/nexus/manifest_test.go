package nexus

import (
	"fmt"
	"strings"
	"testing"
)

func TestManifestPolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []Entry
		ok      bool
	}{
		{"empty", nil, true}, {"flat", []Entry{{"notes.txt", false}}, true},
		{"unordered parents", []Entry{{"a/b/c", false}, {"a/b", true}, {"a", true}}, true},
		{"empty directory", []Entry{{"a", true}}, true},
		{"absolute", []Entry{{"/a", false}}, false}, {"drive", []Entry{{"C:/a", false}}, false},
		{"backslash", []Entry{{`a\b`, false}}, false}, {"parent", []Entry{{"../a", false}}, false},
		{"dot", []Entry{{".", false}}, false}, {"double slash", []Entry{{"a//b", false}}, false},
		{"trailing slash", []Entry{{"a/", true}}, false}, {"trailing dot", []Entry{{"a.", false}}, false},
		{"trailing space", []Entry{{"a ", false}}, false}, {"device", []Entry{{"NUL.txt", false}}, false},
		{"device space", []Entry{{"con .txt", false}}, false}, {"port", []Entry{{"COM1", false}}, false},
		{"stream", []Entry{{"a:b", false}}, false}, {"control", []Entry{{"a\x00b", false}}, false},
		{"unicode deferred", []Entry{{"é.txt", false}}, false}, {"long component", []Entry{{strings.Repeat("a", 256), false}}, false},
		{"too deep", []Entry{{strings.Repeat("a/", 32) + "a", false}}, false},
		{"duplicate", []Entry{{"a", false}, {"a", false}}, false}, {"case collision", []Entry{{"a", false}, {"A", false}}, false},
		{"missing parent", []Entry{{"a/b", false}}, false}, {"file parent", []Entry{{"a", false}, {"a/b", false}}, false},
		{"parent case mismatch", []Entry{{"A", true}, {"a/b", false}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if (ValidateManifest(tc.entries) == nil) != tc.ok {
				t.Fatal("unexpected result")
			}
		})
	}
}
func TestManifestScale(t *testing.T) {
	entries := make([]Entry, MaxEntries)
	for i := range entries {
		entries[i] = Entry{Path: fmt.Sprintf("fixture-%06d", i)}
	}
	if err := ValidateManifest(entries); err != nil {
		t.Fatal(err)
	}
	if ValidateManifest(append(entries, Entry{Path: "overflow"})) == nil {
		t.Fatal("count limit not enforced")
	}
	for i := range entries {
		entries[i].Path = fmt.Sprintf("%06d-%s", i, strings.Repeat("x", 180))
	}
	if ValidateManifest(entries) == nil {
		t.Fatal("metadata limit not enforced")
	}
}
