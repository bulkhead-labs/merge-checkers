package prready

import (
	"reflect"
	"testing"
)

func TestParseMergeTreeConflictsZ(t *testing.T) {
	out := "treeoid\x00src/ünï.txt\x00src/q\"uote.txt\x00\x001\x00src/ünï.txt\x00CONFLICT (content)\x00"
	got := parseMergeTreeConflicts(out)
	want := []string{"src/ünï.txt", `src/q"uote.txt`}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseMergeTreeConflicts = %q, want %q", got, want)
	}
}

func TestParseStatusPorcelainZ(t *testing.T) {
	out := " M tracked.txt\x00R  new ü.txt\x00old ü.txt\x00?? untr \"quoted\".txt\x00"
	got := parseStatusPorcelainZ(out)
	want := []string{
		" M tracked.txt",
		"R  old ü.txt -> new ü.txt",
		`?? untr "quoted".txt`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseStatusPorcelainZ = %q, want %q", got, want)
	}
}
