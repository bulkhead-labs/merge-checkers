package format

import (
	"errors"
	"strings"
	"testing"
)

// S-114-1/S-114-7: exported strict KeyLayout.ParseKey parser for verify.
func TestS_114_ParseKeyStrict(t *testing.T) {
	const (
		org     = "acme"
		segID   = "0123456789abcdef0123456789abcdef"
		orgHash = "822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757"
	)
	layout := KeyLayout{Prefix: "mirror/prod"}
	for _, tc := range []struct {
		name string
		key  string
		kind string
		ext  string
	}{
		{"segments", "mirror/prod/v1/orgs/" + orgHash + "/segments/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".parquet", "segments", "parquet"},
		{"manifests", "mirror/prod/v1/orgs/" + orgHash + "/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".json", "manifests", "json"},
		{"anchors", "mirror/prod/v1/orgs/" + orgHash + "/anchors/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".json", "anchors", "json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := layout.ParseKey(tc.key)
			if err != nil {
				t.Fatalf("ParseKey: %v", err)
			}
			if p.Key != tc.key || p.OrgSHA256 != orgHash || p.Kind != tc.kind || p.Extension != tc.ext ||
				p.Date != "2026-12-19" || p.FirstSeq != 1 || p.LastSeq != 2 || p.SegmentID != segID {
				t.Errorf("ParseKey = %+v", p)
			}
		})
	}
	rootLayout := KeyLayout{}
	rootKey, err := rootLayout.DataKey(org, 1, 1, segID, "2026-12-19")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := rootLayout.ParseKey(rootKey); err != nil || p.Kind != "segments" || p.FirstSeq != 1 {
		t.Fatalf("root ParseKey = %+v, %v", p, err)
	}

	base := "mirror/prod/v1/orgs/" + orgHash + "/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".json"
	bad := []struct {
		name string
		key  string
	}{
		{"outside prefix", "other/v1/orgs/" + orgHash + "/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".json"},
		{"no prefix", "v1/orgs/" + orgHash + "/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-" + segID + ".json"},
		{"wrong kind extension", strings.Replace(base, ".json", ".parquet", 1)},
		{"unknown kind", strings.Replace(base, "/manifests/", "/others/", 1)},
		{"short sequence", strings.Replace(base, "seg-00000000000000000001", "seg-1", 1)},
		{"uppercase segment id", strings.Replace(base, segID, strings.ToUpper(segID), 1)},
		{"uppercase org hash", strings.Replace(base, orgHash, strings.ToUpper(orgHash), 1)},
		{"invalid date", strings.Replace(base, "date=2026-12-19", "date=2026-02-30", 1)},
		{"traversal", "mirror/prod/v1/orgs/" + orgHash + "/manifests/date=../seg-00000000000000000001-00000000000000000002-" + segID + ".json"},
		{"last before first", strings.Replace(base, "seg-00000000000000000001-00000000000000000002", "seg-00000000000000000003-00000000000000000002", 1)},
		{"missing segment id", strings.Replace(base, "-"+segID, "", 1)},
		{"extra suffix", base + ".extra"},
		{"empty", ""},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := layout.ParseKey(tc.key); err == nil {
				t.Fatalf("ParseKey accepted invalid key")
			} else if !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("error = %v, want ErrInvalidArgument", err)
			}
		})
	}
	if _, err := (KeyLayout{Prefix: "/bad"}).ParseKey(base); err == nil || !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("invalid layout prefix error = %v", err)
	}
}
