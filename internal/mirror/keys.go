package mirror

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
)

func layoutPrefixPath(prefix string) string {
	if prefix == "" {
		return ""
	}
	return prefix + "/"
}

func orgObjectRoot(layout format.KeyLayout, orgSHA string) string {
	return layoutPrefixPath(layout.Prefix) + "v1/orgs/" + orgSHA + "/"
}

// segmentDateFromDataKey extracts the date partition from a validated
// manifest's data object key.
func segmentDateFromDataKey(m format.Manifest, layout format.KeyLayout) (string, error) {
	if err := m.Validate(layout.Prefix); err != nil {
		return "", err
	}
	base := layoutPrefixPath(layout.Prefix) + "v1/orgs/" + m.OrgSHA256 + "/segments/date="
	if !strings.HasPrefix(m.ObjectKey, base) {
		return "", &mirrorError{phase: "manifest key", detail: "data object key layout mismatch"}
	}
	rest := strings.TrimPrefix(m.ObjectKey, base)
	if len(rest) < len(format.DateLayout)+1 || rest[len(format.DateLayout)] != '/' {
		return "", &mirrorError{phase: "manifest key", detail: "data object date partition invalid"}
	}
	return rest[:len(format.DateLayout)], nil
}

// manifestObjectKeys derives the exact manifest and anchor storage keys for a
// validated manifest.
func manifestObjectKeys(m format.Manifest, layout format.KeyLayout) (string, string, error) {
	date, err := segmentDateFromDataKey(m, layout)
	if err != nil {
		return "", "", err
	}
	manifestKey, err := layout.ManifestKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, date)
	if err != nil {
		return "", "", err
	}
	anchorKey, err := layout.AnchorKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, date)
	if err != nil {
		return "", "", err
	}
	return manifestKey, anchorKey, nil
}

// anchorObjectKey derives the exact anchor storage key for a validated anchor
// from its manifest_key layout.
func anchorObjectKey(a format.Anchor, layout format.KeyLayout) (string, error) {
	if err := a.Validate(layout.Prefix); err != nil {
		return "", err
	}
	orgSHA, err := format.OrgSHA256(a.Org)
	if err != nil {
		return "", err
	}
	base := layoutPrefixPath(layout.Prefix) + "v1/orgs/" + orgSHA + "/manifests/date="
	if !strings.HasPrefix(a.ManifestKey, base) {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key layout mismatch"}
	}
	rest := strings.TrimPrefix(a.ManifestKey, base)
	// date(10) "/" "seg-" firstSeq(20) "-" lastSeq(20) "-" segmentID(32) ".json"
	const wantLen = len(format.DateLayout) + 1 + 4 + 20 + 1 + 20 + 1 + format.SegmentIDHexLen + len(".json")
	if len(rest) != wantLen {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key filename invalid"}
	}
	date := rest[:len(format.DateLayout)]
	if rest[len(format.DateLayout)] != '/' || rest[len(format.DateLayout)+1:len(format.DateLayout)+5] != "seg-" {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key filename invalid"}
	}
	pos := len(format.DateLayout) + 1 + 4
	firstSeq, err := strconv.ParseInt(rest[pos:pos+20], 10, 64)
	if err != nil || firstSeq < 1 {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key sequence invalid"}
	}
	if rest[pos+20] != '-' {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key filename invalid"}
	}
	lastSeqText := rest[pos+21 : pos+41]
	if lastSeqText != fmt.Sprintf("%020d", a.Seq) || rest[pos+41] != '-' {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key sequence invalid"}
	}
	segmentID := rest[pos+42 : pos+42+format.SegmentIDHexLen]
	if rest[pos+42+format.SegmentIDHexLen:] != ".json" {
		return "", &mirrorError{phase: "anchor key", detail: "manifest key filename invalid"}
	}
	return layout.AnchorKey(a.Org, firstSeq, a.Seq, segmentID, date)
}
