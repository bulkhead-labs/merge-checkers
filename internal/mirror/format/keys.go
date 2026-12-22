package format

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// KeyLayout validates and renders the write-once mirror object keys from the
// spec:
//
//	<prefix>v1/orgs/<org_sha256>/segments/date=YYYY-MM-DD/seg-<first:020d>-<last:020d>-<segment_id>.parquet
//	<prefix>v1/orgs/<org_sha256>/manifests/date=YYYY-MM-DD/seg-<first:020d>-<last:020d>-<segment_id>.json
//	<prefix>v1/orgs/<org_sha256>/anchors/date=YYYY-MM-DD/seg-<first:020d>-<last:020d>-<segment_id>.json
//
// Prefix is empty for the bucket root or a slash-separated prefix with no
// leading or trailing slash and no empty components.
type KeyLayout struct {
	Prefix string
}

// Validate checks the prefix rules.
func (l KeyLayout) Validate() error {
	if l.Prefix == "" {
		return nil
	}
	if !utf8.ValidString(l.Prefix) {
		return newErr(ErrInvalidArgument, "key prefix", "prefix", "invalid UTF-8")
	}
	if strings.HasPrefix(l.Prefix, "/") || strings.HasSuffix(l.Prefix, "/") {
		return newErr(ErrInvalidArgument, "key prefix", "prefix", "must not have a leading or trailing slash")
	}
	if strings.Contains(l.Prefix, "//") {
		return newErr(ErrInvalidArgument, "key prefix", "prefix", "must not contain empty path components")
	}
	for _, r := range l.Prefix {
		if unicode.IsControl(r) {
			return newErr(ErrInvalidArgument, "key prefix", "prefix", "contains control character")
		}
	}
	return nil
}

// OrgSHA256 returns sha256(UTF8(org)) as 64 lowercase hex characters.
func OrgSHA256(org string) (string, error) {
	if err := validateOrg(org); err != nil {
		return "", newErr(ErrInvalidArgument, "org_sha256", "org", "invalid org")
	}
	return sha256Hex([]byte(org)), nil
}

func (l KeyLayout) key(org, kind, date string, firstSeq, lastSeq int64, segmentID, ext string) (string, error) {
	if err := l.Validate(); err != nil {
		return "", err
	}
	orgHash, err := OrgSHA256(org)
	if err != nil {
		return "", err
	}
	if err := validateDate(date); err != nil {
		return "", err
	}
	if firstSeq < 1 {
		return "", newErr(ErrInvalidArgument, "key", "first_seq", "must be at least 1")
	}
	if lastSeq < firstSeq {
		return "", newErr(ErrInvalidArgument, "key", "last_seq", "must be at least first_seq")
	}
	if !isLowerHex(segmentID, SegmentIDHexLen) {
		return "", newErr(ErrInvalidArgument, "key", "segment_id", "must be 32 lowercase hex characters")
	}
	base := fmt.Sprintf("v1/orgs/%s/%s/date=%s/seg-%020d-%020d-%s.%s",
		orgHash, kind, date, firstSeq, lastSeq, segmentID, ext)
	if l.Prefix != "" {
		return l.Prefix + "/" + base, nil
	}
	return base, nil
}

// DataKey renders the Parquet data-object key for a segment.
func (l KeyLayout) DataKey(org string, firstSeq, lastSeq int64, segmentID, date string) (string, error) {
	return l.key(org, "segments", date, firstSeq, lastSeq, segmentID, "parquet")
}

// ManifestKey renders the manifest-object key for a segment.
func (l KeyLayout) ManifestKey(org string, firstSeq, lastSeq int64, segmentID, date string) (string, error) {
	return l.key(org, "manifests", date, firstSeq, lastSeq, segmentID, "json")
}

// AnchorKey renders the anchor-object key for a segment.
func (l KeyLayout) AnchorKey(org string, firstSeq, lastSeq int64, segmentID, date string) (string, error) {
	return l.key(org, "anchors", date, firstSeq, lastSeq, segmentID, "json")
}

// ParsedKey is a strictly parsed mirror object key under a KeyLayout. Kind is
// one of "segments", "manifests" or "anchors". ParseKey enforces the exact
// layout, configured prefix, lowercase hex, zero-padded decimal sequences and
// extension for that kind; malformed or out-of-layout keys are rejected.
type ParsedKey struct {
	OrgSHA256 string
	Kind      string
	Date      string
	FirstSeq  int64
	LastSeq   int64
	SegmentID string
	Extension string
	Key       string
}

// ParseKey strictly parses key under the layout's prefix for any of the three
// mirror object kinds. It returns ErrInvalidArgument for any malformed,
// out-of-prefix or non-layout key; the error text never includes key bytes.
func (l KeyLayout) ParseKey(key string) (ParsedKey, error) {
	if err := l.Validate(); err != nil {
		return ParsedKey{}, newErr(ErrInvalidArgument, "parse key", "key", "invalid prefix")
	}
	for _, kind := range []struct {
		dir string
		ext string
	}{
		{"segments", "parquet"},
		{"manifests", "json"},
		{"anchors", "json"},
	} {
		// Let parseKey validate the prefix and full layout; probe only after
		// the shared prefix and org sha so an out-of-prefix key gets the same
		// sanitized error for every kind.
		var probe string
		if l.Prefix != "" {
			probe = l.Prefix + "/"
		}
		probe += "v1/orgs/"
		if !strings.HasPrefix(key, probe) {
			continue
		}
		rest := strings.TrimPrefix(key, probe)
		if len(rest) <= HashHexLen || rest[HashHexLen] != '/' {
			continue
		}
		if !strings.HasPrefix(rest[HashHexLen+1:], kind.dir+"/") {
			continue
		}
		p, err := l.parseKey(key, kind.dir, kind.ext, ErrInvalidArgument, "parse key")
		if err != nil {
			return ParsedKey{}, err
		}
		return ParsedKey{
			OrgSHA256: p.OrgSHA256,
			Kind:      p.Kind,
			Date:      p.Date,
			FirstSeq:  p.FirstSeq,
			LastSeq:   p.LastSeq,
			SegmentID: p.SegmentID,
			Extension: p.Extension,
			Key:       p.Key,
		}, nil
	}
	return ParsedKey{}, newErr(ErrInvalidArgument, "parse key", "key", "not a valid mirror object key")
}

// parsedSegmentKey is the result of strictly parsing an object key.
type parsedSegmentKey struct {
	OrgSHA256 string
	Kind      string
	Date      string
	FirstSeq  int64
	LastSeq   int64
	SegmentID string
	Extension string
	Key       string
}

// parseKey strictly parses key under the layout prefix and kind. It enforces
// the exact shape and decimal zero padding and returns an error kind supplied
// by the caller.
func (l KeyLayout) parseKey(key, kind, ext string, kindErr error, op string) (parsedSegmentKey, error) {
	var out parsedSegmentKey
	if err := l.Validate(); err != nil {
		return out, newErr(kindErr, op, "key", "invalid prefix")
	}
	rest := key
	if l.Prefix != "" {
		pref := l.Prefix + "/"
		if !strings.HasPrefix(rest, pref) {
			return out, newErr(kindErr, op, "key", "key outside configured prefix")
		}
		rest = rest[len(pref):]
	}
	wantPrefix := "v1/orgs/"
	if !strings.HasPrefix(rest, wantPrefix) {
		return out, newErr(kindErr, op, "key", "invalid key layout")
	}
	rest = rest[len(wantPrefix):]
	slash := strings.IndexByte(rest, '/')
	if slash != HashHexLen { // 64 hex followed by '/'
		return out, newErr(kindErr, op, "key", "invalid key layout")
	}
	orgHash := rest[:slash]
	if !isLowerHex(orgHash, HashHexLen) {
		return out, newErr(kindErr, op, "key", "invalid org_sha256 in key")
	}
	rest = rest[slash+1:]
	kindDir := kind + "/"
	if !strings.HasPrefix(rest, kindDir) {
		return out, newErr(kindErr, op, "key", "wrong object kind in key")
	}
	rest = rest[len(kindDir):]
	if !strings.HasPrefix(rest, "date=") {
		return out, newErr(kindErr, op, "key", "missing date partition in key")
	}
	rest = rest[len("date="):]
	if len(rest) < len("YYYY-MM-DD/") || rest[len(DateLayout)] != '/' {
		return out, newErr(kindErr, op, "key", "invalid date partition in key")
	}
	date := rest[:len(DateLayout)]
	if err := validateDate(date); err != nil {
		return out, newErr(kindErr, op, "key", "invalid date partition in key")
	}
	rest = rest[len(DateLayout)+1:]
	segPrefix := "seg-"
	if !strings.HasPrefix(rest, segPrefix) {
		return out, newErr(kindErr, op, "key", "invalid segment filename in key")
	}
	rest = rest[len(segPrefix):]
	// 20 digits + '-' + 20 digits + '-' + 32 hex + '.' + ext
	wantLen := 20 + 1 + 20 + 1 + SegmentIDHexLen + 1 + len(ext)
	if len(rest) != wantLen {
		return out, newErr(kindErr, op, "key", "invalid segment filename in key")
	}
	firstStr := rest[:20]
	if rest[20] != '-' {
		return out, newErr(kindErr, op, "key", "invalid segment filename in key")
	}
	lastStr := rest[21:41]
	if rest[41] != '-' {
		return out, newErr(kindErr, op, "key", "invalid segment filename in key")
	}
	segID := rest[42 : 42+SegmentIDHexLen]
	if rest[42+SegmentIDHexLen] != '.' || rest[42+SegmentIDHexLen+1:] != ext {
		return out, newErr(kindErr, op, "key", "invalid segment filename in key")
	}
	firstSeq, ok1 := parsePaddedSeq(firstStr)
	lastSeq, ok2 := parsePaddedSeq(lastStr)
	if !ok1 || !ok2 {
		return out, newErr(kindErr, op, "key", "invalid sequence padding in key")
	}
	if firstSeq < 1 || lastSeq < firstSeq {
		return out, newErr(kindErr, op, "key", "invalid sequence range in key")
	}
	if !isLowerHex(segID, SegmentIDHexLen) {
		return out, newErr(kindErr, op, "key", "invalid segment_id in key")
	}
	out = parsedSegmentKey{
		OrgSHA256: orgHash,
		Kind:      kind,
		Date:      date,
		FirstSeq:  firstSeq,
		LastSeq:   lastSeq,
		SegmentID: segID,
		Extension: ext,
		Key:       key,
	}
	return out, nil
}

// parsePaddedSeq parses exactly 20 decimal digits with no leading zero unless
// the value is zero (and segment sequences must be at least 1).
func parsePaddedSeq(s string) (int64, bool) {
	if len(s) != 20 {
		return 0, false
	}
	if s[0] != '0' && s[0] != '1' && s[0] != '2' && s[0] != '3' && s[0] != '4' &&
		s[0] != '5' && s[0] != '6' && s[0] != '7' && s[0] != '8' && s[0] != '9' {
		return 0, false
	}
	// int64 max is 9223372036854775807; 20 digits must not overflow.
	var v int64
	for i := 0; i < 20; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int64(c - '0')
		if v > (9223372036854775807-d)/10 {
			return 0, false
		}
		v = v*10 + d
	}
	want := fmt.Sprintf("%020d", v)
	if want != s {
		return 0, false
	}
	return v, true
}
