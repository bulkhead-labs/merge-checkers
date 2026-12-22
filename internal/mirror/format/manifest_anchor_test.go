package format

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func assertErr(t *testing.T, err error, want error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %v, got nil", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
}

func assertNoLeak(t *testing.T, err error, canaries ...string) {
	t.Helper()
	if err == nil {
		return
	}
	msg := err.Error()
	for _, c := range canaries {
		if strings.Contains(msg, c) {
			t.Fatalf("error %q leaks canary %q", msg, c)
		}
	}
}

func swapFirstTwoKeys(t *testing.T, line string) []byte {
	t.Helper()
	if len(line) < 3 || line[0] != '{' || line[len(line)-1] != '}' {
		t.Fatal("not a JSON object line")
	}
	content := line[1 : len(line)-1]
	c1 := strings.IndexByte(content, ',')
	if c1 < 0 {
		t.Fatal("no first comma")
	}
	c2 := strings.IndexByte(content[c1+1:], ',')
	if c2 < 0 {
		t.Fatal("no second comma")
	}
	c2 += c1 + 1
	first := content[:c1]
	second := content[c1+1 : c2]
	rest := content[c2+1:]
	return []byte("{" + second + "," + first + "," + rest + "}")
}

func baseManifest(t *testing.T) Manifest {
	t.Helper()
	m, err := DecodeManifest(mustReadTestdata(t, "manifest-v1.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func baseAnchor(t *testing.T) Anchor {
	t.Helper()
	a, err := DecodeAnchor(mustReadTestdata(t, "anchor-v1.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func canonManifest(t *testing.T, m Manifest) []byte {
	t.Helper()
	b, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func canonAnchor(t *testing.T, a Anchor) []byte {
	t.Helper()
	b, err := a.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestS_72_1_ManifestStrictFailures(t *testing.T) {
	line := string(mustReadTestdata(t, "manifest-v1.json"))
	base := []byte(line)
	replace := func(old, new string) []byte {
		t.Helper()
		if !strings.Contains(line, old) {
			t.Fatalf("vector line does not contain %q", old)
		}
		return []byte(strings.Replace(line, old, new, 1))
	}
	reordered := swapFirstTwoKeys(t, line)
	rawCases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", []byte{}, ErrManifestInvalid},
		{"whitespace", replace(`{"codec"`, `{ "codec"`), ErrManifestInvalid},
		{"pretty printed", []byte(strings.ReplaceAll(line, ",", ",\n")), ErrManifestInvalid},
		{"reordered keys", reordered, ErrManifestInvalid},
		{"trailing newline", append(append([]byte{}, base...), '\n'), ErrManifestInvalid},
		{"trailing garbage", append(append([]byte{}, base...), "{}"...), ErrManifestInvalid},
		{"trailing token", append(append([]byte{}, base...), " 0"...), ErrManifestInvalid},
		{"duplicate key", replace(`"codec":"zstd"`, `"codec":"zstd","codec":"zstd"`), ErrManifestInvalid},
		{"unknown field", []byte(strings.TrimSuffix(line, "}") + `,"extra":"CANARY_SECRET"}`), ErrManifestInvalid},
		{"missing field", replace(`"codec":"zstd",`, ``), ErrManifestInvalid},
		{"wrong v type", replace(`"v":1`, `"v":"1"`), ErrManifestInvalid},
		{"float", replace(`"v":1`, `"v":1.0`), ErrManifestInvalid},
		{"exponent", replace(`"count":2`, `"count":2e0`), ErrManifestInvalid},
		{"fraction", replace(`"object_bytes":21`, `"object_bytes":21.5`), ErrManifestInvalid},
		{"out of range integer", replace(`"first_seq":1`, `"first_seq":9007199254740993`), ErrManifestInvalid},
		{"leading zero number", replace(`"v":1`, `"v":01`), ErrManifestInvalid},
		{"lone surrogate", replace(`"org":"acme"`, `"org":"ac\ud800me"`), ErrManifestInvalid},
		{"lone low surrogate", replace(`"org":"acme"`, `"org":"ac\udc00me"`), ErrManifestInvalid},
		{"invalid utf8", bytes.Replace(base, []byte(`"org":"acme"`), []byte("\"org\":\"ac\xffme\""), 1), ErrManifestInvalid},
		{"not object", []byte(`[]`), ErrManifestInvalid},
		{"truncated", base[:len(base)/2], ErrManifestInvalid},
		{"oversized", bytes.Repeat([]byte(" "), MaxManifestBytes+1), ErrManifestInvalid},
	}
	for _, tc := range rawCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeManifest(tc.data, "")
			assertErr(t, err, tc.want)
			assertNoLeak(t, err, "CANARY_SECRET", "acme", "café")
		})
	}

	// Canonical-struct mutations cover field rules and ranges.
	fieldCases := []struct {
		name string
		mut  func(*Manifest)
		want error
	}{
		{"v 2", func(m *Manifest) { m.V = 2 }, ErrManifestInvalid},
		{"format", func(m *Manifest) { m.Format = "orc" }, ErrManifestInvalid},
		{"schema", func(m *Manifest) { m.Schema = "mc-event-mirror-v2" }, ErrManifestInvalid},
		{"codec", func(m *Manifest) { m.Codec = "snappy" }, ErrManifestInvalid},
		{"org empty", func(m *Manifest) { m.Org = "" }, ErrManifestInvalid},
		{"org control", func(m *Manifest) { m.Org = "ac\nme" }, ErrManifestInvalid},
		{"org too long", func(m *Manifest) { m.Org = strings.Repeat("a", 256) }, ErrManifestInvalid},
		{"org_sha uppercase", func(m *Manifest) { m.OrgSHA256 = strings.ToUpper(m.OrgSHA256) }, ErrManifestInvalid},
		{"org_sha wrong", func(m *Manifest) { m.OrgSHA256 = strings.Repeat("0", 64) }, ErrManifestInvalid},
		{"org_sha short", func(m *Manifest) { m.OrgSHA256 = "abc" }, ErrManifestInvalid},
		{"segment id uppercase", func(m *Manifest) { m.SegmentID = strings.ToUpper(m.SegmentID) }, ErrManifestInvalid},
		{"segment id short", func(m *Manifest) { m.SegmentID = m.SegmentID[:31] }, ErrManifestInvalid},
		{"first_seq zero", func(m *Manifest) { m.FirstSeq = 0 }, ErrManifestInvalid},
		{"last before first", func(m *Manifest) { m.LastSeq = 0; m.Count = 0 }, ErrManifestInvalid},
		{"count mismatch", func(m *Manifest) { m.Count = 3 }, ErrManifestInvalid},
		{"prev uppercase", func(m *Manifest) { m.FirstPrevHash = "A" + m.FirstPrevHash[1:] }, ErrManifestInvalid},
		{"prev short", func(m *Manifest) { m.FirstPrevHash = "00" }, ErrManifestInvalid},
		{"genesis nonzero", func(m *Manifest) { m.FirstPrevHash = strings.Repeat("a", 64) }, ErrManifestInvalid},
		{"last hash uppercase", func(m *Manifest) { m.LastHash = strings.ToUpper(m.LastHash) }, ErrManifestInvalid},
		{"last hash bad", func(m *Manifest) { m.LastHash = "zz" + m.LastHash[2:] }, ErrManifestInvalid},
		{"object key wrong kind", func(m *Manifest) { m.ObjectKey = strings.Replace(m.ObjectKey, "/segments/", "/anchors/", 1) }, ErrManifestInvalid},
		{"object key wrong ext", func(m *Manifest) { m.ObjectKey = strings.TrimSuffix(m.ObjectKey, ".parquet") + ".json" }, ErrManifestInvalid},
		{"object key bad date", func(m *Manifest) { m.ObjectKey = strings.Replace(m.ObjectKey, "date=2026-12-19", "date=2026-13-40", 1) }, ErrManifestInvalid},
		{"object key unpadded", func(m *Manifest) {
			m.ObjectKey = strings.Replace(m.ObjectKey, "seg-00000000000000000001", "seg-0000000000000000001", 1)
		}, ErrManifestInvalid},
		{"object key prefix mismatch", func(m *Manifest) { m.ObjectKey = "other/" + m.ObjectKey }, ErrManifestInvalid},
		{"object_bytes zero", func(m *Manifest) { m.ObjectBytes = 0 }, ErrManifestInvalid},
		{"object_bytes negative", func(m *Manifest) { m.ObjectBytes = -1 }, ErrManifestInvalid},
		{"object_sha uppercase", func(m *Manifest) { m.ObjectSHA256 = strings.ToUpper(m.ObjectSHA256) }, ErrManifestInvalid},
		{"object_sha bad", func(m *Manifest) { m.ObjectSHA256 = "xyz" }, ErrManifestInvalid},
		{"writer_version empty", func(m *Manifest) { m.WriterVersion = "" }, ErrManifestInvalid},
		{"writer_version no mc", func(m *Manifest) { m.WriterVersion = "other 1.0" }, ErrManifestInvalid},
		{"writer_version bare mc", func(m *Manifest) { m.WriterVersion = "mc " }, ErrManifestInvalid},
		{"writer_version whitespace", func(m *Manifest) { m.WriterVersion = "mc  1.0" }, ErrManifestInvalid},
		{"writer_version control", func(m *Manifest) { m.WriterVersion = "mc 1\n0" }, ErrManifestInvalid},
		{"writer_version too long", func(m *Manifest) { m.WriterVersion = "mc " + strings.Repeat("1", 130) }, ErrManifestInvalid},
		{"sealed_at no micros", func(m *Manifest) { m.SealedAt = "2026-12-19T12:00:01Z" }, ErrManifestInvalid},
		{"sealed_at lowercase z", func(m *Manifest) { m.SealedAt = "2026-12-19T12:00:01.000000z" }, ErrManifestInvalid},
		{"sealed_at bad date", func(m *Manifest) { m.SealedAt = "2026-02-30T12:00:01.000000Z" }, ErrManifestInvalid},
	}
	for _, tc := range fieldCases {
		t.Run(tc.name, func(t *testing.T) {
			m := baseManifest(t)
			tc.mut(&m)
			data := canonManifest(t, m)
			_, err := DecodeManifest(data, "")
			assertErr(t, err, tc.want)
			assertNoLeak(t, err, "CANARY", "acme")
		})
	}

	// Prefix enforcement.
	prefixed, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "mc 0.1.0",
		time.Date(2026, 12, 19, 12, 0, 1, 0, time.UTC), "mirror/root")
	if err != nil {
		t.Fatalf("BuildManifest prefixed: %v", err)
	}
	pb := canonManifest(t, prefixed)
	if _, err := DecodeManifest(pb, "mirror/root"); err != nil {
		t.Fatalf("DecodeManifest prefixed: %v", err)
	}
	_, err = DecodeManifest(pb, "")
	assertErr(t, err, ErrManifestInvalid)
	_, err = DecodeManifest(mustReadTestdata(t, "manifest-v1.json"), "mirror/root")
	assertErr(t, err, ErrManifestInvalid)
	for _, bad := range []string{"/lead", "trail/", "a//b", "bad\x01", string([]byte{0xff})} {
		_, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "mc 0.1.0",
			time.Date(2026, 12, 19, 12, 0, 1, 0, time.UTC), bad)
		assertErr(t, err, ErrInvalidArgument)
	}

	// CheckSummary enforces dates, endpoints and sealed_at >= last at.
	m := baseManifest(t)
	s := vectorSummary()
	bad := s
	bad.FirstAt = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	bad.LastAt = time.Date(2026, 12, 20, 0, 0, 0, 1, time.UTC)
	err = m.CheckSummary(bad, "")
	assertErr(t, err, ErrManifestInvalid)
	for _, mut := range []func(*Summary){
		func(s *Summary) { s.Org = "other" },
		func(s *Summary) { s.SegmentID = strings.Repeat("a", 32) },
		func(s *Summary) {
			s.FirstSeq = 2
			s.LastSeq = 3
			s.FirstPrevHash = strings.Repeat("b", 64)
			s.LastHash = strings.Repeat("c", 64)
		},
		func(s *Summary) { s.LastHash = strings.Repeat("d", 64) },
		func(s *Summary) { s.Count = 1 },
	} {
		s2 := vectorSummary()
		mut(&s2)
		err := m.CheckSummary(s2, "")
		if err == nil {
			t.Fatal("CheckSummary accepted mismatched summary")
		}
	}
	// sealed_at must be >= last event's at.
	early := time.Date(2026, 12, 19, 12, 0, 0, 500, time.UTC)
	if _, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "mc 0.1.0", early, ""); err == nil {
		t.Fatal("BuildManifest accepted sealed_at before last event")
	} else {
		assertErr(t, err, ErrManifestInvalid)
	}
	// BuildManifest input validation.
	if _, err := BuildManifest(vectorSummary(), 0, vecObjectSHA, "mc 0.1.0", time.Now(), ""); err == nil {
		t.Fatal("BuildManifest accepted object_bytes 0")
	} else {
		assertErr(t, err, ErrManifestInvalid)
	}
	if _, err := BuildManifest(vectorSummary(), 21, strings.ToUpper(vecObjectSHA), "mc 0.1.0", time.Now(), ""); err == nil {
		t.Fatal("BuildManifest accepted uppercase sha")
	}
	if _, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "bad", time.Now(), ""); err == nil {
		t.Fatal("BuildManifest accepted bad writer_version")
	} else {
		assertErr(t, err, ErrManifestInvalid)
	}
}

func TestS_72_1_AnchorStrictFailures(t *testing.T) {
	line := string(mustReadTestdata(t, "anchor-v1.json"))
	base := []byte(line)
	replace := func(old, new string) []byte {
		t.Helper()
		if !strings.Contains(line, old) {
			t.Fatalf("vector line does not contain %q", old)
		}
		return []byte(strings.Replace(line, old, new, 1))
	}
	reordered := swapFirstTwoKeys(t, line)
	rawCases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty", []byte{}, ErrAnchorInvalid},
		{"whitespace", replace(`{"hash"`, `{ "hash"`), ErrAnchorInvalid},
		{"reordered keys", reordered, ErrAnchorInvalid},
		{"trailing newline", append(append([]byte{}, base...), '\n'), ErrAnchorInvalid},
		{"trailing garbage", append(append([]byte{}, base...), "{}"...), ErrAnchorInvalid},
		{"duplicate key", replace(`"v":1`, `"v":1,"v":1`), ErrAnchorInvalid},
		{"unknown field", replace(`,"v":1}`, `,"v":1,"extra":"CANARY_SECRET"}`), ErrAnchorInvalid},
		{"missing field", replace(`"seq":2,`, ``), ErrAnchorInvalid},
		{"wrong seq type", replace(`"seq":2`, `"seq":"2"`), ErrAnchorInvalid},
		{"float seq", replace(`"seq":2`, `"seq":2.0`), ErrAnchorInvalid},
		{"out of range seq", replace(`"seq":2`, `"seq":9007199254740993`), ErrAnchorInvalid},
		{"lone surrogate", replace(`"org":"acme"`, `"org":"ac\ud800me"`), ErrAnchorInvalid},
		{"invalid utf8", bytes.Replace(base, []byte(`"org":"acme"`), []byte("\"org\":\"ac\xffme\""), 1), ErrAnchorInvalid},
		{"truncated", base[:len(base)/2], ErrAnchorInvalid},
		{"oversized", bytes.Repeat([]byte(" "), MaxAnchorBytes+1), ErrAnchorInvalid},
	}
	for _, tc := range rawCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeAnchor(tc.data, "")
			assertErr(t, err, tc.want)
			assertNoLeak(t, err, "CANARY_SECRET", "acme")
		})
	}
	fieldCases := []struct {
		name string
		mut  func(*Anchor)
		want error
	}{
		{"v 2", func(a *Anchor) { a.V = 2 }, ErrAnchorInvalid},
		{"org empty", func(a *Anchor) { a.Org = "" }, ErrAnchorInvalid},
		{"org control", func(a *Anchor) { a.Org = "ac\tme" }, ErrAnchorInvalid},
		{"seq zero", func(a *Anchor) { a.Seq = 0 }, ErrAnchorInvalid},
		{"hash uppercase", func(a *Anchor) { a.Hash = strings.ToUpper(a.Hash) }, ErrAnchorInvalid},
		{"hash short", func(a *Anchor) { a.Hash = "abcd" }, ErrAnchorInvalid},
		{"manifest key wrong kind", func(a *Anchor) {
			a.ManifestKey = strings.Replace(a.ManifestKey, "/manifests/", "/segments/", 1)
		}, ErrAnchorInvalid},
		{"manifest key wrong ext", func(a *Anchor) {
			a.ManifestKey = strings.TrimSuffix(a.ManifestKey, ".json") + ".parquet"
		}, ErrAnchorInvalid},
		{"manifest key wrong date", func(a *Anchor) {
			a.ManifestKey = strings.Replace(a.ManifestKey, "date=2026-12-19", "date=2026-02-30", 1)
		}, ErrAnchorInvalid},
		{"manifest key unpadded", func(a *Anchor) {
			a.ManifestKey = strings.Replace(a.ManifestKey, "seg-00000000000000000001", "seg-0000000000000000001", 1)
		}, ErrAnchorInvalid},
		{"manifest key seq mismatch", func(a *Anchor) {
			a.ManifestKey = strings.Replace(a.ManifestKey, "00000000000000000002-", "00000000000000000003-", 1)
		}, ErrAnchorInvalid},
		{"manifest key prefix mismatch", func(a *Anchor) { a.ManifestKey = "other/" + a.ManifestKey }, ErrAnchorInvalid},
		{"manifest key org hash mismatch", func(a *Anchor) {
			a.Org = "beta"
		}, ErrAnchorInvalid},
		{"sealed_at no micros", func(a *Anchor) { a.SealedAt = "2026-12-19T12:00:01Z" }, ErrAnchorInvalid},
		{"sealed_at bad", func(a *Anchor) { a.SealedAt = "2026-12-19T12:00:01.000000" }, ErrAnchorInvalid},
	}
	for _, tc := range fieldCases {
		t.Run(tc.name, func(t *testing.T) {
			a := baseAnchor(t)
			tc.mut(&a)
			data := canonAnchor(t, a)
			_, err := DecodeAnchor(data, "")
			assertErr(t, err, tc.want)
			assertNoLeak(t, err, "CANARY", "acme")
		})
	}

	// Prefix consistency and anchor/manifest disagreement.
	m := baseManifest(t)
	a := baseAnchor(t)
	if _, err := DecodeAnchor(mustReadTestdata(t, "anchor-v1.json"), "mirror/root"); err == nil {
		t.Fatal("DecodeAnchor accepted unprefixed key under a prefix")
	} else {
		assertErr(t, err, ErrAnchorInvalid)
	}
	prefixedManifest, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "mc 0.1.0",
		time.Date(2026, 12, 19, 12, 0, 1, 0, time.UTC), "mirror/root")
	if err != nil {
		t.Fatal(err)
	}
	pa, err := BuildAnchor(prefixedManifest, "mirror/root")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeAnchor(canonAnchor(t, pa), "mirror/root"); err != nil {
		t.Fatal(err)
	}
	if err := pa.MatchesManifest(m, ""); err == nil {
		t.Fatal("anchor with prefix matched unprefixed manifest")
	} else {
		assertErr(t, err, ErrAnchorInvalid)
	}

	a2 := a
	a2.SealedAt = "2026-12-19T12:00:02.000000Z"
	if err := a2.Validate(""); err != nil {
		t.Fatalf("changed sealed_at should still be a valid anchor: %v", err)
	}
	if err := a2.MatchesManifest(m, ""); err == nil {
		t.Fatal("MatchesManifest accepted sealed_at disagreement")
	} else {
		assertErr(t, err, ErrAnchorInvalid)
	}

	// A different valid manifest's anchor does not match this manifest.
	s2 := vectorSummary()
	s2.FirstSeq, s2.LastSeq, s2.Count = 3, 4, 2
	s2.FirstPrevHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s2.LastHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	s2.FirstAt = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	s2.LastAt = time.Date(2026, 12, 20, 12, 0, 0, 1, time.UTC)
	m2, err := BuildManifest(s2, 22, strings.Repeat("c", 64), "mc 0.1.0", time.Date(2026, 12, 20, 12, 0, 1, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	a3, err := BuildAnchor(m2, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a3.MatchesManifest(m, ""); err == nil {
		t.Fatal("MatchesManifest accepted mismatched manifest")
	} else {
		assertErr(t, err, ErrAnchorInvalid)
	}
	if err := a.MatchesManifest(m2, ""); err == nil {
		t.Fatal("MatchesManifest accepted mismatched anchor")
	} else {
		assertErr(t, err, ErrAnchorInvalid)
	}
	if _, err := BuildAnchor(Manifest{}, ""); err == nil {
		t.Fatal("BuildAnchor accepted empty manifest")
	} else {
		assertErr(t, err, ErrManifestInvalid)
	}
}

func TestS_72_1_KeyLayoutFailures(t *testing.T) {
	for _, bad := range []KeyLayout{
		{Prefix: "/x"}, {Prefix: "x/"}, {Prefix: "a//b"}, {Prefix: "a\x00b"}, {Prefix: string([]byte{0xff})},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("Validate accepted bad prefix %q", bad.Prefix)
		} else {
			assertErr(t, err, ErrInvalidArgument)
		}
	}
	if _, err := OrgSHA256(""); err == nil {
		t.Fatal("OrgSHA256 accepted empty org")
	}
	if _, err := OrgSHA256(strings.Repeat("a", 256)); err == nil {
		t.Fatal("OrgSHA256 accepted oversized org")
	}
	layout := KeyLayout{}
	cases := []func() error{
		func() error { _, err := layout.DataKey("acme", 0, 2, vecSegID, vecDate); return err },
		func() error { _, err := layout.DataKey("acme", 2, 1, vecSegID, vecDate); return err },
		func() error { _, err := layout.DataKey("acme", 1, 2, strings.ToUpper(vecSegID), vecDate); return err },
		func() error { _, err := layout.DataKey("acme", 1, 2, vecSegID, "2026-02-30"); return err },
		func() error { _, err := layout.DataKey("acme", 1, 2, vecSegID, "2026-2-3"); return err },
	}
	for i, fn := range cases {
		err := fn()
		if err == nil {
			t.Fatalf("case %d accepted invalid key component", i)
		}
		assertErr(t, err, ErrInvalidArgument)
	}
	// Padded sequence overflow in an anchor key fails closed.
	a := baseAnchor(t)
	a.ManifestKey = strings.Replace(a.ManifestKey, "seg-00000000000000000001-00000000000000000002",
		"seg-00000000000000000001-9223372036854775808", 1)
	_, err := DecodeAnchor(canonAnchor(t, a), "")
	assertErr(t, err, ErrAnchorInvalid)
}
