package format

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
)

const (
	vecOrg         = "acme"
	vecOrgSHA      = "822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757"
	vecSegID       = "0123456789abcdef0123456789abcdef"
	vecDate        = "2026-12-19"
	vecManifestSHA = "12afc19ae8a8ab96a857344628f6b196b2521ce75e0c2827b44755857d497126"
	vecAnchorSHA   = "855de7a32d21cde0164777658e92d96499021548155857fa8ad0a95dcf4df22e"
	vecObjectSHA   = "ddcfa65199891d2b420b2f90fa1e3602c38bf025020a2357c3b2dd2e7f9aae3a"
	vecFirstHash   = "dfd5743cc2613651a6a3ff480fc319dde0b3f52fb03cf4443873f1d499ea8ef6"
	vecLastHash    = "c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6"
	// Committed binary fixture reproducibility pin (small-v1.parquet).
	vecFixtureSHA  = "5a8fb6654347ee0e9bb000e3e895d6e21ca86c577c489eba23487dbef3004737"
	vecFixtureSize = 2442

	vecBody1Hex = "7b226163746f72223a22616c696365222c226174223a22323032362d31322d31395431323a30303a30302e3030303030305a222c226f7267223a2261636d65222c227061796c6f6164223a7b2261223a22636166c3a920e282ac20f09f9880222c226e6573746564223a7b2261223a312c2262223a327d2c227a223a5b747275652c6e756c6c2c2d34322c393030373139393235343734303939325d7d2c22736571223a312c227375626a656374223a227331222c2274797065223a22666978747572652e6164646564222c2276223a312c22777269746572223a226d635f617070227d"
	vecBody2Hex = "7b226163746f72223a227369676e6572222c226174223a22323032362d31322d31395431323a30303a30302e3030303030315a222c226f7267223a2261636d65222c227061796c6f6164223a7b2265766964656e6365223a7b226c696e6573223a5b312c322c335d2c22736861323536223a2230306666227d2c226b696e64223a22736574746c6564222c226e223a377d2c22736571223a322c227375626a656374223a2273662d31222c2274797065223a227369676e65722e66616374222c2276223a312c22777269746572223a226d635f7369676e6572227d"

	vecManifestLine = `{"codec":"zstd","count":2,"first_prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","first_seq":1,"format":"parquet","last_hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","last_seq":2,"object_bytes":21,"object_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/segments/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.parquet","object_sha256":"ddcfa65199891d2b420b2f90fa1e3602c38bf025020a2357c3b2dd2e7f9aae3a","org":"acme","org_sha256":"822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757","schema":"mc-event-mirror-v1","sealed_at":"2026-12-19T12:00:01.000000Z","segment_id":"0123456789abcdef0123456789abcdef","v":1,"writer_version":"mc 0.1.0"}`
	vecAnchorLine   = `{"hash":"c123a72fb268f992b08a85c1e7cd1fa73cf9d2050e7c8100a8eb670fc2b7f6a6","manifest_key":"v1/orgs/822b33ad87c148a0a20a5ba7cd5ebcaa68d36a18e7aad165554903f52ca82757/manifests/date=2026-12-19/seg-00000000000000000001-00000000000000000002-0123456789abcdef0123456789abcdef.json","org":"acme","sealed_at":"2026-12-19T12:00:01.000000Z","seq":2,"v":1}`
)

func mustReadTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read testdata/%s: %v", name, err)
	}
	return b
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func vectorBody(t *testing.T, which int) []byte {
	t.Helper()
	if which == 1 {
		return decodeHex(t, vecBody1Hex)
	}
	return decodeHex(t, vecBody2Hex)
}

// vectorEvents returns the two event rows from docs/spec/event-log.md used by
// the mirror vectors (genesis-unicode and second-event-nested).
func vectorEvents(t *testing.T) []events.Event {
	t.Helper()
	b1, b2 := vectorBody(t, 1), vectorBody(t, 2)
	env1, err := events.Decode(b1)
	if err != nil {
		t.Fatalf("decode vector body 1: %v", err)
	}
	env2, err := events.Decode(b2)
	if err != nil {
		t.Fatalf("decode vector body 2: %v", err)
	}
	var zero, h1, h2 [32]byte
	copy(h1[:], decodeHex(t, vecFirstHash))
	copy(h2[:], decodeHex(t, vecLastHash))
	if env1.Org != vecOrg || env1.Seq != 1 || env1.Actor != "alice" || env1.Subject != "s1" || env1.Type != "fixture.added" || env1.Writer != "mc_app" || env1.At != "2026-12-19T12:00:00.000000Z" {
		t.Fatalf("unexpected vector 1 envelope: %+v", env1)
	}
	if env2.Org != vecOrg || env2.Seq != 2 || env2.Actor != "signer" || env2.Subject != "sf-1" || env2.Type != "signer.fact" || env2.Writer != "mc_signer" || env2.At != "2026-12-19T12:00:00.000001Z" {
		t.Fatalf("unexpected vector 2 envelope: %+v", env2)
	}
	if events.Hash(zero, b1) != h1 {
		t.Fatal("vector 1 hash mismatch against events.Hash")
	}
	if events.Hash(h1, b2) != h2 {
		t.Fatal("vector 2 hash mismatch against events.Hash")
	}
	return []events.Event{
		{Envelope: env1, Body: b1, PrevHash: zero, Hash: h1},
		{Envelope: env2, Body: b2, PrevHash: h1, Hash: h2},
	}
}

func vectorSummary() Summary {
	return Summary{
		Org:           vecOrg,
		SegmentID:     vecSegID,
		FirstSeq:      1,
		LastSeq:       2,
		Count:         2,
		FirstPrevHash: GenesisHashHex,
		LastHash:      vecLastHash,
		FirstAt:       time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC),
		LastAt:        time.Date(2026, 12, 19, 12, 0, 0, 1000, time.UTC),
	}
}

func TestS_72_1_SpecVectors(t *testing.T) {
	// The row bodies/hashes in the spec vector must match docs/spec/event-log.md.
	docsPath := filepath.Join("..", "..", "..", "docs", "spec", "event-log.md")
	docs, err := os.ReadFile(docsPath)
	if err != nil {
		t.Fatalf("read event-log spec: %v", err)
	}
	for _, want := range []string{vecBody1Hex, vecBody2Hex, vecFirstHash, vecLastHash} {
		if !strings.Contains(string(docs), want) {
			t.Fatalf("docs/spec/event-log.md missing vector constant %q", want[:16])
		}
	}

	orgSHA, err := OrgSHA256(vecOrg)
	if err != nil {
		t.Fatal(err)
	}
	if orgSHA != vecOrgSHA {
		t.Fatalf("OrgSHA256 = %s, want %s", orgSHA, vecOrgSHA)
	}
	if got := sha256Hex([]byte("fixture-parquet-bytes")); got != vecObjectSHA {
		t.Fatalf("placeholder object SHA-256 = %s, want %s", got, vecObjectSHA)
	}

	manifestFile := mustReadTestdata(t, "manifest-v1.json")
	anchorFile := mustReadTestdata(t, "anchor-v1.json")
	if string(manifestFile) != vecManifestLine {
		t.Fatal("testdata/manifest-v1.json does not match the spec JCS line")
	}
	if string(anchorFile) != vecAnchorLine {
		t.Fatal("testdata/anchor-v1.json does not match the spec JCS line")
	}
	if got := sha256Hex(manifestFile); got != vecManifestSHA {
		t.Fatalf("manifest vector SHA-256 = %s, want %s", got, vecManifestSHA)
	}
	if got := sha256Hex(anchorFile); got != vecAnchorSHA {
		t.Fatalf("anchor vector SHA-256 = %s, want %s", got, vecAnchorSHA)
	}

	// Key layout from the spec vector (empty prefix and with a prefix).
	layout := KeyLayout{}
	wantData := "v1/orgs/" + vecOrgSHA + "/segments/date=" + vecDate + "/seg-00000000000000000001-00000000000000000002-" + vecSegID + ".parquet"
	wantManifest := "v1/orgs/" + vecOrgSHA + "/manifests/date=" + vecDate + "/seg-00000000000000000001-00000000000000000002-" + vecSegID + ".json"
	wantAnchor := "v1/orgs/" + vecOrgSHA + "/anchors/date=" + vecDate + "/seg-00000000000000000001-00000000000000000002-" + vecSegID + ".json"
	dataKey, err := layout.DataKey(vecOrg, 1, 2, vecSegID, vecDate)
	if err != nil || dataKey != wantData {
		t.Fatalf("DataKey = %q, %v; want %q", dataKey, err, wantData)
	}
	manifestKey, err := layout.ManifestKey(vecOrg, 1, 2, vecSegID, vecDate)
	if err != nil || manifestKey != wantManifest {
		t.Fatalf("ManifestKey = %q, %v; want %q", manifestKey, err, wantManifest)
	}
	anchorKey, err := layout.AnchorKey(vecOrg, 1, 2, vecSegID, vecDate)
	if err != nil || anchorKey != wantAnchor {
		t.Fatalf("AnchorKey = %q, %v; want %q", anchorKey, err, wantAnchor)
	}
	pref := KeyLayout{Prefix: "mirror/root"}
	pk, err := pref.DataKey(vecOrg, 1, 2, vecSegID, vecDate)
	if err != nil || pk != "mirror/root/"+wantData {
		t.Fatalf("prefixed DataKey = %q, %v", pk, err)
	}

	// BuildManifest reproduces the spec canonical manifest bytes and hash.
	sealed, err := time.Parse(AtLayout, "2026-12-19T12:00:01.000000Z")
	if err != nil {
		t.Fatal(err)
	}
	m, err := BuildManifest(vectorSummary(), 21, vecObjectSHA, "mc 0.1.0", sealed, "")
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	mb, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mb, manifestFile) {
		t.Fatalf("built manifest bytes differ from spec:\n got %s\nwant %s", mb, manifestFile)
	}
	mh, err := m.Hash()
	if err != nil || mh != vecManifestSHA {
		t.Fatalf("Manifest.Hash = %s, %v; want %s", mh, err, vecManifestSHA)
	}
	decoded, err := DecodeManifest(manifestFile, "")
	if err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
	if decoded != m {
		t.Fatal("DecodeManifest did not round-trip the built manifest")
	}
	if err := m.CheckSummary(vectorSummary(), ""); err != nil {
		t.Fatalf("CheckSummary: %v", err)
	}

	// BuildAnchor reproduces the spec canonical anchor bytes and hash.
	a, err := BuildAnchor(m, "")
	if err != nil {
		t.Fatalf("BuildAnchor: %v", err)
	}
	ab, err := a.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, anchorFile) {
		t.Fatalf("built anchor bytes differ from spec:\n got %s\nwant %s", ab, anchorFile)
	}
	if got := sha256Hex(ab); got != vecAnchorSHA {
		t.Fatalf("anchor SHA-256 = %s, want %s", got, vecAnchorSHA)
	}
	da, err := DecodeAnchor(anchorFile, "")
	if err != nil {
		t.Fatalf("DecodeAnchor: %v", err)
	}
	if da != a {
		t.Fatal("DecodeAnchor did not round-trip the built anchor")
	}
	if err := a.MatchesManifest(m, ""); err != nil {
		t.Fatalf("MatchesManifest: %v", err)
	}

	// The committed Parquet fixture must be reproducible byte-for-byte from the
	// same events and footer metadata.
	var buf bytes.Buffer
	w, err := NewSegmentWriter(&buf, WriterOptions{Org: vecOrg, SegmentID: vecSegID})
	if err != nil {
		t.Fatal(err)
	}
	evs := vectorEvents(t)
	for _, ev := range evs {
		if err := w.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent: %v", err)
		}
	}
	res, err := w.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	fixture := mustReadTestdata(t, "small-v1.parquet")
	if !bytes.Equal(buf.Bytes(), fixture) {
		t.Fatalf("writer output differs from committed fixture (got %d bytes sha %s, fixture %d bytes sha %s)",
			buf.Len(), sha256Hex(buf.Bytes()), len(fixture), sha256Hex(fixture))
	}
	if res.ObjectBytes != int64(len(fixture)) || res.ObjectSHA256 != sha256Hex(fixture) {
		t.Fatalf("SegmentResult = %d/%s, want %d/%s", res.ObjectBytes, res.ObjectSHA256, len(fixture), sha256Hex(fixture))
	}
	if res.Org != vecOrg || res.SegmentID != vecSegID || res.FirstSeq != 1 || res.LastSeq != 2 || res.Count != 2 ||
		res.FirstPrevHash != GenesisHashHex || res.LastHash != vecLastHash ||
		res.FirstAt.Format(AtLayout) != "2026-12-19T12:00:00.000000Z" ||
		res.LastAt.Format(AtLayout) != "2026-12-19T12:00:00.000001Z" {
		t.Fatalf("unexpected SegmentResult: %+v", res)
	}

	// The fixture's footer metadata, schema and schema version validate.
	sr, err := OpenSegment(bytes.NewReader(fixture), int64(len(fixture)), Limits{})
	if err != nil {
		t.Fatalf("OpenSegment fixture: %v", err)
	}
	rows := 0
	for {
		row, err := sr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		ev := evs[rows]
		rows++
		if row.Seq != ev.Seq || row.Writer != ev.Writer || !bytes.Equal(row.Body, ev.Body) || row.Hash != hex.EncodeToString(ev.Hash[:]) {
			t.Fatalf("row %d mismatch", rows)
		}
	}
	if rows != 2 {
		t.Fatalf("fixture rows = %d, want 2", rows)
	}
	sum := sr.Summary()
	if sum != res.Summary {
		t.Fatalf("reader summary = %+v, want %+v", sum, res.Summary)
	}
	if err := sr.Close(); err != nil {
		t.Fatal(err)
	}

	// The fixture's footer metadata set is exactly the spec's eight keys.
	mf, err := parquet.OpenFile(bytes.NewReader(fixture), int64(len(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	if len(mf.Metadata().KeyValueMetadata) != 8 {
		t.Fatalf("fixture footer has %d key-values, want 8", len(mf.Metadata().KeyValueMetadata))
	}
	gotKV := map[string]string{}
	for _, kv := range mf.Metadata().KeyValueMetadata {
		gotKV[kv.Key] = kv.Value
	}
	wantKV := footerMetadataFor(vectorSummary())
	for k, v := range wantKV {
		if gotKV[k] != v {
			t.Fatalf("fixture footer %s = %q, want %q", k, gotKV[k], v)
		}
	}
}

func TestS_72_1_FixtureSHA(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	if len(fixture) != vecFixtureSize {
		t.Fatalf("fixture bytes = %d, want %d", len(fixture), vecFixtureSize)
	}
	if got := sha256Hex(fixture); got != vecFixtureSHA {
		t.Fatalf("fixture SHA-256 = %s, want %s", got, vecFixtureSHA)
	}
}
