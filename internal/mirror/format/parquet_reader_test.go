package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress"
	"github.com/parquet-go/parquet-go/compress/brotli"
	"github.com/parquet-go/parquet-go/compress/gzip"
	"github.com/parquet-go/parquet-go/compress/lz4"
	"github.com/parquet-go/parquet-go/compress/snappy"
	"github.com/parquet-go/parquet-go/compress/uncompressed"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/format"
)

func eventRow(t *testing.T, ev events.Event, prevHex, hashHex string) parquet.Row {
	t.Helper()
	at, err := time.Parse(AtLayout, ev.At)
	if err != nil {
		t.Fatal(err)
	}
	return parquet.Row{
		parquet.ValueOf(ev.Org).Level(0, 0, colOrg),
		parquet.ValueOf(ev.Seq).Level(0, 0, colSeq),
		parquet.ValueOf(at.UnixMicro()).Level(0, 0, colAt),
		parquet.ValueOf(ev.Type).Level(0, 0, colType),
		parquet.ValueOf(ev.Actor).Level(0, 0, colActor),
		parquet.ValueOf(ev.Subject).Level(0, 0, colSubject),
		parquet.ValueOf(ev.Writer).Level(0, 0, colWriter),
		parquet.ValueOf(prevHex).Level(0, 0, colPrevHash),
		parquet.ValueOf(hashHex).Level(0, 0, colHash),
		parquet.ValueOf(ev.Body).Level(0, 0, colBody),
	}
}

func footerKV(org, segID string, first, last int64, prev, lastHash string) map[string]string {
	return footerMetadataFor(Summary{
		Org:           org,
		SegmentID:     segID,
		FirstSeq:      first,
		LastSeq:       last,
		FirstPrevHash: prev,
		LastHash:      lastHash,
	})
}

func replaceRowCol(row parquet.Row, col int, val any) parquet.Row {
	out := make(parquet.Row, len(row))
	copy(out, row)
	out[col] = parquet.ValueOf(val).Level(0, 0, col)
	return out
}

func dropRowCol(row parquet.Row, drop int) parquet.Row {
	out := make(parquet.Row, 0, len(row)-1)
	newIdx := 0
	for i, v := range row {
		if i == drop {
			continue
		}
		out = append(out, v.Level(0, 0, newIdx))
		newIdx++
	}
	return out
}

func reorderRow(row parquet.Row, order []int) parquet.Row {
	out := make(parquet.Row, 0, len(order))
	for newIdx, oldIdx := range order {
		v := row[oldIdx]
		// Preserve any definition level on optional-column tests while
		// resetting the column index.
		out = append(out, v.Level(0, int(v.DefinitionLevel()), newIdx))
	}
	return out
}

func rawVectorRows(t *testing.T) ([]parquet.Row, []events.Event) {
	t.Helper()
	evs := vectorEvents(t)
	rows := []parquet.Row{
		eventRow(t, evs[0], GenesisHashHex, vecFirstHash),
		eventRow(t, evs[1], vecFirstHash, vecLastHash),
	}
	return rows, evs
}

func rawTwoRowFile(t *testing.T, rows []parquet.Row, kv map[string]string) []byte {
	t.Helper()
	return writeRawParquet(t, segmentSchema(), rows, rawParquetOptions{kv: kv, skipOK: true})
}

func TestS_72_1_ReadValidRawFile(t *testing.T) {
	rows, _ := rawVectorRows(t)
	file := rawTwoRowFile(t, rows, footerMetadataFor(vectorSummary()))
	got, sum := readAllSegment(t, file, Limits{})
	if len(got) != 2 || sum != vectorSummary() {
		t.Fatalf("raw valid file read: rows=%d sum=%+v", len(got), sum)
	}
	vs, err := VerifySegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil || vs != vectorSummary() {
		t.Fatalf("VerifySegment raw = %+v, %v", vs, err)
	}
}

func TestS_72_1_ReaderSchemaFailures(t *testing.T) {
	rows, evs := rawVectorRows(t)
	row1 := []parquet.Row{rows[0]}
	kv1 := footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, vecFirstHash)

	nodes := func() map[string]parquet.Node {
		m := map[string]parquet.Node{}
		for i, name := range columnNames {
			m[name] = columnNode(i)
		}
		return m
	}
	build := func(rootName string, order []string, ns map[string]parquet.Node) *parquet.Schema {
		g := orderedGroup{Group: parquet.Group{}, order: order}
		for k, v := range ns {
			g.Group[k] = v
		}
		return parquet.NewSchema(rootName, g)
	}
	stdOrder := append([]string(nil), columnNames[:]...)
	cases := []struct {
		name   string
		schema *parquet.Schema
		rows   []parquet.Row
		kv     map[string]string
		want   error
	}{
		{
			"wrong root name",
			func() *parquet.Schema {
				g := orderedGroup{Group: parquet.Group{}, order: stdOrder}
				for k, v := range nodes() {
					g.Group[k] = v
				}
				return parquet.NewSchema("wrong_root", g)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"extra column",
			func() *parquet.Schema {
				ns := nodes()
				ns["extra"] = parquet.Required(parquet.String())
				return build(RootSchemaName, append(append([]string{}, stdOrder...), "extra"), ns)
			}(),
			[]parquet.Row{append(append(parquet.Row{}, row1[0]...), parquet.ValueOf("x").Level(0, 0, 10))}, kv1, ErrSchema,
		},
		{
			"missing column",
			func() *parquet.Schema {
				ns := nodes()
				delete(ns, "hash")
				order := make([]string, 0, len(stdOrder)-1)
				for _, n := range stdOrder {
					if n != "hash" {
						order = append(order, n)
					}
				}
				return build(RootSchemaName, order, ns)
			}(),
			[]parquet.Row{dropRowCol(row1[0], colHash)}, kv1, ErrSchema,
		},
		{
			"optional column",
			func() *parquet.Schema {
				ns := nodes()
				ns["org"] = parquet.Optional(parquet.String())
				return build(RootSchemaName, stdOrder, ns)
			}(),
			[]parquet.Row{replaceRowCol(row1[0], colOrg, "acme")}, kv1, ErrSchema,
		},
		{
			"nested column",
			func() *parquet.Schema {
				ns := nodes()
				ns["org"] = parquet.Required(parquet.Group{"inner": parquet.Required(parquet.String())})
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"reordered columns",
			func() *parquet.Schema {
				order := append([]string(nil), stdOrder...)
				order[0], order[1] = order[1], order[0]
				return build(RootSchemaName, order, nodes())
			}(),
			[]parquet.Row{reorderRow(row1[0], []int{colSeq, colOrg, colAt, colType, colActor, colSubject, colWriter, colPrevHash, colHash, colBody})},
			kv1, ErrSchema,
		},
		{
			"seq int32",
			func() *parquet.Schema {
				ns := nodes()
				ns["seq"] = parquet.Required(parquet.Leaf(parquet.Int32Type))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			[]parquet.Row{replaceRowCol(row1[0], colSeq, int32(1))}, kv1, ErrSchema,
		},
		{
			"seq has INT logical type",
			func() *parquet.Schema {
				ns := nodes()
				ns["seq"] = parquet.Required(parquet.Leaf(parquet.Int64Type))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"at plain int64",
			func() *parquet.Schema {
				ns := nodes()
				ns["at"] = parquet.Required(parquet.Leaf(parquet.Int64Type))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"at timestamp millis",
			func() *parquet.Schema {
				ns := nodes()
				ns["at"] = parquet.Required(parquet.TimestampAdjusted(parquet.Millisecond, true))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"at timestamp not utc",
			func() *parquet.Schema {
				ns := nodes()
				ns["at"] = parquet.Required(parquet.TimestampAdjusted(parquet.Microsecond, false))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"body string logical",
			func() *parquet.Schema {
				ns := nodes()
				ns["body"] = parquet.Required(parquet.String())
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
		{
			"org binary logical",
			func() *parquet.Schema {
				ns := nodes()
				ns["org"] = parquet.Required(parquet.Leaf(parquet.ByteArrayType))
				return build(RootSchemaName, stdOrder, ns)
			}(),
			row1, kv1, ErrSchema,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			file := writeRawParquet(t, tc.schema, tc.rows, rawParquetOptions{kv: tc.kv, skipOK: true})
			_, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
			assertErr(t, err, tc.want)
			assertNoLeak(t, err, "café", "alice", string(evs[0].Body))
		})
	}

	// Every column chunk must be zstd.
	for name, codec := range map[string]compress.Codec{
		"uncompressed": &uncompressed.Codec{},
		"snappy":       &snappy.Codec{},
		"gzip":         &gzip.Codec{},
		"brotli":       &brotli.Codec{},
		"lz4":          &lz4.Codec{},
	} {
		t.Run("compression "+name, func(t *testing.T) {
			file := writeRawParquet(t, segmentSchema(), row1, rawParquetOptions{kv: kv1, codec: codec, skipOK: true})
			_, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
			assertErr(t, err, ErrCompression)
		})
	}

	_ = evs
}

func TestS_72_1_ReaderFooterMetadataFailures(t *testing.T) {
	rows, _ := rawVectorRows(t)
	row1 := []parquet.Row{rows[0]}
	good := footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, vecFirstHash)
	clone := func() map[string]string {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name string
		mut  func(map[string]string)
		want error
	}{
		{"missing key", func(m map[string]string) { delete(m, "mc_last_hash") }, ErrFooterMetadata},
		{"extra key", func(m map[string]string) { m["mc_extra"] = "x" }, ErrFooterMetadata},
		{"wrong format", func(m map[string]string) { m["mc_format"] = "other" }, ErrFooterMetadata},
		{"schema version 2", func(m map[string]string) { m["mc_schema_version"] = "2" }, ErrUnsupportedVersion},
		{"schema version 01", func(m map[string]string) { m["mc_schema_version"] = "01" }, ErrUnsupportedVersion},
		{"schema version empty", func(m map[string]string) { m["mc_schema_version"] = "" }, ErrUnsupportedVersion},
		{"org empty", func(m map[string]string) { m["mc_org"] = "" }, ErrFooterMetadata},
		{"org control", func(m map[string]string) { m["mc_org"] = "a\x01b" }, ErrFooterMetadata},
		{"first_seq zero", func(m map[string]string) { m["mc_first_seq"] = "0" }, ErrFooterMetadata},
		{"first_seq padded", func(m map[string]string) { m["mc_first_seq"] = "01" }, ErrFooterMetadata},
		{"last_seq before first", func(m map[string]string) { m["mc_last_seq"] = "0" }, ErrFooterMetadata},
		{"prev uppercase", func(m map[string]string) { m["mc_first_prev_hash"] = "A" + m["mc_first_prev_hash"][1:] }, ErrFooterMetadata},
		{"last hash bad", func(m map[string]string) { m["mc_last_hash"] = "xyz" }, ErrFooterMetadata},
		{"segment id uppercase", func(m map[string]string) { m["mc_segment_id"] = strings.ToUpper(m["mc_segment_id"]) }, ErrFooterMetadata},
		{"genesis nonzero", func(m map[string]string) { m["mc_first_prev_hash"] = strings.Repeat("a", 64) }, ErrChain},
		{"count mismatch", func(m map[string]string) { m["mc_last_seq"] = "2" }, ErrChain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kv := clone()
			tc.mut(kv)
			file := writeRawParquet(t, segmentSchema(), row1, rawParquetOptions{kv: kv, skipOK: true})
			_, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
			assertErr(t, err, tc.want)
		})
	}

	// A row whose sequence/prev_hash does not match the footer endpoints is
	// rejected when streaming rows.
	kvFirstPrev := clone()
	kvFirstPrev["mc_first_seq"] = "2"
	kvFirstPrev["mc_last_seq"] = "2"
	kvFirstPrev["mc_first_prev_hash"] = strings.Repeat("a", 64)
	fileFirstPrev := writeRawParquet(t, segmentSchema(), row1, rawParquetOptions{kv: kvFirstPrev, skipOK: true})
	srFP, err := OpenSegment(bytes.NewReader(fileFirstPrev), int64(len(fileFirstPrev)), Limits{})
	if err != nil {
		assertErr(t, err, ErrChain)
	} else {
		_, nerr := srFP.Next()
		assertErr(t, nerr, ErrChain)
		_ = srFP.Close()
	}

	// Direct duplicate-key validation (maps cannot express duplicates).
	list := make([]format.KeyValue, 0, len(good)+1)
	for _, k := range footerKeys {
		list = append(list, format.KeyValue{Key: k, Value: good[k]})
	}
	list = append(list, format.KeyValue{Key: "mc_format", Value: FormatParquet})
	_, err = validateFooterKV(list)
	assertErr(t, err, ErrFooterMetadata)
	list2 := append([]format.KeyValue{list[0], {Key: "unknown", Value: "x"}}, list[1:len(footerKeys)]...)
	_, err = validateFooterKV(list2)
	assertErr(t, err, ErrFooterMetadata)

	// Footer last_hash mismatch is caught at EOF after all rows validated.
	rows2, _ := rawVectorRows(t)
	kv := footerKV(vecOrg, vecSegID, 1, 2, GenesisHashHex, strings.Repeat("e", 64))
	file := rawTwoRowFile(t, rows2, kv)
	sr, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer sr.Close()
	for i := 0; i < 2; i++ {
		if _, err := sr.Next(); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
	}
	_, err = sr.Next()
	assertErr(t, err, ErrChain)
}

func TestS_72_1_ReaderCorruptionAndTruncation(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	// Short/truncated inputs.
	for _, n := range []int{0, 1, 3, 4, 8, 11} {
		_, err := OpenSegment(bytes.NewReader(fixture[:n]), int64(n), Limits{})
		assertErr(t, err, ErrTruncated)
	}
	// Bad magic / trailer / encrypted marker.
	badHeader := append([]byte(nil), fixture...)
	badHeader[0] = 'X'
	_, err := OpenSegment(bytes.NewReader(badHeader), int64(len(badHeader)), Limits{})
	assertErr(t, err, ErrInvalidParquet)

	badTrailer := append([]byte(nil), fixture...)
	badTrailer[len(badTrailer)-1] = 'X'
	_, err = OpenSegment(bytes.NewReader(badTrailer), int64(len(badTrailer)), Limits{})
	assertErr(t, err, ErrInvalidParquet)

	pare := append([]byte(nil), fixture...)
	copy(pare[:4], "PARE")
	copy(pare[len(pare)-4:], "PARE")
	_, err = OpenSegment(bytes.NewReader(pare), int64(len(pare)), Limits{})
	assertErr(t, err, ErrInvalidParquet)

	// Truncation removing the trailer is rejected; appending garbage is rejected.
	for _, data := range [][]byte{
		fixture[:len(fixture)-4],
		append(append([]byte(nil), fixture...), []byte("garbage")...),
	} {
		_, err := OpenSegment(bytes.NewReader(data), int64(len(data)), Limits{})
		assertErr(t, err, ErrInvalidParquet)
	}

	// Declared footer length checks happen before parsing/allocating.
	declared := func(n uint32) []byte {
		b := append([]byte(nil), fixture...)
		binary.LittleEndian.PutUint32(b[len(b)-8:len(b)-4], n)
		return b
	}
	_, err = OpenSegment(bytes.NewReader(declared(0)), int64(len(fixture)), Limits{})
	assertErr(t, err, ErrInvalidParquet)
	_, err = OpenSegment(bytes.NewReader(declared(uint32(len(fixture)))), int64(len(fixture)), Limits{})
	assertErr(t, err, ErrTruncated)
	_, err = OpenSegment(bytes.NewReader(declared(uint32(len(fixture)-12))), int64(len(fixture)), Limits{})
	if err == nil {
		t.Fatal("footer overlapping header accepted")
	}
	_, err = OpenSegment(bytes.NewReader(declared(uint32(MaxManifestBytes))), int64(len(fixture)), Limits{MaxFooterBytes: 100})
	assertErr(t, err, ErrLimits)

	// Corrupt a data page header; Open may succeed, Next must fail closed
	// without leaking the body.
	pf, err := parquet.OpenFile(bytes.NewReader(fixture), int64(len(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	bodyChunk := pf.Metadata().RowGroups[0].Columns[colBody].MetaData
	off := int(bodyChunk.DataPageOffset)
	corrupt := append([]byte(nil), fixture...)
	if off <= 0 || off >= len(corrupt) {
		t.Fatalf("unexpected body page offset %d", off)
	}
	corrupt[off] ^= 0xff
	sr, err := OpenSegment(bytes.NewReader(corrupt), int64(len(corrupt)), Limits{})
	if err == nil {
		for {
			_, nerr := sr.Next()
			if nerr == io.EOF {
				t.Fatal("corrupted page decoded without error")
			}
			if nerr != nil {
				assertNoLeak(t, nerr, "café", "alice", "fixture.added")
				if !errors.Is(nerr, ErrInvalidParquet) && !errors.Is(nerr, ErrChain) && !errors.Is(nerr, ErrBodyInvalid) && !errors.Is(nerr, ErrRowColumns) {
					t.Fatalf("unexpected corruption error: %v", nerr)
				}
				break
			}
		}
		_ = sr.Close()
	} else {
		assertErr(t, err, ErrInvalidParquet)
	}
}

func TestS_72_1_ReaderLimitsBeforeRead(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	size := int64(len(fixture))
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{MaxObjectBytes: size - 1}); err == nil {
		t.Fatal("oversized object accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{MaxFooterBytes: 10}); err == nil {
		t.Fatal("oversized footer accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{RowGroupMaxRows: 1}); err == nil {
		t.Fatal("oversized row group rows accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{RowGroupMaxBytes: 1}); err == nil {
		t.Fatal("oversized row group bytes accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{SegmentMaxEvents: 1}); err == nil {
		t.Fatal("oversized segment events accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{SegmentMaxBodyBytes: -1}); err == nil {
		t.Fatal("negative limit accepted")
	} else {
		assertErr(t, err, ErrLimits)
	}
	// A valid object under the declared limits, but its raw body bytes exceed
	// the configured segment body bound: rejected when streaming the row.
	sr, err := OpenSegment(bytes.NewReader(fixture), size, Limits{SegmentMaxBodyBytes: 1})
	if err != nil {
		t.Fatalf("Open with small body bound: %v", err)
	}
	defer sr.Close()
	_, err = sr.Next()
	assertErr(t, err, ErrLimits)
}

func TestS_72_1_ReaderRowFailures(t *testing.T) {
	rows, evs := rawVectorRows(t)
	row1, row2 := rows[0], rows[1]
	kv2 := footerMetadataFor(vectorSummary())

	twoRowCases := []struct {
		name string
		rows []parquet.Row
		kv   map[string]string
		want error
	}{
		{"reordered rows", []parquet.Row{row2, row1}, kv2, ErrChain},
		{"duplicate row", []parquet.Row{row1, row1}, kv2, ErrChain},
		{"row 2 prev mismatch", []parquet.Row{row1, replaceRowCol(row2, colPrevHash, strings.Repeat("1", 64))}, kv2, ErrChain},
		{"row 2 hash mismatch", []parquet.Row{row1, replaceRowCol(row2, colHash, strings.Repeat("2", 64))}, kv2, ErrChain},
		{"row 2 hash uppercase", []parquet.Row{row1, replaceRowCol(row2, colHash, strings.ToUpper(vecLastHash))}, kv2, ErrChain},
		{"row 1 prev nonzero", []parquet.Row{replaceRowCol(row1, colPrevHash, strings.Repeat("3", 64)), row2}, kv2, ErrChain},
		{"row 1 actor mismatch", []parquet.Row{replaceRowCol(row1, colActor, "mallory"), row2}, kv2, ErrRowColumns},
		{"row 1 org mismatch", []parquet.Row{replaceRowCol(row1, colOrg, "beta"), row2}, kv2, ErrRowColumns},
		{"row 1 type mismatch", []parquet.Row{replaceRowCol(row1, colType, "fixture.removed"), row2}, kv2, ErrRowColumns},
		{"row 1 subject mismatch", []parquet.Row{replaceRowCol(row1, colSubject, "s2"), row2}, kv2, ErrRowColumns},
		{"row 1 writer mismatch", []parquet.Row{replaceRowCol(row1, colWriter, "mc_signer"), row2}, kv2, ErrRowColumns},
		{"row 1 at mismatch", []parquet.Row{replaceRowCol(row1, colAt, int64(1797681600000001)), row2}, kv2, ErrRowColumns},
		{"row 1 body noncanonical", []parquet.Row{replaceRowCol(row1, colBody, []byte(string(evs[0].Body)+" ")), row2}, kv2, ErrChain},
	}
	for _, tc := range twoRowCases {
		t.Run(tc.name, func(t *testing.T) {
			file := rawTwoRowFile(t, tc.rows, tc.kv)
			sr, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
			if err != nil {
				// Some metadata-level conflicts fail at Open.
				assertErr(t, err, tc.want)
				return
			}
			defer sr.Close()
			var rerr error
			for {
				_, rerr = sr.Next()
				if rerr != nil {
					break
				}
			}
			assertErr(t, rerr, tc.want)
			assertNoLeak(t, rerr, "café", "alice", "mallory", "fixture.added", string(evs[0].Body))
		})
	}

	// Single-row body tampering: recompute row and footer hashes so the row
	// reaches strict canonical body decoding and fails with ErrBodyInvalid.
	baseBody1 := string(evs[0].Body)
	body2 := string(evs[1].Body)
	bodyCases := []struct {
		name string
		body []byte
	}{
		{"trailing whitespace", []byte(baseBody1 + " ")},
		{"key reorder", []byte(strings.Replace(baseBody1, `{"actor":"alice","at":"2026-12-19T12:00:00.000000Z",`, `{"at":"2026-12-19T12:00:00.000000Z","actor":"alice",`, 1))},
		{"float payload", []byte(strings.Replace(body2, `"n":7`, `"n":7.0`, 1))},
		{"duplicate key", []byte(strings.Replace(baseBody1, `{"actor":"alice"`, `{"actor":"alice","actor":"alice"`, 1))},
		{"lone surrogate", []byte(strings.Replace(baseBody1, `"actor":"alice"`, `"actor":"al\u005cud800ice"`, 1))},
		{"invalid utf8", bytes.Replace([]byte(baseBody1), []byte(`"actor":"alice"`), []byte("\"actor\":\"al\xffce\""), 1)},
		{"unknown field", []byte(strings.TrimSuffix(baseBody1, "}") + `,"x":1}`)},
		{"missing field", []byte(strings.Replace(baseBody1, `"actor":"alice",`, ``, 1))},
		{"wrong version", []byte(strings.Replace(baseBody1, `"v":1`, `"v":2`, 1))},
	}
	for _, tc := range bodyCases {
		t.Run("body "+tc.name, func(t *testing.T) {
			newHash := events.Hash([32]byte{}, tc.body)
			hashHex := hexHash(newHash)
			row := replaceRowCol(row1, colBody, tc.body)
			row = replaceRowCol(row, colHash, hashHex)
			kv := footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, hashHex)
			file := rawTwoRowFile(t, []parquet.Row{row}, kv)
			sr, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			defer sr.Close()
			_, err = sr.Next()
			assertErr(t, err, ErrBodyInvalid)
			assertNoLeak(t, err, "café", "alice", "fixture.added", "settled", string(tc.body))
		})
	}

	// Writer role outside mc_app/mc_worker/mc_signer is rejected.
	badWriterEv := makeEvent(t, vecOrg, 1, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), "fixture.added", "alice", "s1", "mc_other", map[string]any{}, [32]byte{})
	badWriterRow := eventRow(t, badWriterEv, GenesisHashHex, hexHash(badWriterEv.Hash))
	file := rawTwoRowFile(t, []parquet.Row{badWriterRow}, footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, hexHash(badWriterEv.Hash)))
	sr, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sr.Next()
	assertErr(t, err, ErrRowColumns)
	_ = sr.Close()

	// Seq column matches the chain but the canonical envelope has another seq.
	ev2 := evs[1]
	row := eventRow(t, ev2, GenesisHashHex, hexHash(events.Hash([32]byte{}, ev2.Body)))
	_ = replaceRowCol(row, colSeq, ev2.Seq)
	// Row seq column must be 1 (expected); keep body seq 2.
	row = replaceRowCol(row, colSeq, int64(1))
	row = replaceRowCol(row, colAt, func() int64 { at, _ := time.Parse(AtLayout, ev2.At); return at.UnixMicro() }())
	h := events.Hash([32]byte{}, ev2.Body)
	row = replaceRowCol(row, colHash, hexHash(h))
	file = rawTwoRowFile(t, []parquet.Row{row}, footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, hexHash(h)))
	sr, err = OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sr.Next()
	assertErr(t, err, ErrRowColumns)
	_ = sr.Close()

	// Oversized raw body hits the per-row byte limit (hash is valid).
	huge := bytes.Repeat([]byte("x"), events.MaxBodyBytes+1)
	hugeHash := events.Hash([32]byte{}, huge)
	hugeRow := replaceRowCol(row1, colBody, huge)
	hugeRow = replaceRowCol(hugeRow, colHash, hexHash(hugeHash))
	file = rawTwoRowFile(t, []parquet.Row{hugeRow}, footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, hexHash(hugeHash)))
	sr, err = OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sr.Next()
	assertErr(t, err, ErrLimits)
	_ = sr.Close()

	// Empty segment (valid empty parquet) is rejected.
	emptyKV := footerKV(vecOrg, vecSegID, 1, 1, GenesisHashHex, vecFirstHash)
	emptyFile := writeRawParquet(t, segmentSchema(), nil, rawParquetOptions{kv: emptyKV, skipOK: true})
	_, err = OpenSegment(bytes.NewReader(emptyFile), int64(len(emptyFile)), Limits{})
	assertErr(t, err, ErrEmptySegment)
}

func hexHash(h [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range h {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}

var _ = zstd.SpeedDefault
