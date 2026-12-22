package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/encoding/thrift"
	"github.com/parquet-go/parquet-go/format"
)

type bodyPageMutation struct {
	header         func(*format.PageHeader)
	truncateHeader int
	meta           func(*format.ColumnMetaData)
}

// rewriteBodyColumnFile rebuilds the committed fixture with a modified body
// column page header and/or column metadata, preserving the Parquet magic,
// other column chunks, trailing index bytes and footer.
func rewriteBodyColumnFile(t *testing.T, src []byte, mut bodyPageMutation) []byte {
	t.Helper()
	pf, err := parquet.OpenFile(bytes.NewReader(src), int64(len(src)))
	if err != nil {
		t.Fatal(err)
	}
	footerLen := int(binary.LittleEndian.Uint32(src[len(src)-8 : len(src)-4]))
	footerStart := len(src) - 8 - footerLen
	md := pf.Metadata()
	newMeta := *md
	newMeta.RowGroups = append([]format.RowGroup(nil), md.RowGroups...)
	newMeta.RowGroups[0].Columns = append([]format.ColumnChunk(nil), md.RowGroups[0].Columns...)
	col := newMeta.RowGroups[0].Columns[colBody]
	cm := col.MetaData
	base := cm.DataPageOffset
	if cm.DictionaryPageOffset != 0 {
		base = cm.DictionaryPageOffset
	}
	chunkEnd := base + cm.TotalCompressedSize
	if base < 4 || chunkEnd > int64(footerStart) {
		t.Fatalf("bad fixture body chunk %d..%d (footer %d)", base, chunkEnd, footerStart)
	}
	chunk := append([]byte(nil), src[base:chunkEnd]...)
	proto := thrift.CompactProtocol{}
	reader := proto.NewReaderFromBytes(append([]byte(nil), chunk...))
	var hdr format.PageHeader
	if err := thrift.NewDecoder(reader).Decode(&hdr); err != nil {
		t.Fatalf("decode body page header: %v", err)
	}
	headerLen := reader.BytesRead()
	if headerLen <= 0 || headerLen+int(hdr.CompressedPageSize) > len(chunk) {
		t.Fatalf("bad fixture body page header length %d / compressed %d / chunk %d", headerLen, hdr.CompressedPageSize, len(chunk))
	}
	bodyBytes := chunk[headerLen : headerLen+int(hdr.CompressedPageSize)]
	encodedHeader := chunk[:headerLen]
	if mut.header != nil {
		mut.header(&hdr)
		var hb bytes.Buffer
		if err := thrift.NewEncoder(proto.NewWriter(&hb)).Encode(&hdr); err != nil {
			t.Fatalf("encode body page header: %v", err)
		}
		encodedHeader = hb.Bytes()
	}
	var newChunk []byte
	if mut.truncateHeader > 0 {
		if mut.truncateHeader >= len(encodedHeader) {
			t.Fatalf("truncateHeader %d >= header length %d", mut.truncateHeader, len(encodedHeader))
		}
		newChunk = append([]byte(nil), encodedHeader[:len(encodedHeader)-mut.truncateHeader]...)
	} else {
		newChunk = append(append([]byte(nil), encodedHeader...), bodyBytes...)
	}
	cm.TotalCompressedSize = int64(len(newChunk))
	if mut.meta != nil {
		mut.meta(&cm)
	}
	col.MetaData = cm
	newMeta.RowGroups[0].Columns[colBody] = col
	var rowGroupCompressed int64
	for _, c := range newMeta.RowGroups[0].Columns {
		rowGroupCompressed += c.MetaData.TotalCompressedSize
	}
	newMeta.RowGroups[0].TotalCompressedSize = rowGroupCompressed

	var footer bytes.Buffer
	if err := thrift.NewEncoder(proto.NewWriter(&footer)).Encode(&newMeta); err != nil {
		t.Fatalf("encode footer: %v", err)
	}
	out := make([]byte, 0, int(base)+len(newChunk)+(footerStart-int(chunkEnd))+footer.Len()+8)
	out = append(out, src[:base]...)
	out = append(out, newChunk...)
	out = append(out, src[chunkEnd:footerStart]...)
	out = append(out, footer.Bytes()...)
	var footerLenBuf [4]byte
	binary.LittleEndian.PutUint32(footerLenBuf[:], uint32(footer.Len()))
	out = append(out, footerLenBuf[:]...)
	out = append(out, "PAR1"...)
	return out
}

func TestS_72_1_ReaderHostilePageHeaders(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	const forged = int32(32 * 1024 * 1024)
	cases := []struct {
		name string
		mut  bodyPageMutation
		want error
	}{
		{
			"uncompressed_page_size_32MiB",
			bodyPageMutation{header: func(h *format.PageHeader) { h.UncompressedPageSize = forged }},
			ErrLimits,
		},
		{
			"compressed_page_size_32MiB",
			bodyPageMutation{header: func(h *format.PageHeader) { h.CompressedPageSize = forged }},
			ErrLimits,
		},
		{
			"num_values_32MiB",
			bodyPageMutation{header: func(h *format.PageHeader) { h.DataPageHeaderV2.V.NumValues = forged }},
			ErrLimits,
		},
		{
			"num_values_sum_mismatch",
			bodyPageMutation{header: func(h *format.PageHeader) { h.DataPageHeaderV2.V.NumValues = 1 }},
			ErrInvalidParquet,
		},
		{
			"num_nulls_nonzero",
			bodyPageMutation{header: func(h *format.PageHeader) { h.DataPageHeaderV2.V.NumNulls = 1 }},
			ErrInvalidParquet,
		},
		{
			"num_rows_mismatch",
			bodyPageMutation{header: func(h *format.PageHeader) { h.DataPageHeaderV2.V.NumRows = 1 }},
			ErrInvalidParquet,
		},
		{
			"level_lengths_exceed_compressed",
			bodyPageMutation{header: func(h *format.PageHeader) {
				h.DataPageHeaderV2.V.DefinitionLevelsByteLength = h.CompressedPageSize + 1
			}},
			ErrInvalidParquet,
		},
		{
			"negative_compressed_size",
			bodyPageMutation{header: func(h *format.PageHeader) { h.CompressedPageSize = -1 }},
			ErrInvalidParquet,
		},
		{
			"negative_uncompressed_size",
			bodyPageMutation{header: func(h *format.PageHeader) { h.UncompressedPageSize = -1 }},
			ErrInvalidParquet,
		},
		{
			"unsupported_page_type",
			bodyPageMutation{header: func(h *format.PageHeader) { h.Type = format.IndexPage }},
			ErrInvalidParquet,
		},
		{
			"missing_data_page_v2_header",
			bodyPageMutation{header: func(h *format.PageHeader) { h.DataPageHeaderV2.Valid = false }},
			ErrInvalidParquet,
		},
		{
			"dictionary_page_without_offset",
			bodyPageMutation{header: func(h *format.PageHeader) {
				h.Type = format.DictionaryPage
				h.DataPageHeaderV2.Valid = false
				h.DictionaryPageHeader = thrift.New(format.DictionaryPageHeader{NumValues: 2, Encoding: format.Plain})
			}},
			ErrInvalidParquet,
		},
		{
			"truncated_page_header",
			bodyPageMutation{truncateHeader: 4},
			ErrTruncated,
		},
		{
			"compressed_total_mismatch",
			bodyPageMutation{meta: func(m *format.ColumnMetaData) { m.TotalCompressedSize++ }},
			ErrInvalidParquet,
		},
		{
			"uncompressed_total_mismatch",
			bodyPageMutation{meta: func(m *format.ColumnMetaData) { m.TotalUncompressedSize++ }},
			ErrInvalidParquet,
		},
		{
			"data_page_offset_out_of_bounds",
			bodyPageMutation{meta: func(m *format.ColumnMetaData) {
				m.DataPageOffset += m.TotalCompressedSize
			}},
			ErrInvalidParquet,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteBodyColumnFile(t, fixture, tc.mut)
			if len(data) > 4096 {
				t.Fatalf("hostile fixture unexpectedly large: %d bytes", len(data))
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			sr, err := OpenSegment(bytes.NewReader(data), int64(len(data)), Limits{})
			if err == nil {
				_, nerr := sr.Next()
				_ = sr.Close()
				t.Fatalf("hostile page header accepted (first Next err=%v)", nerr)
			}
			runtime.ReadMemStats(&after)
			if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
				t.Fatalf("rejecting hostile page header allocated %d bytes", delta)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			assertNoLeak(t, err, "café", "alice", "fixture.added", "genesis-unicode", "signer.fact")
		})
	}

	// The unmodified fixture still opens and streams with the same checks.
	if _, sum := readAllSegment(t, fixture, Limits{}); sum != vectorSummary() {
		t.Fatalf("valid fixture summary = %+v, want %+v", sum, vectorSummary())
	}
}

func TestS_72_1_ReaderPageCountAndPageLimits(t *testing.T) {
	rows, _ := rawVectorRows(t)
	// WriteRows chunks input at 64 rows and flushes pages once the tiny page
	// buffer is exceeded, so 130 rows produce several pages per column chunk.
	const manyRows = 130
	multiRows := make([]parquet.Row, manyRows)
	for i := range multiRows {
		multiRows[i] = rows[0]
	}
	file := writeRawParquet(t, segmentSchema(), multiRows, rawParquetOptions{
		kv:         footerKV(vecOrg, vecSegID, 1, manyRows, GenesisHashHex, vecFirstHash),
		skipOK:     true,
		pageBuffer: 1,
	})
	sr, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{})
	if err != nil {
		t.Fatalf("multi-page valid metadata rejected: %v", err)
	}
	_ = sr.Close()
	if _, err := OpenSegment(bytes.NewReader(file), int64(len(file)), Limits{MaxPagesPerChunk: 1}); err == nil {
		t.Fatal("multi-page file accepted with a one-page cap")
	} else {
		assertErr(t, err, ErrLimits)
	}

	fixture := mustReadTestdata(t, "small-v1.parquet")
	size := int64(len(fixture))
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{MaxPageHeaderBytes: 4}); err == nil {
		t.Fatal("fixture accepted with a tiny page header cap")
	} else {
		assertErr(t, err, ErrLimits)
	}
	if _, err := OpenSegment(bytes.NewReader(fixture), size, Limits{MaxPageBytes: 16}); err == nil {
		t.Fatal("fixture accepted with a tiny page cap")
	} else {
		assertErr(t, err, ErrLimits)
	}
	for _, lim := range []Limits{
		{MaxPageBytes: -1},
		{MaxPageHeaderBytes: -1},
		{MaxPagesPerChunk: -1},
	} {
		if _, err := OpenSegment(bytes.NewReader(fixture), size, lim); err == nil {
			t.Fatalf("negative page limit accepted: %+v", lim)
		} else {
			assertErr(t, err, ErrLimits)
		}
	}
}
