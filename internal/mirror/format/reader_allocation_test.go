package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
	parquetzstd "github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/encoding/thrift"
	"github.com/parquet-go/parquet-go/format"
)

type columnHeaderRewrite struct {
	header func(*format.PageHeader)
	body   func([]byte) []byte
}

// rewriteColumnChunkFile rewrites the single page of one column chunk in a
// valid fixture, adjusts every shifted input/base offset and rebuilds the
// footer so the object reaches the reader's page scan.
func rewriteColumnChunkFile(t *testing.T, src []byte, colIdx int, mut columnHeaderRewrite) []byte {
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
	for gi := range newMeta.RowGroups {
		rg := newMeta.RowGroups[gi]
		rg.Columns = append([]format.ColumnChunk(nil), rg.Columns...)
		newMeta.RowGroups[gi] = rg
	}
	rg := newMeta.RowGroups[0]
	col := rg.Columns[colIdx]
	cm := col.MetaData
	if cm.DictionaryPageOffset != 0 {
		t.Fatalf("fixture column %d unexpectedly has dictionary page", colIdx)
	}
	base := cm.DataPageOffset
	chunkEnd := base + cm.TotalCompressedSize
	if base < 4 || chunkEnd > int64(footerStart) {
		t.Fatalf("bad fixture column %d chunk %d..%d (footer %d)", colIdx, base, chunkEnd, footerStart)
	}
	oldChunk := append([]byte(nil), src[base:chunkEnd]...)
	proto := thrift.CompactProtocol{}
	reader := proto.NewReaderFromBytes(append([]byte(nil), oldChunk...))
	var hdr format.PageHeader
	if err := thrift.NewDecoder(reader).Decode(&hdr); err != nil {
		t.Fatalf("decode column %d page header: %v", colIdx, err)
	}
	headerLen := reader.BytesRead()
	if headerLen <= 0 || headerLen+int(hdr.CompressedPageSize) != len(oldChunk) {
		t.Fatalf("fixture column %d chunk is not a single page (header %d compressed %d chunk %d)",
			colIdx, headerLen, hdr.CompressedPageSize, len(oldChunk))
	}
	oldBody := oldChunk[headerLen : headerLen+int(hdr.CompressedPageSize)]
	body := oldBody
	if mut.header != nil {
		mut.header(&hdr)
	}
	if mut.body != nil {
		body = mut.body(oldBody)
	}
	hdr.CompressedPageSize = int32(len(body))
	if hdr.UncompressedPageSize <= 0 || hdr.CompressedPageSize <= 0 {
		t.Fatalf("rewritten column %d page has invalid sizes %d/%d", colIdx, hdr.CompressedPageSize, hdr.UncompressedPageSize)
	}
	var hb bytes.Buffer
	if err := thrift.NewEncoder(proto.NewWriter(&hb)).Encode(&hdr); err != nil {
		t.Fatalf("encode column %d page header: %v", colIdx, err)
	}
	newChunk := append(append([]byte(nil), hb.Bytes()...), body...)
	delta := int64(len(newChunk)) - int64(len(oldChunk))

	cm.TotalCompressedSize = int64(len(newChunk))
	cm.TotalUncompressedSize = int64(len(hb.Bytes())) + int64(hdr.UncompressedPageSize)
	col.MetaData = cm
	rg.Columns[colIdx] = col

	var rgCompressed, rgUncompressed int64
	for ci := range rg.Columns {
		c := rg.Columns[ci]
		if ci != colIdx {
			if c.MetaData.DataPageOffset >= chunkEnd {
				c.MetaData.DataPageOffset += delta
			}
			if c.MetaData.DictionaryPageOffset >= chunkEnd && c.MetaData.DictionaryPageOffset != 0 {
				c.MetaData.DictionaryPageOffset += delta
			}
			if c.MetaData.IndexPageOffset >= chunkEnd && c.MetaData.IndexPageOffset != 0 {
				c.MetaData.IndexPageOffset += delta
			}
			if c.MetaData.BloomFilterOffset >= chunkEnd && c.MetaData.BloomFilterOffset != 0 {
				c.MetaData.BloomFilterOffset += delta
			}
			rg.Columns[ci] = c
		}
		c = rg.Columns[ci]
		if c.OffsetIndexOffset >= chunkEnd && c.OffsetIndexOffset != 0 {
			c.OffsetIndexOffset += delta
		}
		if c.ColumnIndexOffset >= chunkEnd && c.ColumnIndexOffset != 0 {
			c.ColumnIndexOffset += delta
		}
		rg.Columns[ci] = c
		rgCompressed += rg.Columns[ci].MetaData.TotalCompressedSize
		rgUncompressed += rg.Columns[ci].MetaData.TotalUncompressedSize
	}
	rg.TotalCompressedSize = rgCompressed
	rg.TotalByteSize = rgUncompressed
	newMeta.RowGroups[0] = rg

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

func assertSanitizedRejectAlloc(t *testing.T, data []byte, want error) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	sr, err := OpenSegment(bytes.NewReader(data), int64(len(data)), Limits{})
	if err == nil {
		_, nerr := sr.Next()
		_ = sr.Close()
		err = nerr
	}
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("hostile object was accepted")
	}
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want %v", err, want)
	}
	if delta := after.TotalAlloc - before.TotalAlloc; delta > 1<<20 {
		t.Fatalf("rejecting hostile object allocated %d bytes", delta)
	}
	assertNoLeak(t, err, "café", "alice", "fixture.added", "signer.fact", "mc_signer")
}

func deltaBinaryPackedBomb(total uint64) []byte {
	var b []byte
	b = binary.AppendUvarint(b, 65536) // block size
	b = binary.AppendUvarint(b, 1)     // mini blocks per block
	b = binary.AppendUvarint(b, total)
	b = binary.AppendVarint(b, 0) // first value
	blocks := (total - 1 + 65535) / 65536
	for i := uint64(0); i < blocks; i++ {
		b = append(b, 0) // min delta varint
		b = append(b, 0) // one mini block, bit width zero
	}
	return b
}

func TestS_72_1_ReaderRejectsDeltaBinaryPackedBomb(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	payload := deltaBinaryPackedBomb(2_000_000)
	if len(payload) != 70 {
		t.Fatalf("bomb payload = %d bytes, want 70", len(payload))
	}
	compressed, err := (&parquetzstd.Codec{Level: parquetzstd.SpeedDefault}).Encode(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	data := rewriteColumnChunkFile(t, fixture, colSeq, columnHeaderRewrite{
		header: func(h *format.PageHeader) {
			v := &h.DataPageHeaderV2.V
			v.NumValues = 2
			v.NumNulls = 0
			v.NumRows = 2
			v.Encoding = format.DeltaBinaryPacked
			v.DefinitionLevelsByteLength = 0
			v.RepetitionLevelsByteLength = 0
			v.IsCompressed = thrift.New(true)
			h.UncompressedPageSize = int32(len(payload))
			h.CompressedPageSize = int32(len(compressed))
		},
		body: func([]byte) []byte { return compressed },
	})
	if len(data) > 4096 {
		t.Fatalf("hostile delta binary packed object is %d bytes", len(data))
	}
	assertSanitizedRejectAlloc(t, data, ErrInvalidParquet)
}

func TestS_72_1_ReaderRejectsDeltaByteArrayPrefixBomb(t *testing.T) {
	const rows = 1000
	start := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	evs := make([]events.Event, 0, rows)
	var prev [32]byte
	for i := 0; i < rows; i++ {
		ev := makeEvent(t, "acme", int64(i+1), start.Add(time.Duration(i)*time.Microsecond),
			"fixture.added", "", "", "mc_app", map[string]any{}, prev)
		evs = append(evs, ev)
		prev = ev.Hash
	}
	src, _ := writeSegment(t, "acme", strings.Repeat("ab", 16), evs, Limits{})

	prefix := make([]int32, rows)
	suffix := make([]int32, rows)
	prefix[0] = 0
	suffix[0] = 4096
	for i := 1; i < rows; i++ {
		prefix[i] = 4096
		suffix[i] = 0
	}
	prefixEncoded, err := (&parquet.DeltaBinaryPacked).EncodeInt32(nil, prefix)
	if err != nil {
		t.Fatal(err)
	}
	suffixEncoded, err := (&parquet.DeltaBinaryPacked).EncodeInt32(nil, suffix)
	if err != nil {
		t.Fatal(err)
	}
	payload := append(append(prefixEncoded, suffixEncoded...), bytes.Repeat([]byte{'A'}, 4096)...)
	compressed, err := (&parquetzstd.Codec{Level: parquetzstd.SpeedDefault}).Encode(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	data := rewriteColumnChunkFile(t, src, colBody, columnHeaderRewrite{
		header: func(h *format.PageHeader) {
			v := &h.DataPageHeaderV2.V
			if v.NumValues != rows {
				t.Fatalf("body page has %d values, want %d", v.NumValues, rows)
			}
			v.Encoding = format.DeltaByteArray
			v.DefinitionLevelsByteLength = 0
			v.RepetitionLevelsByteLength = 0
			v.IsCompressed = thrift.New(true)
			h.UncompressedPageSize = int32(len(payload))
			h.CompressedPageSize = int32(len(compressed))
		},
		body: func([]byte) []byte { return compressed },
	})
	if len(data) > 512*1024 {
		t.Fatalf("hostile prefix-expansion object is %d bytes", len(data))
	}
	assertSanitizedRejectAlloc(t, data, ErrInvalidParquet)
}

func appendCompactListHeader(b []byte, size uint64, elem byte) []byte {
	if size < 15 {
		return append(b, byte(size<<4)|elem)
	}
	b = append(b, 0xF0|elem)
	return binary.AppendUvarint(b, size)
}

func minimalSchemaElements(n int) []byte {
	// Each SchemaElement is field 4 (Name, binary, length 0) plus STOP: 3 bytes.
	return bytes.Repeat([]byte{0x48, 0x00, 0x00}, n)
}

func wrapFooter(footer []byte) []byte {
	out := make([]byte, 0, 4+len(footer)+8)
	out = append(out, "PAR1"...)
	out = append(out, footer...)
	var n [4]byte
	binary.LittleEndian.PutUint32(n[:], uint32(len(footer)))
	out = append(out, n[:]...)
	out = append(out, "PAR1"...)
	return out
}

func TestS_72_1_ReaderRejectsHugeFooterSchemaList(t *testing.T) {
	const elements = 300000
	footer := make([]byte, 0, 920000)
	footer = append(footer, 0x15) // field 1 version i32
	footer = binary.AppendVarint(footer, 2)
	footer = append(footer, 0x19) // field 2 schema list
	footer = appendCompactListHeader(footer, elements, thriftStruct)
	footer = append(footer, minimalSchemaElements(elements)...)
	footer = append(footer, 0x16, 0x00) // field 3 num_rows i64 = 0
	footer = append(footer, 0x19, 0x0C) // field 4 row_groups empty list<struct>
	footer = append(footer, thriftStop) // STOP
	data := wrapFooter(footer)
	if len(data) < 900000 || len(data) > 901000 {
		t.Fatalf("hostile footer object is %d bytes", len(data))
	}
	assertSanitizedRejectAlloc(t, data, ErrSchema)
}

func TestS_72_1_ReaderRejectsHugeFooterRowGroupList(t *testing.T) {
	footer := make([]byte, 0, 128)
	footer = append(footer, 0x15)
	footer = binary.AppendVarint(footer, 2)
	footer = append(footer, 0x19)
	footer = appendCompactListHeader(footer, 1+numColumns, thriftStruct)
	footer = append(footer, minimalSchemaElements(1+numColumns)...)
	footer = append(footer, 0x16, 0x00)
	footer = append(footer, 0x19) // field 4 row_groups list
	footer = appendCompactListHeader(footer, 100000, thriftStruct)
	footer = append(footer, thriftStop)
	data := wrapFooter(footer)
	assertSanitizedRejectAlloc(t, data, ErrLimits)
}

func TestS_72_1_ReaderRejectsHugeFooterKeyValueList(t *testing.T) {
	footer := make([]byte, 0, 128)
	footer = append(footer, 0x15)
	footer = binary.AppendVarint(footer, 2)
	footer = append(footer, 0x19)
	footer = appendCompactListHeader(footer, 1+numColumns, thriftStruct)
	footer = append(footer, minimalSchemaElements(1+numColumns)...)
	footer = append(footer, 0x16, 0x00)
	footer = append(footer, 0x19, 0x0C) // field 4 row_groups empty
	footer = append(footer, 0x19)       // field 5 key_value_metadata list
	footer = appendCompactListHeader(footer, 100000, thriftStruct)
	footer = append(footer, thriftStop)
	data := wrapFooter(footer)
	assertSanitizedRejectAlloc(t, data, ErrFooterMetadata)
}

func TestS_72_1_ReaderRejectsNonCanonicalPages(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	cases := []struct {
		name   string
		mutate func(*format.PageHeader)
	}{
		{
			name: "legacy_data_page_v1",
			mutate: func(h *format.PageHeader) {
				h.Type = format.DataPage
				h.DataPageHeaderV2.Valid = false
				h.DataPageHeader = thrift.New(format.DataPageHeader{
					NumValues:               2,
					Encoding:                format.Plain,
					DefinitionLevelEncoding: format.RLE,
					RepetitionLevelEncoding: format.RLE,
				})
			},
		},
		{
			name:   "rle_dictionary",
			mutate: func(h *format.PageHeader) { h.DataPageHeaderV2.V.Encoding = format.RLEDictionary },
		},
		{
			name:   "plain_dictionary",
			mutate: func(h *format.PageHeader) { h.DataPageHeaderV2.V.Encoding = format.PlainDictionary },
		},
		{
			name:   "delta_length_byte_array",
			mutate: func(h *format.PageHeader) { h.DataPageHeaderV2.V.Encoding = format.DeltaLengthByteArray },
		},
		{
			name: "uncompressed_v2",
			mutate: func(h *format.PageHeader) {
				h.DataPageHeaderV2.V.IsCompressed = thrift.New(false)
			},
		},
		{
			name: "nonzero_level_bytes",
			mutate: func(h *format.PageHeader) {
				h.DataPageHeaderV2.V.DefinitionLevelsByteLength = 1
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := rewriteColumnChunkFile(t, fixture, colBody, columnHeaderRewrite{
				header: tc.mutate,
			})
			assertSanitizedRejectAlloc(t, data, ErrInvalidParquet)
		})
	}
}

func TestS_72_1_WriterCanonicalPlainPages(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	pf, err := parquet.OpenFile(bytes.NewReader(fixture), int64(len(fixture)))
	if err != nil {
		t.Fatal(err)
	}
	md := pf.Metadata()
	for gi, rg := range md.RowGroups {
		for ci, col := range rg.Columns {
			cm := col.MetaData
			if cm.DictionaryPageOffset != 0 {
				t.Fatalf("rg %d col %d has dictionary page", gi, ci)
			}
			if len(cm.Encoding) != 1 || cm.Encoding[0] != format.Plain {
				t.Fatalf("rg %d col %d encodings = %v, want [PLAIN]", gi, ci, cm.Encoding)
			}
			proto := thrift.CompactProtocol{}
			chunk := make([]byte, cm.TotalCompressedSize)
			copy(chunk, fixture[cm.DataPageOffset:cm.DataPageOffset+int64(len(chunk))])
			reader := proto.NewReaderFromBytes(chunk)
			var hdr format.PageHeader
			if err := thrift.NewDecoder(reader).Decode(&hdr); err != nil {
				t.Fatalf("rg %d col %d page header: %v", gi, ci, err)
			}
			if hdr.Type != format.DataPageV2 || hdr.DataPageHeaderV2.V.Encoding != format.Plain {
				t.Fatalf("rg %d col %d page type/encoding = %v/%v, want DATA_PAGE_V2/PLAIN",
					gi, ci, hdr.Type, hdr.DataPageHeaderV2.V.Encoding)
			}
			if reader.BytesRead()+int(hdr.CompressedPageSize) != len(chunk) {
				t.Fatalf("rg %d col %d is not a single canonical page", gi, ci)
			}
		}
	}
}
