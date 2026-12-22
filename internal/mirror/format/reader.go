package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	kzstd "github.com/klauspost/compress/zstd"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/deprecated"
	"github.com/parquet-go/parquet-go/format"
)

type footerInfo struct {
	Org           string
	SegmentID     string
	FirstSeq      int64
	LastSeq       int64
	FirstPrevHash string
	LastHash      string
}

// SegmentReader streams and strictly validates one mc-event-mirror-v1 Parquet
// object from an io.ReaderAt. It verifies the schema, footer metadata,
// compression, limits and every row's chain/body/columns before yielding it.
type SegmentReader struct {
	file     *parquet.File
	meta     *format.FileMetaData
	limits   Limits
	footer   footerInfo
	expected int64 // expected next seq
	r        io.ReaderAt

	rgIndex   int
	rgRows    parquet.Rows
	rgRowIdx  int64
	rowBuf    []parquet.Row
	rowsRead  int64
	bodyBytes int64

	expectedPrev string
	firstAt      time.Time
	lastAt       time.Time
	summary      Summary
	done         bool
	sticky       error
	closed       bool
}

// OpenSegment validates a Parquet object's magic, footer, schema, column
// chunks, compression, footer metadata and every page header before any page
// or row is read or allocated by parquet-go. It rejects objects larger than
// limits.MaxObjectBytes and footers larger than limits.MaxFooterBytes before
// allocating or parsing them.
func OpenSegment(r io.ReaderAt, size int64, limits Limits) (*SegmentReader, error) {
	const op = "open segment"
	if r == nil {
		return nil, newErr(ErrInvalidArgument, op, "", "nil reader")
	}
	lim, err := limits.withDefaults()
	if err != nil {
		return nil, err
	}
	if size < 12 {
		return nil, newErr(ErrTruncated, op, "object", "file is shorter than header and trailer")
	}
	if size > lim.MaxObjectBytes {
		return nil, newErr(ErrLimits, op, "object_bytes", fmt.Sprintf("declared size %d exceeds limit", size))
	}
	var header [4]byte
	if err := readAtExact(r, header[:], 0); err != nil {
		return nil, newErr(ErrTruncated, op, "magic", "cannot read header magic")
	}
	if string(header[:]) != "PAR1" {
		if string(header[:]) == "PARE" {
			return nil, newErr(ErrInvalidParquet, op, "magic", "encrypted footer is not supported")
		}
		return nil, newErr(ErrInvalidParquet, op, "magic", "bad parquet header magic")
	}
	var trailer [8]byte
	if err := readAtExact(r, trailer[:], size-8); err != nil {
		return nil, newErr(ErrTruncated, op, "magic", "cannot read footer trailer")
	}
	if string(trailer[4:]) != "PAR1" {
		if string(trailer[4:]) == "PARE" {
			return nil, newErr(ErrInvalidParquet, op, "magic", "encrypted footer is not supported")
		}
		return nil, newErr(ErrInvalidParquet, op, "magic", "bad parquet footer magic")
	}
	footerLen := int64(binary.LittleEndian.Uint32(trailer[:4]))
	if footerLen == 0 {
		return nil, newErr(ErrInvalidParquet, op, "footer", "zero footer length")
	}
	if footerLen > lim.MaxFooterBytes {
		return nil, newErr(ErrLimits, op, "footer_bytes", fmt.Sprintf("declared footer %d exceeds limit", footerLen))
	}
	if footerLen > size-12 {
		return nil, newErr(ErrTruncated, op, "footer", "footer length does not fit in file")
	}
	footerStart := size - 8 - footerLen
	// Small footers are read once into a bounded buffer and scanned from
	// memory; larger footers are scanned directly from the ReaderAt without
	// allocation and only read after the scan accepts them. Hostile large
	// footers are therefore rejected before any footer-sized allocation.
	const maxCapturedFooterBytes = 64 * 1024
	var footerBytes []byte
	var scanR io.ReaderAt = r
	scanStart, scanEnd := footerStart, size-8
	if footerLen <= maxCapturedFooterBytes {
		footerBytes = make([]byte, footerLen)
		if err := readAtExact(r, footerBytes, footerStart); err != nil {
			return nil, newErr(ErrTruncated, op, "footer", "cannot read parquet footer")
		}
		scanR = bytes.NewReader(footerBytes)
		scanStart, scanEnd = 0, footerLen
	}
	if err := scanFooter(scanR, scanStart, scanEnd, lim); err != nil {
		return nil, err
	}
	if footerBytes == nil {
		footerBytes = make([]byte, footerLen)
		if err := readAtExact(r, footerBytes, footerStart); err != nil {
			return nil, newErr(ErrTruncated, op, "footer", "cannot read parquet footer")
		}
	}
	cached := &footerCacheReaderAt{r: r, start: footerStart, end: size - 8, data: footerBytes}
	file, err := parquet.OpenFile(cached, size, parquet.SkipPageIndex(true), parquet.SkipBloomFilters(true))
	if err != nil {
		return nil, newErr(ErrInvalidParquet, op, "footer", "cannot parse parquet footer")
	}
	info, err := validateMetadata(file, r, lim)
	if err != nil {
		return nil, err
	}
	sr := &SegmentReader{
		file:         file,
		meta:         file.Metadata(),
		limits:       lim,
		footer:       info,
		expected:     info.FirstSeq,
		expectedPrev: info.FirstPrevHash,
		r:            r,
		rowBuf:       make([]parquet.Row, 1),
	}
	return sr, nil
}

type footerCacheReaderAt struct {
	r     io.ReaderAt
	start int64
	end   int64
	data  []byte
}

func (c *footerCacheReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= c.start && int64(len(p)) <= c.end-off {
		start := off - c.start
		copy(p, c.data[start:start+int64(len(p))])
		return len(p), nil
	}
	return c.r.ReadAt(p, off)
}

func readAtExact(r io.ReaderAt, p []byte, off int64) error {
	n, err := r.ReadAt(p, off)
	if n == len(p) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

func parseCanonicalDecimal(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func validateMetadata(file *parquet.File, r io.ReaderAt, lim Limits) (footerInfo, error) {
	const op = "validate segment"
	var info footerInfo
	md := file.Metadata()
	if md.Version != 1 && md.Version != 2 {
		return info, newErr(ErrInvalidParquet, op, "version", "unsupported parquet metadata version")
	}
	if md.EncryptionAlgorithm.Value != nil || len(md.FooterSigningKeyMetadata) != 0 {
		return info, newErr(ErrInvalidParquet, op, "encryption", "encrypted parquet is not supported")
	}
	if err := validateSchemaElements(md.Schema); err != nil {
		return info, err
	}
	kv, err := validateFooterKV(md.KeyValueMetadata)
	if err != nil {
		return info, err
	}
	info = kv
	if info.FirstSeq == 1 {
		if info.FirstPrevHash != GenesisHashHex {
			return info, newErr(ErrChain, op, "first_prev_hash", "first_seq 1 requires the all-zero genesis hash")
		}
	} else if info.FirstPrevHash == GenesisHashHex {
		return info, newErr(ErrChain, op, "first_prev_hash", "nonzero first_seq requires a non-zero previous hash")
	}
	if md.NumRows < 1 {
		return info, newErr(ErrEmptySegment, op, "rows", "segment has no rows")
	}
	if md.NumRows > lim.SegmentMaxEvents {
		return info, newErr(ErrLimits, op, "rows", fmt.Sprintf("segment rows %d exceed limit", md.NumRows))
	}
	wantRows := info.LastSeq - info.FirstSeq + 1
	if wantRows < 1 || md.NumRows != wantRows {
		return info, newErr(ErrChain, op, "count", "row count does not match footer sequence range")
	}
	if len(md.RowGroups) == 0 {
		return info, newErr(ErrEmptySegment, op, "row_groups", "segment has no row groups")
	}
	if int64(len(md.RowGroups)) > lim.MaxRowGroupsPerSegment {
		return info, newErr(ErrLimits, op, "row_groups", "row group count exceeds limit")
	}
	var totalRows int64
	for gi, rg := range md.RowGroups {
		if len(rg.SortingColumns) != 0 {
			return info, newErr(ErrInvalidParquet, op, "sorting", "sorting columns are not supported")
		}
		if rg.NumRows < 1 {
			return info, newErr(ErrInvalidParquet, op, "row_group", "row group has no rows")
		}
		if rg.NumRows > lim.RowGroupMaxRows {
			return info, newErr(ErrLimits, op, "row_group", fmt.Sprintf("row group %d row count %d exceeds limit", gi, rg.NumRows))
		}
		if rg.TotalByteSize < 0 || rg.TotalByteSize > lim.RowGroupMaxBytes {
			return info, newErr(ErrLimits, op, "row_group", fmt.Sprintf("row group %d uncompressed bytes exceed limit", gi))
		}
		if rg.TotalCompressedSize < 0 || rg.TotalCompressedSize > file.Size() {
			return info, newErr(ErrInvalidParquet, op, "row_group", "invalid compressed size")
		}
		if len(rg.Columns) != numColumns {
			return info, newErr(ErrSchema, op, "columns", "row group does not have exactly 10 columns")
		}
		var rowGroupUncompressed int64
		for ci, col := range rg.Columns {
			if err := validateColumnChunk(r, ci, col, rg.NumRows, file.Size(), lim); err != nil {
				return info, err
			}
			if col.MetaData.TotalUncompressedSize > lim.RowGroupMaxBytes-rowGroupUncompressed {
				return info, newErr(ErrLimits, op, "row_group", fmt.Sprintf("row group %d uncompressed bytes exceed limit", gi))
			}
			rowGroupUncompressed += col.MetaData.TotalUncompressedSize
		}
		totalRows += rg.NumRows
	}
	if totalRows != md.NumRows {
		return info, newErr(ErrInvalidParquet, op, "rows", "row group row counts do not sum to file row count")
	}
	return info, nil
}

func validateSchemaElements(schema []format.SchemaElement) error {
	const op = "schema"
	if len(schema) != 1+numColumns {
		return newErr(ErrSchema, op, "root", "schema does not have exactly root plus 10 flat columns")
	}
	root := schema[0]
	if root.Name != RootSchemaName {
		return newErr(ErrSchema, op, "root", "root schema name is not mc_event_mirror_v1")
	}
	if root.Type.Valid || root.TypeLength.Valid || root.RepetitionType.Valid {
		return newErr(ErrSchema, op, "root", "root must be a group without repetition or physical type")
	}
	if !root.NumChildren.Valid || root.NumChildren.V != numColumns {
		return newErr(ErrSchema, op, "root", "root must have exactly 10 children")
	}
	if root.ConvertedType.Valid || root.Scale.Valid || root.Precision.Valid || root.FieldID != 0 || root.LogicalType.Value != nil {
		return newErr(ErrSchema, op, "root", "root has unexpected annotations")
	}
	for i := 0; i < numColumns; i++ {
		se := schema[i+1]
		name := columnNames[i]
		if se.Name != name {
			return newErr(ErrSchema, op, name, "column name or order mismatch")
		}
		if se.NumChildren.Valid {
			return newErr(ErrSchema, op, name, "column must be a flat leaf")
		}
		if !se.RepetitionType.Valid || se.RepetitionType.V != format.Required {
			return newErr(ErrSchema, op, name, "column must be REQUIRED")
		}
		if se.TypeLength.Valid || se.Scale.Valid || se.Precision.Valid || se.FieldID != 0 {
			return newErr(ErrSchema, op, name, "column has unexpected type annotations")
		}
		if !se.Type.Valid {
			return newErr(ErrSchema, op, name, "column is missing physical type")
		}
		switch i {
		case colSeq:
			if se.Type.V != format.Int64 {
				return newErr(ErrSchema, op, name, "physical type must be INT64")
			}
			if se.LogicalType.Value != nil || se.ConvertedType.Valid {
				return newErr(ErrSchema, op, name, "seq must have no logical or converted type")
			}
		case colAt:
			if se.Type.V != format.Int64 {
				return newErr(ErrSchema, op, name, "physical type must be INT64")
			}
			ts, ok := se.LogicalType.Value.(*format.TimestampType)
			if !ok || !ts.IsAdjustedToUTC {
				return newErr(ErrSchema, op, name, "at must be TIMESTAMP(isAdjustedToUTC=true, unit=MICROS)")
			}
			if _, ok := ts.Unit.Value.(*format.MicroSeconds); !ok {
				return newErr(ErrSchema, op, name, "at must use MICROS timestamp unit")
			}
			if !se.ConvertedType.Valid || se.ConvertedType.V != deprecated.TimestampMicros {
				return newErr(ErrSchema, op, name, "at must have converted type TIMESTAMP_MICROS")
			}
		case colBody:
			if se.Type.V != format.ByteArray {
				return newErr(ErrSchema, op, name, "physical type must be BYTE_ARRAY")
			}
			if se.LogicalType.Value != nil || se.ConvertedType.Valid {
				return newErr(ErrSchema, op, name, "body must be BINARY with no logical or converted type")
			}
		default:
			if se.Type.V != format.ByteArray {
				return newErr(ErrSchema, op, name, "physical type must be BYTE_ARRAY")
			}
			if _, ok := se.LogicalType.Value.(*format.StringType); !ok {
				return newErr(ErrSchema, op, name, "logical type must be STRING")
			}
			if !se.ConvertedType.Valid || se.ConvertedType.V != deprecated.UTF8 {
				return newErr(ErrSchema, op, name, "converted type must be UTF8")
			}
		}
	}
	return nil
}

func validateFooterKV(list []format.KeyValue) (footerInfo, error) {
	const op = "footer metadata"
	var info footerInfo
	if len(list) != len(footerKeys) {
		return info, newErr(ErrFooterMetadata, op, "keyvalue", "metadata must contain exactly eight keys")
	}
	vals := make(map[string]string, len(list))
	want := map[string]bool{}
	for _, k := range footerKeys {
		want[k] = true
	}
	for _, kv := range list {
		if !want[kv.Key] {
			return info, newErr(ErrFooterMetadata, op, "keyvalue", "unknown footer metadata key")
		}
		if _, dup := vals[kv.Key]; dup {
			return info, newErr(ErrFooterMetadata, op, kv.Key, "duplicate footer metadata key")
		}
		vals[kv.Key] = kv.Value
	}
	for _, k := range footerKeys {
		if _, ok := vals[k]; !ok {
			return info, newErr(ErrFooterMetadata, op, k, "missing footer metadata key")
		}
	}
	if vals["mc_format"] != FormatParquet {
		return info, newErr(ErrFooterMetadata, op, "mc_format", "must be mc-event-mirror-parquet")
	}
	if vals["mc_schema_version"] != "1" {
		return info, newErr(ErrUnsupportedVersion, op, "mc_schema_version", "unsupported or malformed schema version")
	}
	org := vals["mc_org"]
	if err := validateOrg(org); err != nil {
		return info, newErr(ErrFooterMetadata, op, "mc_org", "invalid org")
	}
	first, ok := parseCanonicalDecimal(vals["mc_first_seq"])
	if !ok || first < 1 {
		return info, newErr(ErrFooterMetadata, op, "mc_first_seq", "invalid first sequence")
	}
	last, ok := parseCanonicalDecimal(vals["mc_last_seq"])
	if !ok || last < first {
		return info, newErr(ErrFooterMetadata, op, "mc_last_seq", "invalid last sequence")
	}
	if !isLowerHex(vals["mc_first_prev_hash"], HashHexLen) {
		return info, newErr(ErrFooterMetadata, op, "mc_first_prev_hash", "must be 64 lowercase hex characters")
	}
	if !isLowerHex(vals["mc_last_hash"], HashHexLen) {
		return info, newErr(ErrFooterMetadata, op, "mc_last_hash", "must be 64 lowercase hex characters")
	}
	if !isLowerHex(vals["mc_segment_id"], SegmentIDHexLen) {
		return info, newErr(ErrFooterMetadata, op, "mc_segment_id", "must be 32 lowercase hex characters")
	}
	info = footerInfo{
		Org:           org,
		SegmentID:     vals["mc_segment_id"],
		FirstSeq:      first,
		LastSeq:       last,
		FirstPrevHash: vals["mc_first_prev_hash"],
		LastHash:      vals["mc_last_hash"],
	}
	return info, nil
}

func validateColumnChunk(r io.ReaderAt, ci int, col format.ColumnChunk, rgRows, fileSize int64, lim Limits) error {
	const op = "column chunk"
	name := columnNames[ci]
	if col.FilePath != "" {
		return newErr(ErrInvalidParquet, op, name, "external column files are not supported")
	}
	if col.CryptoMetadata.Value != nil || len(col.EncryptedColumnMetadata) != 0 {
		return newErr(ErrInvalidParquet, op, name, "encrypted columns are not supported")
	}
	if col.MetaData.Codec != format.Zstd {
		return newErr(ErrCompression, op, name, "column chunk is not zstd compressed")
	}
	if len(col.MetaData.PathInSchema) != 1 || col.MetaData.PathInSchema[0] != name {
		return newErr(ErrSchema, op, name, "column chunk path does not match schema column")
	}
	wantType := format.ByteArray
	if ci == colSeq || ci == colAt {
		wantType = format.Int64
	}
	if col.MetaData.Type != wantType {
		return newErr(ErrSchema, op, name, "column chunk physical type mismatch")
	}
	if col.MetaData.NumValues != rgRows {
		return newErr(ErrInvalidParquet, op, name, "column value count does not match row count")
	}
	if col.MetaData.TotalUncompressedSize <= 0 || col.MetaData.TotalUncompressedSize > lim.RowGroupMaxBytes {
		return newErr(ErrLimits, op, name, "column uncompressed size exceeds row group limit")
	}
	if col.MetaData.TotalCompressedSize <= 0 || col.MetaData.TotalCompressedSize > fileSize {
		return newErr(ErrInvalidParquet, op, name, "column compressed size is invalid")
	}
	if col.MetaData.DataPageOffset < 4 || col.MetaData.DataPageOffset >= fileSize {
		return newErr(ErrInvalidParquet, op, name, "data page offset outside file")
	}
	if col.MetaData.DictionaryPageOffset < 0 || col.MetaData.DictionaryPageOffset >= fileSize {
		return newErr(ErrInvalidParquet, op, name, "dictionary page offset outside file")
	}
	if col.MetaData.DictionaryPageOffset != 0 {
		return newErr(ErrInvalidParquet, op, name, "dictionary pages are not supported")
	}
	baseOffset := col.MetaData.DataPageOffset
	if baseOffset < 4 || col.MetaData.TotalCompressedSize > fileSize-baseOffset {
		return newErr(ErrInvalidParquet, op, name, "column chunk extends past file")
	}
	chunkEnd := baseOffset + col.MetaData.TotalCompressedSize
	if col.MetaData.DataPageOffset < baseOffset || col.MetaData.DataPageOffset >= chunkEnd {
		return newErr(ErrInvalidParquet, op, name, "data page offset outside column chunk")
	}
	if err := scanColumnPages(r, ci, col, chunkEnd, lim, false); err != nil {
		return err
	}
	return nil
}

// scanColumnPages walks every page in one column chunk before parquet-go
// opens any page. It accepts only the canonical safe subset (DATA_PAGE_V2
// with PLAIN encoding, no dictionary or legacy pages), bounds every page
// header and body, decompresses each body with strict zstd limits and checks
// the PLAIN value shape. Page offsets, value counts and compressed/uncompressed
// totals must match the footer metadata exactly.
func scanColumnPages(r io.ReaderAt, ci int, col format.ColumnChunk, chunkEnd int64, lim Limits, checkBodies bool) error {
	const op = "validate pages"
	name := columnNames[ci]
	c := &pageCursor{
		r:     r,
		pos:   col.MetaData.DataPageOffset,
		end:   chunkEnd,
		op:    op,
		field: name,
	}
	var (
		pageCount     int64
		hasDataPage   bool
		sawDataOffset bool
		totalComp     int64
		totalUncomp   int64
		totalValues   int64
		zdec          *kzstd.Decoder
		compBuf       []byte
		plainBuf      []byte
	)
	defer func() {
		if zdec != nil {
			zdec.Close()
		}
	}()
	ensureDecoder := func() error {
		if zdec != nil {
			return nil
		}
		maxWindow := lim.MaxPageBytes
		if maxWindow < 1<<20 {
			maxWindow = 1 << 20
		}
		dec, err := kzstd.NewReader(nil,
			kzstd.WithDecoderConcurrency(1),
			kzstd.WithDecoderLowmem(true),
			kzstd.WithDecoderMaxMemory(uint64(lim.MaxPageBytes)),
			kzstd.WithDecoderMaxWindow(uint64(maxWindow)),
			kzstd.WithDecodeAllCapLimit(true),
		)
		if err != nil {
			return newErr(ErrInvalidParquet, op, name, "cannot initialize zstd decoder")
		}
		zdec = dec
		return nil
	}
	for c.pos < chunkEnd {
		if pageCount >= lim.MaxPagesPerChunk {
			return newErr(ErrLimits, op, name, "column page count exceeds limit")
		}
		c.resetHeader(lim.MaxPageHeaderBytes)
		hdr, err := parsePageHeader(c)
		if err != nil {
			return err
		}
		headerLen := c.pos - c.headerStart
		if headerLen <= 0 || headerLen > lim.MaxPageHeaderBytes {
			return newErr(ErrLimits, op, name, "page header exceeds limit")
		}
		if hdr.compressedPageSize <= 0 || hdr.uncompressedPageSize <= 0 {
			return newErr(ErrInvalidParquet, op, name, "page header has non-positive size")
		}
		if hdr.compressedPageSize > lim.MaxPageBytes {
			return newErr(ErrLimits, op, name, "page compressed size exceeds limit")
		}
		if hdr.uncompressedPageSize > lim.MaxPageBytes || hdr.uncompressedPageSize > lim.RowGroupMaxBytes {
			return newErr(ErrLimits, op, name, "page uncompressed size exceeds limit")
		}
		if hdr.pageType != format.DataPageV2 {
			return newErr(ErrInvalidParquet, op, name, "unsupported page type")
		}
		if hdr.dataPageV2 == nil || hdr.dictionaryPage != nil || hdr.dataPage != nil {
			return newErr(ErrInvalidParquet, op, name, "data page v2 header mismatch")
		}
		if !sawDataOffset {
			if c.headerStart != col.MetaData.DataPageOffset {
				return newErr(ErrInvalidParquet, op, name, "data page offset mismatch")
			}
			sawDataOffset = true
		}
		p := hdr.dataPageV2
		if p.numValues <= 0 {
			return newErr(ErrInvalidParquet, op, name, "data page v2 has no values")
		}
		if p.numValues > lim.RowGroupMaxRows {
			return newErr(ErrLimits, op, name, "data page v2 value count exceeds limit")
		}
		if p.numValues > col.MetaData.NumValues-totalValues {
			return newErr(ErrInvalidParquet, op, name, "data page v2 value counts exceed column chunk")
		}
		if p.numNulls != 0 || p.numRows != p.numValues {
			return newErr(ErrInvalidParquet, op, name, "data page v2 has invalid null or row count")
		}
		if p.encoding != format.Plain {
			return newErr(ErrInvalidParquet, op, name, "unsupported data page v2 encoding")
		}
		if !p.isCompressedSet || !p.isCompressed {
			return newErr(ErrInvalidParquet, op, name, "data page v2 is not zstd compressed")
		}
		if p.definitionLen != 0 || p.repetitionLen != 0 {
			return newErr(ErrInvalidParquet, op, name, "data page v2 has unexpected level bytes")
		}
		if ci == colSeq || ci == colAt {
			if hdr.uncompressedPageSize%8 != 0 || hdr.uncompressedPageSize/8 != p.numValues {
				return newErr(ErrInvalidParquet, op, name, "plain int64 page size does not match value count")
			}
		} else if hdr.uncompressedPageSize < 4*p.numValues {
			return newErr(ErrInvalidParquet, op, name, "plain byte array page is too short for value count")
		}
		bodyOff := c.pos
		if hdr.compressedPageSize > c.end-bodyOff {
			return newErr(ErrTruncated, op, name, "page body extends past column chunk")
		}
		if checkBodies {
			if int64(cap(compBuf)) < hdr.compressedPageSize {
				compBuf = make([]byte, hdr.compressedPageSize)
			} else {
				compBuf = compBuf[:hdr.compressedPageSize]
			}
			if err := readAtExact(r, compBuf, bodyOff); err != nil {
				return newErr(ErrTruncated, op, name, "cannot read page body")
			}
			if err := ensureDecoder(); err != nil {
				return err
			}
			if int64(cap(plainBuf)) < hdr.uncompressedPageSize {
				plainBuf = make([]byte, 0, hdr.uncompressedPageSize)
			}
			decoded, derr := zdec.DecodeAll(compBuf, plainBuf[:0:hdr.uncompressedPageSize])
			if derr != nil || int64(len(decoded)) != hdr.uncompressedPageSize {
				return newErr(ErrInvalidParquet, op, name, "cannot decode page body as declared zstd size")
			}
			if ci != colSeq && ci != colAt {
				if !plainByteArrayShapeOK(decoded, p.numValues) {
					return newErr(ErrInvalidParquet, op, name, "malformed plain byte array page body")
				}
			}
			plainBuf = decoded[:0]
		}
		totalValues += p.numValues
		hasDataPage = true
		pageComp := headerLen + hdr.compressedPageSize
		if pageComp < headerLen || pageComp > col.MetaData.TotalCompressedSize-totalComp {
			return newErr(ErrInvalidParquet, op, name, "page compressed sizes do not match column chunk")
		}
		totalComp += pageComp
		pageUncomp := headerLen + hdr.uncompressedPageSize
		if pageUncomp < headerLen || pageUncomp > col.MetaData.TotalUncompressedSize-totalUncomp {
			return newErr(ErrInvalidParquet, op, name, "page uncompressed sizes do not match column chunk")
		}
		totalUncomp += pageUncomp
		if err := c.advance(hdr.compressedPageSize); err != nil {
			return err
		}
		pageCount++
	}
	if pageCount == 0 {
		return newErr(ErrInvalidParquet, op, name, "column chunk has no pages")
	}
	if !hasDataPage || !sawDataOffset {
		return newErr(ErrInvalidParquet, op, name, "column chunk has no data pages")
	}
	if totalComp != col.MetaData.TotalCompressedSize {
		return newErr(ErrInvalidParquet, op, name, "page compressed totals do not match column chunk")
	}
	if totalUncomp != col.MetaData.TotalUncompressedSize {
		return newErr(ErrInvalidParquet, op, name, "page uncompressed totals do not match column chunk")
	}
	if totalValues != col.MetaData.NumValues {
		return newErr(ErrInvalidParquet, op, name, "page value counts do not match column chunk")
	}
	return nil
}

// plainByteArrayShapeOK verifies that data is exactly numValues PLAIN
// byte-array values: a 4-byte little-endian length prefix followed by that
// many bytes, with no truncation or trailing bytes. Every value is therefore
// bounded by the page body itself.
func plainByteArrayShapeOK(data []byte, numValues int64) bool {
	for i := int64(0); i < numValues; i++ {
		if len(data) < 4 {
			return false
		}
		n := int64(binary.LittleEndian.Uint32(data[:4]))
		data = data[4:]
		if n > int64(len(data)) {
			return false
		}
		data = data[n:]
	}
	return len(data) == 0
}

// Next returns the next fully validated row, or io.EOF after validating the
// segment's footer endpoints/count and filling Summary. Any validation or
// page/decompression failure is returned as a sanitized error; rows are never
// skipped.
func (sr *SegmentReader) Next() (Row, error) {
	const op = "read row"
	if sr.sticky != nil {
		return Row{}, sr.sticky
	}
	if sr.closed {
		return Row{}, newErr(ErrInvalidArgument, op, "", "reader is closed")
	}
	if sr.done {
		return Row{}, io.EOF
	}
	for {
		if sr.rgRows == nil {
			if sr.rgIndex >= len(sr.file.RowGroups()) {
				if err := sr.finish(); err != nil {
					sr.sticky = err
					return Row{}, err
				}
				return Row{}, io.EOF
			}
			if err := sr.validateRowGroupBodies(); err != nil {
				sr.sticky = err
				return Row{}, err
			}
			sr.rgRows = sr.file.RowGroups()[sr.rgIndex].Rows()
			sr.rgRowIdx = 0
		}
		n, err := sr.rgRows.ReadRows(sr.rowBuf)
		if n > 0 {
			row, perr := sr.validateRow(sr.rowBuf[0])
			clear(sr.rowBuf[0])
			sr.rowBuf[0] = sr.rowBuf[0][:0]
			if perr != nil {
				sr.sticky = perr
				return Row{}, perr
			}
			sr.rgRowIdx++
			sr.rowsRead++
			if err != nil && err != io.EOF {
				sr.sticky = newErr(ErrInvalidParquet, op, "page", "row page decode failed")
				return Row{}, sr.sticky
			}
			if err == io.EOF {
				if cerr := sr.closeRowGroup(); cerr != nil {
					sr.sticky = cerr
					return Row{}, cerr
				}
			}
			return row, nil
		}
		if err == io.EOF {
			if cerr := sr.closeRowGroup(); cerr != nil {
				sr.sticky = cerr
				return Row{}, cerr
			}
			continue
		}
		if err != nil {
			sr.sticky = newErr(ErrInvalidParquet, op, "page", "row page decode failed")
			return Row{}, sr.sticky
		}
	}
}

// validateRowGroupBodies decompresses and validates every page body of the
// next row group (strict zstd limits and canonical PLAIN value shape) before
// parquet-go opens or decodes any page in that row group.
func (sr *SegmentReader) validateRowGroupBodies() error {
	rg := sr.meta.RowGroups[sr.rgIndex]
	for ci, col := range rg.Columns {
		baseOffset := col.MetaData.DataPageOffset
		chunkEnd := baseOffset + col.MetaData.TotalCompressedSize
		if err := scanColumnPages(sr.r, ci, col, chunkEnd, sr.limits, true); err != nil {
			return err
		}
	}
	return nil
}

func (sr *SegmentReader) closeRowGroup() error {
	if sr.rgRows == nil {
		return nil
	}
	rg := sr.meta.RowGroups[sr.rgIndex]
	if sr.rgRowIdx != rg.NumRows {
		return newErr(ErrInvalidParquet, "read row group", "rows", "row group ended before declared row count")
	}
	if cerr := sr.rgRows.Close(); cerr != nil {
		sr.rgRows = nil
		return newErr(ErrInvalidParquet, "read row group", "page", "cannot close row reader")
	}
	sr.rgRows = nil
	sr.rgIndex++
	sr.rgRowIdx = 0
	return nil
}

func (sr *SegmentReader) validateRow(raw parquet.Row) (Row, error) {
	const op = "validate row"
	var out Row
	expectedSeq := sr.expected
	if len(raw) != numColumns {
		return out, seqErr(ErrRowColumns, op, expectedSeq, "row", "row does not have exactly 10 values")
	}
	var atMicros int64
	for i, v := range raw {
		if v.Column() != i {
			return out, seqErr(ErrRowColumns, op, expectedSeq, columnNames[i], "column order mismatch")
		}
		if v.IsNull() || v.RepetitionLevel() != 0 || v.DefinitionLevel() != 0 {
			return out, seqErr(ErrRowColumns, op, expectedSeq, columnNames[i], "null or repeated value in REQUIRED flat column")
		}
		wantKind := parquet.ByteArray
		if i == colSeq || i == colAt {
			wantKind = parquet.Int64
		}
		if v.Kind() != wantKind {
			return out, seqErr(ErrRowColumns, op, expectedSeq, columnNames[i], "column value physical kind mismatch")
		}
		switch i {
		case colOrg:
			out.Org = string(v.ByteArray())
		case colSeq:
			out.Seq = v.Int64()
		case colAt:
			atMicros = v.Int64()
		case colType:
			out.Type = string(v.ByteArray())
		case colActor:
			out.Actor = string(v.ByteArray())
		case colSubject:
			out.Subject = string(v.ByteArray())
		case colWriter:
			out.Writer = string(v.ByteArray())
		case colPrevHash:
			out.PrevHash = string(v.ByteArray())
		case colHash:
			out.Hash = string(v.ByteArray())
		case colBody:
			b := v.ByteArray()
			if len(b) == 0 {
				return out, seqErr(ErrBodyInvalid, op, out.Seq, "body", "body is empty")
			}
			if len(b) > events.MaxBodyBytes {
				return out, seqErr(ErrLimits, op, out.Seq, "body", fmt.Sprintf("body length %d exceeds per-row limit", len(b)))
			}
			if sr.bodyBytes+int64(len(b)) > sr.limits.SegmentMaxBodyBytes {
				return out, seqErr(ErrLimits, op, out.Seq, "segment", "segment body byte limit exceeded")
			}
			out.Body = append([]byte(nil), b...)
		}
	}
	if out.Seq != expectedSeq {
		badSeq := out.Seq
		if badSeq < 1 {
			badSeq = expectedSeq
		}
		return out, seqErr(ErrChain, op, badSeq, "seq", "sequence is not contiguous or out of order")
	}
	if out.PrevHash != sr.expectedPrev {
		return out, seqErr(ErrChain, op, out.Seq, "prev_hash", "prev_hash does not match previous hash")
	}
	prevBytes, ok := decodeHashHex(out.PrevHash)
	if !ok {
		return out, seqErr(ErrChain, op, out.Seq, "prev_hash", "prev_hash is not 64 lowercase hex characters")
	}
	hashBytes, ok := decodeHashHex(out.Hash)
	if !ok {
		return out, seqErr(ErrChain, op, out.Seq, "hash", "hash is not 64 lowercase hex characters")
	}
	if events.Hash(prevBytes, out.Body) != hashBytes {
		return out, seqErr(ErrChain, op, out.Seq, "hash", "hash does not equal sha256(prev_hash || body)")
	}
	env, err := events.Decode(out.Body)
	if err != nil {
		if errors.Is(err, events.ErrNotCanonical) {
			return out, seqErr(ErrBodyInvalid, op, out.Seq, "body", "body is not canonical JCS")
		}
		return out, seqErr(ErrBodyInvalid, op, out.Seq, "body", "body failed strict canonical decode")
	}
	if out.Org != sr.footer.Org || out.Org != env.Org {
		return out, seqErr(ErrRowColumns, op, out.Seq, "org", "org column mismatch")
	}
	if out.Seq != env.Seq {
		return out, seqErr(ErrRowColumns, op, out.Seq, "seq", "seq column differs from envelope")
	}
	if out.Type != env.Type {
		return out, seqErr(ErrRowColumns, op, out.Seq, "type", "type column differs from envelope")
	}
	if out.Actor != env.Actor {
		return out, seqErr(ErrRowColumns, op, out.Seq, "actor", "actor column differs from envelope")
	}
	if out.Subject != env.Subject {
		return out, seqErr(ErrRowColumns, op, out.Seq, "subject", "subject column differs from envelope")
	}
	if out.Writer != env.Writer {
		return out, seqErr(ErrRowColumns, op, out.Seq, "writer", "writer column differs from envelope")
	}
	if !validWriterRole(out.Writer) {
		return out, seqErr(ErrRowColumns, op, out.Seq, "writer", "writer role is not permitted")
	}
	at, err := time.Parse(AtLayout, env.At)
	if err != nil {
		return out, seqErr(ErrBodyInvalid, op, out.Seq, "at", "invalid at timestamp")
	}
	at = at.UTC()
	if at.UnixMicro() != atMicros {
		return out, seqErr(ErrRowColumns, op, out.Seq, "at", "at column differs from envelope")
	}
	out.At = at
	sr.expected++
	sr.expectedPrev = out.Hash
	sr.bodyBytes += int64(len(out.Body))
	if sr.rowsRead == 0 {
		sr.firstAt = at
	}
	sr.lastAt = at
	return out, nil
}

func (sr *SegmentReader) finish() error {
	const op = "finish segment"
	if sr.rowsRead != sr.meta.NumRows {
		return newErr(ErrInvalidParquet, op, "rows", "row count differs from footer metadata")
	}
	lastSeq := sr.expected - 1
	if lastSeq != sr.footer.LastSeq {
		return newErr(ErrChain, op, "last_seq", "last row sequence does not match footer last_seq")
	}
	if sr.expectedPrev != sr.footer.LastHash {
		return newErr(ErrChain, op, "last_hash", "last row hash does not match footer last_hash")
	}
	sr.summary = Summary{
		Org:           sr.footer.Org,
		SegmentID:     sr.footer.SegmentID,
		FirstSeq:      sr.footer.FirstSeq,
		LastSeq:       sr.footer.LastSeq,
		Count:         sr.footer.LastSeq - sr.footer.FirstSeq + 1,
		FirstPrevHash: sr.footer.FirstPrevHash,
		LastHash:      sr.footer.LastHash,
		FirstAt:       sr.firstAt,
		LastAt:        sr.lastAt,
	}
	if err := validateSummary(sr.summary, op); err != nil {
		return err
	}
	sr.done = true
	return nil
}

// Summary returns the validated segment summary. It is filled only after Next
// returns io.EOF; before then it is the zero Summary.
func (sr *SegmentReader) Summary() Summary { return sr.summary }

// Close releases the current row-group page readers. It is safe to call more
// than once.
func (sr *SegmentReader) Close() error {
	if sr.closed {
		return nil
	}
	sr.closed = true
	if sr.rgRows != nil {
		err := sr.rgRows.Close()
		sr.rgRows = nil
		if err != nil {
			return newErr(ErrInvalidParquet, "close reader", "page", "cannot close row reader")
		}
	}
	return nil
}

// VerifySegment opens and streams a segment through all validation checks and
// returns its Summary. It hashes nothing; callers compare object bytes and
// SHA-256 against the manifest.
func VerifySegment(r io.ReaderAt, size int64, limits Limits) (Summary, error) {
	sr, err := OpenSegment(r, size, limits)
	if err != nil {
		return Summary{}, err
	}
	defer sr.Close()
	for {
		_, err := sr.Next()
		if err == io.EOF {
			return sr.Summary(), nil
		}
		if err != nil {
			return Summary{}, err
		}
	}
}
