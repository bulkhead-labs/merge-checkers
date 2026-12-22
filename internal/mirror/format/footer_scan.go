package format

import (
	"io"
	"math"
)

// Bounds applied while pre-scanning the Parquet footer before parquet-go
// decodes it into FileMetaData/schema/column structs. The footer is scanned
// from the io.ReaderAt with a small fixed buffer, so rejected footers do not
// allocate based on untrusted lengths or counts.
const (
	maxFooterStringBytes       = 64 * 1024
	maxFooterNestedEntries     = 1024
	maxFooterEncodingStats     = 64
	maxFooterHistogramEntries  = 128
	maxFooterGeospatialEntries = 1024
)

// footerCursor reads Thrift compact protocol values from a bounded footer
// byte range without allocating from untrusted lengths or list sizes.
type footerCursor struct {
	r      io.ReaderAt
	pos    int64
	end    int64
	buf    [1024]byte
	bufPos int
	bufEnd int
	field  string
}

func (c *footerCursor) op() string { return "footer scan" }

func (c *footerCursor) readByte() (byte, error) {
	if c.pos >= c.end {
		return 0, newErr(ErrTruncated, c.op(), c.field, "unexpected end of footer")
	}
	if c.bufPos >= c.bufEnd {
		n := c.end - c.pos
		if n > int64(len(c.buf)) {
			n = int64(len(c.buf))
		}
		if err := readAtExact(c.r, c.buf[:n], c.pos); err != nil {
			return 0, newErr(ErrTruncated, c.op(), c.field, "cannot read footer")
		}
		c.bufPos = 0
		c.bufEnd = int(n)
	}
	b := c.buf[c.bufPos]
	c.bufPos++
	c.pos++
	return b, nil
}

func (c *footerCursor) skipBytes(n int64) error {
	if n < 0 || n > c.end-c.pos {
		return newErr(ErrTruncated, c.op(), c.field, "footer field extends past footer")
	}
	if n <= int64(c.bufEnd-c.bufPos) {
		c.bufPos += int(n)
		c.pos += n
		return nil
	}
	c.bufPos = 0
	c.bufEnd = 0
	c.pos += n
	return nil
}

func (c *footerCursor) readUvarint() (uint64, error) {
	var x uint64
	for i := 0; i < 10; i++ {
		b, err := c.readByte()
		if err != nil {
			return 0, err
		}
		if i == 9 && b > 1 {
			return 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer varint")
		}
		x |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return x, nil
		}
	}
	return 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer varint")
}

func (c *footerCursor) readInt64() (int64, error) {
	u, err := c.readUvarint()
	if err != nil {
		return 0, err
	}
	return int64(u>>1) ^ -int64(u&1), nil
}

func (c *footerCursor) readInt32() (int32, error) {
	u, err := c.readUvarint()
	if err != nil {
		return 0, err
	}
	v := int64(u>>1) ^ -int64(u&1)
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer int32")
	}
	return int32(v), nil
}

func (c *footerCursor) readInt16() (int16, error) {
	v, err := c.readInt32()
	if err != nil {
		return 0, err
	}
	if v < math.MinInt16 || v > math.MaxInt16 {
		return 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer int16")
	}
	return int16(v), nil
}

func (c *footerCursor) readField(lastID int32) (int32, byte, error) {
	b, err := c.readByte()
	if err != nil {
		return 0, 0, err
	}
	if b == 0 {
		return 0, thriftStop, nil
	}
	typ := b & 0x0f
	delta := int32(b >> 4)
	if typ == thriftStop {
		return 0, 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer field")
	}
	var id int32
	if delta != 0 {
		id = lastID + delta
	} else {
		v, err := c.readInt32()
		if err != nil {
			return 0, 0, err
		}
		id = v
	}
	if id <= 0 || id > math.MaxInt16 {
		return 0, 0, newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer field id")
	}
	return id, typ, nil
}

func (c *footerCursor) readListHeader() (int, byte, error) {
	b, err := c.readByte()
	if err != nil {
		return 0, 0, err
	}
	size := int(b >> 4)
	elem := b & 0x0f
	if size == 0x0f {
		u, err := c.readUvarint()
		if err != nil {
			return 0, 0, err
		}
		if u > uint64(math.MaxInt32) {
			return 0, 0, newErr(ErrLimits, c.op(), c.field, "footer list length exceeds limit")
		}
		size = int(u)
	}
	return size, elem, nil
}

func (c *footerCursor) skipStringBound(max int64) (int64, error) {
	n, err := c.readUvarint()
	if err != nil {
		return 0, err
	}
	if n > uint64(math.MaxInt64) {
		return 0, newErr(ErrLimits, c.op(), c.field, "footer string length exceeds limit")
	}
	if int64(n) > max {
		return 0, newErr(ErrLimits, c.op(), c.field, "footer string length exceeds limit")
	}
	if int64(n) > c.end-c.pos {
		return 0, newErr(ErrTruncated, c.op(), c.field, "footer string extends past footer")
	}
	if err := c.skipBytes(int64(n)); err != nil {
		return 0, err
	}
	return int64(n), nil
}

func (c *footerCursor) checkNestedList(size int, elem byte, depth int) error {
	if depth > maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer nesting too deep")
	}
	if size > maxFooterNestedEntries {
		return newErr(ErrLimits, c.op(), c.field, "footer container length exceeds limit")
	}
	if elem == thriftStop || size < 0 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer container")
	}
	// Every compact-protocol element occupies at least one byte.
	if int64(size) > c.end-c.pos {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer container length out of bounds")
	}
	return nil
}

func (c *footerCursor) skipValue(typ byte, depth int) error {
	if depth > maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer nesting too deep")
	}
	switch typ {
	case thriftBooleanTrue, thriftBooleanFalse:
		return nil
	case thriftByte:
		_, err := c.readByte()
		return err
	case thriftI16:
		_, err := c.readInt16()
		return err
	case thriftI32:
		_, err := c.readInt32()
		return err
	case thriftI64:
		_, err := c.readUvarint()
		return err
	case thriftDouble:
		return c.skipBytes(8)
	case thriftBinary:
		_, err := c.skipStringBound(maxFooterStringBytes)
		return err
	case thriftList, thriftSet:
		return c.skipList(depth)
	case thriftMap:
		return c.skipMap(depth)
	case thriftStruct:
		return c.skipStruct(depth + 1)
	case thriftUUID:
		return c.skipBytes(16)
	default:
		return newErr(ErrInvalidParquet, c.op(), c.field, "unsupported footer field type")
	}
}

func (c *footerCursor) skipElement(typ byte, depth int) error {
	if typ == thriftBooleanTrue || typ == thriftBooleanFalse {
		_, err := c.readByte()
		return err
	}
	return c.skipValue(typ, depth)
}

func (c *footerCursor) skipList(depth int) error {
	size, elem, err := c.readListHeader()
	if err != nil {
		return err
	}
	if err := c.checkNestedList(size, elem, depth); err != nil {
		return err
	}
	for i := 0; i < size; i++ {
		if err := c.skipElement(elem, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (c *footerCursor) skipMap(depth int) error {
	if depth > maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer nesting too deep")
	}
	u, err := c.readUvarint()
	if err != nil {
		return err
	}
	if u > uint64(math.MaxInt32) {
		return newErr(ErrLimits, c.op(), c.field, "footer map length exceeds limit")
	}
	size := int(u)
	if size == 0 {
		return nil
	}
	if size > maxFooterNestedEntries {
		return newErr(ErrLimits, c.op(), c.field, "footer map length exceeds limit")
	}
	b, err := c.readByte()
	if err != nil {
		return err
	}
	keyType := b >> 4
	valueType := b & 0x0f
	if keyType == thriftStop || valueType == thriftStop {
		return newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer map")
	}
	// Each map entry occupies at least two bytes.
	if int64(size) > (c.end-c.pos)/2 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer map length out of bounds")
	}
	for i := 0; i < size; i++ {
		if err := c.skipElement(keyType, depth+1); err != nil {
			return err
		}
		if err := c.skipElement(valueType, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (c *footerCursor) skipStruct(depth int) error {
	if depth >= maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op(), c.field, "footer nesting too deep")
	}
	var lastID int32
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			return nil
		}
		lastID = id
		if err := c.skipValue(typ, depth+1); err != nil {
			return err
		}
	}
}

func (c *footerCursor) expect(id int32, typ, want byte) error {
	if typ != want {
		return newErr(ErrInvalidParquet, c.op(), c.field, "malformed footer field")
	}
	return nil
}

func (c *footerCursor) markSeen(seen *uint32, id int32) error {
	bit := uint32(1) << uint(id)
	if *seen&bit != 0 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "duplicate footer field")
	}
	*seen |= bit
	return nil
}

func (c *footerCursor) i32Value() error {
	_, err := c.readInt32()
	return err
}

func (c *footerCursor) i64Value() error {
	_, err := c.readUvarint()
	return err
}

// scanFooter validates the fixed FileMetaData shape and all collection/binary
// bounds without allocating from untrusted sizes before parquet.OpenFile
// decodes the footer into Go structs.
func scanFooter(r io.ReaderAt, start, end int64, lim Limits) error {
	c := &footerCursor{r: r, pos: start, end: end, field: "footer"}
	if start < 0 || end <= start {
		return newErr(ErrInvalidParquet, c.op(), c.field, "empty footer")
	}
	if err := parseFileMetaData(c, lim); err != nil {
		return err
	}
	if c.pos != end {
		return newErr(ErrInvalidParquet, c.op(), c.field, "trailing bytes after footer metadata")
	}
	return nil
}

func parseFileMetaData(c *footerCursor, lim Limits) error {
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 9 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown footer metadata field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1:
			if err := c.expect(id, typ, thriftI32); err != nil {
				return err
			}
			if err := c.i32Value(); err != nil {
				return err
			}
		case 2:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "schema", "malformed schema list element type")
			}
			if size != 1+numColumns {
				return newErr(ErrSchema, c.op(), "root", "schema does not have exactly root plus 10 flat columns")
			}
			for i := 0; i < size; i++ {
				if err := parseSchemaElement(c); err != nil {
					return err
				}
			}
		case 3:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 4:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "row_groups", "malformed row group list element type")
			}
			if int64(size) > lim.MaxRowGroupsPerSegment {
				return newErr(ErrLimits, c.op(), "row_groups", "row group count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := parseRowGroup(c, lim); err != nil {
					return err
				}
			}
		case 5:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "keyvalue", "malformed key-value list element type")
			}
			if size != len(footerKeys) {
				return newErr(ErrFooterMetadata, c.op(), "keyvalue", "metadata must contain exactly eight keys")
			}
			for i := 0; i < size; i++ {
				if err := parseKeyValue(c); err != nil {
					return err
				}
			}
		case 6:
			if err := c.expect(id, typ, thriftBinary); err != nil {
				return err
			}
			if _, err := c.skipStringBound(maxFooterStringBytes); err != nil {
				return err
			}
		case 7:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "column_orders", "malformed column order list element type")
			}
			if size > numColumns {
				return newErr(ErrLimits, c.op(), "column_orders", "column order count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := parseColumnOrder(c); err != nil {
					return err
				}
			}
		case 8, 9:
			return newErr(ErrInvalidParquet, c.op(), "encryption", "encrypted parquet is not supported")
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4)
	if seen&required != required {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing required footer metadata field")
	}
	return nil
}

func parseSchemaElement(c *footerCursor) error {
	c.field = "schema"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 10 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown schema element field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1, 2, 3, 5, 6, 7, 8, 9:
			if err := c.expect(id, typ, thriftI32); err != nil {
				return err
			}
			if err := c.i32Value(); err != nil {
				return err
			}
		case 4:
			if err := c.expect(id, typ, thriftBinary); err != nil {
				return err
			}
			if _, err := c.skipStringBound(maxFooterStringBytes); err != nil {
				return err
			}
		case 10:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseLogicalType(c); err != nil {
				return err
			}
		}
	}
	if seen&(1<<4) == 0 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing schema element name")
	}
	return nil
}

func parseLogicalType(c *footerCursor) error {
	var (
		lastID int32
		count  int
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 18 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown logical type field")
		}
		if typ != thriftStruct {
			return newErr(ErrInvalidParquet, c.op(), c.field, "malformed logical type field")
		}
		count++
		if count > 1 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "logical type union has multiple members")
		}
		if err := c.skipStruct(1); err != nil {
			return err
		}
	}
	if count != 1 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "logical type union is empty")
	}
	return nil
}

func parseColumnOrder(c *footerCursor) error {
	c.field = "column_orders"
	var (
		lastID int32
		count  int
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 3 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown column order field")
		}
		if typ != thriftStruct {
			return newErr(ErrInvalidParquet, c.op(), c.field, "malformed column order field")
		}
		count++
		if count > 1 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "column order union has multiple members")
		}
		if err := c.skipStruct(1); err != nil {
			return err
		}
	}
	if count != 1 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "column order union is empty")
	}
	return nil
}

func parseKeyValue(c *footerCursor) error {
	c.field = "keyvalue"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 2 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown key-value field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		if err := c.expect(id, typ, thriftBinary); err != nil {
			return err
		}
		if _, err := c.skipStringBound(maxFooterStringBytes); err != nil {
			return err
		}
	}
	if seen&(1<<1) == 0 {
		return newErr(ErrFooterMetadata, c.op(), c.field, "missing key-value key")
	}
	return nil
}

func parseRowGroup(c *footerCursor, lim Limits) error {
	c.field = "row_group"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 7 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown row group field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "columns", "malformed column list element type")
			}
			if size != numColumns {
				return newErr(ErrSchema, c.op(), "columns", "row group does not have exactly 10 columns")
			}
			for i := 0; i < size; i++ {
				if err := parseColumnChunk(c, lim); err != nil {
					return err
				}
			}
		case 2, 3, 5, 6:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 4:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), "sorting", "malformed sorting column list element type")
			}
			if size != 0 {
				return newErr(ErrInvalidParquet, c.op(), "sorting", "sorting columns are not supported")
			}
		case 7:
			if err := c.expect(id, typ, thriftI16); err != nil {
				return err
			}
			if _, err := c.readInt16(); err != nil {
				return err
			}
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3)
	if seen&required != required {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing required row group field")
	}
	return nil
}

func parseColumnChunk(c *footerCursor, lim Limits) error {
	c.field = "column chunk"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 9 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown column chunk field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1:
			if err := c.expect(id, typ, thriftBinary); err != nil {
				return err
			}
			n, err := c.skipStringBound(maxFooterStringBytes)
			if err != nil {
				return err
			}
			if n != 0 {
				return newErr(ErrInvalidParquet, c.op(), c.field, "external column files are not supported")
			}
		case 2, 4, 6:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 3:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseColumnMetaData(c, lim); err != nil {
				return err
			}
		case 5, 7:
			if err := c.expect(id, typ, thriftI32); err != nil {
				return err
			}
			if err := c.i32Value(); err != nil {
				return err
			}
		case 8, 9:
			return newErr(ErrInvalidParquet, c.op(), c.field, "encrypted columns are not supported")
		}
	}
	if seen&(1<<2) == 0 || seen&(1<<3) == 0 {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing required column chunk field")
	}
	return nil
}

func parseColumnMetaData(c *footerCursor, lim Limits) error {
	c.field = "column metadata"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 17 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown column metadata field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1, 4:
			if err := c.expect(id, typ, thriftI32); err != nil {
				return err
			}
			if err := c.i32Value(); err != nil {
				return err
			}
		case 2:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftI32 {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed encoding list element type")
			}
			if size > 16 {
				return newErr(ErrLimits, c.op(), c.field, "column encoding count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := c.i32Value(); err != nil {
					return err
				}
			}
		case 3:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftBinary {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed schema path element type")
			}
			if size != 1 {
				return newErr(ErrSchema, c.op(), "column chunk", "column chunk path does not match schema column")
			}
			if _, err := c.skipStringBound(maxFooterStringBytes); err != nil {
				return err
			}
		case 5, 6, 7, 9, 10, 11, 14:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 8:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed column key-value list element type")
			}
			if size != 0 {
				return newErr(ErrInvalidParquet, c.op(), c.field, "column key-value metadata is not supported")
			}
		case 12:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseStatistics(c); err != nil {
				return err
			}
		case 13:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftStruct {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed encoding stats list element type")
			}
			if size > maxFooterEncodingStats {
				return newErr(ErrLimits, c.op(), c.field, "encoding stats count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := parsePageEncodingStats(c); err != nil {
					return err
				}
			}
		case 15:
			if err := c.expect(id, typ, thriftI32); err != nil {
				return err
			}
			if err := c.i32Value(); err != nil {
				return err
			}
		case 16:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseSizeStatistics(c); err != nil {
				return err
			}
		case 17:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseGeospatialStatistics(c); err != nil {
				return err
			}
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 9)
	if seen&required != required {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing required column metadata field")
	}
	return nil
}

func parseStatistics(c *footerCursor) error {
	c.field = "statistics"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 9 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown statistics field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1, 2, 5, 6:
			if err := c.expect(id, typ, thriftBinary); err != nil {
				return err
			}
			if _, err := c.skipStringBound(maxFooterStringBytes); err != nil {
				return err
			}
		case 3, 4, 9:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 7, 8:
			if typ != thriftBooleanTrue && typ != thriftBooleanFalse {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed statistics field")
			}
		}
	}
	return nil
}

func parsePageEncodingStats(c *footerCursor) error {
	c.field = "encoding stats"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 3 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown encoding stats field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		if err := c.expect(id, typ, thriftI32); err != nil {
			return err
		}
		if err := c.i32Value(); err != nil {
			return err
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3)
	if seen&required != required {
		return newErr(ErrInvalidParquet, c.op(), c.field, "missing required encoding stats field")
	}
	return nil
}

func parseSizeStatistics(c *footerCursor) error {
	c.field = "size statistics"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 3 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown size statistics field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1:
			if err := c.expect(id, typ, thriftI64); err != nil {
				return err
			}
			if err := c.i64Value(); err != nil {
				return err
			}
		case 2, 3:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftI64 {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed histogram list element type")
			}
			if size > maxFooterHistogramEntries {
				return newErr(ErrLimits, c.op(), c.field, "histogram count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := c.i64Value(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func parseGeospatialStatistics(c *footerCursor) error {
	c.field = "geospatial statistics"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 2 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown geospatial statistics field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		switch id {
		case 1:
			if err := c.expect(id, typ, thriftStruct); err != nil {
				return err
			}
			if err := parseBoundingBox(c); err != nil {
				return err
			}
		case 2:
			if err := c.expect(id, typ, thriftList); err != nil {
				return err
			}
			size, elem, err := c.readListHeader()
			if err != nil {
				return err
			}
			if elem != thriftI32 {
				return newErr(ErrInvalidParquet, c.op(), c.field, "malformed geospatial type list element type")
			}
			if size > maxFooterGeospatialEntries {
				return newErr(ErrLimits, c.op(), c.field, "geospatial type count exceeds limit")
			}
			for i := 0; i < size; i++ {
				if err := c.i32Value(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func parseBoundingBox(c *footerCursor) error {
	c.field = "bounding box"
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 8 {
			return newErr(ErrInvalidParquet, c.op(), c.field, "unknown bounding box field")
		}
		if err := c.markSeen(&seen, id); err != nil {
			return err
		}
		if err := c.expect(id, typ, thriftDouble); err != nil {
			return err
		}
		if err := c.skipBytes(8); err != nil {
			return err
		}
	}
	return nil
}
