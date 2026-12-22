package format

import (
	"io"
	"math"

	"github.com/parquet-go/parquet-go/format"
)

// Thrift compact protocol wire types used by Parquet page headers.
const (
	thriftStop         byte = 0
	thriftBooleanTrue  byte = 1
	thriftBooleanFalse byte = 2
	thriftByte         byte = 3
	thriftI16          byte = 4
	thriftI32          byte = 5
	thriftI64          byte = 6
	thriftDouble       byte = 7
	thriftBinary       byte = 8
	thriftList         byte = 9
	thriftSet          byte = 10
	thriftMap          byte = 11
	thriftStruct       byte = 12
	thriftUUID         byte = 13
)

const maxThriftNesting = 32

// pageCursor reads Thrift compact protocol values from a bounded range of a
// Parquet file without allocating based on untrusted lengths. It only reads
// page headers; page bodies are skipped by advancing the file offset.
type pageCursor struct {
	r           io.ReaderAt
	pos         int64
	end         int64
	headerStart int64
	maxHeader   int64
	buf         [1024]byte
	bufPos      int
	bufEnd      int
	op          string
	field       string
}

func (c *pageCursor) resetHeader(maxHeader int64) {
	c.headerStart = c.pos
	c.maxHeader = maxHeader
}

func (c *pageCursor) remainingHeader() int64 {
	return c.maxHeader - (c.pos - c.headerStart)
}

func (c *pageCursor) readByte() (byte, error) {
	if c.pos >= c.end {
		return 0, newErr(ErrTruncated, c.op, c.field, "unexpected end of column chunk")
	}
	if c.maxHeader > 0 && c.remainingHeader() <= 0 {
		return 0, newErr(ErrLimits, c.op, c.field, "page header exceeds limit")
	}
	if c.bufPos >= c.bufEnd {
		n := c.end - c.pos
		if n > int64(len(c.buf)) {
			n = int64(len(c.buf))
		}
		if err := readAtExact(c.r, c.buf[:n], c.pos); err != nil {
			return 0, newErr(ErrTruncated, c.op, c.field, "cannot read column chunk")
		}
		c.bufPos = 0
		c.bufEnd = int(n)
	}
	b := c.buf[c.bufPos]
	c.bufPos++
	c.pos++
	return b, nil
}

func (c *pageCursor) advance(n int64) error {
	if n < 0 || n > c.end-c.pos {
		return newErr(ErrTruncated, c.op, c.field, "page body extends past column chunk")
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

// skipBytes consumes n bytes of a page header (bounds-checked and counted
// against both the header cap and the column chunk).
func (c *pageCursor) skipBytes(n int64) error {
	if n < 0 || n > c.end-c.pos {
		return newErr(ErrTruncated, c.op, c.field, "unexpected end of column chunk")
	}
	if c.maxHeader > 0 && n > c.remainingHeader() {
		return newErr(ErrLimits, c.op, c.field, "page header exceeds limit")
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

func (c *pageCursor) readUvarint() (uint64, error) {
	var x uint64
	for i := 0; i < 10; i++ {
		b, err := c.readByte()
		if err != nil {
			return 0, err
		}
		if i == 9 && b > 1 {
			return 0, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header varint")
		}
		x |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return x, nil
		}
	}
	return 0, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header varint")
}

func (c *pageCursor) readInt32() (int32, error) {
	u, err := c.readUvarint()
	if err != nil {
		return 0, err
	}
	v := int64(u>>1) ^ -int64(u&1)
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header int32")
	}
	return int32(v), nil
}

func (c *pageCursor) readField(lastID int32) (int32, byte, error) {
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
		return 0, 0, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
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
		return 0, 0, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field id")
	}
	return id, typ, nil
}

func (c *pageCursor) skipValue(typ byte, depth int) error {
	if depth > maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op, c.field, "page header nesting too deep")
	}
	switch typ {
	case thriftBooleanTrue, thriftBooleanFalse:
		return nil
	case thriftByte:
		_, err := c.readByte()
		return err
	case thriftI16:
		u, err := c.readUvarint()
		if err != nil {
			return err
		}
		v := int64(u>>1) ^ -int64(u&1)
		if v < math.MinInt16 || v > math.MaxInt16 {
			return newErr(ErrInvalidParquet, c.op, c.field, "malformed page header int16")
		}
		return nil
	case thriftI32:
		_, err := c.readInt32()
		return err
	case thriftI64:
		_, err := c.readUvarint()
		return err
	case thriftDouble:
		return c.skipBytes(8)
	case thriftBinary:
		n, err := c.readUvarint()
		if err != nil {
			return err
		}
		if n > uint64(math.MaxInt32) {
			return newErr(ErrLimits, c.op, c.field, "page header binary length exceeds limit")
		}
		return c.skipBytes(int64(n))
	case thriftList, thriftSet:
		return c.skipList(depth)
	case thriftMap:
		return c.skipMap(depth)
	case thriftStruct:
		return c.skipStruct(depth + 1)
	case thriftUUID:
		return c.skipBytes(16)
	default:
		return newErr(ErrInvalidParquet, c.op, c.field, "unsupported page header field type")
	}
}

func (c *pageCursor) skipElement(typ byte, depth int) error {
	if typ == thriftBooleanTrue || typ == thriftBooleanFalse {
		_, err := c.readByte()
		return err
	}
	return c.skipValue(typ, depth)
}

func (c *pageCursor) readListHeader() (int, byte, error) {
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
			return 0, 0, newErr(ErrLimits, c.op, c.field, "page header container length exceeds limit")
		}
		size = int(u)
	}
	if int64(size) > c.end-c.pos || int64(size) > c.remainingHeader() {
		return 0, 0, newErr(ErrInvalidParquet, c.op, c.field, "page header container length out of bounds")
	}
	return size, elem, nil
}

func (c *pageCursor) skipList(depth int) error {
	if depth >= maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op, c.field, "page header nesting too deep")
	}
	size, elem, err := c.readListHeader()
	if err != nil {
		return err
	}
	for i := 0; i < size; i++ {
		if err := c.skipElement(elem, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (c *pageCursor) skipMap(depth int) error {
	if depth >= maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op, c.field, "page header nesting too deep")
	}
	u, err := c.readUvarint()
	if err != nil {
		return err
	}
	if u > uint64(math.MaxInt32) {
		return newErr(ErrLimits, c.op, c.field, "page header container length exceeds limit")
	}
	size := int(u)
	if size == 0 {
		return nil
	}
	b, err := c.readByte()
	if err != nil {
		return err
	}
	keyType := b >> 4
	valueType := b & 0x0f
	if int64(size) > (c.end-c.pos)/2 || int64(size) > c.remainingHeader()/2 {
		return newErr(ErrInvalidParquet, c.op, c.field, "page header container length out of bounds")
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

func (c *pageCursor) skipStruct(depth int) error {
	if depth >= maxThriftNesting {
		return newErr(ErrInvalidParquet, c.op, c.field, "page header nesting too deep")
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

type parsedPageHeader struct {
	pageType             format.PageType
	uncompressedPageSize int64
	compressedPageSize   int64
	hasCRC               bool
	dataPage             *parsedDataPageV1
	dataPageV2           *parsedDataPageV2
	dictionaryPage       *parsedDictionaryPage
}

type parsedDataPageV1 struct {
	numValues               int64
	encoding                format.Encoding
	definitionLevelEncoding format.Encoding
	repetitionLevelEncoding format.Encoding
}

type parsedDataPageV2 struct {
	numValues       int64
	numNulls        int64
	numRows         int64
	encoding        format.Encoding
	definitionLen   int64
	repetitionLen   int64
	isCompressed    bool
	isCompressedSet bool
}

type parsedDictionaryPage struct {
	numValues int64
	encoding  format.Encoding
	isSorted  bool
}

func parsePageHeader(c *pageCursor) (parsedPageHeader, error) {
	var h parsedPageHeader
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return h, err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id >= 32 {
			return h, newErr(ErrInvalidParquet, c.op, c.field, "duplicate or unknown page header field")
		}
		bit := uint32(1) << uint(id)
		if seen&bit != 0 {
			return h, newErr(ErrInvalidParquet, c.op, c.field, "duplicate or unknown page header field")
		}
		seen |= bit
		switch id {
		case 1:
			if typ != thriftI32 {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return h, err
			}
			h.pageType = format.PageType(v)
		case 2:
			if typ != thriftI32 {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return h, err
			}
			h.uncompressedPageSize = int64(v)
		case 3:
			if typ != thriftI32 {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return h, err
			}
			h.compressedPageSize = int64(v)
		case 4:
			if typ != thriftI32 {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			if _, err := c.readInt32(); err != nil {
				return h, err
			}
			h.hasCRC = true
		case 5:
			if typ != thriftStruct {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			p, err := parseDataPageHeader(c)
			if err != nil {
				return h, err
			}
			h.dataPage = p
		case 6:
			return h, newErr(ErrInvalidParquet, c.op, c.field, "index pages are not supported")
		case 7:
			if typ != thriftStruct {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			p, err := parseDictionaryPageHeader(c)
			if err != nil {
				return h, err
			}
			h.dictionaryPage = p
		case 8:
			if typ != thriftStruct {
				return h, newErr(ErrInvalidParquet, c.op, c.field, "malformed page header field")
			}
			p, err := parseDataPageV2Header(c)
			if err != nil {
				return h, err
			}
			h.dataPageV2 = p
		default:
			return h, newErr(ErrInvalidParquet, c.op, c.field, "unknown page header field")
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3)
	if seen&required != required {
		return h, newErr(ErrInvalidParquet, c.op, c.field, "missing required page header field")
	}
	return h, nil
}

func parseDataPageHeader(c *pageCursor) (*parsedDataPageV1, error) {
	var h parsedDataPageV1
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return nil, err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 32 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown data page header field")
		}
		bit := uint32(1) << uint(id)
		if seen&bit != 0 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "duplicate data page header field")
		}
		seen |= bit
		switch id {
		case 1, 2, 3, 4:
			if typ != thriftI32 {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed data page header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return nil, err
			}
			switch id {
			case 1:
				h.numValues = int64(v)
			case 2:
				h.encoding = format.Encoding(v)
			case 3:
				h.definitionLevelEncoding = format.Encoding(v)
			case 4:
				h.repetitionLevelEncoding = format.Encoding(v)
			}
		case 5:
			if typ != thriftStruct {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed data page header field")
			}
			if err := c.skipStruct(1); err != nil {
				return nil, err
			}
		default:
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown data page header field")
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4)
	if seen&required != required {
		return nil, newErr(ErrInvalidParquet, c.op, c.field, "missing required data page header field")
	}
	return &h, nil
}

func parseDictionaryPageHeader(c *pageCursor) (*parsedDictionaryPage, error) {
	var h parsedDictionaryPage
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return nil, err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 32 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown dictionary page header field")
		}
		bit := uint32(1) << uint(id)
		if seen&bit != 0 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "duplicate dictionary page header field")
		}
		seen |= bit
		switch id {
		case 1, 2:
			if typ != thriftI32 {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed dictionary page header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return nil, err
			}
			if id == 1 {
				h.numValues = int64(v)
			} else {
				h.encoding = format.Encoding(v)
			}
		case 3:
			if typ != thriftBooleanTrue && typ != thriftBooleanFalse {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed dictionary page header field")
			}
			h.isSorted = typ == thriftBooleanTrue
		default:
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown dictionary page header field")
		}
	}
	const required = (1 << 1) | (1 << 2)
	if seen&required != required {
		return nil, newErr(ErrInvalidParquet, c.op, c.field, "missing required dictionary page header field")
	}
	return &h, nil
}

func parseDataPageV2Header(c *pageCursor) (*parsedDataPageV2, error) {
	var h parsedDataPageV2
	var (
		lastID int32
		seen   uint32
	)
	for {
		id, typ, err := c.readField(lastID)
		if err != nil {
			return nil, err
		}
		if typ == thriftStop {
			break
		}
		lastID = id
		if id < 1 || id > 32 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown data page v2 header field")
		}
		bit := uint32(1) << uint(id)
		if seen&bit != 0 {
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "duplicate data page v2 header field")
		}
		seen |= bit
		switch id {
		case 1, 2, 3, 4, 5, 6:
			if typ != thriftI32 {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed data page v2 header field")
			}
			v, err := c.readInt32()
			if err != nil {
				return nil, err
			}
			switch id {
			case 1:
				h.numValues = int64(v)
			case 2:
				h.numNulls = int64(v)
			case 3:
				h.numRows = int64(v)
			case 4:
				h.encoding = format.Encoding(v)
			case 5:
				h.definitionLen = int64(v)
			case 6:
				h.repetitionLen = int64(v)
			}
		case 7:
			if typ != thriftBooleanTrue && typ != thriftBooleanFalse {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed data page v2 header field")
			}
			h.isCompressed = typ == thriftBooleanTrue
			h.isCompressedSet = true
		case 8:
			if typ != thriftStruct {
				return nil, newErr(ErrInvalidParquet, c.op, c.field, "malformed data page v2 header field")
			}
			if err := c.skipStruct(1); err != nil {
				return nil, err
			}
		default:
			return nil, newErr(ErrInvalidParquet, c.op, c.field, "unknown data page v2 header field")
		}
	}
	const required = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6)
	if seen&required != required {
		return nil, newErr(ErrInvalidParquet, c.op, c.field, "missing required data page v2 header field")
	}
	return &h, nil
}
