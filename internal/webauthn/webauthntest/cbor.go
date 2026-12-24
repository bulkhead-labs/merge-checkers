package webauthntest

// cborEncoder is a minimal deterministic CBOR encoder. It encodes only and
// never decodes.
type cborEncoder struct {
	buf []byte
}

func (e *cborEncoder) raw(b []byte) *cborEncoder {
	e.buf = append(e.buf, b...)
	return e
}

func (e *cborEncoder) head(major byte, n uint64) *cborEncoder {
	mt := major << 5
	switch {
	case n < 24:
		e.buf = append(e.buf, mt|byte(n))
	case n <= 0xff:
		e.buf = append(e.buf, mt|24, byte(n))
	case n <= 0xffff:
		e.buf = append(e.buf, mt|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		e.buf = append(e.buf, mt|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		e.buf = append(e.buf, mt|27,
			byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32),
			byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	return e
}

func (e *cborEncoder) uint(v uint64) *cborEncoder {
	return e.head(0, v)
}

func (e *cborEncoder) int(v int64) *cborEncoder {
	if v >= 0 {
		return e.head(0, uint64(v))
	}
	return e.head(1, uint64(-(v + 1)))
}

func (e *cborEncoder) bytes(b []byte) *cborEncoder {
	e.head(2, uint64(len(b)))
	e.buf = append(e.buf, b...)
	return e
}

func (e *cborEncoder) text(s string) *cborEncoder {
	e.head(3, uint64(len(s)))
	e.buf = append(e.buf, s...)
	return e
}

func (e *cborEncoder) array(n int) *cborEncoder {
	return e.head(4, uint64(n))
}

func (e *cborEncoder) mapHeader(n int) *cborEncoder {
	return e.head(5, uint64(n))
}

func (e *cborEncoder) bool(v bool) *cborEncoder {
	if v {
		e.buf = append(e.buf, 0xf5)
	} else {
		e.buf = append(e.buf, 0xf4)
	}
	return e
}
