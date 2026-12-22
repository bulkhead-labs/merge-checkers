package format

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

type countingReaderAt struct {
	r io.ReaderAt
	n int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	c.n += int64(n)
	return n, err
}

type countingDiscard struct {
	n int64
}

func (c *countingDiscard) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

func TestS_72_1_ReaderStreamsFromReaderAt(t *testing.T) {
	fixture := mustReadTestdata(t, "small-v1.parquet")
	cr := &countingReaderAt{r: bytes.NewReader(fixture)}
	sr, err := OpenSegment(cr, int64(len(fixture)), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	defer sr.Close()
	atOpen := cr.n
	if atOpen >= int64(len(fixture)) {
		t.Fatalf("OpenSegment read the entire object (%d bytes)", atOpen)
	}
	if _, err := sr.Next(); err != nil {
		t.Fatal(err)
	}
	if cr.n <= atOpen {
		t.Fatal("Next did not read row-group pages on demand")
	}
	for {
		_, err := sr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sr.Next(); err != io.EOF {
		t.Fatalf("Next after EOF = %v, want io.EOF", err)
	}
	if err := sr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sr.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestS_72_1_WriterLargeStreamingDiscard(t *testing.T) {
	org := "acme"
	segID := "11223344556677889900aabbccddeeff"
	start := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	const n = 600
	evs := makeChain(t, org, 1, n, [32]byte{}, start)
	limits := DefaultLimits()
	limits.RowGroupMaxRows = 50
	limits.RowGroupMaxBytes = 64 * 1024
	discard := &countingDiscard{}
	w, err := NewSegmentWriter(discard, WriterOptions{Org: org, SegmentID: segID, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if err := w.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent seq %d: %v", ev.Seq, err)
		}
	}
	res, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != n || res.FirstSeq != 1 || res.LastSeq != n || res.ObjectBytes != discard.n || res.ObjectBytes < 12 {
		t.Fatalf("unexpected large streaming result: %+v (written %d)", res, discard.n)
	}
}

func FuzzDecodeManifest(f *testing.F) {
	f.Add([]byte(vecManifestLine))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := DecodeManifest(data, "")
		if err != nil {
			return
		}
		b, err := m.CanonicalBytes()
		if err != nil {
			t.Fatalf("decoded manifest cannot re-encode: %v", err)
		}
		if !bytes.Equal(b, data) {
			t.Fatal("decoded manifest bytes are not canonical")
		}
		if err := m.Validate(""); err != nil {
			t.Fatalf("decoded manifest failed Validate: %v", err)
		}
	})
}

func FuzzDecodeAnchor(f *testing.F) {
	f.Add([]byte(vecAnchorLine))
	f.Add([]byte(`{}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := DecodeAnchor(data, "")
		if err != nil {
			return
		}
		b, err := a.CanonicalBytes()
		if err != nil {
			t.Fatalf("decoded anchor cannot re-encode: %v", err)
		}
		if !bytes.Equal(b, data) {
			t.Fatal("decoded anchor bytes are not canonical")
		}
		if err := a.Validate(""); err != nil {
			t.Fatalf("decoded anchor failed Validate: %v", err)
		}
	})
}

func FuzzOpenSegment(f *testing.F) {
	fixture, _ := os.ReadFile("testdata/small-v1.parquet")
	f.Add(fixture)
	f.Add([]byte("PAR1"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		limits := Limits{
			SegmentMaxEvents:    100,
			SegmentMaxBodyBytes: 1 << 20,
			RowGroupMaxRows:     100,
			RowGroupMaxBytes:    1 << 20,
			MaxObjectBytes:      1 << 20,
			MaxFooterBytes:      1 << 20,
		}
		sr, err := OpenSegment(bytes.NewReader(data), int64(len(data)), limits)
		if err != nil {
			return
		}
		defer sr.Close()
		for i := 0; i < 101; i++ {
			_, err := sr.Next()
			if err != nil {
				return
			}
		}
		t.Fatal("reader yielded more rows than the segment limit allows")
	})
}
