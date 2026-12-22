package format

import (
	"bytes"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

var manifestFields = []string{
	"v", "format", "schema", "codec", "org", "org_sha256", "segment_id",
	"first_seq", "last_seq", "count", "first_prev_hash", "last_hash",
	"object_key", "object_bytes", "object_sha256", "writer_version", "sealed_at",
}

// Manifest is the mc-event-mirror-manifest-v1 segment commit point. Its
// canonical JCS bytes are the hashed object, never a jsonb round-trip.
type Manifest struct {
	V             int    `json:"v"`
	Format        string `json:"format"`
	Schema        string `json:"schema"`
	Codec         string `json:"codec"`
	Org           string `json:"org"`
	OrgSHA256     string `json:"org_sha256"`
	SegmentID     string `json:"segment_id"`
	FirstSeq      int64  `json:"first_seq"`
	LastSeq       int64  `json:"last_seq"`
	Count         int64  `json:"count"`
	FirstPrevHash string `json:"first_prev_hash"`
	LastHash      string `json:"last_hash"`
	ObjectKey     string `json:"object_key"`
	ObjectBytes   int64  `json:"object_bytes"`
	ObjectSHA256  string `json:"object_sha256"`
	WriterVersion string `json:"writer_version"`
	SealedAt      string `json:"sealed_at"`
}

// BuildManifest constructs a validated mc-event-mirror-manifest-v1 from a
// segment summary and completed data-object facts. It computes org_sha256,
// count, the UTC date partition and the exact data-object key, validates the
// object size/SHA-256 fields, writer_version and sealed_at, and requires
// sealed_at >= the summary's last event time.
func BuildManifest(s Summary, objectBytes int64, objectSHA256, writerVersion string, sealedAt time.Time, prefix string) (Manifest, error) {
	if err := validateSummary(s, "manifest build"); err != nil {
		return Manifest{}, err
	}
	if objectBytes < 1 {
		return Manifest{}, newErr(ErrManifestInvalid, "manifest build", "object_bytes", "must be positive")
	}
	if !isLowerHex(objectSHA256, HashHexLen) {
		return Manifest{}, newErr(ErrManifestInvalid, "manifest build", "object_sha256", "must be 64 lowercase hex characters")
	}
	if err := validateWriterVersion(writerVersion); err != nil {
		return Manifest{}, err
	}
	if sealedAt.IsZero() {
		return Manifest{}, newErr(ErrManifestInvalid, "manifest build", "sealed_at", "must be set")
	}
	layout := KeyLayout{Prefix: prefix}
	if err := layout.Validate(); err != nil {
		return Manifest{}, err
	}
	orgSHA, err := OrgSHA256(s.Org)
	if err != nil {
		return Manifest{}, err
	}
	date := segmentKeyDate(s.FirstAt)
	dataKey, err := layout.DataKey(s.Org, s.FirstSeq, s.LastSeq, s.SegmentID, date)
	if err != nil {
		return Manifest{}, err
	}
	m := Manifest{
		V:             ManifestV,
		Format:        ManifestFormat,
		Schema:        SchemaID,
		Codec:         ManifestCodec,
		Org:           s.Org,
		OrgSHA256:     orgSHA,
		SegmentID:     s.SegmentID,
		FirstSeq:      s.FirstSeq,
		LastSeq:       s.LastSeq,
		Count:         s.LastSeq - s.FirstSeq + 1,
		FirstPrevHash: s.FirstPrevHash,
		LastHash:      s.LastHash,
		ObjectKey:     dataKey,
		ObjectBytes:   objectBytes,
		ObjectSHA256:  objectSHA256,
		WriterVersion: writerVersion,
		SealedAt:      sealedAt.UTC().Truncate(time.Microsecond).Format(AtLayout),
	}
	if err := m.Validate(prefix); err != nil {
		return Manifest{}, err
	}
	if err := m.CheckSummary(s, prefix); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// CanonicalBytes returns the exact RFC 8785 JCS bytes of the manifest.
func (m Manifest) CanonicalBytes() ([]byte, error) {
	b, err := jcs.Marshal(m)
	if err != nil {
		return nil, newErr(ErrManifestInvalid, "manifest", "", "cannot canonicalize")
	}
	return b, nil
}

// Hash returns the SHA-256 of CanonicalBytes as 64 lowercase hex characters.
func (m Manifest) Hash() (string, error) {
	b, err := m.CanonicalBytes()
	if err != nil {
		return "", err
	}
	return sha256Hex(b), nil
}

// Validate checks all manifest field rules, exact key layout under prefix,
// hashes/hex, counts, writer_version and sealed_at format. It does not need
// the original JSON bytes; DecodeManifest checks byte-level JCS equality.
func (m Manifest) Validate(prefix string) error {
	const op = "manifest"
	if m.V != ManifestV {
		return newErr(ErrManifestInvalid, op, "v", "must be 1")
	}
	if m.Format != ManifestFormat {
		return newErr(ErrManifestInvalid, op, "format", "must be parquet")
	}
	if m.Schema != SchemaID {
		return newErr(ErrManifestInvalid, op, "schema", "unsupported schema id")
	}
	if m.Codec != ManifestCodec {
		return newErr(ErrManifestInvalid, op, "codec", "must be zstd")
	}
	if err := validateOrg(m.Org); err != nil {
		return newErr(ErrManifestInvalid, op, "org", "invalid org")
	}
	if !isLowerHex(m.OrgSHA256, HashHexLen) {
		return newErr(ErrManifestInvalid, op, "org_sha256", "must be 64 lowercase hex characters")
	}
	if want := sha256Hex([]byte(m.Org)); m.OrgSHA256 != want {
		return newErr(ErrManifestInvalid, op, "org_sha256", "does not match sha256(org)")
	}
	if !isLowerHex(m.SegmentID, SegmentIDHexLen) {
		return newErr(ErrManifestInvalid, op, "segment_id", "must be 32 lowercase hex characters")
	}
	if m.FirstSeq < 1 {
		return newErr(ErrManifestInvalid, op, "first_seq", "must be at least 1")
	}
	if m.LastSeq < m.FirstSeq {
		return newErr(ErrManifestInvalid, op, "last_seq", "must be at least first_seq")
	}
	if m.Count != m.LastSeq-m.FirstSeq+1 {
		return newErr(ErrManifestInvalid, op, "count", "must equal last_seq-first_seq+1")
	}
	if _, ok := decodeHashHex(m.FirstPrevHash); !ok {
		return newErr(ErrManifestInvalid, op, "first_prev_hash", "must be 64 lowercase hex characters")
	}
	if _, ok := decodeHashHex(m.LastHash); !ok {
		return newErr(ErrManifestInvalid, op, "last_hash", "must be 64 lowercase hex characters")
	}
	if m.FirstSeq == 1 {
		if !isGenesisHash(m.FirstPrevHash) {
			return newErr(ErrManifestInvalid, op, "first_prev_hash", "first_seq 1 requires the all-zero genesis hash")
		}
	} else if isGenesisHash(m.FirstPrevHash) {
		return newErr(ErrManifestInvalid, op, "first_prev_hash", "nonzero first_seq requires a non-zero previous hash")
	}
	layout := KeyLayout{Prefix: prefix}
	if err := layout.Validate(); err != nil {
		return newErr(ErrManifestInvalid, op, "object_key", "invalid prefix")
	}
	p, err := layout.parseKey(m.ObjectKey, "segments", "parquet", ErrManifestInvalid, op)
	if err != nil {
		return err
	}
	if p.OrgSHA256 != m.OrgSHA256 || p.FirstSeq != m.FirstSeq || p.LastSeq != m.LastSeq || p.SegmentID != m.SegmentID {
		return newErr(ErrManifestInvalid, op, "object_key", "key fields do not match manifest")
	}
	wantKey, err := layout.DataKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	if err != nil || wantKey != m.ObjectKey {
		return newErr(ErrManifestInvalid, op, "object_key", "does not match the data-object layout")
	}
	if m.ObjectBytes < 1 {
		return newErr(ErrManifestInvalid, op, "object_bytes", "must be positive")
	}
	if !isLowerHex(m.ObjectSHA256, HashHexLen) {
		return newErr(ErrManifestInvalid, op, "object_sha256", "must be 64 lowercase hex characters")
	}
	if err := validateWriterVersion(m.WriterVersion); err != nil {
		return err
	}
	if _, err := validateAtFormat(m.SealedAt); err != nil {
		return newErr(ErrManifestInvalid, op, "sealed_at", "must be a UTC timestamp with 6 fractional digits")
	}
	return nil
}

// CheckSummary verifies the manifest agrees with a verified segment summary:
// org, segment id, sequence range/count, chain endpoints, object key including
// the date of the first event, and sealed_at >= the last event's time.
func (m Manifest) CheckSummary(s Summary, prefix string) error {
	const op = "manifest check"
	if err := validateSummary(s, op); err != nil {
		return err
	}
	if err := m.Validate(prefix); err != nil {
		return err
	}
	if m.Org != s.Org {
		return newErr(ErrManifestInvalid, op, "org", "does not match summary")
	}
	if m.SegmentID != s.SegmentID {
		return newErr(ErrManifestInvalid, op, "segment_id", "does not match summary")
	}
	if m.FirstSeq != s.FirstSeq {
		return newErr(ErrManifestInvalid, op, "first_seq", "does not match summary")
	}
	if m.LastSeq != s.LastSeq {
		return newErr(ErrManifestInvalid, op, "last_seq", "does not match summary")
	}
	if m.Count != s.Count {
		return newErr(ErrManifestInvalid, op, "count", "does not match summary")
	}
	if m.FirstPrevHash != s.FirstPrevHash {
		return newErr(ErrManifestInvalid, op, "first_prev_hash", "does not match summary")
	}
	if m.LastHash != s.LastHash {
		return newErr(ErrManifestInvalid, op, "last_hash", "does not match summary")
	}
	layout := KeyLayout{Prefix: prefix}
	wantKey, err := layout.DataKey(s.Org, s.FirstSeq, s.LastSeq, s.SegmentID, segmentKeyDate(s.FirstAt))
	if err != nil {
		return newErr(ErrManifestInvalid, op, "object_key", "invalid key components")
	}
	if m.ObjectKey != wantKey {
		return newErr(ErrManifestInvalid, op, "object_key", "date or layout does not match first event")
	}
	sealedAt, err := validateAtFormat(m.SealedAt)
	if err != nil {
		return newErr(ErrManifestInvalid, op, "sealed_at", "invalid timestamp")
	}
	if sealedAt.Before(s.LastAt.UTC()) {
		return newErr(ErrManifestInvalid, op, "sealed_at", "is before the last event time")
	}
	return nil
}

// DecodeManifest strictly decodes and validates canonical JCS manifest bytes
// under prefix.
func DecodeManifest(data []byte, prefix string) (Manifest, error) {
	const op = "decode manifest"
	var m Manifest
	if len(data) > MaxManifestBytes {
		return m, newErr(ErrManifestInvalid, op, "manifest_bytes", "exceeds manifest size cap")
	}
	obj, err := strictJSONObject(data)
	if err != nil {
		return m, newErr(ErrManifestInvalid, op, "", "malformed or non-canonical JSON")
	}
	if err := requireExactKeys(obj, manifestFields, ErrManifestInvalid, op); err != nil {
		return m, err
	}
	v, err := jsonInt(obj, "v", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	formatVal, err := jsonString(obj, "format", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	schemaVal, err := jsonString(obj, "schema", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	codec, err := jsonString(obj, "codec", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	org, err := jsonString(obj, "org", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	orgSHA, err := jsonString(obj, "org_sha256", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	segID, err := jsonString(obj, "segment_id", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	firstSeq, err := jsonInt(obj, "first_seq", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	lastSeq, err := jsonInt(obj, "last_seq", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	count, err := jsonInt(obj, "count", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	firstPrev, err := jsonString(obj, "first_prev_hash", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	lastHash, err := jsonString(obj, "last_hash", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	objectKey, err := jsonString(obj, "object_key", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	objectBytes, err := jsonInt(obj, "object_bytes", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	objectSHA, err := jsonString(obj, "object_sha256", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	writerVersion, err := jsonString(obj, "writer_version", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	sealedAt, err := jsonString(obj, "sealed_at", ErrManifestInvalid, op)
	if err != nil {
		return m, err
	}
	m = Manifest{
		V:             int(v),
		Format:        formatVal,
		Schema:        schemaVal,
		Codec:         codec,
		Org:           org,
		OrgSHA256:     orgSHA,
		SegmentID:     segID,
		FirstSeq:      firstSeq,
		LastSeq:       lastSeq,
		Count:         count,
		FirstPrevHash: firstPrev,
		LastHash:      lastHash,
		ObjectKey:     objectKey,
		ObjectBytes:   objectBytes,
		ObjectSHA256:  objectSHA,
		WriterVersion: writerVersion,
		SealedAt:      sealedAt,
	}
	if err := m.Validate(prefix); err != nil {
		return Manifest{}, err
	}
	canon, err := m.CanonicalBytes()
	if err != nil {
		return Manifest{}, err
	}
	if !bytes.Equal(canon, data) {
		return Manifest{}, newErr(ErrManifestInvalid, op, "", "bytes are not canonical JCS")
	}
	return m, nil
}
