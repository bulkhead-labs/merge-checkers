package format

import (
	"bytes"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

var anchorFields = []string{"v", "org", "seq", "hash", "manifest_key", "sealed_at"}

// Anchor is the mc-event-mirror-anchor-v1 newest-head hint for a sealed
// segment. It is written after the manifest and is never authoritative.
type Anchor struct {
	V           int    `json:"v"`
	Org         string `json:"org"`
	Seq         int64  `json:"seq"`
	Hash        string `json:"hash"`
	ManifestKey string `json:"manifest_key"`
	SealedAt    string `json:"sealed_at"`
}

// BuildAnchor derives and validates the anchor for a validated manifest under
// prefix.
func BuildAnchor(m Manifest, prefix string) (Anchor, error) {
	const op = "anchor build"
	if err := m.Validate(prefix); err != nil {
		return Anchor{}, err
	}
	layout := KeyLayout{Prefix: prefix}
	p, err := layout.parseKey(m.ObjectKey, "segments", "parquet", ErrAnchorInvalid, op)
	if err != nil {
		return Anchor{}, err
	}
	manifestKey, err := layout.ManifestKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	if err != nil {
		return Anchor{}, err
	}
	a := Anchor{
		V:           AnchorV,
		Org:         m.Org,
		Seq:         m.LastSeq,
		Hash:        m.LastHash,
		ManifestKey: manifestKey,
		SealedAt:    m.SealedAt,
	}
	if err := a.Validate(prefix); err != nil {
		return Anchor{}, err
	}
	if err := a.MatchesManifest(m, prefix); err != nil {
		return Anchor{}, err
	}
	return a, nil
}

// CanonicalBytes returns the exact RFC 8785 JCS bytes of the anchor.
func (a Anchor) CanonicalBytes() ([]byte, error) {
	b, err := jcs.Marshal(a)
	if err != nil {
		return nil, newErr(ErrAnchorInvalid, "anchor", "", "cannot canonicalize")
	}
	return b, nil
}

// Validate checks all anchor field rules and its exact manifest-key layout
// under prefix.
func (a Anchor) Validate(prefix string) error {
	const op = "anchor"
	if a.V != AnchorV {
		return newErr(ErrAnchorInvalid, op, "v", "must be 1")
	}
	if err := validateOrg(a.Org); err != nil {
		return newErr(ErrAnchorInvalid, op, "org", "invalid org")
	}
	if a.Seq < 1 {
		return newErr(ErrAnchorInvalid, op, "seq", "must be at least 1")
	}
	if _, ok := decodeHashHex(a.Hash); !ok {
		return newErr(ErrAnchorInvalid, op, "hash", "must be 64 lowercase hex characters")
	}
	layout := KeyLayout{Prefix: prefix}
	if err := layout.Validate(); err != nil {
		return newErr(ErrAnchorInvalid, op, "manifest_key", "invalid prefix")
	}
	p, err := layout.parseKey(a.ManifestKey, "manifests", "json", ErrAnchorInvalid, op)
	if err != nil {
		return err
	}
	orgSHA, err := OrgSHA256(a.Org)
	if err != nil {
		return newErr(ErrAnchorInvalid, op, "org", "invalid org")
	}
	if p.OrgSHA256 != orgSHA {
		return newErr(ErrAnchorInvalid, op, "manifest_key", "org_sha256 does not match org")
	}
	if p.LastSeq != a.Seq {
		return newErr(ErrAnchorInvalid, op, "manifest_key", "sequence does not match seq")
	}
	wantKey, err := layout.ManifestKey(a.Org, p.FirstSeq, a.Seq, p.SegmentID, p.Date)
	if err != nil || wantKey != a.ManifestKey {
		return newErr(ErrAnchorInvalid, op, "manifest_key", "does not match the manifest-object layout")
	}
	if _, err := validateAtFormat(a.SealedAt); err != nil {
		return newErr(ErrAnchorInvalid, op, "sealed_at", "must be a UTC timestamp with 6 fractional digits")
	}
	return nil
}

// MatchesManifest verifies the anchor agrees exactly with the manifest
// fields org, last_seq/seq, last_hash/hash, manifest_key and sealed_at.
func (a Anchor) MatchesManifest(m Manifest, prefix string) error {
	const op = "anchor check"
	if err := a.Validate(prefix); err != nil {
		return err
	}
	if err := m.Validate(prefix); err != nil {
		return err
	}
	if a.Org != m.Org {
		return newErr(ErrAnchorInvalid, op, "org", "does not match manifest")
	}
	if a.Seq != m.LastSeq {
		return newErr(ErrAnchorInvalid, op, "seq", "does not match manifest last_seq")
	}
	if a.Hash != m.LastHash {
		return newErr(ErrAnchorInvalid, op, "hash", "does not match manifest last_hash")
	}
	if a.SealedAt != m.SealedAt {
		return newErr(ErrAnchorInvalid, op, "sealed_at", "does not match manifest")
	}
	layout := KeyLayout{Prefix: prefix}
	p, err := layout.parseKey(m.ObjectKey, "segments", "parquet", ErrAnchorInvalid, op)
	if err != nil {
		return err
	}
	wantManifestKey, err := layout.ManifestKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	if err != nil || wantManifestKey != a.ManifestKey {
		return newErr(ErrAnchorInvalid, op, "manifest_key", "does not match manifest key layout")
	}
	return nil
}

// DecodeAnchor strictly decodes and validates canonical JCS anchor bytes under
// prefix.
func DecodeAnchor(data []byte, prefix string) (Anchor, error) {
	const op = "decode anchor"
	var a Anchor
	if len(data) > MaxAnchorBytes {
		return a, newErr(ErrAnchorInvalid, op, "anchor_bytes", "exceeds anchor size cap")
	}
	obj, err := strictJSONObject(data)
	if err != nil {
		return a, newErr(ErrAnchorInvalid, op, "", "malformed or non-canonical JSON")
	}
	if err := requireExactKeys(obj, anchorFields, ErrAnchorInvalid, op); err != nil {
		return a, err
	}
	v, err := jsonInt(obj, "v", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	org, err := jsonString(obj, "org", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	seq, err := jsonInt(obj, "seq", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	hash, err := jsonString(obj, "hash", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	manifestKey, err := jsonString(obj, "manifest_key", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	sealedAt, err := jsonString(obj, "sealed_at", ErrAnchorInvalid, op)
	if err != nil {
		return a, err
	}
	a = Anchor{
		V:           int(v),
		Org:         org,
		Seq:         seq,
		Hash:        hash,
		ManifestKey: manifestKey,
		SealedAt:    sealedAt,
	}
	if err := a.Validate(prefix); err != nil {
		return Anchor{}, err
	}
	canon, err := a.CanonicalBytes()
	if err != nil {
		return Anchor{}, err
	}
	if !bytes.Equal(canon, data) {
		return Anchor{}, newErr(ErrAnchorInvalid, op, "", "bytes are not canonical JCS")
	}
	return a, nil
}
