package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"sort"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

type manifestRecord struct {
	key       string
	m         format.Manifest
	anchorKey string
}

type anchorRecord struct {
	key string
	a   format.Anchor
}

func listPrefix(ctx context.Context, client *s3.Client, prefix string) ([]s3.ListedObject, error) {
	var out []s3.ListedObject
	token := ""
	for {
		page, err := client.ListObjectsV2(ctx, s3.ListObjectsV2Input{
			Prefix:            prefix,
			ContinuationToken: token,
			MaxKeys:           1000,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, page.Contents...)
		if !page.IsTruncated {
			return out, nil
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == token {
			return nil, &mirrorError{phase: "list objects", detail: "invalid continuation token"}
		}
		token = page.NextContinuationToken
	}
}

func getSmall(ctx context.Context, client *s3.Client, key string, max int64) ([]byte, error) {
	obj, err := client.GetObject(ctx, key, max)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(obj.Body)
	closeErr := obj.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if int64(len(data)) > max {
		return nil, &mirrorError{phase: "read object", detail: "object exceeds size cap"}
	}
	return data, nil
}

func verifyDataObject(ctx context.Context, client *s3.Client, m format.Manifest) error {
	obj, err := client.GetObject(ctx, m.ObjectKey, m.ObjectBytes)
	if err != nil {
		var se *s3.Error
		if errors.As(err, &se) && se.IsNotFound() {
			return &mirrorError{phase: "reconcile manifest", detail: "data object missing"}
		}
		return err
	}
	h := sha256.New()
	n, readErr := io.Copy(h, obj.Body)
	closeErr := obj.Body.Close()
	if readErr != nil {
		var se *s3.Error
		if errors.As(readErr, &se) && se.Kind == s3.KindTooLarge {
			return &mirrorError{phase: "reconcile manifest", detail: "data object size mismatch"}
		}
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != m.ObjectBytes {
		return &mirrorError{phase: "reconcile manifest", detail: "data object size mismatch"}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != m.ObjectSHA256 {
		return &mirrorError{phase: "reconcile manifest", detail: "data object sha256 mismatch"}
	}
	return nil
}

// putWriteOnce PUTs data with If-None-Match: * as the write-once commit.
// If the conditional write is refused (412/409) or fails ambiguously after
// possibly storing the object (retryable/transport timeout), it fetches the
// existing object with prefix GetObject and compares exact bytes and SHA-256.
// Equal bytes mean the object already exists and match; different bytes are a
// sanitized conflict and never overwritten.
func putWriteOnce(ctx context.Context, client *s3.Client, key string, data []byte, contentType string, maxExisting int64) error {
	opts := s3.PutOptions{IfNoneMatch: "*", ContentType: contentType}
	_, err := client.PutObject(ctx, key, s3.BytesPayload(data), opts)
	if err == nil {
		return nil
	}
	var se *s3.Error
	if !errors.As(err, &se) {
		return err
	}
	ambiguous := se.IsConditional() || se.IsRetryable() || (se.Kind == s3.KindTransport && se.Timeout)
	if !ambiguous {
		return err
	}
	if ctx.Err() != nil {
		return err
	}
	existing, getErr := getSmall(ctx, client, key, maxExisting)
	if getErr != nil {
		var ge *s3.Error
		if errors.As(getErr, &ge) {
			if ge.IsNotFound() {
				return err
			}
			if ge.Kind == s3.KindTooLarge {
				return &conflictError{op: "write-once commit", reason: "existing object differs"}
			}
		}
		var me *mirrorError
		if errors.As(getErr, &me) {
			return &conflictError{op: "write-once commit", reason: "existing object differs"}
		}
		return getErr
	}
	expectedSum := sha256.Sum256(data)
	existingSum := sha256.Sum256(existing)
	if !bytes.Equal(existing, data) || expectedSum != existingSum {
		return &conflictError{op: "write-once commit", reason: "existing object differs"}
	}
	return nil
}

func decodeManifestStateHash(hexHash string) ([32]byte, bool) {
	var out [32]byte
	if len(hexHash) != 64 {
		return out, false
	}
	b, err := hex.DecodeString(hexHash)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// reconcile lists the org prefix, validates existing write-once manifests and
// anchors, repairs missing anchors derived from verified manifests, and
// advances mirror_state only through a contiguous verified chain starting at
// state.last_seq+1 and state.last_hash. It never overwrites an object or moves
// the checkpoint backward. Orphan data objects and non-contiguous or duplicate
// manifests are ignored as chain links.
func (r *orgRunner) reconcile(ctx context.Context) error {
	if err := queries.New(r.db).EnsureMirrorState(ctx, r.org); err != nil {
		return err
	}
	st, err := r.loadState(ctx)
	if err != nil {
		return err
	}
	r.state = st
	orgSHA, err := format.OrgSHA256(r.org)
	if err != nil {
		return err
	}
	layout := r.exp.layout
	root := orgObjectRoot(layout, orgSHA)
	segments, err := listPrefix(ctx, r.exp.client, root+"segments/")
	if err != nil {
		return err
	}
	manifestObjects, err := listPrefix(ctx, r.exp.client, root+"manifests/")
	if err != nil {
		return err
	}
	anchorObjects, err := listPrefix(ctx, r.exp.client, root+"anchors/")
	if err != nil {
		return err
	}
	segmentObjects := make(map[string]s3.ListedObject, len(segments))
	for _, obj := range segments {
		segmentObjects[obj.Key] = obj
	}

	anchors := make(map[string]anchorRecord, len(anchorObjects))
	for _, obj := range anchorObjects {
		data, err := getSmall(ctx, r.exp.client, obj.Key, format.MaxAnchorBytes)
		if err != nil {
			return err
		}
		a, err := format.DecodeAnchor(data, layout.Prefix)
		if err != nil {
			return err
		}
		if a.Org != r.org {
			return &mirrorError{phase: "reconcile anchor", detail: "org mismatch"}
		}
		wantKey, err := anchorObjectKey(a, layout)
		if err != nil {
			return err
		}
		if wantKey != obj.Key {
			return &mirrorError{phase: "reconcile anchor", detail: "anchor key layout mismatch"}
		}
		anchors[obj.Key] = anchorRecord{key: obj.Key, a: a}
	}

	records := make([]manifestRecord, 0, len(manifestObjects))
	seenManifest := make(map[string]bool, len(manifestObjects))
	for _, obj := range manifestObjects {
		if seenManifest[obj.Key] {
			continue
		}
		seenManifest[obj.Key] = true
		data, err := getSmall(ctx, r.exp.client, obj.Key, format.MaxManifestBytes)
		if err != nil {
			return err
		}
		m, err := format.DecodeManifest(data, layout.Prefix)
		if err != nil {
			return err
		}
		if m.Org != r.org {
			return &mirrorError{phase: "reconcile manifest", detail: "org mismatch"}
		}
		manifestKey, anchorKey, err := manifestObjectKeys(m, layout)
		if err != nil {
			return err
		}
		if manifestKey != obj.Key {
			return &mirrorError{phase: "reconcile manifest", detail: "manifest key layout mismatch"}
		}
		listed, ok := segmentObjects[m.ObjectKey]
		if !ok {
			return &mirrorError{phase: "reconcile manifest", detail: "data object missing"}
		}
		if listed.Size != m.ObjectBytes {
			return &mirrorError{phase: "reconcile manifest", detail: "data object size mismatch"}
		}
		if err := verifyDataObject(ctx, r.exp.client, m); err != nil {
			return err
		}
		records = append(records, manifestRecord{key: manifestKey, m: m, anchorKey: anchorKey})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].key < records[j].key })

	for _, rec := range records {
		if ar, ok := anchors[rec.anchorKey]; ok {
			if err := ar.a.MatchesManifest(rec.m, layout.Prefix); err != nil {
				return err
			}
		}
	}
	for _, rec := range records {
		if _, ok := anchors[rec.anchorKey]; ok {
			continue
		}
		a, err := format.BuildAnchor(rec.m, layout.Prefix)
		if err != nil {
			return err
		}
		b, err := a.CanonicalBytes()
		if err != nil {
			return err
		}
		if err := putWriteOnce(ctx, r.exp.client, rec.anchorKey, b, "application/json", format.MaxAnchorBytes); err != nil {
			return err
		}
		anchors[rec.anchorKey] = anchorRecord{key: rec.anchorKey, a: a}
		r.logger.Info("mirror anchor repaired",
			"org", r.org,
			"first_seq", rec.m.FirstSeq,
			"last_seq", rec.m.LastSeq,
			"count", rec.m.Count,
			"anchor_key", rec.anchorKey)
	}

	for {
		expectedPrev := hex.EncodeToString(r.state.lastHash[:])
		var matches []manifestRecord
		for _, rec := range records {
			if rec.m.FirstSeq == r.state.lastSeq+1 && rec.m.FirstPrevHash == expectedPrev {
				matches = append(matches, rec)
			}
		}
		if len(matches) == 0 {
			break
		}
		chosen := matches[0] // records sorted by key for deterministic duplicate choice
		for _, c := range matches[1:] {
			if c.m.LastSeq != chosen.m.LastSeq || c.m.LastHash != chosen.m.LastHash {
				return &conflictError{op: "reconcile", reason: "conflicting segments"}
			}
		}
		if ar, ok := anchors[chosen.anchorKey]; !ok {
			return &mirrorError{phase: "reconcile manifest", detail: "anchor missing"}
		} else if err := ar.a.MatchesManifest(chosen.m, layout.Prefix); err != nil {
			return err
		}
		oldSeq := r.state.lastSeq
		if err := r.advanceState(ctx, oldSeq, chosen.m, chosen.key, chosen.anchorKey); err != nil {
			return err
		}
		r.logger.Info("mirror state reconciled",
			"org", r.org,
			"first_seq", chosen.m.FirstSeq,
			"last_seq", chosen.m.LastSeq,
			"count", chosen.m.Count,
			"manifest_key", chosen.key,
			"anchor_key", chosen.anchorKey)
	}
	return nil
}

// advanceState updates mirror_state with a single CAS transaction only after
// the data object, manifest and anchor are complete and verified. A zero-row
// CAS is a conflict, never a regression.
func (r *orgRunner) advanceState(ctx context.Context, oldSeq int64, m format.Manifest, manifestKey, anchorKey string) error {
	newHash, ok := decodeManifestStateHash(m.LastHash)
	if !ok {
		return &mirrorError{phase: "advance mirror state", detail: "invalid manifest hash"}
	}
	now := r.exp.now().UTC()
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	rows, err := queries.New(tx).AdvanceMirrorState(ctx, queries.AdvanceMirrorStateParams{
		OrgID:           r.org,
		LastSeq:         m.LastSeq,
		LastHash:        newHash[:],
		LastManifestKey: pgtype.Text{String: manifestKey, Valid: true},
		LastAnchorKey:   pgtype.Text{String: anchorKey, Valid: true},
		LastSuccessAt:   pgtype.Timestamptz{Time: now, Valid: true},
		LastSeq_2:       oldSeq,
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return &conflictError{op: "advance mirror state", reason: "checkpoint changed"}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	r.state.lastSeq = m.LastSeq
	r.state.lastHash = newHash
	return nil
}
