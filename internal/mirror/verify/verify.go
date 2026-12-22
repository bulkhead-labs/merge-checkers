package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
)

// Closed reason codes reported in Result.Reason. Bucket prerequisites are
// reported by the CLI before per-org checks.
const (
	ReasonBehind             = "mirror_behind"
	ReasonAhead              = "mirror_ahead"
	ReasonHeadDiverged       = "head_diverged"
	ReasonGap                = "mirror_gap"
	ReasonTruncated          = "mirror_truncated"
	ReasonReordered          = "mirror_reordered"
	ReasonMissingObject      = "mirror_missing_object"
	ReasonBucketPrerequisite = "mirror_bucket_prerequisite"
	ReasonManifestInvalid    = "mirror_manifest_invalid"
	ReasonAnchorMissing      = "mirror_anchor_missing"
	ReasonAnchorInvalid      = "mirror_anchor_invalid"
	ReasonObjectHashMismatch = "mirror_object_hash_mismatch"
	ReasonObjectInvalid      = "mirror_object_invalid"
	ReasonBodyInvalid        = "mirror_body_invalid"
	ReasonChainMismatch      = "mirror_chain_mismatch"
)

// Default list bounds per org (documented in the mirror spec).
const (
	DefaultMaxManifests = 10000
	DefaultMaxAnchors   = 10000
	DefaultMaxSegments  = 20000
)

// Limits bounds per-org mirror listing. Zero fields take the defaults;
// negative values are rejected. Tests may lower them to exercise bounds;
// production callers (mc audit verify --mirror) use the defaults.
type Limits struct {
	MaxManifests int
	MaxAnchors   int
	MaxSegments  int
}

func (l Limits) withDefaults() (Limits, error) {
	if l.MaxManifests < 0 || l.MaxAnchors < 0 || l.MaxSegments < 0 {
		return Limits{}, errors.New("mirror verify: negative list limit")
	}
	if l.MaxManifests == 0 {
		l.MaxManifests = DefaultMaxManifests
	}
	if l.MaxAnchors == 0 {
		l.MaxAnchors = DefaultMaxAnchors
	}
	if l.MaxSegments == 0 {
		l.MaxSegments = DefaultMaxSegments
	}
	return l, nil
}

// Warning is a non-fatal mirror listing observation. Kind is "orphan" or
// "duplicate"; Key is the object or manifest key. Warnings never change exit
// semantics.
type Warning struct {
	Kind string
	Key  string
}

// Result is one org's verification result. Reason is empty when OK.
type Result struct {
	Org            string
	OK             bool
	Events         int64
	Head           [32]byte
	MirrorHeadSeq  int64
	MirrorHeadHash [32]byte
	FirstBadSeq    int64
	Reason         string
	BehindBy       int64
	Warnings       []Warning
}

// PostgresSnapshot supplies one org's verified Postgres head and paged chain
// hashes from a single repeatable-read read-only snapshot.
type PostgresSnapshot interface {
	Head() (seq int64, hash [32]byte)
	HashPage(ctx context.Context, afterSeq int64, limit int) ([]events.HashRow, error)
}

// Options configures VerifyOrg and CheckBucketPrerequisites.
type Options struct {
	Client  *s3.Client
	Layout  format.KeyLayout
	Limits  Limits
	TempDir string // empty uses os.TempDir() (honors TMPDIR)
}

func (o Options) validate() (Limits, error) {
	if o.Client == nil {
		return Limits{}, errors.New("mirror verify: S3 client is required")
	}
	if err := o.Layout.Validate(); err != nil {
		return Limits{}, errors.New("mirror verify: invalid key layout")
	}
	return o.Limits.withDefaults()
}

// BucketState is the sanitized bucket configuration read by the read-only
// verifier identity.
type BucketState struct {
	Versioning        s3.VersioningStatus
	ObjectLockEnabled string
	DefaultRetention  *s3.DefaultRetention
}

// CheckBucketPrerequisites reads bucket versioning and object-lock config
// with the read identity. S3 errors are returned (sanitized) for exit 2;
// missing/weak prerequisites are reported in BucketState.Problems.
func CheckBucketPrerequisites(ctx context.Context, client *s3.Client) (BucketState, error) {
	var state BucketState
	if client == nil {
		return state, errors.New("mirror verify: S3 client is required")
	}
	versioning, err := client.GetBucketVersioning(ctx)
	if err != nil {
		return state, fmt.Errorf("mirror verify: check bucket versioning: %w", err)
	}
	lock, err := client.GetBucketObjectLockConfiguration(ctx)
	if err != nil {
		return state, fmt.Errorf("mirror verify: check bucket object lock: %w", err)
	}
	state.Versioning = versioning
	state.ObjectLockEnabled = lock.ObjectLockEnabled
	state.DefaultRetention = lock.DefaultRetention
	return state, nil
}

// Problems returns the fixed, sanitized prerequisite problems (empty when the
// bucket satisfies versioning + object lock + Compliance default retention
// with positive Days xor Years).
func (b BucketState) Problems() []string {
	var out []string
	if b.Versioning != s3.VersioningEnabled {
		out = append(out, "versioning is not enabled")
	}
	if b.ObjectLockEnabled != "Enabled" {
		out = append(out, "object lock is not enabled")
	}
	if b.DefaultRetention == nil {
		out = append(out, "default object-lock retention is missing")
		return out
	}
	r := b.DefaultRetention
	if r.Mode != "COMPLIANCE" {
		out = append(out, "default retention is not Compliance mode")
	}
	if (r.Days > 0) == (r.Years > 0) {
		out = append(out, "default retention Days/Years must be exactly one positive value")
	}
	return out
}

// PrerequisiteOK reports whether the bucket has all WORM prerequisites.
func (b BucketState) PrerequisiteOK() bool { return len(b.Problems()) == 0 }

type manifestRec struct {
	manifestKey string
	anchorKey   string
	m           format.Manifest
	dups        []*manifestRec
}

type anchorRec struct {
	key         string
	a           format.Anchor
	manifestKey string
	manifestSeq int64
}

type listedEntry struct {
	key    string
	parsed format.ParsedKey
	ok     bool
}

func orgRoot(layout format.KeyLayout, orgSHA string) string {
	base := ""
	if layout.Prefix != "" {
		base = layout.Prefix + "/"
	}
	return base + "v1/orgs/" + orgSHA + "/"
}

// validateListedKeys strictly parses every listed key immediately after
// listing and requires the expected kind and org root layout. Any malformed,
// out-of-layout or wrong-org key is an operational listing failure (exit 2).
func validateListedKeys(keys []string, kind, orgSHA string, layout format.KeyLayout) error {
	for _, key := range keys {
		p, err := layout.ParseKey(key)
		if err != nil || p.Kind != kind || p.OrgSHA256 != orgSHA || p.Key != key {
			return errors.New("mirror verify: invalid listed object key")
		}
	}
	return nil
}

func listCategory(ctx context.Context, client *s3.Client, prefix string, max int) ([]string, error) {
	var keys []string
	seenKeys := make(map[string]bool)
	seenTokens := make(map[string]bool)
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
		if page.IsTruncated {
			next := page.NextContinuationToken
			if next == "" || next == token || seenTokens[next] {
				return nil, errors.New("mirror verify: list pagination token is invalid")
			}
			seenTokens[next] = true
		} else if page.NextContinuationToken != "" {
			return nil, errors.New("mirror verify: unexpected continuation token on final page")
		}
		for _, obj := range page.Contents {
			if !strings.HasPrefix(obj.Key, prefix) {
				return nil, errors.New("mirror verify: listed key outside requested prefix")
			}
			if seenKeys[obj.Key] {
				return nil, errors.New("mirror verify: duplicate listed object key")
			}
			seenKeys[obj.Key] = true
			keys = append(keys, obj.Key)
			if len(keys) > max {
				return nil, errors.New("mirror verify: listing exceeds configured bound")
			}
		}
		if !page.IsTruncated {
			return keys, nil
		}
		token = page.NextContinuationToken
	}
}

func isNotFoundKey(err error) bool {
	var se *s3.Error
	if !errors.As(err, &se) {
		return false
	}
	if se.Code == "NoSuchBucket" {
		return false
	}
	return se.IsNotFound()
}

func isTooLarge(err error) bool {
	var se *s3.Error
	return errors.As(err, &se) && se.Kind == s3.KindTooLarge
}

// fetchSmall reads one bounded manifest/anchor object. missing means 404
// NoSuchKey; tooLarge means the object exceeded max+1 or the size cap.
func fetchSmall(ctx context.Context, client *s3.Client, key string, max int64) (data []byte, missing, tooLarge bool, err error) {
	obj, err := client.GetObject(ctx, key, max+1)
	if err != nil {
		if isNotFoundKey(err) {
			return nil, true, false, nil
		}
		if isTooLarge(err) {
			return nil, false, true, nil
		}
		return nil, false, false, err
	}
	data, readErr := io.ReadAll(obj.Body)
	closeErr := obj.Body.Close()
	if readErr != nil {
		if isTooLarge(readErr) {
			return nil, false, true, nil
		}
		return nil, false, false, readErr
	}
	if closeErr != nil {
		return nil, false, false, closeErr
	}
	if int64(len(data)) > max {
		return data, false, true, nil
	}
	return data, false, false, nil
}

// manifestRangeWithinLimits rejects manifests whose sequence range/count is
// inconsistent, overflows or exceeds the format segment event bound before any
// object is fetched or any count-driven slice is allocated.
func manifestRangeWithinLimits(m format.Manifest) bool {
	const maxInt64 = int64(1<<63 - 1)
	maxEvents := format.DefaultLimits().SegmentMaxEvents
	if m.FirstSeq < 1 || m.LastSeq < m.FirstSeq || m.Count < 1 || m.Count > maxEvents {
		return false
	}
	if m.Count-1 > maxInt64-m.FirstSeq {
		return false
	}
	return m.LastSeq-m.FirstSeq == m.Count-1
}

// VerifyOrg verifies one org's mirror under opts and compares it to the
// verified Postgres snapshot. It returns a non-nil error only for operational
// failures (S3 auth/transport/list protocol, spool I/O, snapshot read) that
// prevent verification from completing; verification failures are Result
// values with Reason set.
func VerifyOrg(ctx context.Context, opts Options, org string, pg PostgresSnapshot) (Result, error) {
	lim, err := opts.validate()
	if err != nil {
		return Result{Org: org}, err
	}
	if pg == nil {
		return Result{Org: org}, errors.New("mirror verify: Postgres snapshot is required")
	}
	orgSHA, err := format.OrgSHA256(org)
	if err != nil {
		return Result{Org: org}, errors.New("mirror verify: invalid org")
	}
	root := orgRoot(opts.Layout, orgSHA)

	segKeys, err := listCategory(ctx, opts.Client, root+"segments/", lim.MaxSegments)
	if err != nil {
		return Result{Org: org}, err
	}
	if err := validateListedKeys(segKeys, "segments", orgSHA, opts.Layout); err != nil {
		return Result{Org: org}, err
	}
	manifestKeys, err := listCategory(ctx, opts.Client, root+"manifests/", lim.MaxManifests)
	if err != nil {
		return Result{Org: org}, err
	}
	if err := validateListedKeys(manifestKeys, "manifests", orgSHA, opts.Layout); err != nil {
		return Result{Org: org}, err
	}
	anchorKeys, err := listCategory(ctx, opts.Client, root+"anchors/", lim.MaxAnchors)
	if err != nil {
		return Result{Org: org}, err
	}
	if err := validateListedKeys(anchorKeys, "anchors", orgSHA, opts.Layout); err != nil {
		return Result{Org: org}, err
	}

	// Process manifests in (first_seq, last_seq, key) order. Listed keys were
	// strictly validated above; any unexpected parse error stays operational.
	manifestEntries := make([]listedEntry, len(manifestKeys))
	for i, key := range manifestKeys {
		p, perr := opts.Layout.ParseKey(key)
		if perr != nil || p.Kind != "manifests" || p.OrgSHA256 != orgSHA {
			return Result{Org: org}, errors.New("mirror verify: invalid listed object key")
		}
		manifestEntries[i] = listedEntry{key: key, parsed: p, ok: true}
	}
	sortListedEntries(manifestEntries)

	recs := make([]*manifestRec, 0, len(manifestEntries))
	for i, entry := range manifestEntries {
		keySeq := int64(0)
		if entry.ok {
			keySeq = entry.parsed.FirstSeq
		}
		data, missing, tooLarge, gerr := fetchSmall(ctx, opts.Client, entry.key, format.MaxManifestBytes)
		if gerr != nil {
			return Result{Org: org}, gerr
		}
		if missing {
			reason := ReasonTruncated
			if i < len(manifestEntries)-1 {
				reason = ReasonGap
			}
			return Result{Org: org, Reason: reason, FirstBadSeq: keySeq}, nil
		}
		if tooLarge {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: keySeq}, nil
		}
		m, derr := format.DecodeManifest(data, opts.Layout.Prefix)
		if derr != nil {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: keySeq}, nil
		}
		if m.Org != org || m.OrgSHA256 != orgSHA || !manifestRangeWithinLimits(m) {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: m.FirstSeq}, nil
		}
		dataKeyParsed, perr := opts.Layout.ParseKey(m.ObjectKey)
		if perr != nil || dataKeyParsed.Kind != "segments" || dataKeyParsed.OrgSHA256 != orgSHA {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: m.FirstSeq}, nil
		}
		manifestKey, merr := opts.Layout.ManifestKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, dataKeyParsed.Date)
		if merr != nil || manifestKey != entry.key {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: m.FirstSeq}, nil
		}
		anchorKey, aerr := opts.Layout.AnchorKey(m.Org, m.FirstSeq, m.LastSeq, m.SegmentID, dataKeyParsed.Date)
		if aerr != nil {
			return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: m.FirstSeq}, nil
		}
		recs = append(recs, &manifestRec{manifestKey: manifestKey, anchorKey: anchorKey, m: m})
	}

	// Process anchors strictly, then match each committed manifest to its
	// anchor and reject anchors with no matching manifest.
	anchorEntries := make([]listedEntry, len(anchorKeys))
	for i, key := range anchorKeys {
		p, perr := opts.Layout.ParseKey(key)
		if perr != nil || p.Kind != "anchors" || p.OrgSHA256 != orgSHA {
			return Result{Org: org}, errors.New("mirror verify: invalid listed object key")
		}
		anchorEntries[i] = listedEntry{key: key, parsed: p, ok: true}
	}
	sortListedEntries(anchorEntries)
	anchors := make([]*anchorRec, 0, len(anchorEntries))
	anchorByKey := make(map[string]*anchorRec, len(anchorEntries))
	for _, entry := range anchorEntries {
		keySeq := int64(0)
		if entry.ok {
			keySeq = entry.parsed.FirstSeq
		}
		data, missing, tooLarge, gerr := fetchSmall(ctx, opts.Client, entry.key, format.MaxAnchorBytes)
		if gerr != nil {
			return Result{Org: org}, gerr
		}
		if missing {
			return Result{Org: org, Reason: ReasonAnchorMissing, FirstBadSeq: keySeq}, nil
		}
		if tooLarge {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: keySeq}, nil
		}
		a, derr := format.DecodeAnchor(data, opts.Layout.Prefix)
		if derr != nil {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: keySeq}, nil
		}
		if a.Org != org {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: anchorSeqFromManifestKey(opts, a)}, nil
		}
		mkParsed, perr := opts.Layout.ParseKey(a.ManifestKey)
		if perr != nil || mkParsed.Kind != "manifests" || mkParsed.OrgSHA256 != orgSHA {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: keySeq}, nil
		}
		wantAnchorKey, aerr := opts.Layout.AnchorKey(a.Org, mkParsed.FirstSeq, a.Seq, mkParsed.SegmentID, mkParsed.Date)
		if aerr != nil || wantAnchorKey != entry.key {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: mkParsed.FirstSeq}, nil
		}
		ar := &anchorRec{key: entry.key, a: a, manifestKey: a.ManifestKey, manifestSeq: mkParsed.FirstSeq}
		anchors = append(anchors, ar)
		anchorByKey[entry.key] = ar
	}
	matchedAnchors := make(map[string]bool, len(anchors))
	for _, rec := range recs {
		ar, ok := anchorByKey[rec.anchorKey]
		if !ok {
			return Result{Org: org, Reason: ReasonAnchorMissing, FirstBadSeq: rec.m.FirstSeq}, nil
		}
		if err := ar.a.MatchesManifest(rec.m, opts.Layout.Prefix); err != nil {
			return Result{Org: org, Reason: ReasonAnchorInvalid, FirstBadSeq: rec.m.FirstSeq}, nil
		}
		matchedAnchors[rec.anchorKey] = true
	}
	knownManifestKeys := make(map[string]bool, len(recs))
	for _, rec := range recs {
		knownManifestKeys[rec.manifestKey] = true
	}
	for _, ar := range anchors {
		if matchedAnchors[ar.key] && knownManifestKeys[ar.manifestKey] {
			continue
		}
		// Anchor has no matching manifest: gap when later manifests exist,
		// otherwise tail truncated, using its parsed manifest-key sequence.
		later := false
		for _, rec := range recs {
			if rec.m.FirstSeq > ar.manifestSeq {
				later = true
				break
			}
		}
		reason := ReasonTruncated
		if later {
			reason = ReasonGap
		}
		return Result{Org: org, Reason: reason, FirstBadSeq: ar.manifestSeq}, nil
	}

	// Warnings: unreferenced data objects are orphans; duplicate manifests
	// are reported when selected as redundant chain links below.
	referencedData := make(map[string]bool, len(recs))
	for _, rec := range recs {
		referencedData[rec.m.ObjectKey] = true
	}
	var warnings []Warning
	for _, key := range segKeys {
		if !referencedData[key] {
			warnings = append(warnings, Warning{Kind: "orphan", Key: key})
		}
	}
	sortWarnings(warnings)

	// Segment chain pre-check before fetching any data object. Group exact
	// same-range/endpoint manifests as duplicate candidates.
	sort.Slice(recs, func(i, j int) bool {
		a, b := recs[i].m, recs[j].m
		if a.FirstSeq != b.FirstSeq {
			return a.FirstSeq < b.FirstSeq
		}
		if a.LastSeq != b.LastSeq {
			return a.LastSeq < b.LastSeq
		}
		return recs[i].manifestKey < recs[j].manifestKey
	})
	var chain []*manifestRec
	for i := 0; i < len(recs); {
		j := i + 1
		for j < len(recs) && recs[j].m.FirstSeq == recs[i].m.FirstSeq && recs[j].m.LastSeq == recs[i].m.LastSeq {
			j++
		}
		group := recs[i:j]
		primary := group[0]
		for _, other := range group[1:] {
			if other.m.FirstPrevHash != primary.m.FirstPrevHash || other.m.LastHash != primary.m.LastHash {
				return Result{Org: org, Reason: ReasonReordered, FirstBadSeq: primary.m.FirstSeq, Warnings: warnings}, nil
			}
			primary.dups = append(primary.dups, other)
		}
		if len(chain) == 0 {
			if primary.m.FirstSeq != 1 {
				return Result{Org: org, Reason: ReasonTruncated, FirstBadSeq: 1, Warnings: warnings}, nil
			}
			if primary.m.FirstPrevHash != format.GenesisHashHex {
				return Result{Org: org, Reason: ReasonChainMismatch, FirstBadSeq: 1, Warnings: warnings}, nil
			}
		} else {
			prev := chain[len(chain)-1]
			switch {
			case primary.m.FirstSeq <= prev.m.LastSeq:
				return Result{Org: org, Reason: ReasonReordered, FirstBadSeq: primary.m.FirstSeq, Warnings: warnings}, nil
			case primary.m.FirstSeq > prev.m.LastSeq+1:
				return Result{Org: org, Reason: ReasonGap, FirstBadSeq: prev.m.LastSeq + 1, Warnings: warnings}, nil
			case primary.m.FirstPrevHash != prev.m.LastHash:
				return Result{Org: org, Reason: ReasonChainMismatch, FirstBadSeq: primary.m.FirstSeq, Warnings: warnings}, nil
			}
		}
		for _, dup := range primary.dups {
			warnings = append(warnings, Warning{Kind: "duplicate", Key: dup.manifestKey})
		}
		chain = append(chain, primary)
		i = j
	}
	sortWarnings(warnings)
	if len(chain) == 0 {
		return Result{Org: org, Reason: ReasonTruncated, FirstBadSeq: 1, Warnings: warnings}, nil
	}

	pgSeq, pgHash := pg.Head()
	cursor := &hashCursor{ctx: ctx, pg: pg}
	for _, rec := range chain {
		capture := len(rec.dups) > 0
		primaryRows, failReason, failSeq, opErr := verifySegment(ctx, opts, rec, org, capture, cursor, pgSeq, nil)
		if opErr != nil {
			return Result{Org: org}, opErr
		}
		if failReason != "" {
			return Result{Org: org, Reason: failReason, FirstBadSeq: failSeq, Warnings: warnings}, nil
		}
		for _, dup := range rec.dups {
			_, dupReason, dupSeq, dupErr := verifySegment(ctx, opts, dup, org, false, nil, 0, primaryRows)
			if dupErr != nil {
				return Result{Org: org}, dupErr
			}
			if dupReason != "" {
				return Result{Org: org, Reason: dupReason, FirstBadSeq: dupSeq, Warnings: warnings}, nil
			}
		}
	}

	last := chain[len(chain)-1].m
	mirrorSeq := last.LastSeq
	mirrorHashBytes, ok := decodeHex32(last.LastHash)
	if !ok {
		return Result{Org: org, Reason: ReasonManifestInvalid, FirstBadSeq: last.FirstSeq, Warnings: warnings}, nil
	}
	mirrorHead := [32]byte(mirrorHashBytes)
	switch {
	case mirrorSeq < pgSeq:
		return Result{
			Org: org, Reason: ReasonBehind, FirstBadSeq: mirrorSeq + 1,
			BehindBy: pgSeq - mirrorSeq, Warnings: warnings,
			MirrorHeadSeq: mirrorSeq, MirrorHeadHash: mirrorHead, Events: pgSeq, Head: pgHash,
		}, nil
	case mirrorSeq > pgSeq:
		firstBad := pgSeq + 1
		if firstBad < 1 {
			firstBad = 1
		}
		return Result{
			Org: org, Reason: ReasonAhead, FirstBadSeq: firstBad,
			Warnings: warnings, MirrorHeadSeq: mirrorSeq, MirrorHeadHash: mirrorHead,
			Events: pgSeq, Head: pgHash,
		}, nil
	default:
		// All common rows were compared in lockstep above; equal seq means
		// the final hash was compared when pgSeq >= 1.
		return Result{
			Org: org, OK: true, Events: pgSeq, Head: pgHash,
			MirrorHeadSeq: mirrorSeq, MirrorHeadHash: mirrorHead, Warnings: warnings,
		}, nil
	}
}

func anchorSeqFromManifestKey(opts Options, a format.Anchor) int64 {
	p, err := opts.Layout.ParseKey(a.ManifestKey)
	if err != nil {
		return 0
	}
	return p.FirstSeq
}

func sortListedEntries(entries []listedEntry) {
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		ai, bi := int64(1<<62), int64(1<<62)
		al, bl := int64(1<<62), int64(1<<62)
		if a.ok {
			ai, al = a.parsed.FirstSeq, a.parsed.LastSeq
		}
		if b.ok {
			bi, bl = b.parsed.FirstSeq, b.parsed.LastSeq
		}
		if ai != bi {
			return ai < bi
		}
		if al != bl {
			return al < bl
		}
		return a.key < b.key
	})
}

func sortWarnings(w []Warning) {
	rank := func(kind string) int {
		switch kind {
		case "orphan":
			return 0
		case "duplicate":
			return 1
		default:
			return 2
		}
	}
	sort.Slice(w, func(i, j int) bool {
		if w[i].Kind != w[j].Kind {
			return rank(w[i].Kind) < rank(w[j].Kind)
		}
		return w[i].Key < w[j].Key
	})
}

func decodeHex32(s string) ([]byte, bool) {
	if len(s) != format.HashHexLen {
		return nil, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

type hashCursor struct {
	ctx    context.Context
	pg     PostgresSnapshot
	rows   []events.HashRow
	after  int64
	closed bool
}

func (c *hashCursor) nextPage() error {
	page, err := c.pg.HashPage(c.ctx, c.after, 500)
	if err != nil {
		return err
	}
	prev := c.after
	for _, r := range page {
		if r.Seq <= prev {
			return errors.New("mirror verify: Postgres hash page is not strictly increasing")
		}
		prev = r.Seq
	}
	c.rows = page
	return nil
}

// rowAt returns the Postgres hash/prev for seq. Calls must be in increasing
// seq order (the mirror stream is strictly increasing). found is false only
// when the snapshot has no such row.
func (c *hashCursor) rowAt(seq int64) (prev [32]byte, hash [32]byte, found bool, err error) {
	for {
		if len(c.rows) == 0 {
			if err := c.nextPage(); err != nil {
				return prev, hash, false, err
			}
			if len(c.rows) == 0 {
				return prev, hash, false, nil
			}
		}
		r := c.rows[0]
		c.rows = c.rows[1:]
		c.after = r.Seq
		if r.Seq == seq {
			return r.PrevHash, r.Hash, true, nil
		}
		if r.Seq > seq {
			return prev, hash, false, nil
		}
	}
}

type rowHash struct {
	seq  int64
	hash string
}

// verifySegment spools and verifies one Parquet object against its manifest
// and full format rules. It compares each mirrored row to the Postgres
// snapshot when cursor != nil (primary chain segments) or to primaryRows when
// non-nil (duplicate segments). It returns a verification failure reason/seq
// or an operational error.
func verifySegment(ctx context.Context, opts Options, rec *manifestRec, org string, capture bool, cursor *hashCursor, pgSeq int64, primaryRows []rowHash) (captured []rowHash, reason string, failSeq int64, opErr error) {
	m := rec.m
	limits := format.DefaultLimits()
	if !manifestRangeWithinLimits(m) {
		return nil, ReasonManifestInvalid, m.FirstSeq, nil
	}
	if m.ObjectBytes > limits.MaxObjectBytes {
		return nil, ReasonObjectInvalid, m.FirstSeq, nil
	}
	obj, err := opts.Client.GetObject(ctx, m.ObjectKey, m.ObjectBytes)
	if err != nil {
		if isNotFoundKey(err) {
			return nil, ReasonMissingObject, m.FirstSeq, nil
		}
		if isTooLarge(err) {
			return nil, ReasonObjectHashMismatch, m.FirstSeq, nil
		}
		return nil, "", 0, err
	}
	file, err := createSpool(opts.TempDir)
	if err != nil {
		_ = obj.Body.Close()
		return nil, "", 0, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()
	h := sha256.New()
	n, readErr := io.Copy(io.MultiWriter(file, h), obj.Body)
	closeErr := obj.Body.Close()
	if readErr != nil {
		if isTooLarge(readErr) {
			return nil, ReasonObjectHashMismatch, m.FirstSeq, nil
		}
		return nil, "", 0, readErr
	}
	if closeErr != nil {
		return nil, "", 0, closeErr
	}
	if n != m.ObjectBytes {
		return nil, ReasonObjectHashMismatch, m.FirstSeq, nil
	}
	if hex.EncodeToString(h.Sum(nil)) != m.ObjectSHA256 {
		return nil, ReasonObjectHashMismatch, m.FirstSeq, nil
	}
	sr, err := format.OpenSegment(file, n, limits)
	if err != nil {
		r, s := mapFormatError(err, m)
		if r == "" {
			return nil, "", 0, err
		}
		return nil, r, s, nil
	}
	defer sr.Close()
	if capture {
		capHint := m.Count
		if capHint < 0 || capHint > limits.SegmentMaxEvents {
			capHint = 0
		}
		captured = make([]rowHash, 0, int(capHint))
	}
	rowIndex := 0
	for {
		row, rerr := sr.Next()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			r, s := mapFormatError(rerr, m)
			if r == "" {
				return nil, "", 0, rerr
			}
			return nil, r, s, nil
		}
		rh := rowHash{seq: row.Seq, hash: row.Hash}
		if capture {
			if int64(len(captured)) >= limits.SegmentMaxEvents {
				clear(row.Body)
				return nil, ReasonObjectInvalid, m.FirstSeq, nil
			}
			captured = append(captured, rh)
		}
		if cursor != nil && row.Seq <= pgSeq {
			pgPrev, pgHash, found, herr := cursor.rowAt(row.Seq)
			if herr != nil {
				clear(row.Body)
				return nil, "", 0, herr
			}
			if !found {
				clear(row.Body)
				return nil, "", 0, errors.New("mirror verify: Postgres snapshot missing a verified sequence")
			}
			if row.Hash != hex.EncodeToString(pgHash[:]) || row.PrevHash != hex.EncodeToString(pgPrev[:]) {
				bad := row.Seq
				clear(row.Body)
				return nil, ReasonHeadDiverged, bad, nil
			}
		}
		if primaryRows != nil {
			if rowIndex >= len(primaryRows) {
				clear(row.Body)
				return nil, ReasonReordered, row.Seq, nil
			}
			if primaryRows[rowIndex].seq != row.Seq || primaryRows[rowIndex].hash != row.Hash {
				bad := row.Seq
				if primaryRows[rowIndex].seq < bad {
					bad = primaryRows[rowIndex].seq
				}
				clear(row.Body)
				return nil, ReasonReordered, bad, nil
			}
		}
		clear(row.Body)
		rowIndex++
	}
	if primaryRows != nil && rowIndex != len(primaryRows) {
		bad := m.FirstSeq
		if rowIndex < len(primaryRows) {
			bad = primaryRows[rowIndex].seq
		}
		return nil, ReasonReordered, bad, nil
	}
	if err := m.CheckSummary(sr.Summary(), opts.Layout.Prefix); err != nil {
		// Footer/summary-vs-manifest mismatches are data-object failures, not
		// manifest-object failures: the manifest already passed strict decode
		// and validation, and the Parquet object disagrees with it.
		return nil, ReasonObjectInvalid, m.FirstSeq, nil
	}
	_ = sr.Close()
	_ = file.Close()
	closed = true
	return captured, "", 0, nil
}

func createSpool(tempDir string) (*os.File, error) {
	if tempDir == "" {
		tempDir = os.TempDir()
	}
	f, err := os.CreateTemp(tempDir, "mc-mirror-verify-*")
	if err != nil {
		return nil, errors.New("mirror verify: cannot create temporary spool file")
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, errors.New("mirror verify: cannot secure temporary spool file")
	}
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, errors.New("mirror verify: temporary spool file permissions are invalid")
	}
	// Unlink immediately: the open descriptor is the anonymous bounded spool
	// and no pathname is left behind on cleanup or crash.
	if err := os.Remove(name); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return nil, errors.New("mirror verify: cannot unlink temporary spool file")
	}
	return f, nil
}

// mapFormatError maps internal/mirror/format sentinels to the closed verify
// reasons. It returns an empty reason for non-verification errors (for
// example ErrInvalidArgument), which callers treat as operational.
func mapFormatError(err error, m format.Manifest) (string, int64) {
	var fe *format.Error
	if !errors.As(err, &fe) {
		return "", 0
	}
	firstBad := func(seq int64) int64 {
		if seq > 0 {
			return seq
		}
		return m.FirstSeq
	}
	switch {
	case errors.Is(err, format.ErrManifestInvalid):
		return ReasonManifestInvalid, m.FirstSeq
	case errors.Is(err, format.ErrAnchorInvalid):
		return ReasonAnchorInvalid, m.FirstSeq
	case errors.Is(err, format.ErrBodyInvalid), errors.Is(err, format.ErrRowColumns):
		return ReasonBodyInvalid, firstBad(fe.Seq)
	case errors.Is(err, format.ErrChain):
		if fe.Field == "seq" {
			return ReasonReordered, firstBad(fe.Seq)
		}
		return ReasonChainMismatch, firstBad(fe.Seq)
	case errors.Is(err, format.ErrUnsupportedVersion),
		errors.Is(err, format.ErrSchema),
		errors.Is(err, format.ErrFooterMetadata),
		errors.Is(err, format.ErrCompression),
		errors.Is(err, format.ErrInvalidParquet),
		errors.Is(err, format.ErrTruncated),
		errors.Is(err, format.ErrLimits),
		errors.Is(err, format.ErrEmptySegment):
		return ReasonObjectInvalid, m.FirstSeq
	case errors.Is(err, format.ErrInvalidArgument):
		return "", 0
	default:
		return "", 0
	}
}
