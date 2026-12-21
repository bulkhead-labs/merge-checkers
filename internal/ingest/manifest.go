package ingest

import (
	"sort"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// The canonical manifest types and strict decoder live in internal/prinput so
// ingest and the read API share one contract. These aliases keep ingest's
// internal names stable.
type (
	Limits   = prinput.Limits
	DiffRef  = prinput.DiffRef
	TextRef  = prinput.TextRef
	FileRef  = prinput.FileRef
	Manifest = prinput.Manifest
)

// ManifestV is the canonical manifest version.
const ManifestV = prinput.ManifestV

// Diff states.
const (
	DiffStateOK          = prinput.DiffStateOK
	DiffStateBinary      = prinput.DiffStateBinary
	DiffStateTooLarge    = prinput.DiffStateTooLarge
	DiffStateUnavailable = prinput.DiffStateUnavailable
)

// Base file states.
const (
	FileStateOK        = prinput.FileStateOK
	FileStateBinary    = prinput.FileStateBinary
	FileStateTooLarge  = prinput.FileStateTooLarge
	FileStateBudget    = prinput.FileStateBudget
	FileStateSymlink   = prinput.FileStateSymlink
	FileStateSubmodule = prinput.FileStateSubmodule
	FileStateMissing   = prinput.FileStateMissing
)

func marshalSnapshot(snap facts.PRSnapshot) ([]byte, error) {
	return jcs.Marshal(snap)
}

func snapshotDigestHex(snap facts.PRSnapshot) (string, error) {
	raw, err := marshalSnapshot(snap)
	if err != nil {
		return "", err
	}
	sum := digestOfBytes(raw)
	return sum.Hex(), nil
}

func sortedUniqueReasons(reasons []string) []string {
	if len(reasons) == 0 {
		return []string{}
	}
	sort.Strings(reasons)
	out := reasons[:0]
	for _, r := range reasons {
		if r == "" {
			continue
		}
		if len(out) == 0 || out[len(out)-1] != r {
			out = append(out, r)
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}

func snapshotDraft(snap facts.PRSnapshot) events.Draft {
	return events.Draft{
		Type:    facts.TypePRSnapshot,
		Actor:   ActorIngest,
		Subject: subjectOf(snap.Repo, snap.PR),
		Payload: snap,
	}
}

func inputDraft(in facts.PRInput) events.Draft {
	return events.Draft{
		Type:    facts.TypePRInput,
		Actor:   ActorIngest,
		Subject: subjectOf(in.Repo, in.PR),
		Payload: in,
	}
}
