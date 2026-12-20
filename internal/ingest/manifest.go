package ingest

import (
	"sort"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// ManifestV is the canonical manifest version.
const ManifestV = 1

// Limits records every cap in effect when the input manifest was built.
type Limits struct {
	MaxFiles     int   `json:"max_files"`
	MaxDiffBytes int64 `json:"max_diff_bytes"`
	MaxFileBytes int64 `json:"max_file_bytes"`
	MaxBaseFiles int   `json:"max_base_files"`
	MaxBaseBytes int64 `json:"max_base_bytes"`
	MaxLinks     int   `json:"max_links"`
	MaxLinkHops  int   `json:"max_link_hops"`
	MaxCommits   int   `json:"max_commits"`
}

// DiffRef describes the recorded diff input.
type DiffRef struct {
	Blob  *string `json:"blob"`
	Bytes int64   `json:"bytes"`
	State string  `json:"state"`
}

// TextRef describes the PR title/body blob. It is always untrusted.
type TextRef struct {
	Blob      string `json:"blob"`
	Untrusted bool   `json:"untrusted"`
}

// FileRef describes one base-side file snapshot.
type FileRef struct {
	Path  string  `json:"path"`
	Blob  *string `json:"blob"`
	Bytes int64   `json:"bytes"`
	State string  `json:"state"`
}

// Manifest is the canonical JCS document hashed into pr.input.input_hash.
type Manifest struct {
	V             int       `json:"v"`
	Repo          string    `json:"repo"`
	PR            int64     `json:"pr"`
	Head          string    `json:"head"`
	Base          string    `json:"base"`
	MergeBase     string    `json:"merge_base"`
	PolicyHash    string    `json:"policy_hash"`
	Snapshot      string    `json:"snapshot"`
	Diff          DiffRef   `json:"diff"`
	Text          TextRef   `json:"text"`
	Files         []FileRef `json:"files"`
	LinksPrefixes []string  `json:"links_prefixes"`
	Limits        Limits    `json:"limits"`
	Complete      bool      `json:"complete"`
	Readable      bool      `json:"readable"`
	Reasons       []string  `json:"reasons"`
}

// Diff states.
const (
	DiffStateOK          = "ok"
	DiffStateBinary      = "binary"
	DiffStateTooLarge    = "too_large"
	DiffStateUnavailable = "unavailable"
)

// Base file states.
const (
	FileStateOK        = "ok"
	FileStateBinary    = "binary"
	FileStateTooLarge  = "too_large"
	FileStateBudget    = "budget"
	FileStateSymlink   = "symlink"
	FileStateSubmodule = "submodule"
	FileStateMissing   = "missing"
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
