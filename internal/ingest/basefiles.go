package ingest

import (
	"bytes"
	"context"
	"errors"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func containsNUL(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

func (b *Builder) fetchBaseFiles(ctx context.Context, ic *gh.InstallationClient, fetcher *treeFetcher, owner, name, mergeTree string, entries []facts.SnapshotEntry) ([]FileRef, map[string][]byte, error) {
	specs := expectedBasePaths(entries)
	files := make([]FileRef, 0, len(specs))
	pending := map[string][]byte{}
	fetchedFiles := 0
	var fetchedBytes int64
	for _, spec := range specs {
		ref := FileRef{Path: spec.Path, State: FileStateMissing}
		e, found, trunc, err := fetcher.lookup(ctx, mergeTree, spec.Path)
		if err != nil {
			return nil, nil, err
		}
		if trunc || !found {
			files = append(files, ref)
			continue
		}
		if e.Type == "commit" || e.Mode == "160000" {
			ref.State = FileStateSubmodule
			files = append(files, ref)
			continue
		}
		if e.Mode == "120000" {
			ref.State = FileStateSymlink
			files = append(files, ref)
			continue
		}
		if e.Type != "blob" {
			files = append(files, ref)
			continue
		}
		if int64(e.Size) > b.Limits.MaxFileBytes {
			ref.State = FileStateTooLarge
			files = append(files, ref)
			continue
		}
		if fetchedFiles >= b.Limits.MaxBaseFiles || fetchedBytes+int64(e.Size) > b.Limits.MaxBaseBytes {
			ref.State = FileStateBudget
			files = append(files, ref)
			continue
		}
		res, err := ic.GetBlob(ctx, owner, name, e.SHA)
		b.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, nil, err
			}
			if errors.Is(err, gh.ErrResponseTooLarge) {
				ref.State = FileStateTooLarge
			} else {
				ref.State = FileStateMissing
			}
			files = append(files, ref)
			continue
		}
		if int64(len(res.Data)) > b.Limits.MaxFileBytes {
			ref.State = FileStateTooLarge
			files = append(files, ref)
			continue
		}
		d := blob.DigestOf(res.Data)
		hexDigest := d.Hex()
		ref.Blob = &hexDigest
		ref.Bytes = int64(len(res.Data))
		if containsNUL(res.Data) {
			ref.State = FileStateBinary
		} else {
			ref.State = FileStateOK
		}
		pending[hexDigest] = append([]byte(nil), res.Data...)
		fetchedFiles++
		fetchedBytes += int64(len(res.Data))
		files = append(files, ref)
	}
	return files, pending, nil
}
