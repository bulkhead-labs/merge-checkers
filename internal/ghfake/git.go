package ghfake

import (
	"encoding/base64"
	"net/http"
	"strings"
)

func (f *Fake) handleGetTree(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	rev := rc.params["tree_sha"]
	if rev == "" || strings.Contains(rev, "..") {
		return refusalNotFound
	}
	recursive := false
	switch rc.r.URL.Query().Get("recursive") {
	case "1", "true":
		recursive = true
	case "", "0", "false":
	default:
		return validationError("Validation Failed", apiErrorItem{Resource: "Tree", Field: "recursive", Code: "invalid"})
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	treeSHA, err := f.git.resolveTree(dir, rev)
	if err != nil {
		return refusalNotFound
	}
	var entries []treeEntry
	if recursive {
		entries, err = f.git.lsTreeRecursive(dir, treeSHA)
	} else {
		entries, err = f.git.lsTree(dir, treeSHA, "")
	}
	if err != nil {
		return refusalNotFound
	}
	var blobSHAs []string
	for _, e := range entries {
		if e.Type == "blob" {
			blobSHAs = append(blobSHAs, e.SHA)
		}
	}
	sizes := f.git.blobSizes(dir, blobSHAs)
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		entry := map[string]any{
			"path": e.Path,
			"mode": e.Mode,
			"type": e.Type,
			"sha":  e.SHA,
		}
		switch e.Type {
		case "tree":
			entry["url"] = apiRepo + "/git/trees/" + e.SHA
		case "blob":
			entry["url"] = apiRepo + "/git/blobs/" + e.SHA
			entry["size"] = sizes[e.SHA]
		case "commit":
			entry["url"] = apiRepo + "/git/commits/" + e.SHA
		}
		out = append(out, entry)
	}
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"sha":       treeSHA,
		"url":       apiRepo + "/git/trees/" + treeSHA,
		"tree":      out,
		"truncated": false,
	})
	return nil
}

func (f *Fake) handleGetBlob(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	sha := rc.params["file_sha"]
	if !isHexSHA(sha) {
		return refusalNotFound
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	data, err := f.git.catBlob(dir, sha)
	if err != nil {
		return refusalNotFound
	}
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"sha":      sha,
		"node_id":  nodeID("B", 0),
		"url":      apiRepo + "/git/blobs/" + sha,
		"size":     len(data),
		"content":  base64.StdEncoding.EncodeToString(data),
		"encoding": "base64",
	})
	return nil
}
