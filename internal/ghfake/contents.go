package ghfake

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"path"
	"strings"
)

func (f *Fake) handleGetContents(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	contentPath := rc.params["path"]
	if err := validateContentPath(contentPath); err != nil {
		return refusalNotFound
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	ref := rc.r.URL.Query().Get("ref")
	if ref == "" {
		ref = repo.DefaultBranch
	}
	commitSHA, err := f.git.resolveCommit(dir, ref)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No commit found for SHA: "+ref)
	}
	entries, err := f.git.lsTree(dir, commitSHA, contentPath)
	if err != nil {
		return refusalNotFound
	}
	var target *treeEntry
	for i := range entries {
		if entries[i].Path == contentPath {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		return refusalNotFound
	}
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	htmlRepo := rc.htmlURL("/" + escPath(repo.Owner, repo.Name))
	contentAPI := apiRepo + "/contents/" + escPath(contentPath)
	contentHTML := htmlRepo + "/blob/" + commitSHA + "/" + escPath(contentPath)

	if target.Type == "blob" && rc.media == mediaRaw {
		data, err := f.git.catBlob(dir, target.SHA)
		if err != nil {
			return refusalNotFound
		}
		rc.w.Header().Set("Content-Type", "application/vnd.github.raw; charset=utf-8")
		rc.w.WriteHeader(http.StatusOK)
		_, _ = rc.w.Write(data)
		return nil
	}
	if target.Type == "blob" {
		data, err := f.git.catBlob(dir, target.SHA)
		if err != nil {
			return refusalNotFound
		}
		selfURL := contentAPI + "?ref=" + url.QueryEscape(commitSHA)
		gitURL := apiRepo + "/git/blobs/" + target.SHA
		htmlURL := contentHTML
		downloadURL := htmlRepo + "/raw/" + commitSHA + "/" + escPath(contentPath)
		writeJSON(rc.w, http.StatusOK, map[string]any{
			"name":         path.Base(contentPath),
			"path":         contentPath,
			"sha":          target.SHA,
			"size":         len(data),
			"url":          selfURL,
			"html_url":     htmlURL,
			"git_url":      gitURL,
			"download_url": downloadURL,
			"type":         "file",
			"content":      base64.StdEncoding.EncodeToString(data),
			"encoding":     "base64",
			"_links": map[string]any{
				"self": selfURL,
				"git":  gitURL,
				"html": htmlURL,
			},
		})
		return nil
	}
	if target.Type == "tree" {
		children, err := f.git.lsTree(dir, commitSHA, strings.TrimSuffix(contentPath, "/")+"/")
		if err != nil {
			return refusalNotFound
		}
		out := make([]any, 0, len(children))
		for _, child := range children {
			childAPI := apiRepo + "/contents/" + escPath(child.Path)
			selfURL := childAPI + "?ref=" + url.QueryEscape(commitSHA)
			gitURL := apiRepo + "/git/blobs/" + child.SHA
			htmlURL := htmlRepo + "/blob/" + commitSHA + "/" + escPath(child.Path)
			var downloadURL any
			var size int
			childType := "file"
			if child.Type == "tree" {
				childType = "dir"
				gitURL = apiRepo + "/git/trees/" + child.SHA
				downloadURL = nil
			} else {
				downloadURL = htmlRepo + "/raw/" + commitSHA + "/" + escPath(child.Path)
				if data, err := f.git.catBlob(dir, child.SHA); err == nil {
					size = len(data)
				}
			}
			out = append(out, map[string]any{
				"name":         path.Base(child.Path),
				"path":         child.Path,
				"sha":          child.SHA,
				"size":         size,
				"url":          selfURL,
				"html_url":     htmlURL,
				"git_url":      gitURL,
				"download_url": downloadURL,
				"type":         childType,
				"_links": map[string]any{
					"self": selfURL,
					"git":  gitURL,
					"html": htmlURL,
				},
			})
		}
		writeJSON(rc.w, http.StatusOK, out)
		return nil
	}
	return refusalNotFound
}

func (f *Fake) handleCompare(rc *reqCtx) *apiError {
	repo := f.repoCopy(rc.params["owner"], rc.params["repo"])
	if repo == nil {
		return refusalNotFound
	}
	raw := rc.params["basehead"]
	if strings.Contains(raw, ":") {
		return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: cross-repo compare")
	}
	if strings.Contains(raw, "..") && !strings.Contains(raw, "...") {
		return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: two-dot compare")
	}
	parts := strings.Split(raw, "...")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: two-dot compare")
	}
	baseRef, headRef := parts[0], parts[1]
	if strings.Contains(baseRef, ":") || strings.Contains(headRef, ":") {
		return newAPIError(http.StatusNotImplemented, "ghfake: not implemented: cross-repo compare")
	}
	dir := f.store.repoDir(repo.Owner, repo.Name)
	baseSHA, err := f.git.resolveCommit(dir, baseRef)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No commit found for SHA: "+baseRef)
	}
	headSHA, err := f.git.resolveCommit(dir, headRef)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No commit found for SHA: "+headRef)
	}
	mergeBase, err := f.git.mergeBase(dir, baseSHA, headSHA)
	if err != nil {
		return newAPIError(http.StatusNotFound, "No common ancestor")
	}
	switch rc.media {
	case mediaDiff:
		text, err := f.git.diffText(dir, mergeBase, headSHA)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		rc.w.Header().Set("Content-Type", "application/vnd.github.diff; charset=utf-8")
		rc.w.WriteHeader(http.StatusOK)
		_, _ = rc.w.Write([]byte(text))
		return nil
	case mediaPatch:
		text, err := f.git.formatPatch(dir, mergeBase, headSHA)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		rc.w.Header().Set("Content-Type", "application/vnd.github.patch; charset=utf-8")
		rc.w.WriteHeader(http.StatusOK)
		_, _ = rc.w.Write([]byte(text))
		return nil
	}
	files, err := f.git.diffEntries(dir, mergeBase, headSHA)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	aheadShas, err := f.git.revListRange(dir, mergeBase, headSHA)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	behindShas, err := f.git.revListRange(dir, mergeBase, baseSHA)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	baseInfo, err := f.git.commitInfo(dir, baseSHA)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	mergeInfo, err := f.git.commitInfo(dir, mergeBase)
	if err != nil {
		return newAPIError(http.StatusInternalServerError, "Internal error")
	}
	commits := make([]any, 0, len(aheadShas))
	for _, sha := range aheadShas {
		info, err := f.git.commitInfo(dir, sha)
		if err != nil {
			return newAPIError(http.StatusInternalServerError, "Internal error")
		}
		commits = append(commits, f.commitJSON(repo, info, rc.base))
	}
	status := "diverged"
	switch {
	case len(aheadShas) == 0 && len(behindShas) == 0:
		status = "identical"
	case len(behindShas) == 0:
		status = "ahead"
	case len(aheadShas) == 0:
		status = "behind"
	}
	apiRepo := rc.apiURL("/repos/" + escPath(repo.Owner, repo.Name))
	htmlRepo := rc.htmlURL("/" + escPath(repo.Owner, repo.Name))
	htmlCompare := htmlRepo + "/compare/" + escPath(baseRef) + "..." + escPath(headRef)
	writeJSON(rc.w, http.StatusOK, map[string]any{
		"url":               apiRepo + "/compare/" + escPath(baseRef) + "..." + escPath(headRef),
		"html_url":          htmlCompare,
		"permalink_url":     htmlRepo + "/compare/" + baseSHA + "..." + headSHA,
		"diff_url":          htmlCompare + ".diff",
		"patch_url":         htmlCompare + ".patch",
		"base_commit":       f.commitJSON(repo, baseInfo, rc.base),
		"merge_base_commit": f.commitJSON(repo, mergeInfo, rc.base),
		"status":            status,
		"ahead_by":          len(aheadShas),
		"behind_by":         len(behindShas),
		"total_commits":     len(aheadShas),
		"commits":           commits,
		"files":             diffEntriesJSON(files, repo.Owner, repo.Name, headSHA, rc.base),
	})
	return nil
}
