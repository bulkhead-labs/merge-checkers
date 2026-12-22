package s3fake

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) storeObjectLocked(b *bucketState, key string, data []byte, contentType string, metadata map[string]string, ifNoneMatch string, now time.Time) *objectVersion {
	versions := b.objects[key]
	if ifNoneMatch == "*" && len(versions) > 0 {
		return nil
	}
	if len(versions) > 0 && !b.cfg.Versioning {
		latest := versions[len(versions)-1]
		if s.retentionBlocksLocked(b, latest, now, false) {
			return nil
		}
	}
	versionID := ""
	if b.cfg.Versioning {
		b.nextVersion++
		versionID = fmt.Sprintf("v%016x", b.nextVersion)
	}
	v := &objectVersion{
		Key:          key,
		VersionID:    versionID,
		ETag:         md5HexQuoted(data),
		Data:         cloneBytes(data),
		Size:         int64(len(data)),
		ContentType:  contentType,
		Metadata:     cloneMetadata(metadata),
		LastModified: now,
	}
	if b.cfg.ObjectLock && b.cfg.DefaultRetention != nil {
		v.RetentionMode = strings.ToUpper(b.cfg.DefaultRetention.Mode)
		d := time.Duration(b.cfg.DefaultRetention.Days)*24*time.Hour +
			time.Duration(b.cfg.DefaultRetention.Years)*365*24*time.Hour
		v.RetainUntil = now.Add(d)
	}
	if b.cfg.Versioning {
		b.objects[key] = append(versions, v)
	} else {
		b.objects[key] = []*objectVersion{v}
	}
	return v
}

func (s *Server) retentionBlocksLocked(b *bucketState, v *objectVersion, now time.Time, bypassGovernance bool) bool {
	if v.LegalHold {
		return true
	}
	if v.RetentionMode == "" || !now.Before(v.RetainUntil) {
		return false
	}
	if v.RetentionMode == "GOVERNANCE" && bypassGovernance {
		return false
	}
	return true
}

func requestMetadata(r *http.Request) (map[string]string, bool) {
	var meta map[string]string
	total := 0
	count := 0
	for name, values := range r.Header {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-amz-meta-") {
			continue
		}
		key := lower[len("x-amz-meta-"):]
		if key == "" || len(key) > 128 || len(values) != 1 {
			return nil, false
		}
		value := values[0]
		if len(value) > 1024 {
			return nil, false
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c < 0x20 || c > 0x7e || c == 0x7f {
				return nil, false
			}
		}
		count++
		total += len(key) + len(value)
		if count > 64 || total > 8192 {
			return nil, false
		}
		if meta == nil {
			meta = make(map[string]string)
		}
		meta[key] = value
	}
	return meta, true
}

func (s *Server) handlePutObject(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, id *identityState, body []byte, afterFail *Failure) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	meta, ok := requestMetadata(r)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid metadata")
		return
	}
	contentType := r.Header.Get("Content-Type")
	if len(contentType) > 256 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "content type too long")
		return
	}
	ifNoneMatch := r.Header.Get("If-None-Match")
	if ifNoneMatch != "" && ifNoneMatch != "*" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "unsupported If-None-Match")
		return
	}
	var version *objectVersion
	s.mu.Lock()
	now := s.now
	if ifNoneMatch == "*" && len(b.objects[target.key]) > 0 {
		s.mu.Unlock()
		s.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "object already exists")
		return
	}
	version = s.storeObjectLocked(b, target.key, body, contentType, meta, ifNoneMatch, now)
	denied := version == nil
	s.mu.Unlock()
	if denied {
		s.writeError(w, http.StatusForbidden, "AccessDenied", "object is retained")
		return
	}
	if afterFail != nil {
		s.writeFailure(w, r, *afterFail)
		return
	}
	w.Header().Set("ETag", version.ETag)
	if version.VersionID != "" {
		w.Header().Set("X-Amz-Version-Id", version.VersionID)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleGetObject(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, head bool) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	s.mu.Lock()
	versions := b.objects[target.key]
	var v *objectVersion
	if len(versions) > 0 {
		v = versions[len(versions)-1]
	}
	var versionID, etag, contentType, retentionMode string
	var data []byte
	var meta map[string]string
	var lastModified, retainUntil time.Time
	var legalHold bool
	if v != nil {
		versionID = v.VersionID
		etag = v.ETag
		contentType = v.ContentType
		data = cloneBytes(v.Data)
		meta = cloneMetadata(v.Metadata)
		lastModified = v.LastModified
		retentionMode = v.RetentionMode
		retainUntil = v.RetainUntil
		legalHold = v.LegalHold
	}
	s.mu.Unlock()
	if v == nil {
		s.writeError(w, http.StatusNotFound, "NoSuchKey", "object not found")
		return
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastModified.UTC().Format(http.TimeFormat))
	w.Header().Set("Accept-Ranges", "bytes")
	if versionID != "" {
		w.Header().Set("X-Amz-Version-Id", versionID)
	}
	for key, value := range meta {
		w.Header().Set("X-Amz-Meta-"+key, value)
	}
	if retentionMode != "" && !retainUntil.IsZero() {
		w.Header().Set("X-Amz-Object-Lock-Mode", retentionMode)
		w.Header().Set("X-Amz-Object-Lock-Retain-Until-Date", retainUntil.UTC().Format(time.RFC3339))
	}
	if legalHold {
		w.Header().Set("X-Amz-Object-Lock-Legal-Hold", "ON")
	}
	w.WriteHeader(http.StatusOK)
	if head {
		return
	}
	_, _ = w.Write(data)
}

type listEntry struct {
	name     string
	common   bool
	key      string
	size     int64
	etag     string
	modified time.Time
}

func encodeContinuationToken(marker string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("mc-list-v1:" + marker))
}

func decodeContinuationToken(token string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", false
	}
	value := string(raw)
	if !strings.HasPrefix(value, "mc-list-v1:") {
		return "", false
	}
	marker := strings.TrimPrefix(value, "mc-list-v1:")
	if marker == "" || len(marker) > 1024 {
		return "", false
	}
	return marker, true
}

func (s *Server) handleListObjectsV2(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, id *identityState) {
	values := r.URL.Query()
	prefix := values.Get("prefix")
	if !validateListPrefixValue(prefix) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid prefix")
		return
	}
	delimiter := values.Get("delimiter")
	if len(delimiter) > 16 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid delimiter")
		return
	}
	for i := 0; i < len(delimiter); i++ {
		c := delimiter[i]
		if c < 0x20 || c > 0x7e || c == 0x7f || c == '\\' {
			s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid delimiter")
			return
		}
	}
	maxKeys, ok := parseIntQuery(values.Get("max-keys"), 1000)
	if !ok || maxKeys < 1 || maxKeys > 1000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid max-keys")
		return
	}
	startAfter := values.Get("start-after")
	if startAfter != "" && !validateObjectKey(startAfter) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid start-after")
		return
	}
	marker := ""
	if token := values.Get("continuation-token"); token != "" {
		decoded, ok := decodeContinuationToken(token)
		if !ok {
			s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid continuation token")
			return
		}
		marker = decoded
	} else if startAfter != "" {
		marker = startAfter
	}

	s.mu.Lock()
	entries := make(map[string]listEntry)
	for key, versions := range b.objects {
		if len(versions) == 0 || !keyInPrefix(key, id.Prefix) || !strings.HasPrefix(key, prefix) {
			continue
		}
		latest := versions[len(versions)-1]
		if delimiter != "" {
			rest := strings.TrimPrefix(key, prefix)
			if idx := strings.Index(rest, delimiter); idx >= 0 {
				common := prefix + rest[:idx+len(delimiter)]
				if !keyInPrefix(common, id.Prefix) {
					continue
				}
				if _, ok := entries[common]; !ok {
					entries[common] = listEntry{name: common, common: true}
				}
				continue
			}
		}
		entries[key] = listEntry{
			name:     key,
			key:      key,
			size:     latest.Size,
			etag:     latest.ETag,
			modified: latest.LastModified,
		}
	}
	s.mu.Unlock()
	ordered := make([]listEntry, 0, len(entries))
	for _, e := range entries {
		if marker != "" && e.name <= marker {
			continue
		}
		if !strings.HasPrefix(e.name, prefix) {
			continue
		}
		ordered = append(ordered, e)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].name < ordered[j].name })
	truncated := len(ordered) > maxKeys
	page := ordered
	if truncated {
		page = ordered[:maxKeys]
	}
	result := listBucketResult{
		Xmlns:       s3Namespace,
		Name:        b.cfg.Name,
		Prefix:      prefix,
		Delimiter:   delimiter,
		MaxKeys:     maxKeys,
		IsTruncated: truncated,
	}
	for _, e := range page {
		if e.common {
			result.CommonPrefixes = append(result.CommonPrefixes, commonPrefixXML{Prefix: e.name})
			continue
		}
		result.Contents = append(result.Contents, listObjectXML{
			Key:          e.key,
			LastModified: formatS3Time(e.modified),
			ETag:         e.etag,
			Size:         e.size,
			StorageClass: "STANDARD",
		})
	}
	result.KeyCount = len(result.Contents) + len(result.CommonPrefixes)
	if truncated && len(page) > 0 {
		result.NextContinuationToken = encodeContinuationToken(page[len(page)-1].name)
	}
	writeXML(w, http.StatusOK, result)
}

func (s *Server) handleDeleteObject(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	values := r.URL.Query()
	versionID := values.Get("versionId")
	bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true")
	s.mu.Lock()
	versions := b.objects[target.key]
	if len(versions) == 0 {
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	now := s.now
	if versionID != "" {
		idx := -1
		for i, v := range versions {
			if v.VersionID == versionID {
				idx = i
				break
			}
		}
		if idx < 0 {
			s.mu.Unlock()
			s.writeError(w, http.StatusNotFound, "NoSuchVersion", "version not found")
			return
		}
		if s.retentionBlocksLocked(b, versions[idx], now, bypass) {
			s.mu.Unlock()
			s.writeError(w, http.StatusForbidden, "AccessDenied", "object version is retained")
			return
		}
		versions = append(versions[:idx], versions[idx+1:]...)
		if len(versions) == 0 {
			delete(b.objects, target.key)
		} else {
			b.objects[target.key] = versions
		}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	for _, v := range versions {
		if s.retentionBlocksLocked(b, v, now, bypass) {
			s.mu.Unlock()
			s.writeError(w, http.StatusForbidden, "AccessDenied", "object is retained")
			return
		}
	}
	delete(b.objects, target.key)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
