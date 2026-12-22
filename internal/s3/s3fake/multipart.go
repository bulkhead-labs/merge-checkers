package s3fake

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

func (s *Server) handleCreateMultipartUpload(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	meta, ok := requestMetadata(r)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid metadata")
		return
	}
	ifNoneMatch := r.Header.Get("If-None-Match")
	if ifNoneMatch != "" && ifNoneMatch != "*" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "unsupported If-None-Match")
		return
	}
	contentType := r.Header.Get("Content-Type")
	if len(contentType) > 256 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "content type too long")
		return
	}
	s.mu.Lock()
	b.nextUpload++
	uploadID := fmt.Sprintf("upload-%08x", b.nextUpload)
	upload := &multipartUpload{
		Key:         target.key,
		UploadID:    uploadID,
		Initiated:   s.now,
		ContentType: contentType,
		Metadata:    meta,
		IfNoneMatch: ifNoneMatch,
		Parts:       make(map[int]*storedPart),
	}
	b.uploads[uploadID] = upload
	s.mu.Unlock()
	writeXML(w, http.StatusOK, initiateMultipartUploadResult{
		Xmlns:    s3Namespace,
		Bucket:   b.cfg.Name,
		Key:      target.key,
		UploadID: uploadID,
	})
}

func (s *Server) handleUploadPart(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, body []byte, afterFail *Failure) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	values := r.URL.Query()
	uploadID := values.Get("uploadId")
	partNumber, ok := parseIntQuery(values.Get("partNumber"), 0)
	if !ok || partNumber < 1 || partNumber > 10000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid part number")
		return
	}
	if uploadID == "" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "missing upload id")
		return
	}
	s.mu.Lock()
	upload, ok := b.uploads[uploadID]
	if !ok || upload.Key != target.key {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	part := &storedPart{
		PartNumber:   partNumber,
		ETag:         md5HexQuoted(body),
		Data:         cloneBytes(body),
		LastModified: s.now,
	}
	upload.Parts[partNumber] = part
	etag := part.ETag
	s.mu.Unlock()
	if afterFail != nil {
		s.writeFailure(w, r, *afterFail)
		return
	}
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleCompleteMultipartUpload(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, body []byte) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	var doc completeMultipartUploadRequest
	if err := xml.Unmarshal(body, &doc); err != nil || len(doc.Parts) == 0 || len(doc.Parts) > 10000 {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid complete request")
		return
	}
	parts := make([]completePart, len(doc.Parts))
	prev := 0
	for i, p := range doc.Parts {
		if p.PartNumber < 1 || p.PartNumber > 10000 || p.PartNumber <= prev {
			s.writeError(w, http.StatusBadRequest, "InvalidPartOrder", "part numbers must be strictly increasing")
			return
		}
		prev = p.PartNumber
		if p.ETag == "" || len(p.ETag) > 256 {
			s.writeError(w, http.StatusBadRequest, "InvalidPart", "invalid part")
			return
		}
		parts[i] = p
	}
	uploadID := r.URL.Query().Get("uploadId")
	if uploadID == "" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "missing upload id")
		return
	}
	s.mu.Lock()
	upload, ok := b.uploads[uploadID]
	if !ok || upload.Key != target.key {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	var assembled []byte
	var etagHash []byte
	for _, p := range parts {
		stored, ok := upload.Parts[p.PartNumber]
		if !ok || stored.ETag != p.ETag {
			s.mu.Unlock()
			s.writeError(w, http.StatusBadRequest, "InvalidPart", "part not found or etag mismatch")
			return
		}
		assembled = append(assembled, stored.Data...)
		sum := md5.Sum(stored.Data)
		etagHash = append(etagHash, sum[:]...)
	}
	if upload.IfNoneMatch == "*" && len(b.objects[target.key]) > 0 {
		s.mu.Unlock()
		s.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "object already exists")
		return
	}
	now := s.now
	version := s.storeObjectLocked(b, target.key, assembled, upload.ContentType, upload.Metadata, upload.IfNoneMatch, now)
	if version == nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusPreconditionFailed, "PreconditionFailed", "object already exists or is retained")
		return
	}
	// Replace the single-put ETag with the S3-style multipart ETag.
	finalSum := md5.Sum(etagHash)
	version.ETag = `"` + hex.EncodeToString(finalSum[:]) + `-` + strconv.Itoa(len(parts)) + `"`
	delete(b.uploads, uploadID)
	s.mu.Unlock()
	writeXML(w, http.StatusOK, completeMultipartUploadResult{
		Xmlns:     s3Namespace,
		Location:  "http://" + r.Host + "/" + b.cfg.Name + "/" + target.key,
		Bucket:    b.cfg.Name,
		Key:       target.key,
		ETag:      version.ETag,
		VersionID: version.VersionID,
	})
}

func (s *Server) handleAbortMultipartUpload(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	uploadID := r.URL.Query().Get("uploadId")
	s.mu.Lock()
	upload, ok := b.uploads[uploadID]
	if !ok || upload.Key != target.key {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	delete(b.uploads, uploadID)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListParts(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	values := r.URL.Query()
	uploadID := values.Get("uploadId")
	marker, ok := parseIntQuery(values.Get("part-number-marker"), 0)
	if !ok || marker < 0 || marker > 10000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid part-number-marker")
		return
	}
	maxParts, ok := parseIntQuery(values.Get("max-parts"), 1000)
	if !ok || maxParts < 1 || maxParts > 1000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid max-parts")
		return
	}
	s.mu.Lock()
	upload, ok := b.uploads[uploadID]
	if !ok || upload.Key != target.key {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchUpload", "upload not found")
		return
	}
	all := make([]*storedPart, 0, len(upload.Parts))
	for _, part := range upload.Parts {
		if part.PartNumber > marker {
			all = append(all, part)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].PartNumber < all[j].PartNumber })
	truncated := len(all) > maxParts
	if truncated {
		all = all[:maxParts]
	}
	result := listPartsResult{
		Xmlns:            s3Namespace,
		Bucket:           b.cfg.Name,
		Key:              target.key,
		UploadID:         uploadID,
		PartNumberMarker: marker,
		MaxParts:         maxParts,
		IsTruncated:      truncated,
	}
	for _, part := range all {
		result.Parts = append(result.Parts, partXML{
			PartNumber:   part.PartNumber,
			LastModified: formatS3Time(part.LastModified),
			ETag:         part.ETag,
			Size:         int64(len(part.Data)),
		})
	}
	if truncated && len(all) > 0 {
		result.NextPartNumberMarker = all[len(all)-1].PartNumber
	}
	s.mu.Unlock()
	writeXML(w, http.StatusOK, result)
}

func (s *Server) handleListMultipartUploads(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, id *identityState) {
	values := r.URL.Query()
	prefix := values.Get("prefix")
	if !validateListPrefixValue(prefix) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid prefix")
		return
	}
	maxUploads, ok := parseIntQuery(values.Get("max-uploads"), 1000)
	if !ok || maxUploads < 1 || maxUploads > 1000 {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid max-uploads")
		return
	}
	keyMarker := values.Get("key-marker")
	uploadMarker := values.Get("upload-id-marker")
	s.mu.Lock()
	uploads := make([]*multipartUpload, 0, len(b.uploads))
	for _, u := range b.uploads {
		if !keyInPrefix(u.Key, id.Prefix) || !strings.HasPrefix(u.Key, prefix) {
			continue
		}
		if keyMarker != "" {
			if u.Key < keyMarker {
				continue
			}
			if u.Key == keyMarker && uploadMarker != "" && u.UploadID <= uploadMarker {
				continue
			}
		}
		uploads = append(uploads, u)
	}
	sort.Slice(uploads, func(i, j int) bool {
		if uploads[i].Key != uploads[j].Key {
			return uploads[i].Key < uploads[j].Key
		}
		return uploads[i].UploadID < uploads[j].UploadID
	})
	truncated := len(uploads) > maxUploads
	page := uploads
	if truncated {
		page = uploads[:maxUploads]
	}
	result := listMultipartUploadsResult{
		Xmlns:          s3Namespace,
		Bucket:         b.cfg.Name,
		Prefix:         prefix,
		KeyMarker:      keyMarker,
		UploadIDMarker: uploadMarker,
		MaxUploads:     maxUploads,
		IsTruncated:    truncated,
	}
	for _, u := range page {
		result.Uploads = append(result.Uploads, uploadXML{
			Key:       u.Key,
			UploadID:  u.UploadID,
			Initiated: formatS3Time(u.Initiated),
		})
	}
	if truncated && len(page) > 0 {
		last := page[len(page)-1]
		result.NextKeyMarker = last.Key
		result.NextUploadIDMarker = last.UploadID
	}
	s.mu.Unlock()
	writeXML(w, http.StatusOK, result)
}
