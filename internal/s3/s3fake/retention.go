package s3fake

import (
	"encoding/xml"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleGetBucketVersioning(w http.ResponseWriter, b *bucketState) {
	doc := versioningConfiguration{Xmlns: s3Namespace}
	if b.cfg.Versioning {
		doc.Status = "Enabled"
	}
	writeXML(w, http.StatusOK, doc)
}

func (s *Server) handleGetBucketObjectLockConfiguration(w http.ResponseWriter, b *bucketState) {
	if !b.cfg.ObjectLock && b.cfg.ObjectLockNotFound {
		s.writeError(w, http.StatusNotFound, "ObjectLockConfigurationNotFoundError", "object lock configuration not found")
		return
	}
	doc := objectLockConfiguration{Xmlns: s3Namespace}
	if b.cfg.ObjectLock {
		doc.ObjectLockEnabled = "Enabled"
		if b.cfg.DefaultRetention != nil {
			doc.Rule = &objectLockRule{
				DefaultRetention: &defaultRetentionXML{
					Mode:  b.cfg.DefaultRetention.Mode,
					Days:  b.cfg.DefaultRetention.Days,
					Years: b.cfg.DefaultRetention.Years,
				},
			}
		}
	}
	writeXML(w, http.StatusOK, doc)
}

func (s *Server) findVersionLocked(b *bucketState, key, versionID string) *objectVersion {
	versions := b.objects[key]
	if len(versions) == 0 {
		return nil
	}
	if versionID == "" {
		return versions[len(versions)-1]
	}
	for _, v := range versions {
		if v.VersionID == versionID {
			return v
		}
	}
	return nil
}

func (s *Server) handlePutObjectRetention(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, body []byte) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	var doc retentionDocument
	if err := xml.Unmarshal(body, &doc); err != nil {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid retention request")
		return
	}
	mode := strings.ToUpper(strings.TrimSpace(doc.Mode))
	if mode != "COMPLIANCE" && mode != "GOVERNANCE" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid retention mode")
		return
	}
	until, err := time.Parse(time.RFC3339Nano, doc.RetainUntilDate)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid retain-until date")
		return
	}
	until = until.UTC()
	bypass := strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true")
	versionID := r.URL.Query().Get("versionId")
	s.mu.Lock()
	v := s.findVersionLocked(b, target.key, versionID)
	if v == nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchKey", "object not found")
		return
	}
	now := s.now
	if v.RetentionMode == "COMPLIANCE" && now.Before(v.RetainUntil) {
		if mode != "COMPLIANCE" || until.Before(v.RetainUntil) {
			s.mu.Unlock()
			s.writeError(w, http.StatusForbidden, "AccessDenied", "compliance retention cannot be shortened or bypassed")
			return
		}
	}
	if v.RetentionMode == "GOVERNANCE" && now.Before(v.RetainUntil) && !bypass {
		if until.Before(v.RetainUntil) || mode != "GOVERNANCE" {
			s.mu.Unlock()
			s.writeError(w, http.StatusForbidden, "AccessDenied", "governance retention cannot be shortened")
			return
		}
	}
	v.RetentionMode = mode
	v.RetainUntil = until
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handlePutObjectLegalHold(w http.ResponseWriter, r *http.Request, b *bucketState, target requestTarget, q map[string][]string, body []byte) {
	if !validateObjectKey(target.key) {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid object key")
		return
	}
	var doc legalHoldDocument
	if err := xml.Unmarshal(body, &doc); err != nil {
		s.writeError(w, http.StatusBadRequest, "MalformedXML", "invalid legal hold request")
		return
	}
	status := strings.ToUpper(strings.TrimSpace(doc.Status))
	if status != "ON" && status != "OFF" {
		s.writeError(w, http.StatusBadRequest, "InvalidArgument", "invalid legal hold status")
		return
	}
	versionID := r.URL.Query().Get("versionId")
	s.mu.Lock()
	v := s.findVersionLocked(b, target.key, versionID)
	if v == nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusNotFound, "NoSuchKey", "object not found")
		return
	}
	v.LegalHold = status == "ON"
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}
