package s3fake

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"time"
)

const defaultMaxRequestBody = 64 << 20

// NewServer validates cfg, starts an httptest server bound only to
// 127.0.0.1:0, and returns the fake server. Close stops it.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Region != "" && !validRegion(cfg.Region) {
		return nil, fmt.Errorf("s3fake: invalid region")
	}
	if len(cfg.Buckets) == 0 {
		return nil, fmt.Errorf("s3fake: at least one bucket is required")
	}
	s := &Server{
		cfg:        cfg,
		identities: make(map[string]*identityState, len(cfg.Identities)),
		buckets:    make(map[string]*bucketState, len(cfg.Buckets)),
		now:        cfg.Now,
		failures:   make(map[string][]Failure),
	}
	if s.now.IsZero() {
		s.now = time.Now().UTC()
	} else {
		s.now = s.now.UTC()
	}
	if s.cfg.CaptureLimit <= 0 {
		s.cfg.CaptureLimit = 512
	}
	if s.cfg.MaxRequestBody <= 0 {
		s.cfg.MaxRequestBody = defaultMaxRequestBody
	}
	if s.cfg.ClockSkew <= 0 {
		s.cfg.ClockSkew = defaultClockSkew
	}
	for _, b := range cfg.Buckets {
		if err := validateBucketName(b.Name); err != nil {
			return nil, fmt.Errorf("s3fake: %w", err)
		}
		if _, exists := s.buckets[b.Name]; exists {
			return nil, fmt.Errorf("s3fake: duplicate bucket")
		}
		region := b.Region
		if region == "" {
			region = cfg.Region
		}
		if !validRegion(region) {
			return nil, fmt.Errorf("s3fake: invalid bucket region")
		}
		retention, err := normalizeRetention(b.DefaultRetention, b.ObjectLock)
		if err != nil {
			return nil, fmt.Errorf("s3fake: %w", err)
		}
		cfgBucket := Bucket{
			Name:             b.Name,
			Region:           region,
			Versioning:       b.Versioning,
			ObjectLock:       b.ObjectLock,
			DefaultRetention: retention,
		}
		s.buckets[b.Name] = &bucketState{
			cfg:     cfgBucket,
			objects: make(map[string][]*objectVersion),
			uploads: make(map[string]*multipartUpload),
		}
	}
	for _, id := range cfg.Identities {
		if !validAccessKeyID(id.AccessKeyID) {
			return nil, fmt.Errorf("s3fake: invalid access key id")
		}
		if _, exists := s.identities[id.AccessKeyID]; exists {
			return nil, fmt.Errorf("s3fake: duplicate access key id")
		}
		if !validCredentialBytes(id.SecretAccessKey) {
			return nil, fmt.Errorf("s3fake: invalid secret access key")
		}
		if id.SessionToken != "" && (len(id.SessionToken) > 8192 || !validCredentialBytes(id.SessionToken)) {
			return nil, fmt.Errorf("s3fake: invalid session token")
		}
		switch id.Role {
		case RoleMirror, RoleMirrorRead, RoleAdmin:
		default:
			return nil, fmt.Errorf("s3fake: invalid role")
		}
		if err := validatePrefix(id.Prefix); err != nil {
			return nil, fmt.Errorf("s3fake: %w", err)
		}
		s.identities[id.AccessKeyID] = &identityState{
			AccessKeyID:     id.AccessKeyID,
			SecretAccessKey: id.SecretAccessKey,
			SessionToken:    id.SessionToken,
			Role:            id.Role,
			Prefix:          id.Prefix,
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("s3fake: listen: %w", err)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.Listener = ln
	ts.Start()
	s.ts = ts
	s.url = ts.URL
	return s, nil
}

// Handler returns the fake HTTP handler.
func (s *Server) Handler() http.Handler { return s }

// Close stops the loopback test server.
func (s *Server) Close() error {
	if s.ts != nil {
		s.ts.Close()
		s.ts = nil
	}
	return nil
}

func (s *Server) CloseClientConnections() {
	if s.ts != nil {
		s.ts.CloseClientConnections()
	}
}

func validRegion(region string) bool {
	if region == "" || len(region) > 64 {
		return false
	}
	for i := 0; i < len(region); i++ {
		c := region[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type requestTarget struct {
	bucketName string
	key        string
	bucketOp   bool
}

func (s *Server) resolveTarget(r *http.Request) (requestTarget, bool) {
	path := r.URL.Path
	if path == "" || !strings.HasPrefix(path, "/") {
		return requestTarget{}, false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	}
	host = strings.ToLower(host)
	var names []string
	for name := range s.buckets {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if len(names[i]) != len(names[j]) {
			return len(names[i]) > len(names[j])
		}
		return names[i] < names[j]
	})
	for _, name := range names {
		if strings.HasPrefix(host, name+".") {
			rest := strings.TrimPrefix(path, "/")
			if rest == "" {
				return requestTarget{bucketName: name, bucketOp: true}, true
			}
			return requestTarget{bucketName: name, key: rest}, true
		}
	}
	trimmed := strings.TrimPrefix(path, "/")
	bucketName, rest, hasSlash := strings.Cut(trimmed, "/")
	if bucketName == "" {
		return requestTarget{}, false
	}
	if !hasSlash || rest == "" {
		return requestTarget{bucketName: bucketName, bucketOp: true}, true
	}
	return requestTarget{bucketName: bucketName, key: rest}, true
}

func queryHas(q url.Values, key string) bool {
	_, ok := q[key]
	return ok
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		writeXMLError(w, http.StatusForbidden, "AccessDenied", "loopback only", "req-loopback")
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	rec := RequestRecord{
		Method:               r.Method,
		Path:                 r.URL.Path,
		Query:                r.URL.RawQuery,
		Headers:              cloneHeader(r.Header),
		AuthorizationPresent: r.Header.Get("Authorization") != "",
		SecurityTokenPresent: r.Header.Get("X-Amz-Security-Token") != "",
		CookiePresent:        r.Header.Get("Cookie") != "",
	}
	defer func() {
		if sw.status == 0 {
			rec.Status = http.StatusOK
		} else {
			rec.Status = sw.status
		}
		s.recordRequest(rec)
	}()

	maxBody := s.cfg.MaxRequestBody
	if r.ContentLength > maxBody {
		s.writeError(sw, http.StatusRequestEntityTooLarge, "EntityTooLarge", "request body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		s.writeError(sw, http.StatusBadRequest, "InvalidRequest", "request body unreadable")
		return
	}
	if int64(len(body)) > maxBody {
		s.writeError(sw, http.StatusRequestEntityTooLarge, "EntityTooLarge", "request body too large")
		return
	}
	rec.BodyBytes = len(body)

	target, ok := s.resolveTarget(r)
	if !ok {
		s.writeError(sw, http.StatusBadRequest, "InvalidRequest", "invalid path")
		return
	}
	region := s.cfg.Region
	if b, ok := s.buckets[target.bucketName]; ok && b.cfg.Region != "" {
		region = b.cfg.Region
	}
	id, af := s.verifyRequest(r, body, region)
	if af != nil {
		s.writeError(sw, af.status, af.code, af.message)
		return
	}
	bucket, ok := s.buckets[target.bucketName]
	if !ok {
		s.writeError(sw, http.StatusNotFound, "NoSuchBucket", "bucket not found")
		return
	}
	q := r.URL.Query()
	op, allowedRoute := routeOperation(r.Method, target, q)
	if !allowedRoute {
		s.writeError(sw, http.StatusNotImplemented, "NotImplemented", "unsupported operation")
		return
	}
	rec.Operation = op
	if !s.authorize(id, op, target, q, r.Header) {
		s.writeError(sw, http.StatusForbidden, "AccessDenied", "access denied")
		return
	}

	hasFailure := false
	var failure Failure
	if f, ok := s.popFailure(op); ok {
		hasFailure = true
		failure = f
		if !s.waitFailure(sw, r, f) {
			return
		}
		if !f.AfterStore || (op != "PutObject" && op != "UploadPart") {
			if s.writeFailure(sw, r, f) {
				return
			}
			hasFailure = false
		}
	}
	var afterFail *Failure
	if hasFailure {
		afterFail = &failure
	}

	switch op {
	case "PutObject":
		s.handlePutObject(sw, r, bucket, target, id, body, afterFail)
	case "GetObject":
		s.handleGetObject(sw, r, bucket, target, false)
	case "HeadObject":
		s.handleGetObject(sw, r, bucket, target, true)
	case "ListObjectsV2":
		s.handleListObjectsV2(sw, r, bucket, target, q)
	case "CreateMultipartUpload":
		s.handleCreateMultipartUpload(sw, r, bucket, target, q)
	case "UploadPart":
		s.handleUploadPart(sw, r, bucket, target, q, body, afterFail)
	case "CompleteMultipartUpload":
		s.handleCompleteMultipartUpload(sw, r, bucket, target, q, body)
	case "AbortMultipartUpload":
		s.handleAbortMultipartUpload(sw, r, bucket, target, q)
	case "ListParts":
		s.handleListParts(sw, r, bucket, target, q)
	case "ListMultipartUploads":
		s.handleListMultipartUploads(sw, r, bucket, target, q)
	case "GetBucketVersioning":
		s.handleGetBucketVersioning(sw, bucket)
	case "GetBucketObjectLockConfiguration":
		s.handleGetBucketObjectLockConfiguration(sw, bucket)
	case "DeleteObject":
		s.handleDeleteObject(sw, r, bucket, target, q)
	case "PutObjectRetention":
		s.handlePutObjectRetention(sw, r, bucket, target, q, body)
	case "PutObjectLegalHold":
		s.handlePutObjectLegalHold(sw, r, bucket, target, q, body)
	default:
		s.writeError(sw, http.StatusNotImplemented, "NotImplemented", "unsupported operation")
	}
}

func routeOperation(method string, target requestTarget, q url.Values) (string, bool) {
	if target.bucketOp {
		if method != http.MethodGet {
			return "", false
		}
		switch {
		case queryHas(q, "versioning"):
			return "GetBucketVersioning", true
		case queryHas(q, "object-lock"):
			return "GetBucketObjectLockConfiguration", true
		case queryHas(q, "uploads"):
			return "ListMultipartUploads", true
		case q.Get("list-type") == "2":
			return "ListObjectsV2", true
		default:
			return "", false
		}
	}
	switch method {
	case http.MethodGet:
		if queryHas(q, "uploadId") {
			return "ListParts", true
		}
		return "GetObject", true
	case http.MethodHead:
		if queryHas(q, "uploadId") {
			return "", false
		}
		return "HeadObject", true
	case http.MethodPut:
		switch {
		case queryHas(q, "retention"):
			return "PutObjectRetention", true
		case queryHas(q, "legal-hold"):
			return "PutObjectLegalHold", true
		case queryHas(q, "partNumber") && queryHas(q, "uploadId"):
			return "UploadPart", true
		case queryHas(q, "uploadId") || queryHas(q, "partNumber"):
			return "", false
		default:
			return "PutObject", true
		}
	case http.MethodPost:
		switch {
		case queryHas(q, "uploads"):
			return "CreateMultipartUpload", true
		case queryHas(q, "uploadId"):
			return "CompleteMultipartUpload", true
		default:
			return "", false
		}
	case http.MethodDelete:
		if queryHas(q, "uploadId") {
			return "AbortMultipartUpload", true
		}
		return "DeleteObject", true
	default:
		return "", false
	}
}

func actionForOperation(op string, r *http.Request, q url.Values) []string {
	switch op {
	case "GetObject", "HeadObject":
		return []string{"s3:GetObject"}
	case "PutObject", "UploadPart", "CompleteMultipartUpload", "CreateMultipartUpload":
		return []string{"s3:PutObject"}
	case "AbortMultipartUpload":
		return []string{"s3:AbortMultipartUpload"}
	case "ListParts":
		return []string{"s3:ListMultipartUploadParts"}
	case "ListMultipartUploads":
		return []string{"s3:ListBucketMultipartUploads"}
	case "ListObjectsV2":
		return []string{"s3:ListBucket"}
	case "GetBucketVersioning":
		return []string{"s3:GetBucketVersioning"}
	case "GetBucketObjectLockConfiguration":
		return []string{"s3:GetBucketObjectLockConfiguration"}
	case "DeleteObject":
		var actions []string
		if queryHas(q, "versionId") {
			actions = append(actions, "s3:DeleteObjectVersion")
		} else {
			actions = append(actions, "s3:DeleteObject")
		}
		if strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") {
			actions = append(actions, "s3:BypassGovernanceRetention")
		}
		return actions
	case "PutObjectRetention":
		actions := []string{"s3:PutObjectRetention"}
		if strings.EqualFold(r.Header.Get("X-Amz-Bypass-Governance-Retention"), "true") {
			actions = append(actions, "s3:BypassGovernanceRetention")
		}
		return actions
	case "PutObjectLegalHold":
		return []string{"s3:PutObjectLegalHold"}
	default:
		return nil
	}
}

func roleAllows(role Role, action string) bool {
	switch role {
	case RoleMirror:
		switch action {
		case "s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
			"s3:ListMultipartUploadParts", "s3:ListBucket":
			return true
		}
	case RoleMirrorRead:
		switch action {
		case "s3:GetObject", "s3:ListBucket", "s3:GetBucketVersioning",
			"s3:GetBucketObjectLockConfiguration":
			return true
		}
	case RoleAdmin:
		switch action {
		case "s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
			"s3:ListMultipartUploadParts", "s3:ListBucket",
			"s3:ListBucketMultipartUploads", "s3:GetBucketVersioning",
			"s3:GetBucketObjectLockConfiguration", "s3:DeleteObject",
			"s3:DeleteObjectVersion", "s3:PutObjectRetention",
			"s3:PutObjectLegalHold", "s3:BypassGovernanceRetention":
			return true
		}
	}
	return false
}

func (s *Server) authorize(id *identityState, op string, target requestTarget, q url.Values, header http.Header) bool {
	actions := actionForOperation(op, &http.Request{Header: header}, q)
	if len(actions) == 0 {
		return false
	}
	for _, action := range actions {
		if !roleAllows(id.Role, action) {
			return false
		}
	}
	switch op {
	case "ListObjectsV2", "ListMultipartUploads":
		prefix := q.Get("prefix")
		if !prefixInScope(prefix, id.Prefix) {
			return false
		}
		if id.Prefix != "" && prefix == "" {
			return false
		}
	default:
		if target.key != "" && !keyInPrefix(target.key, id.Prefix) {
			return false
		}
	}
	return true
}
