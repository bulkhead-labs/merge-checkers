package s3fake

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Role selects the fake identity's allowed action set.
type Role string

const (
	RoleMirror     Role = "mirror"
	RoleMirrorRead Role = "mirror-read"
	// RoleAdmin is a test/bucket-setup identity with full actions. It is not
	// granted to mirror or mirror-read and exists so tests can exercise WORM,
	// delete, retention and bucket administration refusals/enforcement.
	RoleAdmin Role = "admin"
)

// Retention configures bucket default object-lock retention.
type Retention struct {
	Mode  string // COMPLIANCE or GOVERNANCE
	Days  int
	Years int
}

// Bucket configures one fake bucket.
type Bucket struct {
	Name       string
	Region     string
	Versioning bool
	ObjectLock bool
	// ObjectLockNotFound makes GetBucketObjectLockConfiguration return the
	// real S3/MinIO 404 ObjectLockConfigurationNotFoundError when ObjectLock
	// is false instead of the legacy 200 empty XML document.
	ObjectLockNotFound bool
	DefaultRetention   *Retention
}

// Identity configures one SigV4 identity with a role and optional prefix
// scope (empty means bucket-wide for that role's allowed actions).
type Identity struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Role            Role
	Prefix          string
}

// Config configures a fake S3 server.
type Config struct {
	Region         string
	Buckets        []Bucket
	Identities     []Identity
	Now            time.Time
	CaptureLimit   int
	ClockSkew      time.Duration
	MaxRequestBody int64 // default 64 MiB
}

type objectVersion struct {
	Key           string
	VersionID     string
	ETag          string
	Data          []byte
	Size          int64
	ContentType   string
	Metadata      map[string]string
	LastModified  time.Time
	RetentionMode string
	RetainUntil   time.Time
	LegalHold     bool
}

type storedPart struct {
	PartNumber   int
	ETag         string
	Data         []byte
	LastModified time.Time
}

type multipartUpload struct {
	Key         string
	UploadID    string
	Initiated   time.Time
	ContentType string
	Metadata    map[string]string
	IfNoneMatch string
	Parts       map[int]*storedPart
}

type bucketState struct {
	cfg         Bucket
	objects     map[string][]*objectVersion
	uploads     map[string]*multipartUpload
	nextVersion uint64
	nextUpload  uint64
}

type identityState struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Role            Role
	Prefix          string
}

// ObjectVersion is a copy of stored object version metadata and bytes.
type ObjectVersion struct {
	Key           string
	VersionID     string
	ETag          string
	Size          int64
	Data          []byte
	ContentType   string
	Metadata      map[string]string
	LastModified  time.Time
	RetentionMode string
	RetainUntil   time.Time
	LegalHold     bool
}

// UploadInfo is a copy of an in-progress multipart upload.
type UploadInfo struct {
	Key         string
	UploadID    string
	Initiated   time.Time
	ContentType string
	Metadata    map[string]string
	IfNoneMatch string
	Parts       []PartInfo
}

// PartInfo is one stored multipart part.
type PartInfo struct {
	PartNumber   int
	ETag         string
	Size         int64
	LastModified time.Time
}

func validatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if len(prefix) > 1024 || !utf8.ValidString(prefix) {
		return fmt.Errorf("invalid prefix")
	}
	if strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") || strings.Contains(prefix, "//") {
		return fmt.Errorf("invalid prefix")
	}
	for _, r := range prefix {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '\\' {
			return fmt.Errorf("invalid prefix")
		}
	}
	for _, seg := range strings.Split(prefix, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid prefix")
		}
	}
	return nil
}

func validateBucketName(name string) error {
	if len(name) < 3 || len(name) > 63 || net.ParseIP(name) != nil {
		return fmt.Errorf("invalid bucket name")
	}
	if strings.Contains(name, "..") || strings.Contains(name, ".-") || strings.Contains(name, "-.") {
		return fmt.Errorf("invalid bucket name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(name)-1 {
			if !alnum {
				return fmt.Errorf("invalid bucket name")
			}
		}
		if alnum || c == '.' || c == '-' {
			continue
		}
		return fmt.Errorf("invalid bucket name")
	}
	return nil
}

func validCredentialBytes(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func validAccessKeyID(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func normalizeRetention(r *Retention, objectLock bool) (*Retention, error) {
	if r == nil {
		return nil, nil
	}
	if !objectLock {
		return nil, fmt.Errorf("default retention requires object lock")
	}
	mode := strings.ToUpper(strings.TrimSpace(r.Mode))
	if mode != "COMPLIANCE" && mode != "GOVERNANCE" {
		return nil, fmt.Errorf("invalid retention mode")
	}
	if r.Days < 0 || r.Years < 0 || (r.Days == 0 && r.Years == 0) || (r.Days > 0 && r.Years > 0) {
		return nil, fmt.Errorf("invalid retention duration")
	}
	return &Retention{Mode: mode, Days: r.Days, Years: r.Years}, nil
}

func cloneMetadata(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func md5Sum(data []byte) [16]byte {
	return md5.Sum(data)
}

func md5HexQuoted(data []byte) string {
	sum := md5Sum(data)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func keyInPrefix(key, prefix string) bool {
	if prefix == "" {
		return true
	}
	return key == prefix || strings.HasPrefix(key, prefix+"/")
}

func prefixInScope(prefix, configured string) bool {
	if configured == "" {
		return true
	}
	// Require a path-segment boundary: the exact configured prefix without a
	// trailing slash is not an authorized list prefix because S3 raw prefix
	// matching would also include sibling prefixes such as "acme2".
	return strings.HasPrefix(prefix, configured+"/")
}

func validateObjectKey(key string) bool {
	if key == "" || len(key) > 1024 || !utf8.ValidString(key) {
		return false
	}
	if strings.HasPrefix(key, "/") || strings.Contains(key, "//") || strings.Contains(key, "\\") || strings.HasSuffix(key, "/") {
		return false
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validateListPrefixValue(prefix string) bool {
	if prefix == "" {
		return true
	}
	if len(prefix) > 1024 || !utf8.ValidString(prefix) || strings.HasPrefix(prefix, "/") || strings.Contains(prefix, "//") || strings.Contains(prefix, "\\") {
		return false
	}
	for _, r := range prefix {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return false
		}
	}
	segs := strings.Split(prefix, "/")
	for i, seg := range segs {
		if seg == "" {
			if i == len(segs)-1 {
				continue
			}
			return false
		}
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Server is the loopback fake S3 server and state holder.
type Server struct {
	cfg        Config
	identities map[string]*identityState
	buckets    map[string]*bucketState

	mu           sync.Mutex
	now          time.Time
	failures     map[string][]Failure
	captures     []RequestRecord
	capturedOver int
	requestSeq   uint64
	ts           *httptest.Server
	url          string
}

// URL returns the loopback base URL of the started test server.
func (s *Server) URL() string { return s.url }

// Now returns the fake clock in UTC.
func (s *Server) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

// SetNow sets the fake clock (UTC).
func (s *Server) SetNow(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = t.UTC()
}

// Advance moves the fake clock forward by d.
func (s *Server) Advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

// Versions returns copies of all stored versions of key, oldest first.
func (s *Server) Versions(key string) []ObjectVersion {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.buckets {
		versions := b.objects[key]
		if len(versions) == 0 {
			continue
		}
		out := make([]ObjectVersion, len(versions))
		for i, v := range versions {
			out[i] = ObjectVersion{
				Key:           v.Key,
				VersionID:     v.VersionID,
				ETag:          v.ETag,
				Size:          v.Size,
				Data:          cloneBytes(v.Data),
				ContentType:   v.ContentType,
				Metadata:      cloneMetadata(v.Metadata),
				LastModified:  v.LastModified,
				RetentionMode: v.RetentionMode,
				RetainUntil:   v.RetainUntil,
				LegalHold:     v.LegalHold,
			}
		}
		return out
	}
	return nil
}

// Latest returns a copy of the latest stored version of key.
func (s *Server) Latest(key string) (ObjectVersion, bool) {
	versions := s.Versions(key)
	if len(versions) == 0 {
		return ObjectVersion{}, false
	}
	return versions[len(versions)-1], true
}

// Uploads returns copies of all in-progress multipart uploads.
func (s *Server) Uploads() []UploadInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []UploadInfo
	for _, b := range s.buckets {
		for _, u := range b.uploads {
			out = append(out, uploadInfoLocked(u))
		}
	}
	return out
}

func uploadInfoLocked(u *multipartUpload) UploadInfo {
	info := UploadInfo{
		Key:         u.Key,
		UploadID:    u.UploadID,
		Initiated:   u.Initiated,
		ContentType: u.ContentType,
		Metadata:    cloneMetadata(u.Metadata),
		IfNoneMatch: u.IfNoneMatch,
	}
	for _, p := range u.Parts {
		info.Parts = append(info.Parts, PartInfo{
			PartNumber:   p.PartNumber,
			ETag:         p.ETag,
			Size:         int64(len(p.Data)),
			LastModified: p.LastModified,
		})
	}
	sortParts(info.Parts)
	return info
}

func sortParts(parts []PartInfo) {
	for i := 1; i < len(parts); i++ {
		for j := i; j > 0 && parts[j].PartNumber < parts[j-1].PartNumber; j-- {
			parts[j], parts[j-1] = parts[j-1], parts[j]
		}
	}
}

// CorruptObject mutates the latest stored bytes for key via fn without
// updating metadata/ETag, modeling a tampered/swapped object.
func (s *Server) CorruptObject(key string, fn func([]byte) []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.buckets {
		versions := b.objects[key]
		if len(versions) == 0 {
			continue
		}
		v := versions[len(versions)-1]
		v.Data = cloneBytes(fn(cloneBytes(v.Data)))
		return true
	}
	return false
}

// BucketConfig returns a copy of the configured bucket.
func (s *Server) BucketConfig(name string) (Bucket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.buckets[name]
	if !ok {
		return Bucket{}, false
	}
	cfg := b.cfg
	if cfg.DefaultRetention != nil {
		r := *cfg.DefaultRetention
		cfg.DefaultRetention = &r
	}
	return cfg, true
}
