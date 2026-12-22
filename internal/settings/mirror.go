package settings

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Environment variable names for the optional mirror role's non-secret
// deployment settings. Secrets never live here; S3 credentials stay in the
// sealed mirror.sops.yaml file loaded only by cmd/mc.
const (
	EnvMirrorS3Endpoint       = "MC_MIRROR_S3_ENDPOINT"
	EnvMirrorS3Region         = "MC_MIRROR_S3_REGION"
	EnvMirrorS3Bucket         = "MC_MIRROR_S3_BUCKET"
	EnvMirrorS3Prefix         = "MC_MIRROR_S3_PREFIX"
	EnvMirrorS3PathStyle      = "MC_MIRROR_S3_PATH_STYLE"
	EnvMirrorPollInterval     = "MC_MIRROR_POLL_INTERVAL"
	EnvMirrorSegmentMaxEvents = "MC_MIRROR_SEGMENT_MAX_EVENTS"
	EnvMirrorSegmentMaxBytes  = "MC_MIRROR_SEGMENT_MAX_BYTES"
	EnvMirrorSegmentMaxOpen   = "MC_MIRROR_SEGMENT_MAX_OPEN"
	EnvMirrorRowGroupMaxRows  = "MC_MIRROR_ROW_GROUP_MAX_ROWS"
	EnvMirrorRowGroupMaxBytes = "MC_MIRROR_ROW_GROUP_MAX_BYTES"
	EnvMirrorPartBytes        = "MC_MIRROR_PART_BYTES"
	EnvMirrorAlertFailures    = "MC_MIRROR_ALERT_FAILURES"
	EnvMirrorAlertLag         = "MC_MIRROR_ALERT_LAG"
)

// Mirror holds the non-secret deployment settings and path settings for the
// optional mirror role. No field carries a secret value.
type Mirror struct {
	S3Endpoint       string
	S3Region         string
	S3Bucket         string
	S3Prefix         string
	S3PathStyle      bool
	PollInterval     time.Duration
	SegmentMaxEvents int64
	SegmentMaxBytes  int64
	SegmentMaxOpen   time.Duration
	RowGroupMaxRows  int64
	RowGroupMaxBytes int64
	PartBytes        int64
	AlertFailures    int
	AlertLag         time.Duration
	SecretsDir       string
	AgeIdentityFile  string
}

const (
	defaultMirrorPollInterval     = 2 * time.Second
	defaultMirrorSegmentMaxEvents = int64(10000)
	defaultMirrorSegmentMaxBytes  = int64(64 * 1024 * 1024)
	defaultMirrorSegmentMaxOpen   = 5 * time.Minute
	defaultMirrorRowGroupMaxRows  = int64(2000)
	defaultMirrorRowGroupMaxBytes = int64(4 * 1024 * 1024)
	defaultMirrorPartBytes        = int64(8 * 1024 * 1024)
	defaultMirrorAlertFailures    = 3
	defaultMirrorAlertLag         = 5 * time.Minute
	maxMirrorPartBytes            = int64(64 * 1024 * 1024)
)

// LoadMirror reads and validates the MC_MIRROR_* settings plus the path-only
// MC_SECRETS_DIR/MC_AGE_IDENTITY_FILE settings through lookup. A nil lookup
// reads the process environment. Defaults are applied explicitly and invalid
// or out-of-range values fail closed without echoing the raw value.
func LoadMirror(lookup func(string) string) (Mirror, error) {
	if lookup == nil {
		lookup = os.Getenv
	}
	m := Mirror{
		S3Endpoint:       lookup(EnvMirrorS3Endpoint),
		S3Region:         lookup(EnvMirrorS3Region),
		S3Bucket:         lookup(EnvMirrorS3Bucket),
		S3Prefix:         lookup(EnvMirrorS3Prefix),
		PollInterval:     defaultMirrorPollInterval,
		SegmentMaxEvents: defaultMirrorSegmentMaxEvents,
		SegmentMaxBytes:  defaultMirrorSegmentMaxBytes,
		SegmentMaxOpen:   defaultMirrorSegmentMaxOpen,
		RowGroupMaxRows:  defaultMirrorRowGroupMaxRows,
		RowGroupMaxBytes: defaultMirrorRowGroupMaxBytes,
		PartBytes:        defaultMirrorPartBytes,
		AlertFailures:    defaultMirrorAlertFailures,
		AlertLag:         defaultMirrorAlertLag,
		SecretsDir:       lookup(EnvSecretsDir),
		AgeIdentityFile:  lookup(EnvAgeIdentityFile),
	}

	if v := lookup(EnvMirrorS3PathStyle); v != "" {
		b, err := parseMirrorBool(EnvMirrorS3PathStyle, v)
		if err != nil {
			return Mirror{}, err
		}
		m.S3PathStyle = b
	}
	if v := lookup(EnvMirrorPollInterval); v != "" {
		d, err := parseMirrorDuration(EnvMirrorPollInterval, v)
		if err != nil {
			return Mirror{}, err
		}
		m.PollInterval = d
	}
	if v := lookup(EnvMirrorSegmentMaxEvents); v != "" {
		n, err := parseMirrorInt(EnvMirrorSegmentMaxEvents, v)
		if err != nil {
			return Mirror{}, err
		}
		m.SegmentMaxEvents = n
	}
	if v := lookup(EnvMirrorSegmentMaxBytes); v != "" {
		n, err := parseMirrorInt(EnvMirrorSegmentMaxBytes, v)
		if err != nil {
			return Mirror{}, err
		}
		m.SegmentMaxBytes = n
	}
	if v := lookup(EnvMirrorSegmentMaxOpen); v != "" {
		d, err := parseMirrorDuration(EnvMirrorSegmentMaxOpen, v)
		if err != nil {
			return Mirror{}, err
		}
		m.SegmentMaxOpen = d
	}
	if v := lookup(EnvMirrorRowGroupMaxRows); v != "" {
		n, err := parseMirrorInt(EnvMirrorRowGroupMaxRows, v)
		if err != nil {
			return Mirror{}, err
		}
		m.RowGroupMaxRows = n
	}
	if v := lookup(EnvMirrorRowGroupMaxBytes); v != "" {
		n, err := parseMirrorInt(EnvMirrorRowGroupMaxBytes, v)
		if err != nil {
			return Mirror{}, err
		}
		m.RowGroupMaxBytes = n
	}
	if v := lookup(EnvMirrorPartBytes); v != "" {
		n, err := parseMirrorInt(EnvMirrorPartBytes, v)
		if err != nil {
			return Mirror{}, err
		}
		m.PartBytes = n
	}
	if v := lookup(EnvMirrorAlertFailures); v != "" {
		n, err := parseMirrorInt(EnvMirrorAlertFailures, v)
		if err != nil {
			return Mirror{}, err
		}
		if n > int64(^uint(0)>>1) {
			return Mirror{}, fmt.Errorf("%s is out of range", EnvMirrorAlertFailures)
		}
		m.AlertFailures = int(n)
	}
	if v := lookup(EnvMirrorAlertLag); v != "" {
		d, err := parseMirrorDuration(EnvMirrorAlertLag, v)
		if err != nil {
			return Mirror{}, err
		}
		m.AlertLag = d
	}

	if err := m.validateMirror(); err != nil {
		return Mirror{}, err
	}
	if (m.SecretsDir == "") != (m.AgeIdentityFile == "") {
		return Mirror{}, fmt.Errorf("%s and %s must be set together", EnvSecretsDir, EnvAgeIdentityFile)
	}
	if m.SecretsDir == "" {
		return Mirror{}, fmt.Errorf("%s and %s are required", EnvSecretsDir, EnvAgeIdentityFile)
	}
	return m, nil
}

// Validate checks a Mirror configuration without reading the environment.
func (m Mirror) Validate() error {
	return m.validateMirror()
}

func (m Mirror) validateMirror() error {
	if strings.TrimSpace(m.S3Endpoint) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Endpoint)
	}
	if strings.TrimSpace(m.S3Endpoint) != m.S3Endpoint {
		return fmt.Errorf("%s must not have surrounding whitespace", EnvMirrorS3Endpoint)
	}
	if strings.TrimSpace(m.S3Region) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Region)
	}
	if strings.TrimSpace(m.S3Bucket) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Bucket)
	}
	if err := validateMirrorPrefix(m.S3Prefix); err != nil {
		return err
	}
	if m.PollInterval < time.Second || m.PollInterval > 60*time.Second {
		return fmt.Errorf("%s must be between 1s and 60s", EnvMirrorPollInterval)
	}
	if m.SegmentMaxEvents < 1 {
		return fmt.Errorf("%s must be positive", EnvMirrorSegmentMaxEvents)
	}
	if m.SegmentMaxBytes < 1 {
		return fmt.Errorf("%s must be positive", EnvMirrorSegmentMaxBytes)
	}
	if m.SegmentMaxOpen <= 0 {
		return fmt.Errorf("%s must be positive", EnvMirrorSegmentMaxOpen)
	}
	if m.RowGroupMaxRows < 1 {
		return fmt.Errorf("%s must be positive", EnvMirrorRowGroupMaxRows)
	}
	if m.RowGroupMaxBytes < 1 {
		return fmt.Errorf("%s must be positive", EnvMirrorRowGroupMaxBytes)
	}
	if m.PartBytes < 1 || m.PartBytes > maxMirrorPartBytes {
		return fmt.Errorf("%s must be between 1 and %d", EnvMirrorPartBytes, maxMirrorPartBytes)
	}
	if err := validateMirrorAlert(m.AlertFailures, m.AlertLag); err != nil {
		return err
	}
	return nil
}

// validateMirrorPrefix enforces the spec's optional key-prefix rules: empty
// for the bucket root, otherwise valid UTF-8 with no leading/trailing slash,
// no empty or traversal path segments, no backslash and no control characters.
func validateMirrorPrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if len(prefix) > 1024 {
		return fmt.Errorf("%s is too long", EnvMirrorS3Prefix)
	}
	if !utf8.ValidString(prefix) {
		return fmt.Errorf("%s must be valid UTF-8", EnvMirrorS3Prefix)
	}
	if strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/") {
		return fmt.Errorf("%s must not have a leading or trailing slash", EnvMirrorS3Prefix)
	}
	if strings.Contains(prefix, "//") {
		return fmt.Errorf("%s must not contain empty path components", EnvMirrorS3Prefix)
	}
	for _, r := range prefix {
		if unicode.IsControl(r) || r == '\\' {
			return fmt.Errorf("%s contains an invalid character", EnvMirrorS3Prefix)
		}
	}
	for _, seg := range strings.Split(prefix, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%s must not contain traversal segments", EnvMirrorS3Prefix)
		}
	}
	return nil
}

func parseMirrorInt(name, raw string) (int64, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", name)
	}
	return n, nil
}

func parseMirrorDuration(name, raw string) (time.Duration, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return 0, fmt.Errorf("%s must be a duration", name)
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration", name)
	}
	return d, nil
}

// MirrorS3 holds the non-secret S3 settings shared by the mirror role, the
// host-side verifier and mc doctor --host. No field carries a secret value.
type MirrorS3 struct {
	Endpoint  string
	Region    string
	Bucket    string
	Prefix    string
	PathStyle bool
}

// LoadMirrorS3 reads and validates only the MC_MIRROR_S3_* settings through
// lookup. It requires endpoint, region and bucket (after trim checks), applies
// strict prefix and bool rules, and never reads secrets or other mirror
// tunables. Errors never echo a raw setting value.
func LoadMirrorS3(lookup func(string) string) (MirrorS3, error) {
	if lookup == nil {
		lookup = os.Getenv
	}
	m := MirrorS3{
		Endpoint: lookup(EnvMirrorS3Endpoint),
		Region:   lookup(EnvMirrorS3Region),
		Bucket:   lookup(EnvMirrorS3Bucket),
		Prefix:   lookup(EnvMirrorS3Prefix),
	}
	if v := lookup(EnvMirrorS3PathStyle); v != "" {
		b, err := parseMirrorBool(EnvMirrorS3PathStyle, v)
		if err != nil {
			return MirrorS3{}, err
		}
		m.PathStyle = b
	}
	if err := m.Validate(); err != nil {
		return MirrorS3{}, err
	}
	return m, nil
}

// Validate checks the mirror S3 settings without reading the environment.
func (m MirrorS3) Validate() error {
	if strings.TrimSpace(m.Endpoint) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Endpoint)
	}
	if strings.TrimSpace(m.Endpoint) != m.Endpoint {
		return fmt.Errorf("%s must not have surrounding whitespace", EnvMirrorS3Endpoint)
	}
	if strings.TrimSpace(m.Region) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Region)
	}
	if strings.TrimSpace(m.Bucket) == "" {
		return fmt.Errorf("%s is required", EnvMirrorS3Bucket)
	}
	if err := validateMirrorPrefix(m.Prefix); err != nil {
		return err
	}
	return nil
}

// MirrorAlert holds the mirror watcher alert thresholds. No field carries a
// secret value.
type MirrorAlert struct {
	Failures int
	Lag      time.Duration
}

// LoadMirrorAlert reads and validates MC_MIRROR_ALERT_FAILURES (default 3,
// bounds 1..1000) and MC_MIRROR_ALERT_LAG (default 5m, bounds 1s..24h)
// strictly through lookup. It never reads other settings or secrets.
func LoadMirrorAlert(lookup func(string) string) (MirrorAlert, error) {
	if lookup == nil {
		lookup = os.Getenv
	}
	a := MirrorAlert{Failures: defaultMirrorAlertFailures, Lag: defaultMirrorAlertLag}
	if v := lookup(EnvMirrorAlertFailures); v != "" {
		n, err := parseMirrorInt(EnvMirrorAlertFailures, v)
		if err != nil {
			return MirrorAlert{}, err
		}
		if n > int64(^uint(0)>>1) {
			return MirrorAlert{}, fmt.Errorf("%s is out of range", EnvMirrorAlertFailures)
		}
		a.Failures = int(n)
	}
	if v := lookup(EnvMirrorAlertLag); v != "" {
		d, err := parseMirrorDuration(EnvMirrorAlertLag, v)
		if err != nil {
			return MirrorAlert{}, err
		}
		a.Lag = d
	}
	if err := validateMirrorAlert(a.Failures, a.Lag); err != nil {
		return MirrorAlert{}, err
	}
	return a, nil
}

const (
	minMirrorAlertFailures = 1
	maxMirrorAlertFailures = 1000
	minMirrorAlertLag      = time.Second
	maxMirrorAlertLag      = 24 * time.Hour
)

func validateMirrorAlert(failures int, lag time.Duration) error {
	if failures < minMirrorAlertFailures || failures > maxMirrorAlertFailures {
		return fmt.Errorf("%s must be between %d and %d", EnvMirrorAlertFailures, minMirrorAlertFailures, maxMirrorAlertFailures)
	}
	if lag < minMirrorAlertLag || lag > maxMirrorAlertLag {
		return fmt.Errorf("%s must be between %s and %s", EnvMirrorAlertLag, minMirrorAlertLag, maxMirrorAlertLag)
	}
	return nil
}

func parseMirrorBool(name, raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", name)
	}
}
