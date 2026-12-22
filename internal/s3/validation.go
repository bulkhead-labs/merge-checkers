package s3

import (
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxKeyBytes      = 1024
	MaxControlBytes  = 4 << 20 // control/XML/list response cap
	MaxErrorBytes    = 64 << 10
	MaxPutBytes      = 64 << 20
	MaxGetBytes      = 1 << 30
	MaxParts         = 10000
	MaxListKeys      = 1000
	MaxMetadataBytes = 2048
)

func validateBucket(bucket string, pathStyle bool, endpoint endpointInfo) error {
	if len(bucket) < 3 || len(bucket) > 63 {
		return configError("bucket name is empty or invalid length")
	}
	if net.ParseIP(bucket) != nil {
		return configError("bucket name must not be an IP address")
	}
	if strings.Contains(bucket, "..") || strings.Contains(bucket, ".-") || strings.Contains(bucket, "-.") {
		return configError("bucket name is invalid")
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(bucket)-1 {
			if !alnum {
				return configError("bucket name must start and end with a lowercase letter or digit")
			}
		}
		if alnum || c == '.' || c == '-' {
			continue
		}
		return configError("bucket name contains an invalid character")
	}
	if !pathStyle {
		if endpoint.isIP {
			return configError("virtual-host style requires a DNS endpoint, not an IP literal")
		}
		if strings.Contains(bucket, ".") {
			return configError("bucket name with a dot is not suitable for virtual-host style")
		}
	}
	return nil
}

func validateObjectKey(op, key string) error {
	return validateKeyLike(op, "key", key, false)
}

func validateListPrefix(op, prefix string) error {
	return validateKeyLike(op, "prefix", prefix, true)
}

func validateKeyLike(op, field, value string, allowTrailingSlash bool) error {
	if len(value) == 0 || len(value) > MaxKeyBytes {
		return inputError(op, field+" is empty or too long")
	}
	if !utf8.ValidString(value) {
		return inputError(op, field+" is not valid UTF-8")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return inputError(op, field+" contains a control character")
		}
	}
	if strings.ContainsRune(value, '\\') {
		return inputError(op, field+" contains a backslash")
	}
	if strings.HasPrefix(value, "/") {
		return inputError(op, field+" must not start with a slash")
	}
	if strings.Contains(value, "//") {
		return inputError(op, field+" contains an empty path segment")
	}
	segments := strings.Split(value, "/")
	for i, seg := range segments {
		if seg == "" {
			if allowTrailingSlash && i == len(segments)-1 {
				continue
			}
			return inputError(op, field+" contains an empty path segment")
		}
		if seg == "." || seg == ".." {
			return inputError(op, field+" contains a traversal segment")
		}
	}
	return nil
}

func validateConfiguredPrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if strings.HasSuffix(prefix, "/") {
		return configError("prefix must not have a leading or trailing slash")
	}
	if err := validateKeyLike("config", "prefix", prefix, false); err != nil {
		return configError("prefix is invalid")
	}
	return nil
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
	// List prefixes and common prefixes must stay within the configured
	// prefix on a path-segment boundary. The exact configured prefix without
	// a trailing slash is rejected because S3's raw string prefix matching
	// would also match sibling prefixes such as "acme2".
	return strings.HasPrefix(prefix, configured+"/")
}

func validatePrefixArgument(op, prefix string, configured string) error {
	if prefix == "" {
		if configured != "" {
			return inputError(op, "prefix is outside the configured prefix")
		}
		return nil
	}
	if err := validateListPrefix(op, prefix); err != nil {
		return err
	}
	if !prefixInScope(prefix, configured) {
		return inputError(op, "prefix is outside the configured prefix")
	}
	return nil
}

func validateKeyArgument(op, key, configured string) error {
	if err := validateObjectKey(op, key); err != nil {
		return err
	}
	if !keyInPrefix(key, configured) {
		return inputError(op, "key is outside the configured prefix")
	}
	return nil
}

func validateDelimiter(op, delimiter string) error {
	if delimiter == "" {
		return nil
	}
	if len(delimiter) > 16 || !utf8.ValidString(delimiter) {
		return inputError(op, "delimiter is invalid")
	}
	for _, r := range delimiter {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || r == '\\' {
			return inputError(op, "delimiter contains an invalid character")
		}
	}
	return nil
}

func validateOpaqueToken(op, field, value string, max int) error {
	if len(value) == 0 || len(value) > max {
		return inputError(op, field+" is empty or too long")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e {
			return inputError(op, field+" contains invalid characters")
		}
	}
	return nil
}

func validateUploadID(op, uploadID string) error {
	return validateOpaqueToken(op, "upload id", uploadID, 1024)
}

func validateETag(op, etag string) error {
	if etag == "" || len(etag) > 256 {
		return inputError(op, "etag is empty or too long")
	}
	for i := 0; i < len(etag); i++ {
		c := etag[i]
		if c < 0x21 || c > 0x7e {
			return inputError(op, "etag contains invalid characters")
		}
	}
	return nil
}

func validateIfNoneMatch(value string) error {
	if value == "" || value == "*" {
		return nil
	}
	return inputError("PutObject", "If-None-Match only supports *")
}

func validateContentType(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > 256 {
		return inputError("request", "content type is too long")
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c > 0x7e || c == 0x7f {
			return inputError("request", "content type contains invalid characters")
		}
	}
	return nil
}

func validateMetadata(metadata map[string]string) error {
	if len(metadata) == 0 {
		return nil
	}
	total := 0
	seen := make(map[string]bool, len(metadata))
	for key, value := range metadata {
		if key == "" || len(key) > 128 {
			return inputError("request", "metadata key is empty or too long")
		}
		for i := 0; i < len(key); i++ {
			c := key[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return inputError("request", "metadata key contains invalid characters")
		}
		lower := strings.ToLower(key)
		if seen[lower] {
			return inputError("request", "metadata contains duplicate keys")
		}
		seen[lower] = true
		if len(value) > 1024 {
			return inputError("request", "metadata value is too long")
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c < 0x20 || c > 0x7e || c == 0x7f {
				return inputError("request", "metadata value contains invalid characters")
			}
		}
		total += len(key) + len(value)
	}
	if total > MaxMetadataBytes {
		return inputError("request", "metadata is too large")
	}
	return nil
}
