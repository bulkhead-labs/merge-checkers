package s3

import (
	"context"
	"errors"
	"net/http"
)

// VersioningStatus is a bucket versioning state; empty means not configured.
type VersioningStatus string

const (
	VersioningUnset     VersioningStatus = ""
	VersioningEnabled   VersioningStatus = "Enabled"
	VersioningSuspended VersioningStatus = "Suspended"
)

// GetBucketVersioning reads the bucket versioning status (read-only
// prerequisite check; the mirror identity is not granted this action).
func (c *Client) GetBucketVersioning(ctx context.Context) (VersioningStatus, error) {
	const op = "GetBucketVersioning"
	req, err := c.newRequest(ctx, op, http.MethodGet, "", true,
		[]queryPair{{key: "versioning", value: ""}}, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return "", err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", c.readErrorBody(op, resp, cancel)
	}
	body, err := c.readControlBody(op, resp, cancel)
	if err != nil {
		return "", err
	}
	var doc versioningConfigurationXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return "", protocolError(op, "malformed GetBucketVersioning response")
	}
	status := VersioningStatus(doc.Status)
	switch status {
	case VersioningUnset, VersioningEnabled, VersioningSuspended:
		return status, nil
	default:
		return "", protocolError(op, "invalid versioning status in response")
	}
}

// DefaultRetention is a bucket default object-lock retention rule.
type DefaultRetention struct {
	Mode  string
	Days  int
	Years int
}

// ObjectLockConfiguration is the bucket object-lock configuration.
type ObjectLockConfiguration struct {
	ObjectLockEnabled string
	DefaultRetention  *DefaultRetention
}

// GetBucketObjectLockConfiguration reads the bucket object-lock
// configuration (read-only prerequisite check).
func (c *Client) GetBucketObjectLockConfiguration(ctx context.Context) (ObjectLockConfiguration, error) {
	const op = "GetBucketObjectLockConfiguration"
	var result ObjectLockConfiguration
	req, err := c.newRequest(ctx, op, http.MethodGet, "", true,
		[]queryPair{{key: "object-lock", value: ""}}, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return result, err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return result, err
	}
	if resp.StatusCode != http.StatusOK {
		err := c.readErrorBody(op, resp, cancel)
		// Real S3 and MinIO return 404 ObjectLockConfigurationNotFoundError
		// when object lock was never enabled on the bucket. Treat that as an
		// empty object-lock configuration so callers report a missing WORM
		// prerequisite rather than an unreadable/transport failure. Missing
		// bucket and auth/protocol errors stay errors.
		var se *Error
		if errors.As(err, &se) && se.Status == http.StatusNotFound && se.Code == "ObjectLockConfigurationNotFoundError" {
			return ObjectLockConfiguration{}, nil
		}
		return result, err
	}
	body, err := c.readControlBody(op, resp, cancel)
	if err != nil {
		return result, err
	}
	var doc objectLockConfigurationXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return result, protocolError(op, "malformed GetBucketObjectLockConfiguration response")
	}
	if len(doc.ObjectLockEnabled) > 32 || !isPrintableASCII(doc.ObjectLockEnabled) {
		return result, protocolError(op, "invalid object lock enabled value in response")
	}
	result.ObjectLockEnabled = doc.ObjectLockEnabled
	if doc.Rule != nil && doc.Rule.DefaultRetention != nil {
		dr := doc.Rule.DefaultRetention
		if len(dr.Mode) > 32 || !isPrintableASCII(dr.Mode) {
			return result, protocolError(op, "invalid default retention mode in response")
		}
		if dr.Days < 0 || dr.Years < 0 || (dr.Days > 0 && dr.Years > 0) {
			return result, protocolError(op, "invalid default retention duration in response")
		}
		result.DefaultRetention = &DefaultRetention{Mode: dr.Mode, Days: dr.Days, Years: dr.Years}
	}
	return result, nil
}

func isPrintableASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x20 || c > 0x7e || c == 0x7f {
			return false
		}
	}
	return true
}
