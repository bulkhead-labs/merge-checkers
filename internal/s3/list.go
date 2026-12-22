package s3

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ListObjectsV2Input selects one bounded ListObjectsV2 page.
type ListObjectsV2Input struct {
	Prefix            string
	Delimiter         string
	ContinuationToken string
	StartAfter        string
	MaxKeys           int
}

// ListedObject is one object entry in a ListObjectsV2 result.
type ListedObject struct {
	Key          string
	Size         int64
	ETag         string
	LastModified time.Time
}

// ListObjectsV2Result is one bounded ListObjectsV2 page.
type ListObjectsV2Result struct {
	Contents              []ListedObject
	CommonPrefixes        []string
	IsTruncated           bool
	NextContinuationToken string
	KeyCount              int
}

// ListObjectsV2 lists at most one page. Callers paginate with
// NextContinuationToken; the client rejects an empty or repeated token.
func (c *Client) ListObjectsV2(ctx context.Context, in ListObjectsV2Input) (ListObjectsV2Result, error) {
	const op = "ListObjectsV2"
	var result ListObjectsV2Result
	if err := validatePrefixArgument(op, in.Prefix, c.prefix); err != nil {
		return result, err
	}
	if err := validateDelimiter(op, in.Delimiter); err != nil {
		return result, err
	}
	if in.ContinuationToken != "" {
		if err := validateOpaqueToken(op, "continuation token", in.ContinuationToken, 2048); err != nil {
			return result, err
		}
	}
	if in.StartAfter != "" {
		if err := validateKeyArgument(op, in.StartAfter, c.prefix); err != nil {
			return result, err
		}
	}
	if in.MaxKeys < 0 || in.MaxKeys > MaxListKeys {
		return result, inputError(op, "max keys must be between 1 and 1000")
	}
	query := []queryPair{{key: "list-type", value: "2"}}
	if in.Prefix != "" {
		query = append(query, queryPair{key: "prefix", value: in.Prefix})
	}
	if in.Delimiter != "" {
		query = append(query, queryPair{key: "delimiter", value: in.Delimiter})
	}
	if in.ContinuationToken != "" {
		query = append(query, queryPair{key: "continuation-token", value: in.ContinuationToken})
	}
	if in.StartAfter != "" {
		query = append(query, queryPair{key: "start-after", value: in.StartAfter})
	}
	if in.MaxKeys > 0 {
		query = append(query, queryPair{key: "max-keys", value: strconv.Itoa(in.MaxKeys)})
	}
	req, err := c.newRequest(ctx, op, http.MethodGet, "", true, query, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return result, err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return result, err
	}
	if resp.StatusCode != http.StatusOK {
		return result, c.readErrorBody(op, resp, cancel)
	}
	body, err := c.readControlBody(op, resp, cancel)
	if err != nil {
		return result, err
	}
	var doc listBucketResultXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return result, protocolError(op, "malformed ListObjectsV2 response")
	}
	if len(doc.Contents) > MaxListKeys || len(doc.CommonPrefixes) > MaxListKeys {
		return result, protocolError(op, "ListObjectsV2 response exceeds page bound")
	}
	result.IsTruncated = doc.IsTruncated
	result.KeyCount = doc.KeyCount
	if doc.NextContinuationToken != "" {
		if err := validateOpaqueToken(op, "continuation token", doc.NextContinuationToken, 2048); err != nil {
			return result, protocolError(op, "invalid continuation token in response")
		}
		result.NextContinuationToken = doc.NextContinuationToken
	}
	if doc.IsTruncated && result.NextContinuationToken == "" {
		return result, protocolError(op, "truncated response missing next continuation token")
	}
	if in.ContinuationToken != "" && result.NextContinuationToken == in.ContinuationToken {
		return result, protocolError(op, "response repeated continuation token")
	}
	seenPrefixes := make(map[string]bool, len(doc.CommonPrefixes))
	for _, cp := range doc.CommonPrefixes {
		if err := validateListPrefix(op, cp.Prefix); err != nil {
			return result, protocolError(op, "response common prefix is invalid")
		}
		if !prefixInScope(cp.Prefix, c.prefix) {
			return result, protocolError(op, "response common prefix is outside configured prefix")
		}
		if !seenPrefixes[cp.Prefix] {
			seenPrefixes[cp.Prefix] = true
			result.CommonPrefixes = append(result.CommonPrefixes, cp.Prefix)
		}
	}
	sort.Strings(result.CommonPrefixes)
	for _, item := range doc.Contents {
		if err := validateObjectKey(op, item.Key); err != nil {
			return result, protocolError(op, "response object key is invalid")
		}
		if !keyInPrefix(item.Key, c.prefix) {
			return result, protocolError(op, "response object key is outside configured prefix")
		}
		if item.Size < 0 {
			return result, protocolError(op, "response object size is invalid")
		}
		modified, err := parseListTime(item.LastModified)
		if err != nil {
			return result, protocolError(op, "response LastModified is invalid")
		}
		etag := strings.TrimSpace(item.ETag)
		if len(etag) > 512 {
			etag = ""
		}
		result.Contents = append(result.Contents, ListedObject{
			Key:          item.Key,
			Size:         item.Size,
			ETag:         etag,
			LastModified: modified,
		})
	}
	return result, nil
}
