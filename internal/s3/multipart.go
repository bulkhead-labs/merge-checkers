package s3

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CompletedPart identifies one uploaded multipart part and its ETag.
type CompletedPart struct {
	PartNumber int
	ETag       string
}

// ListPartsInput selects one bounded ListParts page.
type ListPartsInput struct {
	PartNumberMarker int
	MaxParts         int
}

// PartInfo is one part returned by ListParts.
type PartInfo struct {
	PartNumber   int
	ETag         string
	Size         int64
	LastModified time.Time
}

// ListPartsResult is one bounded ListParts page.
type ListPartsResult struct {
	Parts                []PartInfo
	IsTruncated          bool
	NextPartNumberMarker int
}

// MultipartUpload is one in-progress multipart upload.
type MultipartUpload struct {
	Key       string
	UploadID  string
	Initiated time.Time
}

// ListMultipartUploadsResult is one bounded ListMultipartUploads page.
type ListMultipartUploadsResult struct {
	Uploads            []MultipartUpload
	IsTruncated        bool
	NextKeyMarker      string
	NextUploadIDMarker string
}

func (c *Client) CreateMultipartUpload(ctx context.Context, key string, opts PutOptions) (string, error) {
	const op = "CreateMultipartUpload"
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return "", err
	}
	if err := validateIfNoneMatch(opts.IfNoneMatch); err != nil {
		return "", &Error{Op: op, Kind: KindInput, Message: "If-None-Match only supports *"}
	}
	if err := validateContentType(opts.ContentType); err != nil {
		return "", &Error{Op: op, Kind: KindInput, Message: "content type is invalid"}
	}
	if err := validateMetadata(opts.Metadata); err != nil {
		return "", &Error{Op: op, Kind: KindInput, Message: "metadata is invalid"}
	}
	req, err := c.newRequest(ctx, op, http.MethodPost, key, false,
		[]queryPair{{key: "uploads", value: ""}},
		requestHeaders(opts.ContentType, opts.IfNoneMatch, opts.Metadata),
		nil, 0, emptyPayloadHash())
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
	var doc initiateMultipartUploadResultXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return "", protocolError(op, "malformed CreateMultipartUpload response")
	}
	if err := validateUploadID(op, doc.UploadID); err != nil {
		return "", protocolError(op, "invalid upload id in response")
	}
	return doc.UploadID, nil
}

func (c *Client) UploadPart(ctx context.Context, key, uploadID string, partNumber int, p Payload) (CompletedPart, error) {
	const op = "UploadPart"
	var result CompletedPart
	vb := newVerifyingBody(op, p)
	defer func() { _ = vb.Close() }()
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return result, err
	}
	if err := validateUploadID(op, uploadID); err != nil {
		return result, err
	}
	if partNumber < 1 || partNumber > MaxParts {
		return result, inputError(op, "part number must be between 1 and 10000")
	}
	if err := validatePayload(op, p); err != nil {
		return result, err
	}
	var body io.Reader
	if p.Size > 0 {
		body = vb
	}
	query := []queryPair{
		{key: "partNumber", value: strconv.Itoa(partNumber)},
		{key: "uploadId", value: uploadID},
	}
	req, err := c.newRequest(ctx, op, http.MethodPut, key, false, query, nil, body, p.Size, p.SHA256)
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
	if _, err := c.readControlBody(op, resp, cancel); err != nil {
		return result, err
	}
	etag := cleanHeaderValue(resp.Header.Get("ETag"), 256)
	if etag == "" {
		return result, protocolError(op, "response missing ETag")
	}
	result = CompletedPart{PartNumber: partNumber, ETag: etag}
	return result, nil
}

func (c *Client) CompleteMultipartUpload(ctx context.Context, key, uploadID string, parts []CompletedPart) (ObjectResult, error) {
	const op = "CompleteMultipartUpload"
	var result ObjectResult
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return result, err
	}
	if err := validateUploadID(op, uploadID); err != nil {
		return result, err
	}
	if len(parts) == 0 || len(parts) > MaxParts {
		return result, inputError(op, "parts list is empty or too long")
	}
	xmlParts := make([]completePartXML, len(parts))
	prev := 0
	for i, part := range parts {
		if part.PartNumber < 1 || part.PartNumber > MaxParts {
			return result, inputError(op, "part number is out of range")
		}
		if part.PartNumber <= prev {
			return result, inputError(op, "part numbers must be strictly increasing")
		}
		prev = part.PartNumber
		if err := validateETag(op, part.ETag); err != nil {
			return result, err
		}
		xmlParts[i] = completePartXML{PartNumber: part.PartNumber, ETag: part.ETag}
	}
	payloadBytes, err := xml.Marshal(completeMultipartUploadXML{Parts: xmlParts})
	if err != nil {
		return result, inputError(op, "could not encode completion request")
	}
	sum := sha256.Sum256(payloadBytes)
	bodyReader := bytes.NewReader(payloadBytes)
	query := []queryPair{{key: "uploadId", value: uploadID}}
	req, err := c.newRequest(ctx, op, http.MethodPost, key, false, query,
		map[string]string{"Content-Type": "application/xml"}, bodyReader, int64(len(payloadBytes)), sum)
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
	root, err := xmlRootName(body)
	if err != nil {
		return result, protocolError(op, "malformed CompleteMultipartUpload response")
	}
	if root == "Error" {
		now := time.Now()
		if c.now != nil {
			now = c.now()
		}
		return result, errorFromResponse(op, resp.StatusCode, resp.Header, body, now)
	}
	if root != "CompleteMultipartUploadResult" {
		return result, protocolError(op, "unexpected CompleteMultipartUpload response")
	}
	var doc completeMultipartUploadResultXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return result, protocolError(op, "malformed CompleteMultipartUpload response")
	}
	result.ETag = cleanHeaderValue(doc.ETag, 512)
	result.VersionID = cleanHeaderValue(doc.VersionID, 1024)
	return result, nil
}

func (c *Client) AbortMultipartUpload(ctx context.Context, key, uploadID string) error {
	const op = "AbortMultipartUpload"
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return err
	}
	if err := validateUploadID(op, uploadID); err != nil {
		return err
	}
	req, err := c.newRequest(ctx, op, http.MethodDelete, key, false,
		[]queryPair{{key: "uploadId", value: uploadID}}, nil, nil, 0, emptyPayloadHash())
	if err != nil {
		return err
	}
	resp, cancel, err := c.do(op, req)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return c.readErrorBody(op, resp, cancel)
	}
	_, err = c.readControlBody(op, resp, cancel)
	return err
}

func (c *Client) ListParts(ctx context.Context, key, uploadID string, in ListPartsInput) (ListPartsResult, error) {
	const op = "ListParts"
	var result ListPartsResult
	if err := validateKeyArgument(op, key, c.prefix); err != nil {
		return result, err
	}
	if err := validateUploadID(op, uploadID); err != nil {
		return result, err
	}
	if in.PartNumberMarker < 0 || in.PartNumberMarker > MaxParts {
		return result, inputError(op, "part number marker is out of range")
	}
	if in.MaxParts < 0 || in.MaxParts > MaxListKeys {
		return result, inputError(op, "max parts must be between 1 and 1000")
	}
	query := []queryPair{{key: "uploadId", value: uploadID}}
	if in.PartNumberMarker > 0 {
		query = append(query, queryPair{key: "part-number-marker", value: strconv.Itoa(in.PartNumberMarker)})
	}
	if in.MaxParts > 0 {
		query = append(query, queryPair{key: "max-parts", value: strconv.Itoa(in.MaxParts)})
	}
	req, err := c.newRequest(ctx, op, http.MethodGet, key, false, query, nil, nil, 0, emptyPayloadHash())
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
	var doc listPartsResultXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return result, protocolError(op, "malformed ListParts response")
	}
	if len(doc.Parts) > MaxListKeys {
		return result, protocolError(op, "ListParts response exceeds page bound")
	}
	result.IsTruncated = doc.IsTruncated
	if doc.NextPartNumberMarker < 0 || doc.NextPartNumberMarker > MaxParts {
		return result, protocolError(op, "invalid next part number marker")
	}
	result.NextPartNumberMarker = doc.NextPartNumberMarker
	prev := 0
	for _, part := range doc.Parts {
		if part.PartNumber < 1 || part.PartNumber > MaxParts || part.PartNumber <= prev {
			return result, protocolError(op, "invalid part in ListParts response")
		}
		prev = part.PartNumber
		if part.Size < 0 {
			return result, protocolError(op, "invalid part size in ListParts response")
		}
		etag := cleanHeaderValue(part.ETag, 256)
		if etag == "" {
			return result, protocolError(op, "invalid part ETag in ListParts response")
		}
		modified, err := parseListTime(part.LastModified)
		if err != nil {
			return result, protocolError(op, "invalid part timestamp in ListParts response")
		}
		result.Parts = append(result.Parts, PartInfo{
			PartNumber:   part.PartNumber,
			ETag:         etag,
			Size:         part.Size,
			LastModified: modified,
		})
	}
	if doc.IsTruncated && (result.NextPartNumberMarker == 0 || result.NextPartNumberMarker == in.PartNumberMarker) {
		return result, protocolError(op, "invalid next part number marker")
	}
	return result, nil
}

func (c *Client) ListMultipartUploads(ctx context.Context, prefix string) (ListMultipartUploadsResult, error) {
	const op = "ListMultipartUploads"
	var result ListMultipartUploadsResult
	if err := validatePrefixArgument(op, prefix, c.prefix); err != nil {
		return result, err
	}
	query := []queryPair{{key: "uploads", value: ""}}
	if prefix != "" {
		query = append(query, queryPair{key: "prefix", value: prefix})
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
	var doc listMultipartUploadsResultXML
	if err := parseXMLBounded(body, &doc); err != nil {
		return result, protocolError(op, "malformed ListMultipartUploads response")
	}
	if len(doc.Uploads) > MaxListKeys {
		return result, protocolError(op, "ListMultipartUploads response exceeds page bound")
	}
	result.IsTruncated = doc.IsTruncated
	result.NextKeyMarker = strings.TrimSpace(doc.NextKeyMarker)
	result.NextUploadIDMarker = strings.TrimSpace(doc.NextUploadIDMarker)
	if len(result.NextKeyMarker) > MaxKeyBytes || len(result.NextUploadIDMarker) > 1024 {
		return result, protocolError(op, "invalid next marker in response")
	}
	for _, upload := range doc.Uploads {
		if err := validateObjectKey(op, upload.Key); err != nil {
			return result, protocolError(op, "invalid upload key in response")
		}
		if !keyInPrefix(upload.Key, c.prefix) {
			return result, protocolError(op, "upload key is outside configured prefix")
		}
		if err := validateUploadID(op, upload.UploadID); err != nil {
			return result, protocolError(op, "invalid upload id in response")
		}
		initiated, err := parseListTime(upload.Initiated)
		if err != nil {
			return result, protocolError(op, "invalid upload timestamp in response")
		}
		result.Uploads = append(result.Uploads, MultipartUpload{
			Key:       upload.Key,
			UploadID:  upload.UploadID,
			Initiated: initiated,
		})
	}
	return result, nil
}

func xmlRootName(body []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			return t.Name.Local, nil
		case xml.CharData:
			if strings.TrimSpace(string(t)) != "" {
				return "", errXMLSyntax
			}
		}
	}
}
