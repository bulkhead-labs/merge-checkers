package ghfake

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type mediaKind string

const (
	mediaJSON  mediaKind = "json"
	mediaRaw   mediaKind = "raw"
	mediaDiff  mediaKind = "diff"
	mediaPatch mediaKind = "patch"
)

func mediaKindFor(mt string) (mediaKind, bool) {
	mt = strings.ToLower(strings.TrimSpace(strings.SplitN(mt, ";", 2)[0]))
	switch mt {
	case "", "*/*", "application/json", "application/vnd.github+json", "application/vnd.github.v3+json":
		return mediaJSON, true
	}
	if strings.HasPrefix(mt, "application/vnd.github.") && strings.HasSuffix(mt, "+json") {
		return mediaJSON, true
	}
	switch mt {
	case "application/vnd.github.raw", "application/vnd.github.v3.raw":
		return mediaRaw, true
	case "application/vnd.github.diff", "application/vnd.github.v3.diff":
		return mediaDiff, true
	case "application/vnd.github.patch", "application/vnd.github.v3.patch":
		return mediaPatch, true
	}
	return "", false
}

// negotiateMedia picks the response representation from Accept. allowed is
// the route's supported set; JSON is always implicitly allowed when present in
// allowed. A request asking for something outside the route's set is 415.
func negotiateMedia(r *http.Request, allowed []mediaKind) (mediaKind, *apiError) {
	if len(allowed) == 0 {
		allowed = []mediaKind{mediaJSON}
	}
	allow := map[mediaKind]bool{}
	for _, k := range allowed {
		allow[k] = true
	}
	header := strings.TrimSpace(r.Header.Get("Accept"))
	if header == "" {
		if allow[mediaJSON] {
			return mediaJSON, nil
		}
		return allowed[0], nil
	}
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		params := strings.Split(part, ";")
		mt := strings.TrimSpace(params[0])
		q := 1.0
		for _, p := range params[1:] {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) == 2 && strings.EqualFold(kv[0], "q") {
				if v, err := strconv.ParseFloat(kv[1], 64); err == nil {
					q = v
				}
			}
		}
		if q <= 0 {
			continue
		}
		kind, ok := mediaKindFor(mt)
		if ok && allow[kind] {
			return kind, nil
		}
	}
	return "", refusalBadAccept()
}

func requestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func etagFor(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func etagMatches(header, etag string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		tag := strings.TrimSpace(part)
		tag = strings.TrimPrefix(tag, "W/")
		if tag == "*" || tag == etag {
			return true
		}
	}
	return false
}

func formatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
}

func formatTimePtr(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	s := formatTime(*t)
	return &s
}

type pageParams struct {
	PerPage int
	Page    int
}

func parsePageParams(r *http.Request) (pageParams, *apiError) {
	q := r.URL.Query()
	pp := pageParams{PerPage: 30, Page: 1}
	if raw := q.Get("per_page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return pp, validationError("Validation Failed",
				apiErrorItem{Resource: "Pagination", Field: "per_page", Code: "invalid"})
		}
		if n > 100 {
			n = 100
		}
		pp.PerPage = n
	}
	if raw := q.Get("page"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return pp, validationError("Validation Failed",
				apiErrorItem{Resource: "Pagination", Field: "page", Code: "invalid"})
		}
		pp.Page = n
	}
	return pp, nil
}

func pageBounds(total int, pp pageParams) (start, end int) {
	start = (pp.Page - 1) * pp.PerPage
	if start > total {
		start = total
	}
	end = start + pp.PerPage
	if end > total {
		end = total
	}
	return start, end
}

func setLinkHeader(w http.ResponseWriter, r *http.Request, total int, pp pageParams) {
	lastPage := (total + pp.PerPage - 1) / pp.PerPage
	if lastPage < 1 {
		lastPage = 1
	}
	link := func(p int, rel string) string {
		u := &url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path}
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(p))
		q.Set("per_page", strconv.Itoa(pp.PerPage))
		u.RawQuery = q.Encode()
		return fmt.Sprintf("<%s>; rel=\"%s\"", u.String(), rel)
	}
	var parts []string
	if pp.Page < lastPage {
		parts = append(parts, link(pp.Page+1, "next"), link(lastPage, "last"))
	}
	if pp.Page > 1 {
		parts = append(parts, link(pp.Page-1, "prev"), link(1, "first"))
	}
	if len(parts) > 0 {
		w.Header().Set("Link", strings.Join(parts, ", "))
	}
}

func nodeID(kind string, id int64) string {
	return fmt.Sprintf("%s_%d", kind, id)
}

func schemaErr(format string, args ...any) *apiError {
	return validationError(fmt.Sprintf(format, args...))
}
