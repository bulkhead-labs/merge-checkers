package github

import (
	"net/url"
	"strings"
)

func queryEscape(s string) string { return url.QueryEscape(s) }

func hasNextLink(link string) bool {
	if link == "" {
		return false
	}
	for _, part := range splitLinks(link) {
		if containsRel(part, "next") {
			return true
		}
	}
	return false
}

func splitLinks(link string) []string {
	var out []string
	depth := 0
	start := 0
	for i, c := range link {
		switch c {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, link[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, link[start:])
	return out
}

func containsRel(part, rel string) bool {
	for _, seg := range splitParams(part) {
		k, v, ok := cutEqual(seg)
		if !ok {
			continue
		}
		if trimSpace(k) == "rel" && trimQuotes(trimSpace(v)) == rel {
			return true
		}
	}
	return false
}

func splitParams(s string) []string {
	var out []string
	inQuote := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case ';':
			if !inQuote {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func cutEqual(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}

func trimQuotes(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// nextLinkURL returns the URL from a Link header part with rel="next".
func nextLinkURL(link string) (string, bool) {
	for _, part := range splitLinks(link) {
		if !containsRel(part, "next") {
			continue
		}
		start := strings.Index(part, "<")
		end := strings.Index(part, ">")
		if start >= 0 && end > start {
			return strings.TrimSpace(part[start+1 : end]), true
		}
	}
	return "", false
}
