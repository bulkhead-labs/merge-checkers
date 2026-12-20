package store

import (
	"errors"
	"net/url"
	"strings"
)

// forbiddenDSNKeys are connection string parameters that could supply a
// password or load settings (including a password) from a file.
var forbiddenDSNKeys = map[string]bool{
	"password":    true,
	"passfile":    true,
	"service":     true,
	"servicefile": true,
}

// DSNForbiddenKey reports whether a libpq conninfo or URL contains a password
// or password-source keyword. It inspects the raw string so no environment or
// pgpass defaults can hide a password supplied in a flag or env var.
func DSNForbiddenKey(dsn string) (string, bool, error) {
	trimmed := strings.TrimSpace(dsn)
	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", false, err
		}
		if u.User != nil {
			if _, has := u.User.Password(); has {
				return "password", true, nil
			}
		}
		for key := range u.Query() {
			lower := strings.ToLower(key)
			if forbiddenDSNKeys[lower] {
				return lower, true, nil
			}
		}
		return "", false, nil
	}
	return conninfoForbiddenKey(trimmed)
}

func conninfoForbiddenKey(s string) (string, bool, error) {
	i := 0
	for i < len(s) {
		for i < len(s) && isDSNSpace(s[i]) {
			i++
		}
		if i >= len(s) {
			break
		}
		keyStart := i
		for i < len(s) && !isDSNSpace(s[i]) && s[i] != '=' {
			i++
		}
		key := s[keyStart:i]
		if key == "" {
			return "", false, errors.New("empty conninfo key")
		}
		for i < len(s) && isDSNSpace(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '=' {
			return "", false, errors.New("missing = in conninfo")
		}
		i++
		for i < len(s) && isDSNSpace(s[i]) {
			i++
		}
		if _, err := readDSNConninfoValue(s, &i); err != nil {
			return "", false, err
		}
		lower := strings.ToLower(key)
		if forbiddenDSNKeys[lower] {
			return lower, true, nil
		}
	}
	return "", false, nil
}

func readDSNConninfoValue(s string, i *int) (string, error) {
	var b strings.Builder
	if *i < len(s) && s[*i] == '\'' {
		*i++
		for *i < len(s) {
			c := s[*i]
			if c == '\\' {
				*i++
				if *i >= len(s) {
					return "", errors.New("unterminated escape")
				}
				b.WriteByte(s[*i])
				*i++
				continue
			}
			if c == '\'' {
				*i++
				return b.String(), nil
			}
			b.WriteByte(c)
			*i++
		}
		return "", errors.New("unterminated quote")
	}
	for *i < len(s) && !isDSNSpace(s[*i]) {
		if s[*i] == '\\' {
			*i++
			if *i >= len(s) {
				return "", errors.New("unterminated escape")
			}
		}
		b.WriteByte(s[*i])
		*i++
	}
	return b.String(), nil
}

func isDSNSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
