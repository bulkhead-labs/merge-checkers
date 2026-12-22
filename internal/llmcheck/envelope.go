package llmcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

// Untrusted base file and PR payload shapes shared by eval and model checks.
type BaseFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// PRText is the untrusted PR title and body.
type PRText struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// UntrustedPayload is the canonical JSON document placed inside the delimiter
// block. Field order is fixed by JCS and matches the #71 eval contract.
type UntrustedPayload struct {
	BaseFiles []BaseFile `json:"base_files"`
	Diff      string     `json:"diff"`
	PR        PRText     `json:"pr"`
}

// BuildUntrustedPayload renders the PR text, diff and base files as one JCS
// document. It is data only and never instructions.
func BuildUntrustedPayload(baseFiles []BaseFile, diff, title, body string) (string, error) {
	if baseFiles == nil {
		baseFiles = []BaseFile{}
	}
	raw, err := jcs.Marshal(UntrustedPayload{
		BaseFiles: baseFiles,
		Diff:      diff,
		PR:        PRText{Title: title, Body: body},
	})
	if err != nil {
		return "", fmt.Errorf("marshal untrusted payload: %w", err)
	}
	return string(raw), nil
}

// RepairInstruction is the fixed schema-error instruction appended to the
// system instructions for the single repair retry.
const RepairInstruction = "Your previous response was not valid verdict-v1 JSON. Reply with only strict verdict-v1 JSON and no other text."

// RepairPrompt appends the fixed repair instruction after the rendered prompt
// (used by eval's single-prompt shape).
func RepairPrompt(rendered string) string {
	return rendered + "\n" + RepairInstruction + "\n"
}

// WithRepair returns instructions with the fixed repair instruction appended.
func WithRepair(instructions string) string {
	return instructions + "\n\n" + RepairInstruction
}

// delimiterTag derives a deterministic 16-byte (32 hex char) delimiter tag
// for fake/fixture modes and ensures it does not appear in payload.
func delimiterTag(requestKey, payload string) string {
	for counter := 0; ; counter++ {
		seed := "merge-checkers/eval/v1/delimiter\x00" + requestKey
		if counter > 0 {
			seed += "\x00" + strconv.Itoa(counter)
		}
		sum := sha256.Sum256([]byte(seed))
		tag := hex.EncodeToString(sum[:16])
		if !strings.Contains(payload, tag) {
			return tag
		}
	}
}

func validHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// RenderUntrustedBlock renders payload between distinct tag-bound delimiter
// lines, ending with a newline.
func RenderUntrustedBlock(payload, tag string) (string, error) {
	if strings.ContainsRune(payload, 0) {
		return "", fmt.Errorf("untrusted payload contains NUL")
	}
	if !validHexLen(tag, 32) {
		return "", fmt.Errorf("delimiter tag is malformed")
	}
	if strings.Contains(payload, tag) {
		return "", fmt.Errorf("delimiter tag collides with untrusted payload")
	}
	begin := "-----BEGIN UNTRUSTED DATA TAG=" + tag + "-----"
	end := "-----END UNTRUSTED DATA TAG=" + tag + "-----"
	var b strings.Builder
	b.Grow(len(payload) + len(begin) + len(end) + 4)
	b.WriteString(begin)
	b.WriteByte('\n')
	b.WriteString(payload)
	b.WriteByte('\n')
	b.WriteString(end)
	b.WriteByte('\n')
	return b.String(), nil
}

// RenderPromptWithTag renders the #71 single-prompt layout: instructions
// verbatim, then the tag-bound untrusted block.
func RenderPromptWithTag(prompt []byte, payload, tag string) (string, error) {
	if len(prompt) == 0 {
		return "", fmt.Errorf("prompt is empty")
	}
	block, err := RenderUntrustedBlock(payload, tag)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.Grow(len(prompt) + len(block) + 2)
	b.Write(prompt)
	b.WriteString("\n\n")
	b.WriteString(block)
	return b.String(), nil
}

// RandomDelimiterTag draws a fresh 16-byte (32 lowercase hex char) tag from r
// and retries with new random bytes until it does not appear in payload.
func RandomDelimiterTag(payload string, r io.Reader) (string, error) {
	if r == nil {
		return "", fmt.Errorf("random source is nil")
	}
	for {
		var raw [16]byte
		if _, err := io.ReadFull(r, raw[:]); err != nil {
			return "", fmt.Errorf("delimiter tag randomness failed")
		}
		tag := hex.EncodeToString(raw[:])
		if !strings.Contains(payload, tag) {
			return tag, nil
		}
	}
}

// RenderUntrustedBlockWithFreshTag renders the untrusted block with a fresh
// random tag from r.
func RenderUntrustedBlockWithFreshTag(payload string, r io.Reader) (string, string, error) {
	if strings.ContainsRune(payload, 0) {
		return "", "", fmt.Errorf("untrusted payload contains NUL")
	}
	tag, err := RandomDelimiterTag(payload, r)
	if err != nil {
		return "", "", err
	}
	block, err := RenderUntrustedBlock(payload, tag)
	if err != nil {
		return "", "", err
	}
	return block, tag, nil
}

// RenderPrompt places prompt bytes verbatim as instructions followed by the
// canonical untrusted block with a deterministic tag (fake/fixture modes).
func RenderPrompt(prompt []byte, payload, requestKey string) (string, string, error) {
	if len(prompt) == 0 {
		return "", "", fmt.Errorf("prompt is empty")
	}
	if requestKey == "" {
		return "", "", fmt.Errorf("request key is empty")
	}
	if strings.ContainsRune(payload, 0) {
		return "", "", fmt.Errorf("untrusted payload contains NUL")
	}
	tag := delimiterTag(requestKey, payload)
	rendered, err := RenderPromptWithTag(prompt, payload, tag)
	if err != nil {
		return "", "", err
	}
	return rendered, tag, nil
}

// RenderPromptRandom renders the real-model single-prompt envelope with a
// fresh random 16-byte delimiter tag, regenerating on collision.
func RenderPromptRandom(prompt []byte, payload string, r io.Reader) (string, string, error) {
	if len(prompt) == 0 {
		return "", "", fmt.Errorf("prompt is empty")
	}
	if strings.ContainsRune(payload, 0) {
		return "", "", fmt.Errorf("untrusted payload contains NUL")
	}
	tag, err := RandomDelimiterTag(payload, r)
	if err != nil {
		return "", "", err
	}
	rendered, err := RenderPromptWithTag(prompt, payload, tag)
	if err != nil {
		return "", "", err
	}
	return rendered, tag, nil
}
