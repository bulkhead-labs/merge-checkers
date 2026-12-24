package sopsage

import (
	"bufio"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
)

// PluginUI holds the interactive callbacks an age plugin can invoke. The
// production caller wires these to the controlling terminal; nil callbacks
// fail closed.
type PluginUI struct {
	DisplayMessage func(name, message string) error
	RequestValue   func(name, prompt string, secret bool) ([]byte, error)
	Confirm        func(name, prompt, yes, no string) (bool, error)
	WaitTimer      func(name string)
}

const (
	// defaultPluginIOTimeout bounds each plugin protocol read/write. It is
	// deliberately generous so an interactive hardware touch wait (YubiKey,
	// slow TPM) after a plugin prompt/confirm stanza can finish; a hung plugin
	// still fails closed once the bound expires. The read deadline is refreshed
	// before every stanza read, so the plugin gets the full timeout to complete
	// a touch before sending file-key/recipient-stanza. Callers can override it
	// through Options.PluginIOTimeout.
	defaultPluginIOTimeout = 120 * time.Second
	maxPluginLineBytes     = 8 << 10
	maxPluginStanzaBody    = 64 << 10
	maxPluginStanzas       = 1024
	pluginExecFDPath       = "/proc/self/fd/3"
)

// pluginEuid is a test seam for the plugin executable owner check; production
// always checks the process effective uid.
var pluginEuid = os.Geteuid

// pluginAfterOpen is a test seam called after the plugin executable is opened
// and checked, before it is started by fd; production leaves it nil.
var pluginAfterOpen func(path string)

type pluginIdentity struct {
	name     string
	encoding string
	paths    map[string]string
	ui       *PluginUI
	timeout  time.Duration
}

var _ age.Identity = (*pluginIdentity)(nil)

type pluginRecipient struct {
	name     string
	encoding string
	paths    map[string]string
	ui       *PluginUI
	timeout  time.Duration
}

var _ age.Recipient = (*pluginRecipient)(nil)
var _ age.RecipientWithLabels = (*pluginRecipient)(nil)

var errPluginProtocol = errors.New("secrets: age plugin protocol error")

func clonePluginPaths(paths map[string]string) map[string]string {
	if len(paths) == 0 {
		return nil
	}
	out := make(map[string]string, len(paths))
	for k, v := range paths {
		out[k] = v
	}
	return out
}

func validPluginKind(name string) bool {
	return name == "tpm" || name == "yubikey"
}

func pluginOwnerAllowed(uid, euid int) bool {
	return uid == 0 || uid == euid
}

func checkPluginExecutable(name string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 {
		return fmt.Errorf("secrets: age plugin %q executable is unavailable: %w", name, secrets.ErrIdentity)
	}
	if info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("secrets: age plugin %q executable permissions are refused: %w", name, secrets.ErrIdentity)
	}
	if info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return fmt.Errorf("secrets: age plugin %q executable permissions are refused: %w", name, secrets.ErrIdentity)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !pluginOwnerAllowed(int(st.Uid), pluginEuid()) {
		return fmt.Errorf("secrets: age plugin %q executable owner is refused: %w", name, secrets.ErrIdentity)
	}
	return nil
}

// openPluginFile validates the pinned allowlisted plugin executable, enforces
// its file type/mode/owner rules, opens it and re-checks that the open file is
// still the checked file. The caller starts the returned file directly (by fd)
// so a path replacement after the check cannot change which executable runs.
func openPluginFile(name string, paths map[string]string) (*os.File, string, error) {
	if !validPluginKind(name) {
		return nil, "", fmt.Errorf("secrets: age plugin %q is not supported: %w", name, secrets.ErrIdentity)
	}
	path, ok := paths[name]
	if !ok || path == "" {
		return nil, "", fmt.Errorf("secrets: age plugin %q is not allowlisted: %w", name, secrets.ErrIdentity)
	}
	if !filepath.IsAbs(path) || filepath.Base(path) != "age-plugin-"+name {
		return nil, "", fmt.Errorf("secrets: age plugin %q path is not pinned: %w", name, secrets.ErrIdentity)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "", fmt.Errorf("secrets: age plugin %q executable is unavailable: %w", name, secrets.ErrIdentity)
	}
	if err := checkPluginExecutable(name, info); err != nil {
		return nil, "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("secrets: age plugin %q executable is unavailable: %w", name, secrets.ErrIdentity)
	}
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", fmt.Errorf("secrets: age plugin %q executable changed: %w", name, secrets.ErrIdentity)
	}
	if err := checkPluginExecutable(name, finfo); err != nil {
		_ = f.Close()
		return nil, "", err
	}
	return f, path, nil
}

func pluginExecutable(name string, paths map[string]string) (string, error) {
	f, path, err := openPluginFile(name, paths)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return path, nil
}

func effectivePluginIOTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return defaultPluginIOTimeout
	}
	return timeout
}

type pluginDeadlineWriter struct {
	w       io.Writer
	set     func(time.Time) error
	timeout time.Duration
}

func (w pluginDeadlineWriter) Write(p []byte) (int, error) {
	if w.set != nil {
		if err := w.set(time.Now().Add(w.timeout)); err != nil {
			return 0, errPluginProtocol
		}
	}
	return w.w.Write(p)
}

type pluginConn struct {
	cmd          *exec.Cmd
	reader       *bufio.Reader
	writer       io.Writer
	stdin        io.WriteCloser
	stdout       io.ReadCloser
	once         sync.Once
	timeout      time.Duration
	readDeadline func(time.Time) error
}

func (c *pluginConn) readStanza() (*pluginStanza, error) {
	if c.readDeadline == nil {
		return nil, errPluginProtocol
	}
	if err := c.readDeadline(time.Now().Add(c.timeout)); err != nil {
		return nil, errPluginProtocol
	}
	return readPluginStanza(c.reader)
}

func openPluginConnection(name, protocol string, paths map[string]string, timeout time.Duration) (*pluginConn, error) {
	f, path, err := openPluginFile(name, paths)
	if err != nil {
		return nil, err
	}
	if pluginAfterOpen != nil {
		pluginAfterOpen(path)
	}
	// Execute the already-open and checked file by descriptor through
	// /proc/self/fd/3 so replacing the path after the check cannot swap the
	// executable. Fail closed when exec-by-fd is unavailable.
	cmd := exec.Command(pluginExecFDPath, "--age-plugin="+protocol)
	cmd.Args[0] = path
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{f}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = f.Close()
		return nil, errPluginProtocol
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = stdout.Close()
		_ = f.Close()
		return nil, errPluginProtocol
	}
	readDeadline, ok := stdout.(interface{ SetReadDeadline(time.Time) error })
	if !ok {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = f.Close()
		return nil, fmt.Errorf("secrets: age plugin %q protocol deadline unavailable: %w", name, secrets.ErrIdentity)
	}
	writeDeadline, ok := stdin.(interface{ SetWriteDeadline(time.Time) error })
	if !ok {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = f.Close()
		return nil, fmt.Errorf("secrets: age plugin %q protocol deadline unavailable: %w", name, secrets.ErrIdentity)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = f.Close()
		return nil, fmt.Errorf("secrets: start age plugin %q: %w", name, secrets.ErrIdentity)
	}
	_ = f.Close()
	ioTimeout := effectivePluginIOTimeout(timeout)
	return &pluginConn{
		cmd:          cmd,
		reader:       bufio.NewReader(stdout),
		writer:       pluginDeadlineWriter{w: stdin, set: writeDeadline.SetWriteDeadline, timeout: ioTimeout},
		stdin:        stdin,
		stdout:       stdout,
		timeout:      ioTimeout,
		readDeadline: readDeadline.SetReadDeadline,
	}, nil
}

func (c *pluginConn) close() {
	c.once.Do(func() {
		_ = c.stdin.Close()
		_ = c.stdout.Close()
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Signal(os.Interrupt)
			done := make(chan struct{})
			go func() {
				_ = c.cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = c.cmd.Process.Kill()
				<-done
			}
		}
	})
}

type pluginStanza struct {
	typ  string
	args []string
	body []byte
}

func validPluginToken(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func writePluginStanza(w io.Writer, typ string, args []string, body []byte) error {
	if !validPluginToken(typ) {
		return errPluginProtocol
	}
	var line strings.Builder
	line.WriteString("-> ")
	line.WriteString(typ)
	for _, a := range args {
		if !validPluginToken(a) {
			return errPluginProtocol
		}
		line.WriteByte(' ')
		line.WriteString(a)
	}
	line.WriteByte('\n')
	if _, err := io.WriteString(w, line.String()); err != nil {
		return errPluginProtocol
	}
	encoded := base64.RawStdEncoding.EncodeToString(body)
	for len(encoded) > 0 {
		n := 64
		if len(encoded) < n {
			n = len(encoded)
		}
		if _, err := io.WriteString(w, encoded[:n]); err != nil {
			return errPluginProtocol
		}
		encoded = encoded[n:]
		if n == 64 {
			if _, err := io.WriteString(w, "\n"); err != nil {
				return errPluginProtocol
			}
		}
	}
	if _, err := io.WriteString(w, "\n"); err != nil {
		return errPluginProtocol
	}
	return nil
}

// readPluginLine reads one newline-terminated line with a hard cap on the
// line length; a missing newline or an overlong line is a protocol error.
func readPluginLine(r *bufio.Reader, max int) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > max {
			return "", errPluginProtocol
		}
		buf = append(buf, chunk...)
		if err == nil {
			if len(buf) == 0 || buf[len(buf)-1] != '\n' {
				return "", errPluginProtocol
			}
			return string(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return "", errPluginProtocol
	}
}

func readPluginStanza(r *bufio.Reader) (*pluginStanza, error) {
	line, err := readPluginLine(r, maxPluginLineBytes)
	if err != nil {
		return nil, errPluginProtocol
	}
	line = strings.TrimSuffix(line, "\n")
	if !strings.HasPrefix(line, "-> ") {
		return nil, errPluginProtocol
	}
	fields := strings.Split(line, " ")
	if len(fields) < 2 || fields[0] != "->" {
		return nil, errPluginProtocol
	}
	for _, f := range fields[1:] {
		if !validPluginToken(f) {
			return nil, errPluginProtocol
		}
	}
	s := &pluginStanza{typ: fields[1], args: append([]string(nil), fields[2:]...)}
	for {
		bodyLine, err := readPluginLine(r, maxPluginLineBytes)
		if err != nil {
			return nil, errPluginProtocol
		}
		bodyLine = strings.TrimSuffix(bodyLine, "\n")
		if strings.ContainsAny(bodyLine, "\r\n") {
			return nil, errPluginProtocol
		}
		decoded, err := base64.RawStdEncoding.Strict().DecodeString(bodyLine)
		if err != nil || len(decoded) > 48 {
			return nil, errPluginProtocol
		}
		if len(s.body)+len(decoded) > maxPluginStanzaBody {
			return nil, errPluginProtocol
		}
		s.body = append(s.body, decoded...)
		if len(decoded) < 48 {
			return s, nil
		}
	}
}

func sanitizePluginText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return '\uFFFD'
		}
		return r
	}, s)
}

func handlePluginInteraction(name string, ui *PluginUI, s *pluginStanza, w io.Writer) (handled bool, err error) {
	switch s.typ {
	case "msg":
		if ui == nil || ui.DisplayMessage == nil {
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q message refused", name)
		}
		if err := ui.DisplayMessage(name, sanitizePluginText(string(s.body))); err != nil {
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q message refused", name)
		}
		if err := writePluginStanza(w, "ok", nil, nil); err != nil {
			return true, err
		}
		return true, nil
	case "request-secret", "request-public":
		if ui == nil || ui.RequestValue == nil {
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q prompt refused", name)
		}
		got, err := ui.RequestValue(name, sanitizePluginText(string(s.body)), s.typ == "request-secret")
		if err != nil {
			clear(got)
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q prompt refused", name)
		}
		writeErr := writePluginStanza(w, "ok", nil, got)
		clear(got)
		if writeErr != nil {
			return true, writeErr
		}
		return true, nil
	case "confirm":
		if len(s.args) < 1 || len(s.args) > 2 {
			return true, errPluginProtocol
		}
		if ui == nil || ui.Confirm == nil {
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q confirmation refused", name)
		}
		yes, err := decodePluginString(s.args[0])
		if err != nil {
			return true, errPluginProtocol
		}
		no := ""
		if len(s.args) == 2 {
			decodedNo, decodeErr := decodePluginString(s.args[1])
			if decodeErr != nil {
				return true, errPluginProtocol
			}
			no = string(decodedNo)
		}
		chose, err := ui.Confirm(name, sanitizePluginText(string(s.body)), string(yes), no)
		if err != nil {
			_ = writePluginStanza(w, "fail", nil, nil)
			return true, fmt.Errorf("secrets: age plugin %q confirmation refused", name)
		}
		result := "no"
		if chose {
			result = "yes"
		}
		if err := writePluginStanza(w, "ok", []string{result}, nil); err != nil {
			return true, err
		}
		return true, nil
	default:
		return false, nil
	}
}

func decodePluginString(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errPluginProtocol
	}
	b, err := base64.RawStdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errPluginProtocol
	}
	return b, nil
}

func (r *pluginRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	stanzas, _, err := r.WrapWithLabels(fileKey)
	return stanzas, err
}

func (r *pluginRecipient) WrapWithLabels(fileKey []byte) (stanzas []*age.Stanza, labels []string, err error) {
	if r == nil || !validPluginKind(r.name) {
		return nil, nil, errUnsupportedKey
	}
	if name, _, parseErr := plugin.ParseRecipient(r.encoding); parseErr != nil || name != r.name {
		return nil, nil, errUnsupportedKey
	}
	conn, err := openPluginConnection(r.name, "recipient-v1", r.paths, r.timeout)
	if err != nil {
		return nil, nil, err
	}
	defer conn.close()
	if err := writePluginStanza(conn.writer, "add-recipient", []string{r.encoding}, nil); err != nil {
		return nil, nil, err
	}
	if err := writePluginStanza(conn.writer, "wrap-file-key", nil, fileKey); err != nil {
		return nil, nil, err
	}
	if err := writePluginStanza(conn.writer, "extension-labels", nil, nil); err != nil {
		return nil, nil, err
	}
	if err := writePluginStanza(conn.writer, "done", nil, nil); err != nil {
		return nil, nil, err
	}
	for received := 0; ; received++ {
		if received >= maxPluginStanzas {
			return nil, nil, fmt.Errorf("secrets: age plugin %q failed: %w", r.name, secrets.ErrIdentity)
		}
		s, readErr := conn.readStanza()
		if readErr != nil {
			return nil, nil, fmt.Errorf("secrets: age plugin %q failed: %w", r.name, secrets.ErrIdentity)
		}
		switch s.typ {
		case "recipient-stanza":
			if len(s.args) < 2 {
				return nil, nil, errPluginProtocol
			}
			idx, convErr := strconv.Atoi(s.args[0])
			if convErr != nil || idx != 0 {
				return nil, nil, errPluginProtocol
			}
			stanzas = append(stanzas, &age.Stanza{Type: s.args[1], Args: append([]string(nil), s.args[2:]...), Body: s.body})
			if err := writePluginStanza(conn.writer, "ok", nil, nil); err != nil {
				return nil, nil, err
			}
		case "labels":
			if labels != nil {
				return nil, nil, errPluginProtocol
			}
			labels = append([]string(nil), s.args...)
			if err := writePluginStanza(conn.writer, "ok", nil, nil); err != nil {
				return nil, nil, err
			}
		case "error":
			_ = writePluginStanza(conn.writer, "ok", nil, nil)
			return nil, nil, fmt.Errorf("secrets: age plugin %q failed: %w", r.name, secrets.ErrIdentity)
		case "done":
			if len(stanzas) == 0 {
				return nil, nil, fmt.Errorf("secrets: age plugin %q returned no stanzas: %w", r.name, secrets.ErrIdentity)
			}
			return stanzas, labels, nil
		default:
			handled, handleErr := handlePluginInteraction(r.name, r.ui, s, conn.writer)
			if handleErr != nil {
				return nil, nil, handleErr
			}
			if !handled {
				if err := writePluginStanza(conn.writer, "unsupported", nil, nil); err != nil {
					return nil, nil, err
				}
			}
		}
	}
}

func (i *pluginIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if i == nil || !validPluginKind(i.name) {
		return nil, errUnsupportedKey
	}
	if name, _, parseErr := plugin.ParseIdentity(i.encoding); parseErr != nil || name != i.name {
		return nil, errUnsupportedKey
	}
	conn, err := openPluginConnection(i.name, "identity-v1", i.paths, i.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.close()
	if err := writePluginStanza(conn.writer, "add-identity", []string{i.encoding}, nil); err != nil {
		return nil, err
	}
	for _, st := range stanzas {
		args := []string{"0", st.Type}
		args = append(args, st.Args...)
		if err := writePluginStanza(conn.writer, "recipient-stanza", args, st.Body); err != nil {
			return nil, err
		}
	}
	if err := writePluginStanza(conn.writer, "done", nil, nil); err != nil {
		return nil, err
	}
	var fileKey []byte
	for received := 0; ; received++ {
		if received >= maxPluginStanzas {
			clear(fileKey)
			return nil, fmt.Errorf("secrets: age plugin %q failed: %w", i.name, secrets.ErrIdentity)
		}
		s, readErr := conn.readStanza()
		if readErr != nil {
			return nil, fmt.Errorf("secrets: age plugin %q failed: %w", i.name, secrets.ErrIdentity)
		}
		switch s.typ {
		case "file-key":
			if len(s.args) != 1 || fileKey != nil {
				return nil, errPluginProtocol
			}
			idx, convErr := strconv.Atoi(s.args[0])
			if convErr != nil || idx != 0 {
				return nil, errPluginProtocol
			}
			fileKey = append([]byte(nil), s.body...)
			if err := writePluginStanza(conn.writer, "ok", nil, nil); err != nil {
				clear(fileKey)
				return nil, err
			}
		case "error":
			_ = writePluginStanza(conn.writer, "ok", nil, nil)
			return nil, fmt.Errorf("secrets: age plugin %q failed: %w", i.name, secrets.ErrIdentity)
		case "done":
			if fileKey == nil {
				return nil, age.ErrIncorrectIdentity
			}
			return fileKey, nil
		default:
			handled, handleErr := handlePluginInteraction(i.name, i.ui, s, conn.writer)
			if handleErr != nil {
				clear(fileKey)
				return nil, handleErr
			}
			if !handled {
				if err := writePluginStanza(conn.writer, "unsupported", nil, nil); err != nil {
					clear(fileKey)
					return nil, err
				}
			}
		}
	}
}

func parsePluginRecipientText(text string) (string, error) {
	name, _, err := plugin.ParseRecipient(text)
	if err != nil || !validPluginKind(name) {
		return "", errUnsupportedKey
	}
	return name, nil
}

func parsePluginIdentityText(text string) (string, error) {
	name, _, err := plugin.ParseIdentity(text)
	if err != nil || !validPluginKind(name) {
		return "", errUnsupportedKey
	}
	return name, nil
}
