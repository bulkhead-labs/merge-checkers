package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"filippo.io/age"
	"golang.org/x/term"

	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
)

// Pinned age plugin allowlist candidates. Plugins are never resolved through
// PATH or an environment override; only these exact absolute paths are
// passed to sopsage.
var secretsPluginCandidates = map[string][]string{
	"tpm":     {"/usr/bin/age-plugin-tpm", "/usr/local/bin/age-plugin-tpm"},
	"yubikey": {"/usr/bin/age-plugin-yubikey", "/usr/local/bin/age-plugin-yubikey"},
}

// secretsPluginEuid is a test seam for the allowlist owner check; production
// always checks the process effective uid.
var secretsPluginEuid = os.Geteuid

func pluginCandidateAllowed(info os.FileInfo, euid int) bool {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 {
		return false
	}
	if info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == 0 || int(st.Uid) == euid
}

func defaultSecretsPluginPaths() map[string]string {
	euid := secretsPluginEuid()
	out := make(map[string]string, len(secretsPluginCandidates))
	for _, name := range []string{"tpm", "yubikey"} {
		for _, path := range secretsPluginCandidates[name] {
			info, err := os.Lstat(path)
			if err != nil || !pluginCandidateAllowed(info, euid) {
				continue
			}
			out[name] = path
			break
		}
	}
	return out
}

var secretsPluginPaths = defaultSecretsPluginPaths
var secretsReadSecret = readTTYSecret
var secretsReadPublic = readTTYPublic

// initGithubTPMDevice is a test seam for the /dev/tpmrm0 check; production
// probes the real device node.
var initGithubTPMDevice = func() bool {
	info, err := os.Lstat("/dev/tpmrm0")
	return err == nil && info.Mode()&os.ModeSymlink == 0
}

func readTTYSecret(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("terminal is unavailable")
	}
	defer tty.Close()
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, errors.New("terminal prompt failed")
	}
	value, err := term.ReadPassword(int(tty.Fd()))
	_, _ = fmt.Fprintln(tty)
	if err != nil {
		clear(value)
		return nil, errors.New("terminal prompt failed")
	}
	return value, nil
}

func readTTYPublic(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("terminal is unavailable")
	}
	defer tty.Close()
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, errors.New("terminal prompt failed")
	}
	line, err := bufio.NewReader(io.LimitReader(tty, 4096)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New("terminal prompt failed")
	}
	return []byte(strings.TrimRight(line, "\r\n")), nil
}

func terminalPluginUI() *sopsage.PluginUI {
	return &sopsage.PluginUI{
		DisplayMessage: func(name, msg string) error {
			_, err := fmt.Fprintf(os.Stderr, "%s plugin: %s\n", name, msg)
			return err
		},
		RequestValue: func(_, prompt string, secret bool) ([]byte, error) {
			if secret {
				return secretsReadSecret(prompt + " ")
			}
			return secretsReadPublic(prompt + " ")
		},
		Confirm: func(_, prompt, yes, no string) (bool, error) {
			label := yes
			if no != "" {
				label = yes + "/" + no
			}
			answer, err := secretsReadPublic(prompt + " [" + label + "] ")
			if err != nil {
				return false, err
			}
			defer clear(answer)
			text := strings.ToLower(strings.TrimSpace(string(answer)))
			if text == "" {
				return strings.TrimSpace(no) == "", nil
			}
			return text == "y" || text == "yes" || text == "1" || strings.EqualFold(text, yes), nil
		},
		WaitTimer: func(name string) {
			_, _ = fmt.Fprintf(os.Stderr, "waiting on %s plugin...\n", name)
		},
	}
}

func secretsOptions() sopsage.Options {
	// PluginIOTimeout stays zero to use the generous interactive default,
	// which leaves enough time for hardware touch waits while failing closed
	// on a hung plugin.
	return sopsage.Options{PluginPaths: secretsPluginPaths(), UI: terminalPluginUI()}
}

func secretsPassphrasePrompt() func(string) ([]byte, error) {
	return func(prompt string) ([]byte, error) {
		value, err := secretsReadSecret(prompt)
		if err != nil {
			return nil, err
		}
		return value, nil
	}
}

type keyslotSpecList struct {
	specs []secrets.KeyslotSpec
	seen  map[string]bool
}

func (l *keyslotSpecList) String() string {
	parts := make([]string, 0, len(l.specs))
	for _, s := range l.specs {
		parts = append(parts, s.String())
	}
	return strings.Join(parts, ",")
}

func (l *keyslotSpecList) Set(v string) error {
	spec, err := secrets.ParseKeyslotSpec(v)
	if err != nil {
		return err
	}
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	key := spec.String()
	if l.seen[key] {
		return fmt.Errorf("duplicate keyslot spec %q", key)
	}
	l.seen[key] = true
	l.specs = append(l.specs, spec)
	return nil
}

func resolveKeyslotPath(spec secrets.KeyslotSpec, svc secrets.Service, secretsDir string) (string, error) {
	if spec.Path != "" {
		return spec.Path, nil
	}
	switch spec.Kind {
	case secrets.KeyslotPassphrase:
		return filepath.Join(secretsDir, "keys", string(svc)+"-passphrase.age"), nil
	case secrets.KeyslotTPM, secrets.KeyslotYubiKey:
		return filepath.Join(secretsDir, "keys", string(svc)+"-"+string(spec.Kind)+".identity"), nil
	default:
		return "", fmt.Errorf("secrets: keyslot kind %s requires a path: %w", spec.Kind, secrets.ErrFormat)
	}
}

func unlockKeyslot(spec secrets.KeyslotSpec, svc secrets.Service, secretsDir string, opts sopsage.Options) ([]age.Identity, error) {
	path, err := resolveKeyslotPath(spec, svc, secretsDir)
	if err != nil {
		return nil, err
	}
	return sopsage.UnlockKeyslot(spec, path, opts, secretsPassphrasePrompt())
}

func keyslotRecipient(spec secrets.KeyslotSpec, svc secrets.Service, secretsDir string, opts sopsage.Options) (string, func(), error) {
	path, err := resolveKeyslotPath(spec, svc, secretsDir)
	if err != nil {
		return "", func() {}, err
	}
	return sopsage.KeyslotRecipient(spec, path, opts, secretsPassphrasePrompt())
}

func resolveKeyslotRecipients(svc secrets.Service, specs []secrets.KeyslotSpec, secretsDir string, opts sopsage.Options) ([]string, func(), error) {
	recipients := make([]string, 0, len(specs))
	cleanups := make([]func(), 0, len(specs))
	cleanupAll := func() {
		for _, fn := range cleanups {
			fn()
		}
	}
	for _, spec := range specs {
		recipient, cleanup, err := keyslotRecipient(spec, svc, secretsDir, opts)
		if err != nil {
			cleanupAll()
			return nil, func() {}, err
		}
		if cleanup != nil {
			cleanups = append(cleanups, cleanup)
		}
		recipients = append(recipients, recipient)
	}
	return recipients, cleanupAll, nil
}

func initKeyslotSpecsValid(specs []secrets.KeyslotSpec) error {
	if len(specs) < 2 {
		return errors.New("at least two keyslots (boot and recovery) are required")
	}
	tpm := 0
	recovery := false
	seen := map[string]bool{}
	for _, spec := range specs {
		key := spec.String()
		if seen[key] {
			return errors.New("duplicate keyslot spec")
		}
		seen[key] = true
		if spec.Kind == secrets.KeyslotTPM {
			tpm++
		}
		if spec.Kind.IsRecovery() {
			recovery = true
		}
	}
	if tpm > 1 {
		return errors.New("at most one TPM keyslot is allowed")
	}
	if !recovery {
		return errors.New("a recovery keyslot is required")
	}
	return nil
}

// preflightKeyslotSpecs validates every non-interactive keyslot input for svc
// before network/manifest work: keyslot file type, permissions, owner and
// contents, plugin allowlist/executable availability, and duplicate known
// recipients. Passphrase identities are only checked as files when present
// (never decrypted or prompted here); the final duplicate-recipient and
// two-keyslot checks that need a passphrase run after resolution.
func preflightKeyslotSpecs(svc secrets.Service, specs []secrets.KeyslotSpec, secretsDir string, opts sopsage.Options) error {
	known := make([]string, 0, len(specs))
	for _, spec := range specs {
		path, err := resolveKeyslotPath(spec, svc, secretsDir)
		if err != nil {
			return err
		}
		recipient, err := sopsage.PreflightKeyslot(spec, path, opts)
		if err != nil {
			return fmt.Errorf("keyslot %s: %w", spec.Kind, err)
		}
		if recipient != "" {
			known = append(known, recipient)
		}
	}
	return sopsage.ValidateDistinctKeyslotRecipients(known)
}

func writeSecretsUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: mc secrets add-keyslot --service SVC --secrets-dir DIR --unlock KIND[:PATH] --add KIND[:PATH]...")
	fmt.Fprintln(w, "       mc secrets edit --service SVC --secrets-dir DIR --unlock KIND[:PATH]")
	fmt.Fprintln(w, "       mc secrets rotate --service SVC --secrets-dir DIR --unlock KIND[:PATH]")
}

func runSecrets(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		writeSecretsUsage(stderr)
		return 2
	}
	if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		writeSecretsUsage(stdout)
		return 0
	}
	switch args[0] {
	case "add-keyslot":
		return runSecretsAddKeyslot(args[1:], stdout, stderr)
	case "edit":
		return runSecretsEdit(args[1:], stdout, stderr)
	case "rotate":
		return runSecretsRotate(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mc secrets: unknown subcommand %q\n", args[0])
		writeSecretsUsage(stderr)
		return 2
	}
}

type secretsCommonFlags struct {
	fs         *flag.FlagSet
	service    doctorOptionalString
	secretsDir doctorOptionalString
	unlock     doctorOptionalString
}

func newSecretsCommonFlags(name string) *secretsCommonFlags {
	fs := flag.NewFlagSet("mc secrets "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := &secretsCommonFlags{fs: fs}
	fs.Var(&c.service, "service", "service name (signer, worker, app, mirror, mirror-read)")
	fs.Var(&c.secretsDir, "secrets-dir", "directory holding <service>.sops.yaml")
	fs.Var(&c.unlock, "unlock", "unlock keyslot KIND[:PATH]")
	return c
}

func (c *secretsCommonFlags) parse(name string, args []string, stderr io.Writer, extra func(*flag.FlagSet)) (secrets.Service, string, secrets.KeyslotSpec, int) {
	if err := c.fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeSecretsUsage(stderr)
			return "", "", secrets.KeyslotSpec{}, 2
		}
		fmt.Fprintf(stderr, "mc secrets %s: %v\n", name, err)
		writeSecretsUsage(stderr)
		return "", "", secrets.KeyslotSpec{}, 2
	}
	if extra != nil {
		extra(c.fs)
	}
	if c.fs.NArg() != 0 {
		fmt.Fprintf(stderr, "mc secrets %s: unexpected argument %q\n", name, c.fs.Arg(0))
		writeSecretsUsage(stderr)
		return "", "", secrets.KeyslotSpec{}, 2
	}
	usageErr := func(msg string) (secrets.Service, string, secrets.KeyslotSpec, int) {
		fmt.Fprintf(stderr, "mc secrets %s: %s\n", name, msg)
		writeSecretsUsage(stderr)
		return "", "", secrets.KeyslotSpec{}, 2
	}
	if !c.service.set || !secrets.Service(c.service.val).Valid() {
		if !c.service.set {
			return usageErr("--service is required")
		}
		return usageErr("invalid --service value")
	}
	if !c.secretsDir.set || c.secretsDir.val == "" {
		return usageErr("--secrets-dir is required")
	}
	if !c.unlock.set || c.unlock.val == "" {
		return usageErr("--unlock is required")
	}
	unlockSpec, err := secrets.ParseKeyslotSpec(c.unlock.val)
	if err != nil {
		return usageErr("invalid --unlock keyslot spec")
	}
	if err := validateExistingSecretsDir(c.secretsDir.val); err != nil {
		fmt.Fprintf(stderr, "mc secrets %s: %v\n", name, err)
		return "", "", secrets.KeyslotSpec{}, 1
	}
	return secrets.Service(c.service.val), c.secretsDir.val, unlockSpec, 0
}

func runSecretsAddKeyslot(args []string, stdout, stderr io.Writer) int {
	common := newSecretsCommonFlags("add-keyslot")
	var add keyslotSpecList
	common.fs.Var(&add, "add", "keyslot KIND[:PATH] to add (repeatable)")
	svc, secretsDir, unlockSpec, code := common.parse("add-keyslot", args, stderr, nil)
	if code != 0 {
		return code
	}
	if len(add.specs) == 0 {
		fmt.Fprintln(stderr, "mc secrets add-keyslot: --add is required")
		writeSecretsUsage(stderr)
		return 2
	}
	opts := secretsOptions()
	unlockIDs, err := unlockKeyslot(unlockSpec, svc, secretsDir, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets add-keyslot: unlock keyslot: %v\n", err)
		return 1
	}
	recipients, err := sopsage.Recipients(secretsDir, svc)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets add-keyslot: %v\n", err)
		return 1
	}
	bundle, err := sopsage.LoadWithOptions(secretsDir, svc, unlockIDs, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets add-keyslot: unlock secrets: %v\n", err)
		return 1
	}
	bundle.Destroy()
	var cleanupFns []func()
	cleanupAll := func() {
		for i := len(cleanupFns) - 1; i >= 0; i-- {
			cleanupFns[i]()
		}
	}
	newRecipients := append([]string(nil), recipients...)
	for _, spec := range add.specs {
		recipient, cleanup, err := keyslotRecipient(spec, svc, secretsDir, opts)
		if err != nil {
			cleanupAll()
			fmt.Fprintf(stderr, "mc secrets add-keyslot: add keyslot: %v\n", err)
			return 1
		}
		if cleanup != nil {
			cleanupFns = append(cleanupFns, cleanup)
		}
		newRecipients = append(newRecipients, recipient)
	}
	if err := sopsage.ValidateKeyslotSet(newRecipients); err != nil {
		cleanupAll()
		fmt.Fprintf(stderr, "mc secrets add-keyslot: %v\n", err)
		return 1
	}
	if err := sopsage.RewriteKeyslotSet(secretsDir, svc, unlockIDs, newRecipients, opts); err != nil {
		cleanupAll()
		fmt.Fprintf(stderr, "mc secrets add-keyslot: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "service=%s keyslots=%d\n", svc, len(newRecipients))
	return 0
}

func runSecretsRotate(args []string, stdout, stderr io.Writer) int {
	common := newSecretsCommonFlags("rotate")
	svc, secretsDir, unlockSpec, code := common.parse("rotate", args, stderr, nil)
	if code != 0 {
		return code
	}
	recipients, err := sopsage.Recipients(secretsDir, svc)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets rotate: %v\n", err)
		return 1
	}
	if err := sopsage.ValidateKeyslotSet(recipients); err != nil {
		fmt.Fprintf(stderr, "mc secrets rotate: %v\n", err)
		return 1
	}
	opts := secretsOptions()
	unlockIDs, err := unlockKeyslot(unlockSpec, svc, secretsDir, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets rotate: unlock keyslot: %v\n", err)
		return 1
	}
	if err := sopsage.RewriteKeyslotSet(secretsDir, svc, unlockIDs, recipients, opts); err != nil {
		fmt.Fprintf(stderr, "mc secrets rotate: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "service=%s keyslots=%d\n", svc, len(recipients))
	return 0
}

func runSecretsEdit(args []string, stdout, stderr io.Writer) int {
	common := newSecretsCommonFlags("edit")
	svc, secretsDir, unlockSpec, code := common.parse("edit", args, stderr, nil)
	if code != 0 {
		return code
	}
	opts := secretsOptions()
	unlockIDs, err := unlockKeyslot(unlockSpec, svc, secretsDir, opts)
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets edit: unlock keyslot: %v\n", err)
		return 1
	}
	err = sopsage.Edit(secretsDir, svc, unlockIDs, opts, func(recipients []string, values map[string][]byte) error {
		names := make([]string, 0, len(values))
		for name := range values {
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) > 0 {
			fmt.Fprintf(stderr, "existing keys: %s\n", strings.Join(names, ", "))
		}
		for {
			nameBytes, err := secretsReadPublic("Secret name (empty to finish): ")
			if err != nil {
				return fmt.Errorf("read secret name: %w", err)
			}
			name := strings.TrimSpace(string(nameBytes))
			clear(nameBytes)
			if name == "" {
				return nil
			}
			if !sopsage.ValidValueName(name) {
				return fmt.Errorf("invalid secret name: %w", secrets.ErrFormat)
			}
			valueBytes, err := secretsReadSecret("Value for " + name + ": ")
			if err != nil {
				return fmt.Errorf("read secret value: %w", err)
			}
			if len(valueBytes) == 0 {
				clear(valueBytes)
				return fmt.Errorf("secret value is empty: %w", secrets.ErrFormat)
			}
			if old, ok := values[name]; ok {
				clear(old)
			}
			values[name] = valueBytes
			fmt.Fprintf(stderr, "updated %s\n", name)
		}
	})
	if err != nil {
		fmt.Fprintf(stderr, "mc secrets edit: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "service=%s updated\n", svc)
	return 0
}
